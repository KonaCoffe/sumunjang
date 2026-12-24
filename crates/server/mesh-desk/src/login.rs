//! 비밀번호 없는 원격 로그인의 허가(설계: `docs/remote-sso-login.md` 4.1).
//!
//! 보는 PC의 앱이 SSO access token과 일회용 공개키로 허가를 받고, 받는 PC의 agent가 기기 토큰으로 그 허가를 한 번 쓴다.
//! 허가는 메모리에만 있고 [`GRANT_SECS`]초 뒤에 사라진다. 발급할 때와 쓸 때 같은 조건을 모두 다시 본다.
//! 허가가 있다고 접속되는 것은 아니다. 받는 PC가 자기 스위치와 신뢰한 장비 목록을 따로 확인한다.

use crate::{allows, api_error, bearer, primary_address, DeskState};
use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use mesh_proto::control::{error_codes, DeviceId};
use mesh_proto::policy::Proto;
use mesh_proto::remote::{normalize_key, Grant, GrantRequest, RedeemRequest, GRANT_SECS};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 사용자 한 명이 [`RATE_WINDOW`] 동안 허가를 요청할 수 있는 횟수(거절된 요청도 센다).
const RATE_LIMIT: usize = 20;
const RATE_WINDOW: Duration = Duration::from_secs(60);

struct Issued {
    sub: String,
    from: DeviceId,
    to: DeviceId,
    expires: Instant,
}

/// 아직 쓰지 않은 허가(공개키별)와 사용자별 최근 요청 시각.
#[derive(Default)]
pub struct Grants(Mutex<Inner>);

#[derive(Default)]
struct Inner {
    issued: HashMap<String, Issued>,
    recent: HashMap<String, Vec<Instant>>,
}

impl Grants {
    /// 한도 안이면 이번 요청을 세고 true.
    fn admit(&self, sub: &str, now: Instant) -> bool {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        g.recent.retain(|_, v| {
            v.retain(|t| now.duration_since(*t) < RATE_WINDOW);
            !v.is_empty()
        });
        let v = g.recent.entry(sub.into()).or_default();
        let ok = v.len() < RATE_LIMIT;
        if ok {
            v.push(now);
        }
        ok
    }

    /// 이미 쓰인 공개키면 false. 일회용 키를 다시 쓰는 요청은 받지 않는다.
    fn put(&self, key: String, grant: Issued, now: Instant) -> bool {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        g.issued.retain(|_, i| i.expires > now);
        if g.issued.contains_key(&key) {
            return false;
        }
        g.issued.insert(key, grant);
        true
    }

    /// 허가를 꺼낸다. 맞는지와 상관없이 사라지므로 두 번 쓰일 수 없다.
    fn take(&self, key: &str, now: Instant) -> Option<Issued> {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        g.issued.remove(key).filter(|i| i.expires > now)
    }
}

/// 거절한 이유. 앞은 감사 기록의 값, 뒤는 화면에 보이는 글.
type Refusal = (&'static str, &'static str);

impl DeskState {
    /// `sub`가 `from`에서 `to`로 비밀번호 없이 들어가도 되는가. 하나라도 모르면 거절한다.
    fn check(&self, sub: &str, from: &str, to: &str) -> Result<Grant, Refusal> {
        let snap = self.snapshot.snapshot();
        if !snap.users.get(sub).is_some_and(|u| u.active) {
            return Err(("user", "사용할 수 없는 사용자입니다"));
        }
        let devices = self.backend.devices();
        // 태그 기기는 user_sub가 없어 여기서 걸린다.
        let own = |id: &str| devices.iter().find(|d| d.device_id == id && d.user_sub.as_deref() == Some(sub) && d.tags.is_empty());
        let (Some(a), Some(b)) = (own(from), own(to)) else {
            return Err(("device", "내 장비가 아니거나 등록되지 않은 장비입니다"));
        };
        if a.device_id == b.device_id {
            return Err(("same_device", "이 장비 자신에는 접속할 수 없습니다"));
        }
        let host = self.backend.remote_host(to).filter(|h| h.enabled && h.sso && !h.host_key.is_empty());
        let (Some(host), Some(address)) = (host, primary_address(b)) else {
            return Err(("not_allowed", "대상 PC가 비밀번호 없는 접속을 허용하지 않았습니다"));
        };
        let src: Vec<_> = a.addresses.iter().map(|n| n.addr()).collect();
        if !allows(&self.policy.compile_for(b, &devices), &src, address, Proto::Tcp, host.port) {
            return Err(("policy", "정책이 이 접속을 허용하지 않습니다"));
        }
        Ok(Grant { address, port: host.port, host_key: host.host_key, expires_in_secs: GRANT_SECS })
    }

    pub(crate) fn issue(&self, sub: &str, req: &GrantRequest, now: Instant) -> Result<Grant, (u16, Refusal)> {
        if !self.grants.admit(sub, now) {
            // 감사 기록이 요청 수만큼 불어나지 않게 남기지 않는다.
            return Err((429, ("rate", "요청이 너무 잦습니다. 잠시 뒤 다시 시도하세요")));
        }
        let r = normalize_key(&req.public_key)
            .ok_or(("key", "공개키 형식이 올바르지 않습니다"))
            .and_then(|key| self.check(sub, &req.from_device, &req.to_device).map(|g| (key, g)))
            .and_then(|(key, g)| {
                let issued = Issued {
                    sub: sub.into(),
                    from: req.from_device.clone(),
                    to: req.to_device.clone(),
                    expires: now + Duration::from_secs(GRANT_SECS),
                };
                self.grants.put(key, issued, now).then_some(g).ok_or(("key", "이미 쓰인 공개키입니다"))
            });
        match &r {
            Ok(_) => self.backend.audit("issued", "", sub, &req.from_device, &req.to_device),
            Err((why, _)) => self.backend.audit("refused", why, sub, &req.from_device, &req.to_device),
        }
        r.map_err(|e| (403, e))
    }

    /// 받는 PC(`to`)가 허가를 쓴다. 발급 뒤에 바뀐 것이 있으면 거절한다.
    pub(crate) fn redeem(&self, to: &str, req: &RedeemRequest, now: Instant) -> Result<(), Refusal> {
        let Some(g) = normalize_key(&req.public_key).and_then(|k| self.grants.take(&k, now)) else {
            self.backend.audit("refused", "no_grant", "", &req.from_device, to);
            return Err(("no_grant", "유효한 허가가 없습니다"));
        };
        let r = if g.to != to || g.from != req.from_device {
            Err(("mismatch", "다른 장비에 준 허가입니다"))
        } else {
            self.check(&g.sub, &g.from, &g.to).map(drop)
        };
        let (event, why) = r.map_or_else(|e| ("refused", e.0), |()| ("redeemed", ""));
        self.backend.audit(event, why, &g.sub, &req.from_device, to);
        r
    }
}

fn refused(status: u16, r: Refusal) -> Response {
    api_error(status, error_codes::FORBIDDEN, r.1)
}

/// `POST /api/v1/me/remote/grants`(SSO access token).
pub(crate) async fn grant(State(s): State<DeskState>, headers: HeaderMap, body: Result<Json<GrantRequest>, JsonRejection>) -> Response {
    let Some(token) = bearer(&headers) else {
        return api_error(401, error_codes::UNAUTHORIZED, "Bearer 토큰이 필요합니다");
    };
    let sub = match s.backend.authenticate_user(token) {
        Ok(sub) => sub,
        Err(e) => return api_error(e.status, &e.code, &e.message),
    };
    let Ok(Json(req)) = body else {
        return api_error(400, error_codes::BAD_REQUEST, "요청 형식이 올바르지 않습니다");
    };
    match s.issue(&sub, &req, Instant::now()) {
        Ok(g) => {
            let mut res = Json(g).into_response();
            res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            res
        }
        Err((status, r)) => refused(status, r),
    }
}

/// `POST /api/v1/mesh/remote-host/redeem`(기기 토큰).
pub(crate) async fn redeem(State(s): State<DeskState>, headers: HeaderMap, body: Result<Json<RedeemRequest>, JsonRejection>) -> Response {
    let Some(token) = bearer(&headers) else {
        return api_error(401, error_codes::UNAUTHORIZED, "Bearer 토큰이 필요합니다");
    };
    let to = match s.backend.authenticate(token) {
        Ok(id) => id,
        Err(e) => return api_error(e.status, &e.code, &e.message),
    };
    let Ok(Json(req)) = body else {
        return api_error(400, error_codes::BAD_REQUEST, "요청 형식이 올바르지 않습니다");
    };
    match s.redeem(&to, &req, Instant::now()) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(r) => refused(403, r),
    }
}
