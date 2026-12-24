//! 제어 서버의 핵심 상태와 동작.
//!
//! 메모리 모델
//! - 기기 표 전체를 메모리에 둔다(기기 1천 대에서 수백 KB). SQLite는 영구 기록용이다.
//! - 전역 변경 번호 `seq`(tokio watch)를 두고, 기기·정책이 바뀔 때마다 올려 대기 중인 long-poll을 깨운다.
//! - 정책 계산 입력(`DeviceInfo` 목록)은 변경 번호마다 한 번만 만들어 [`Snapshot`]으로 나눠 쓴다.
//! - 기기마다 마지막으로 내려준 맵의 (버전, 해시)만 기억한다. 맵 내용이 같으면 버전을 올리지 않으므로
//!   관계없는 변경에 깨어난 long-poll은 다시 잠든다.

use crate::config::ControlConfig;
use crate::db::{self, DeviceRow};
use crate::sso::SsoVerifier;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use mesh_proto::control::{
    error_codes, DeviceId, EndpointUpdate, MapQuery, NetMap, Node, Peer, RegisterRequest, RegisterResponse, UserRef,
};
use mesh_proto::keys::NodeKey;
use mesh_proto::policy::{DeviceInfo, PolicyProvider};
use mesh_store::Store;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, Semaphore};

/// API 오류. HTTP 상태와 [`error_codes`]의 코드를 함께 담는다.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{code}: {message}")]
pub struct ControlError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl ControlError {
    pub(crate) fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self { status, code, message: message.into() }
    }
    pub(crate) fn unauthorized(m: impl Into<String>) -> Self {
        Self::new(401, error_codes::UNAUTHORIZED, m)
    }
    pub(crate) fn internal(e: impl std::fmt::Display) -> Self {
        tracing::error!(error = %e, "mesh-control 내부 오류");
        Self::new(500, "internal", "내부 오류")
    }
}

pub(crate) type CResult<T> = Result<T, ControlError>;

pub(crate) struct Dev {
    pub(crate) row: DeviceRow,
    /// 지금 진행 중인 long-poll 수.
    active_polls: u32,
    /// 마지막 점검 때의 온라인 여부(바뀌면 변경 번호를 올린다).
    pub(crate) online: bool,
    /// 로그아웃·만료되지 않았는가(마지막 점검 기준).
    pub(crate) active: bool,
    /// 마지막으로 계산한 맵의 (버전, 내용 해시).
    sent: Option<(u64, u64)>,
}

/// 정책 계산 입력과 피어 표시 정보. 활성 기기만 IPv4 순서로 담는다.
pub(crate) struct Snapshot {
    pub infos: Vec<DeviceInfo>,
    peers: Vec<PeerData>,
    pub index: HashMap<DeviceId, usize>,
}

struct PeerData {
    node: Node,
    endpoints: Vec<SocketAddr>,
    home_relay: Option<u16>,
    online: bool,
    last_seen: Option<i64>,
}

pub(crate) struct Inner {
    pub(crate) store: Store,
    pub(crate) devs: HashMap<DeviceId, Dev>,
    by_key: HashMap<NodeKey, DeviceId>,
    by_token: HashMap<[u8; 32], DeviceId>,
    used_v4: HashSet<u32>,
    snapshot: Option<Arc<Snapshot>>,
    policy_gen: u64,
    /// 중앙 배포와 기기별 업데이트 상태.
    pub(crate) updates: crate::rollout::Updates,
    /// 기기가 보고한 원격 호스트 상태.
    /// 지금 최고 관리자인 사용자(`sub`). 저장하지 않는다. 모르면 비어 있다.
    super_admins: HashSet<String>,
    pub(crate) remote_hosts: HashMap<DeviceId, mesh_proto::remote::RemoteHostReport>,
}

pub struct Control {
    cfg: ControlConfig,
    verifier: Arc<dyn SsoVerifier>,
    policy: Arc<dyn PolicyProvider>,
    inner: Mutex<Inner>,
    seq: watch::Sender<u64>,
    map_permits: Semaphore,
}

pub(crate) fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub(crate) fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn new_token() -> String {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

/// 호스트 이름 → DNS 라벨(소문자, 영숫자와 `-`, 63자 이하).
fn sanitize_name(hostname: &str) -> String {
    let first = hostname.split('.').next().unwrap_or("");
    let mut s = String::new();
    for c in first.chars() {
        let c = if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' };
        if !(c == '-' && s.ends_with('-')) {
            s.push(c);
        }
    }
    let s: String = s.trim_matches('-').chars().take(63).collect();
    let s = s.trim_end_matches('-').to_string();
    if s.is_empty() {
        "device".into()
    } else {
        s
    }
}

impl Control {
    /// 마이그레이션을 적용하고 기기 표를 메모리로 읽는다.
    /// 만료·온라인 점검은 [`Control::spawn_sweeper`]로 따로 돌린다.
    pub fn new(
        mut store: Store,
        cfg: ControlConfig,
        verifier: Arc<dyn SsoVerifier>,
        policy: Arc<dyn PolicyProvider>,
    ) -> mesh_store::Result<Arc<Self>> {
        store.migrate(db::MIGRATIONS)?;
        let rows = db::load_all(store.conn())?;
        let updates = crate::rollout::Updates::load(store.conn())?;
        let remote_hosts = crate::remote::load(store.conn())?;
        let t = now();
        let mut inner = Inner {
            store,
            devs: HashMap::with_capacity(rows.len()),
            by_key: HashMap::with_capacity(rows.len()),
            by_token: HashMap::with_capacity(rows.len()),
            used_v4: HashSet::with_capacity(rows.len()),
            snapshot: None,
            policy_gen: policy.generation(),
            updates,
            super_admins: HashSet::new(),
            remote_hosts,
        };
        for row in rows {
            inner.by_key.insert(row.node_key, row.id.clone());
            if let Some(h) = row.token_hash {
                inner.by_token.insert(h, row.id.clone());
            }
            inner.used_v4.insert(row.ipv4);
            let active = !row.logged_out && row.key_expiry > t;
            inner.devs.insert(row.id.clone(), Dev { row, active_polls: 0, online: false, active, sent: None });
        }
        let permits = cfg.max_concurrent_maps.max(1);
        Ok(Arc::new(Self {
            cfg,
            verifier,
            policy,
            inner: Mutex::new(inner),
            seq: watch::channel(1).0,
            map_permits: Semaphore::new(permits),
        }))
    }

    pub fn config(&self) -> &ControlConfig {
        &self.cfg
    }

    /// 현재 전역 변경 번호.
    pub fn version(&self) -> u64 {
        *self.seq.borrow()
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 상태가 바뀌었다: 스냅숏을 버리고 대기 중인 long-poll을 깨운다.
    pub(crate) fn changed(&self, inner: &mut Inner) {
        inner.snapshot = None;
        self.seq.send_modify(|v| *v += 1);
    }

    fn save(inner: &Inner, row: &DeviceRow) -> CResult<()> {
        db::upsert(inner.store.conn(), row).map_err(ControlError::internal)
    }

    fn addresses(&self, v4: u32) -> Vec<IpNet> {
        let v6 = Ipv6Addr::from(u128::from(self.cfg.ipv6_prefix.network()) | u128::from(v4));
        vec![
            IpNet::V4(Ipv4Net::new(Ipv4Addr::from(v4), 32).unwrap()),
            IpNet::V6(Ipv6Net::new(v6, 128).unwrap()),
        ]
    }

    /// 풀에서 쓰지 않은 가장 낮은 주소. 네트워크·브로드캐스트 주소와 끝자리 .0/.255, 예약 주소는 건너뛴다.
    fn allocate_v4(&self, inner: &Inner) -> Option<u32> {
        let pool = self.cfg.ipv4_pool.trunc();
        let start = u32::from(pool.network());
        let size: u64 = 1u64 << (32 - u32::from(pool.prefix_len()));
        let reserved: HashSet<u32> = self.cfg.reserved_ipv4.iter().map(|a| u32::from(*a)).collect();
        (1..size.saturating_sub(1))
            .map(|off| start + off as u32)
            .find(|a| a & 0xff != 0 && a & 0xff != 0xff && !reserved.contains(a) && !inner.used_v4.contains(a))
    }

    fn unique_name(inner: &Inner, base: &str, except: Option<&str>) -> String {
        let taken = |n: &str| inner.devs.values().any(|d| d.row.name == n && Some(d.row.id.as_str()) != except);
        if !taken(base) {
            return base.to_string();
        }
        (2u32..)
            .map(|i| {
                let suffix = format!("-{i}");
                let head: String = base.chars().take(63 - suffix.len()).collect();
                format!("{}{suffix}", head.trim_end_matches('-'))
            })
            .find(|n| !taken(n))
            .expect("무한 반복자")
    }

    fn granted_tags(&self, requested: &[String], groups: &[String]) -> Vec<String> {
        let mut tags: Vec<String> = requested
            .iter()
            .filter(|t| self.cfg.tag_owners.get(*t).is_some_and(|owners| owners.iter().any(|g| groups.contains(g))))
            .cloned()
            .collect();
        tags.sort();
        tags.dedup();
        tags
    }

    /// 기기 등록(새 기기, 재등록, 키 교체).
    ///
    /// - 같은 노드 키가 이미 있으면 그 기기의 재등록이다. 다른 사용자의 키면 `KEY_IN_USE`.
    /// - `old_node_key`가 내 기기의 키면 그 기기의 키를 교체한다(주소·이름 유지).
    /// - 매번 새 기기 토큰을 발급하고 이전 토큰은 무효가 된다.
    pub async fn register(&self, sso_token: &str, req: RegisterRequest) -> CResult<RegisterResponse> {
        if req.protocol_version != mesh_proto::PROTOCOL_VERSION {
            return Err(ControlError::new(
                400,
                error_codes::UNSUPPORTED_VERSION,
                format!("지원하는 프로토콜 버전은 {}입니다", mesh_proto::PROTOCOL_VERSION),
            ));
        }
        let ident = self
            .verifier
            .verify(sso_token)
            .await
            .map_err(|e| ControlError::unauthorized(e.to_string()))?;

        let t = now();
        let expiry = t + i64::from(self.cfg.key_lifetime_days) * 86_400;
        let tags = self.granted_tags(&req.requested_tags, &ident.groups);
        let hostname: String = req.hostname.trim().chars().take(255).collect();
        let token = new_token();
        let hash = token_hash(&token);

        let mut guard = self.lock();
        let inner = &mut *guard;

        let existing = match inner.by_key.get(&req.node_key) {
            Some(id) if inner.devs[id].row.owner_sub != ident.sub => {
                return Err(ControlError::new(409, error_codes::KEY_IN_USE, "다른 사용자가 쓰는 노드 키입니다"));
            }
            Some(id) => Some(id.clone()),
            None => match req.old_node_key.as_ref().and_then(|k| inner.by_key.get(k)) {
                Some(id) if inner.devs[id].row.owner_sub != ident.sub => {
                    return Err(ControlError::new(403, error_codes::FORBIDDEN, "다른 사용자의 기기 키는 교체할 수 없습니다"));
                }
                other => other.cloned(),
            },
        };

        let row = match existing {
            Some(id) => {
                let dev = inner.devs.get_mut(&id).expect("by_key와 devs는 함께 바뀐다");
                let r = &mut dev.row;
                if r.node_key != req.node_key {
                    inner.by_key.remove(&r.node_key);
                    inner.by_key.insert(req.node_key, id.clone());
                    tracing::info!(device = %id, old = %r.node_key.short(), new = %req.node_key.short(), "노드 키 교체");
                }
                if let Some(old) = r.token_hash.take() {
                    inner.by_token.remove(&old);
                }
                r.node_key = req.node_key;
                r.token_hash = Some(hash);
                r.hostname = hostname;
                r.owner_login = ident.login;
                r.owner_name = ident.display_name;
                r.owner_groups = ident.groups;
                r.tags = tags;
                r.os = req.os;
                r.os_version = req.os_version;
                r.agent_version = req.agent_version;
                r.key_expiry = expiry;
                r.logged_out = false;
                r.last_seen = Some(t);
                dev.active = true;
                dev.online = true;
                dev.row.clone()
            }
            None => {
                let ipv4 = self.allocate_v4(inner).ok_or_else(|| {
                    ControlError::new(503, error_codes::ADDRESS_EXHAUSTED, "주소 풀이 가득 찼습니다")
                })?;
                let id = uuid::Uuid::new_v4().to_string();
                let name = Self::unique_name(inner, &sanitize_name(&hostname), None);
                let row = DeviceRow {
                    id: id.clone(),
                    name,
                    hostname,
                    node_key: req.node_key,
                    token_hash: Some(hash),
                    owner_sub: ident.sub,
                    owner_login: ident.login,
                    owner_name: ident.display_name,
                    owner_groups: ident.groups,
                    tags,
                    os: req.os,
                    os_version: req.os_version,
                    agent_version: req.agent_version,
                    ipv4,
                    key_expiry: expiry,
                    created_at: t,
                    last_seen: Some(t),
                    endpoints: vec![],
                    home_relay: None,
                    logged_out: false,
                };
                inner.by_key.insert(req.node_key, id.clone());
                inner.used_v4.insert(ipv4);
                inner
                    .devs
                    .insert(id, Dev { row: row.clone(), active_polls: 0, online: true, active: true, sent: None });
                row
            }
        };
        inner.by_token.insert(hash, row.id.clone());
        Self::save(inner, &row)?;
        self.changed(inner);
        tracing::info!(device = %row.id, name = %row.name, user = %row.owner_sub, "기기 등록");

        Ok(RegisterResponse {
            device_id: row.id.clone(),
            name: row.name.clone(),
            addresses: self.addresses(row.ipv4),
            device_token: token,
            key_expiry: row.key_expiry,
        })
    }

    /// 기기 토큰 → 기기 ID. 유효한 요청이면 접속 시각을 갱신한다(오프라인이었으면 온라인으로).
    pub fn authenticate_device(&self, device_token: &str) -> CResult<DeviceId> {
        let h = token_hash(device_token);
        let mut guard = self.lock();
        let inner = &mut *guard;
        let id = inner.by_token.get(&h).cloned().ok_or_else(|| ControlError::unauthorized("기기 토큰이 유효하지 않습니다"))?;
        let dev = inner.devs.get_mut(&id).ok_or_else(|| ControlError::unauthorized("기기가 없습니다"))?;
        if dev.row.logged_out {
            return Err(ControlError::unauthorized("로그아웃한 기기입니다"));
        }
        let t = now();
        if dev.row.key_expiry <= t {
            return Err(ControlError::new(401, error_codes::KEY_EXPIRED, "노드 키가 만료되었습니다. 다시 로그인하세요"));
        }
        dev.row.last_seen = Some(t);
        if !dev.online {
            dev.online = true;
            self.changed(inner);
        }
        Ok(id)
    }

    /// 노드 키 → 기기 ID. 기기 토큰이 없는 경로(Tailscale 호환 제어, DERP)가 쓴다.
    /// 노드 키는 공개값이므로 호출자가 키 소유를 따로 증명해야 한다(Noise 기기 키, DERP 핸드셰이크).
    /// 로그아웃·만료면 오류이고, 유효하면 접속 시각을 갱신한다.
    pub fn authenticate_node_key(&self, key: &NodeKey) -> CResult<DeviceId> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let id = inner.by_key.get(key).cloned().ok_or_else(|| ControlError::unauthorized("등록되지 않은 노드 키입니다"))?;
        let dev = inner.devs.get_mut(&id).ok_or_else(|| ControlError::unauthorized("기기가 없습니다"))?;
        if dev.row.logged_out {
            return Err(ControlError::unauthorized("로그아웃한 기기입니다"));
        }
        let t = now();
        if dev.row.key_expiry <= t {
            return Err(ControlError::new(401, error_codes::KEY_EXPIRED, "노드 키가 만료되었습니다. 다시 로그인하세요"));
        }
        dev.row.last_seen = Some(t);
        if !dev.online {
            dev.online = true;
            self.changed(inner);
        }
        Ok(id)
    }

    fn snapshot(&self, inner: &mut Inner) -> Arc<Snapshot> {
        if let Some(s) = &inner.snapshot {
            return s.clone();
        }
        let mut devs: Vec<&Dev> = inner.devs.values().filter(|d| d.active).collect();
        devs.sort_by_key(|d| d.row.ipv4);
        let mut snap = Snapshot {
            infos: Vec::with_capacity(devs.len()),
            peers: Vec::with_capacity(devs.len()),
            index: HashMap::with_capacity(devs.len()),
        };
        for (i, d) in devs.into_iter().enumerate() {
            let r = &d.row;
            let addresses = self.addresses(r.ipv4);
            let tagged = !r.tags.is_empty();
            snap.infos.push(DeviceInfo {
                device_id: r.id.clone(),
                name: r.name.clone(),
                node_key: r.node_key,
                addresses: addresses.clone(),
                os: r.os,
                user_sub: (!tagged).then(|| r.owner_sub.clone()),
                user_groups: r.owner_groups.clone(),
                tags: r.tags.clone(),
                online: d.online,
                remote_port: inner.remote_hosts.get(&r.id).filter(|h| self.cfg.auto_remote && h.enabled).map(|h| h.port),
                super_admin: self.cfg.super_admin_remote && !tagged && inner.super_admins.contains(&r.owner_sub),
            });
            snap.peers.push(PeerData {
                node: Node {
                    device_id: r.id.clone(),
                    name: r.name.clone(),
                    node_key: r.node_key,
                    addresses,
                    key_expiry: r.key_expiry,
                    user: (!tagged).then(|| UserRef {
                        sub: r.owner_sub.clone(),
                        login: r.owner_login.clone(),
                        display_name: r.owner_name.clone(),
                    }),
                    tags: r.tags.clone(),
                },
                endpoints: r.endpoints.clone(),
                home_relay: r.home_relay,
                online: d.online,
                last_seen: if d.online { None } else { r.last_seen },
            });
            snap.index.insert(r.id.clone(), i);
        }
        let snap = Arc::new(snap);
        inner.snapshot = Some(snap.clone());
        snap
    }

    /// 지금 상태의 스냅숏(활성 기기만).
    pub(crate) fn current_snapshot(&self) -> Arc<Snapshot> {
        let mut inner = self.lock();
        self.snapshot(&mut inner)
    }

    pub(crate) fn device_for_key(&self, key: &NodeKey) -> Option<DeviceId> {
        self.lock().by_key.get(key).cloned()
    }

    pub(crate) fn node_key_of(&self, id: &str) -> Option<NodeKey> {
        self.lock().devs.get(id).map(|d| d.row.node_key)
    }

    pub(crate) fn policy(&self) -> &dyn PolicyProvider {
        &*self.policy
    }

    /// 기기 하나의 맵을 계산한다. 내용이 지난번과 같으면 지난번 버전을 그대로 쓴다.
    async fn compute_map(&self, id: &str, seq: u64) -> CResult<NetMap> {
        let _permit = self.map_permits.acquire().await.map_err(ControlError::internal)?;
        let (snap, update) = {
            let mut inner = self.lock();
            match inner.devs.get(id) {
                Some(d) if d.active => {}
                Some(_) => return Err(ControlError::new(401, error_codes::KEY_EXPIRED, "노드 키가 만료되었습니다")),
                None => return Err(ControlError::unauthorized("기기가 없습니다")),
            }
            let update = inner.updates.order_for(&inner.devs[id].row);
            (self.snapshot(&mut inner), update)
        };
        let Some(&me) = snap.index.get(id) else {
            return Err(ControlError::unauthorized("기기가 없습니다"));
        };
        let pol = self.policy.compile_for(&snap.infos[me], &snap.infos);
        let extra: HashMap<&str, &Vec<IpNet>> =
            pol.extra_allowed_ips.iter().map(|(k, v)| (k.as_str(), v)).collect();
        let mut seen = HashSet::new();
        let mut peers: Vec<(usize, Peer)> = Vec::with_capacity(pol.visible_peers.len());
        for pid in &pol.visible_peers {
            let Some(&j) = snap.index.get(pid) else { continue };
            if j == me || !seen.insert(j) {
                continue;
            }
            let p = &snap.peers[j];
            let mut allowed_ips = p.node.addresses.clone();
            if let Some(more) = extra.get(pid.as_str()) {
                for n in more.iter() {
                    if !allowed_ips.contains(n) {
                        allowed_ips.push(*n);
                    }
                }
            }
            peers.push((
                j,
                Peer {
                    node: p.node.clone(),
                    allowed_ips,
                    endpoints: p.endpoints.clone(),
                    home_relay: p.home_relay,
                    online: p.online,
                    last_seen: p.last_seen,
                },
            ));
        }
        peers.sort_by_key(|(j, _)| *j);
        let mut map = NetMap {
            version: 0,
            self_node: snap.peers[me].node.clone(),
            peers: peers.into_iter().map(|(_, p)| p).collect(),
            packet_filter: pol.packet_filter,
            egress_routes: pol.egress_routes,
            egress_grants: pol.egress_grants,
            dns: self.cfg.dns.clone(),
            relays: self.cfg.relays.clone(),
            keepalive_secs: self.cfg.keepalive_secs,
            update,
        };
        let body = serde_json::to_vec(&map).map_err(ControlError::internal)?;
        let mut h = std::collections::hash_map::DefaultHasher::new();
        body.hash(&mut h);
        let hash = h.finish();

        let mut inner = self.lock();
        let dev = inner.devs.get_mut(id).ok_or_else(|| ControlError::unauthorized("기기가 없습니다"))?;
        map.version = match dev.sent {
            Some((v, prev)) if prev == hash => v,
            Some((v, _)) => seq.max(v + 1),
            None => seq,
        };
        dev.sent = Some((map.version, hash));
        Ok(map)
    }

    /// long-poll. `since`와 다른 버전의 맵이 생기면 돌려주고, 시간이 다 되면 `None`(204).
    pub async fn poll_map(&self, id: &str, q: &MapQuery) -> CResult<Option<NetMap>> {
        let timeout = q.timeout_secs.unwrap_or(self.cfg.default_map_timeout_secs).clamp(5, 120);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(u64::from(timeout));
        let _guard = PollGuard::start(self, id);
        let mut rx = self.seq.subscribe();
        loop {
            let seq = *rx.borrow_and_update();
            let map = self.compute_map(id, seq).await?;
            if map.version != q.since {
                return Ok(Some(map));
            }
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => {
                    let wake = tokio::time::Instant::now() + Duration::from_millis(self.cfg.map_coalesce_ms);
                    tokio::time::sleep_until(wake.min(deadline)).await;
                }
                _ => return Ok(None),
            }
        }
    }

    /// 엔드포인트(직접 연결 후보)와 홈 중계 보고.
    pub fn update_endpoints(&self, id: &str, upd: EndpointUpdate) -> CResult<()> {
        let mut eps: Vec<SocketAddr> = Vec::new();
        for e in upd.endpoints {
            if e.port() != 0 && !e.ip().is_unspecified() && !e.ip().is_multicast() && !eps.contains(&e) {
                eps.push(e);
            }
        }
        eps.truncate(self.cfg.max_endpoints);
        let mut guard = self.lock();
        let inner = &mut *guard;
        let dev = inner.devs.get_mut(id).ok_or_else(|| ControlError::unauthorized("기기가 없습니다"))?;
        if dev.row.endpoints == eps && dev.row.home_relay == upd.home_relay {
            return Ok(());
        }
        dev.row.endpoints = eps;
        dev.row.home_relay = upd.home_relay;
        let row = dev.row.clone();
        Self::save(inner, &row)?;
        self.changed(inner);
        Ok(())
    }

    /// 로그아웃: 기기 토큰을 무효로 하고 피어 목록에서 뺀다. 주소는 남겨 재등록 때 그대로 쓴다.
    pub fn logout(&self, id: &str) -> CResult<()> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let dev = inner.devs.get_mut(id).ok_or_else(|| ControlError::unauthorized("기기가 없습니다"))?;
        if let Some(h) = dev.row.token_hash.take() {
            inner.by_token.remove(&h);
        }
        dev.row.logged_out = true;
        dev.row.last_seen = Some(now());
        dev.active = false;
        dev.online = false;
        let row = dev.row.clone();
        Self::save(inner, &row)?;
        self.changed(inner);
        Ok(())
    }

    /// 사용자의 모든 기기를 지금 만료시킨다(사용자 비활성화). 만료한 기기 수를 돌려준다.
    pub fn expire_user(&self, sub: &str) -> CResult<usize> {
        let t = now();
        let mut guard = self.lock();
        let inner = &mut *guard;
        let mut rows = vec![];
        for dev in inner.devs.values_mut().filter(|d| d.row.owner_sub == sub && d.row.key_expiry > t) {
            dev.row.key_expiry = t;
            dev.active = false;
            dev.online = false;
            rows.push(dev.row.clone());
        }
        for r in &rows {
            Self::save(inner, r)?;
        }
        if !rows.is_empty() {
            self.changed(inner);
        }
        Ok(rows.len())
    }

    /// 기기를 지운다(주소 반납). 있었으면 true.
    pub fn remove_device(&self, id: &str) -> CResult<bool> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let Some(dev) = inner.devs.remove(id) else { return Ok(false) };
        inner.by_key.remove(&dev.row.node_key);
        if let Some(h) = dev.row.token_hash {
            inner.by_token.remove(&h);
        }
        inner.used_v4.remove(&dev.row.ipv4);
        db::delete(inner.store.conn(), id).map_err(ControlError::internal)?;
        inner.updates.forget(inner.store.conn(), id).map_err(ControlError::internal)?;
        inner.remote_hosts.remove(id);
        crate::remote::forget(inner.store.conn(), id).map_err(ControlError::internal)?;
        self.changed(inner);
        Ok(true)
    }

    /// 활성 기기 목록(정책 계산 입력과 같은 모양).
    pub fn devices(&self) -> Vec<DeviceInfo> {
        self.current_snapshot().infos.clone()
    }

    /// 지금 최고 관리자인 사용자를 알린다. 바뀌면 맵을 다시 만든다.
    pub fn set_super_admins(&self, subs: HashSet<String>) {
        let mut inner = self.lock();
        if inner.super_admins != subs {
            inner.super_admins = subs;
            self.changed(&mut inner);
        }
    }

    /// 정책 기준정보가 바뀌었음을 바로 알린다(주기 점검을 기다리지 않음).
    pub fn notify_policy_changed(&self) {
        let mut inner = self.lock();
        inner.policy_gen = self.policy.generation();
        self.changed(&mut inner);
    }

    /// 주기 점검 한 번: 정책 generation, 키 만료, 온라인 여부가 바뀌었으면 변경 번호를 올린다.
    pub fn tick(&self) {
        let t = now();
        let generation = self.policy.generation();
        let grace = self.cfg.online_grace_secs as i64;
        let mut guard = self.lock();
        let inner = &mut *guard;
        let mut changed = generation != inner.policy_gen;
        inner.policy_gen = generation;
        let mut went_offline = vec![];
        for dev in inner.devs.values_mut() {
            let active = !dev.row.logged_out && dev.row.key_expiry > t;
            if active != dev.active {
                dev.active = active;
                changed = true;
            }
            let online = active && (dev.active_polls > 0 || dev.row.last_seen.is_some_and(|s| t - s < grace));
            if online != dev.online {
                dev.online = online;
                changed = true;
                if !online {
                    went_offline.push(dev.row.clone());
                }
            }
        }
        for r in &went_offline {
            if let Err(e) = Self::save(inner, r) {
                tracing::warn!(device = %r.id, error = %e, "마지막 접속 시각 저장 실패");
            }
        }
        if changed {
            self.changed(inner);
        }
    }

    /// [`Control::tick`]을 `sweep_interval_secs`마다 부르는 작업을 띄운다.
    pub fn spawn_sweeper(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let me = Arc::downgrade(self);
        let every = Duration::from_secs(self.cfg.sweep_interval_secs.max(1));
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(every);
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                iv.tick().await;
                let Some(c) = me.upgrade() else { return };
                c.tick();
            }
        })
    }
}

/// long-poll 동안 기기를 온라인으로 붙잡아 둔다. 끝나면(클라이언트가 끊어도) 접속 시각을 남긴다.
struct PollGuard<'a> {
    control: &'a Control,
    id: String,
}

impl<'a> PollGuard<'a> {
    fn start(control: &'a Control, id: &str) -> Self {
        let mut guard = control.lock();
        let inner = &mut *guard;
        if let Some(dev) = inner.devs.get_mut(id) {
            dev.active_polls += 1;
            dev.row.last_seen = Some(now());
            if !dev.online && dev.active {
                dev.online = true;
                control.changed(inner);
            }
        }
        Self { control, id: id.to_string() }
    }
}

impl Drop for PollGuard<'_> {
    fn drop(&mut self) {
        let mut inner = self.control.lock();
        if let Some(dev) = inner.devs.get_mut(&self.id) {
            dev.active_polls = dev.active_polls.saturating_sub(1);
            dev.row.last_seen = Some(now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(sanitize_name("MacBook-Pro.local"), "macbook-pro");
        assert_eq!(sanitize_name("  내 PC__1 "), "pc-1");
        assert_eq!(sanitize_name("..."), "device");
        assert_eq!(sanitize_name(&"a".repeat(80)).len(), 63);
    }
}
