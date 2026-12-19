//! 사용자가 앱에서 정한 라우팅 규칙(`{"cmd":"user_routes","op":…}`).
//!
//! `<state_dir>/user-routes.json`에 둔다. 규칙은 접두사로 구분한다(같은 접두사는 하나).
//! 규칙표에는 서버 규칙 다음, 엔진이 스스로 낸 규칙 앞에 들어간다([`crate::engines::RuleTable::build_with`]).

use super::Agent;
use crate::engines::{UserRoute, VIA_DIRECT};
use crate::ipc::Role;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// 규칙 수 한도.
pub const MAX_ROUTES: usize = 256;

/// `via`로 받는 사용자 엔진 종류.
const ENGINE_KINDS: &[&str] = &["forti", "ac", "axgate", "wg", "ts"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum UrOp {
    /// 규칙 목록. 각 규칙이 지금 쓰이는지(`active`: 그 엔진이 연결돼 있음) 함께 준다.
    List,
    /// 규칙을 더하거나 바꾼다. `old_prefix`가 있으면 그 규칙을 바꾼다(접두사를 바꿀 때).
    Put {
        prefix: String,
        via: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        old_prefix: Option<String>,
        /// 켜고 끈다. 없으면 바꾸는 규칙은 그대로, 새 규칙은 켠다.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled: Option<bool>,
    },
    Remove { prefix: String },
    /// 목록 전체를 바꾼다(앱이 서버와 맞춘 결과를 넣을 때).
    Replace { items: Vec<UserRoute> },
    /// VPN이 스스로 내는 대역을 이 기기에서 끄고 켠다(`enabled: false`면 그 대역은 규칙표에 넣지 않는다).
    Claim { prefix: String, enabled: bool },
}

impl UrOp {
    pub fn required_role(&self) -> Role {
        match self {
            UrOp::List => Role::Viewer,
            _ => Role::Operator,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            UrOp::List => "user_routes_list",
            UrOp::Put { .. } => "user_routes_put",
            UrOp::Remove { .. } => "user_routes_remove",
            UrOp::Replace { .. } => "user_routes_replace",
            UrOp::Claim { .. } => "user_routes_claim",
        }
    }
}

/// 접두사 글자를 읽고 검사한다. 호스트 비트는 지운다. /0·/1(사실상 전체)은 받지 않는다.
pub fn parse_prefix(s: &str) -> anyhow::Result<IpNet> {
    let s = s.trim();
    let net: IpNet = match s.parse() {
        Ok(n) => n,
        // 주소만 쓰면 호스트 하나로 본다.
        Err(_) => match s.parse::<std::net::IpAddr>() {
            Ok(ip) => IpNet::from(ip),
            Err(_) => anyhow::bail!("접두사 형식이 아닙니다: {s} (예: 10.20.0.0/16)"),
        },
    };
    if net.prefix_len() <= 1 {
        anyhow::bail!("너무 넓은 대역입니다: {s} (/2보다 좁게 정하세요)");
    }
    Ok(net.trunc())
}

/// `via` 검사: `direct` 또는 `종류:이름`(사용자 엔진). sumunjang mesh(서버 규칙)는 고를 수 없다.
pub fn check_via(via: &str) -> anyhow::Result<()> {
    if via == VIA_DIRECT {
        return Ok(());
    }
    match via.split_once(':') {
        Some((kind, name)) if ENGINE_KINDS.contains(&kind) && !name.is_empty() && name.len() <= 64 => Ok(()),
        _ => anyhow::bail!("보낼 곳이 올바르지 않습니다: {via}"),
    }
}

fn validate(items: &[UserRoute]) -> anyhow::Result<Vec<UserRoute>> {
    if items.len() > MAX_ROUTES {
        anyhow::bail!("규칙은 {MAX_ROUTES}개까지입니다");
    }
    let mut out: Vec<UserRoute> = vec![];
    for r in items {
        let prefix = parse_prefix(&r.prefix.to_string())?;
        check_via(&r.via)?;
        if out.iter().any(|o| o.prefix == prefix) {
            anyhow::bail!("같은 대역의 규칙이 두 개입니다: {prefix}");
        }
        out.push(UserRoute { prefix, via: r.via.clone(), enabled: r.enabled });
    }
    Ok(out)
}

#[derive(Default, Serialize, Deserialize)]
struct File {
    #[serde(default)]
    items: Vec<UserRoute>,
    /// 사용자가 끈 엔진 대역.
    #[serde(default)]
    off: Vec<IpNet>,
}

/// 파일에 둔 규칙 목록.
pub struct UserRouteStore {
    path: PathBuf,
}

impl UserRouteStore {
    pub fn new(state_dir: &Path) -> Self {
        Self { path: state_dir.join("user-routes.json") }
    }

    fn read(&self) -> File {
        match std::fs::read(&self.path) {
            Ok(b) => serde_json::from_slice::<File>(&b).unwrap_or_else(|e| {
                tracing::warn!(error = %e, "사용자 라우팅 규칙 파일을 읽지 못했습니다");
                File::default()
            }),
            Err(_) => File::default(),
        }
    }

    fn write(&self, f: &File) -> anyhow::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(f)?)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// 읽지 못하면 빈 목록(규칙이 없으면 엔진 규칙만 쓴다).
    pub fn load(&self) -> Vec<UserRoute> {
        validate(&self.read().items).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "사용자 라우팅 규칙 파일이 올바르지 않습니다");
            vec![]
        })
    }

    /// 사용자가 끈 엔진 대역.
    pub fn load_off(&self) -> Vec<IpNet> {
        self.read().off.into_iter().map(|p| p.trunc()).collect()
    }

    fn save(&self, items: &[UserRoute]) -> anyhow::Result<()> {
        let mut f = self.read();
        f.items = items.to_vec();
        self.write(&f)
    }

    pub fn save_off(&self, off: &[IpNet]) -> anyhow::Result<()> {
        let mut f = self.read();
        f.off = off.to_vec();
        self.write(&f)
    }
}

impl Agent {
    pub async fn user_routes(&self, op: UrOp) -> anyhow::Result<serde_json::Value> {
        if let UrOp::List = op {
            return self.user_routes_view().await;
        }
        if let UrOp::Claim { prefix, enabled } = &op {
            let p = parse_prefix(prefix)?;
            let mut off = self.off_claims.read().unwrap().clone();
            off.retain(|x| *x != p);
            if !*enabled {
                if off.len() >= MAX_ROUTES {
                    anyhow::bail!("끈 대역은 {MAX_ROUTES}개까지입니다");
                }
                off.push(p);
            }
            self.route_store.save_off(&off)?;
            *self.off_claims.write().unwrap() = off;
            self.reapply_os().await;
            return self.user_routes_view().await;
        }
        let mut items = self.user_routes.read().unwrap().clone();
        match op {
            UrOp::List | UrOp::Claim { .. } => unreachable!(),
            UrOp::Put { prefix, via, old_prefix, enabled } => {
                let prefix = parse_prefix(&prefix)?;
                check_via(&via)?;
                // 접두사를 바꿀 때는 원래 규칙이 켜져 있었는지를 이어 받는다.
                let mut carried = None;
                if let Some(old) = old_prefix {
                    let old = parse_prefix(&old)?;
                    carried = items.iter().find(|r| r.prefix == old).map(|r| r.enabled);
                    items.retain(|r| r.prefix != old);
                }
                match items.iter_mut().find(|r| r.prefix == prefix) {
                    Some(r) => {
                        r.via = via;
                        if let Some(e) = enabled {
                            r.enabled = e;
                        }
                    }
                    None => items.push(UserRoute { prefix, via, enabled: enabled.or(carried).unwrap_or(true) }),
                }
            }
            UrOp::Remove { prefix } => {
                let prefix = parse_prefix(&prefix)?;
                let before = items.len();
                items.retain(|r| r.prefix != prefix);
                if items.len() == before {
                    anyhow::bail!("규칙이 없습니다: {prefix}");
                }
            }
            UrOp::Replace { items: new } => items = new,
        }
        let items = validate(&items)?;
        self.route_store.save(&items)?;
        *self.user_routes.write().unwrap() = items;
        self.reapply_os().await;
        self.user_routes_view().await
    }

    async fn user_routes_view(&self) -> anyhow::Result<serde_json::Value> {
        let running = self.engine_ids().await;
        let items: Vec<serde_json::Value> = self
            .user_routes
            .read()
            .unwrap()
            .iter()
            .map(|r| {
                let active = r.enabled && (r.via == VIA_DIRECT || running.contains(&r.via));
                serde_json::json!({ "prefix": r.prefix, "via": r.via, "enabled": r.enabled, "active": active })
            })
            .collect();
        Ok(serde_json::json!({ "items": items }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_and_via_checks() {
        assert_eq!(parse_prefix("10.20.3.4/16").unwrap().to_string(), "10.20.0.0/16");
        assert_eq!(parse_prefix("192.168.1.5").unwrap().to_string(), "192.168.1.5/32");
        assert!(parse_prefix("0.0.0.0/0").is_err());
        assert!(parse_prefix("128.0.0.0/1").is_err());
        assert!(parse_prefix("abc").is_err());
        for ok in ["direct", "forti:office", "ts:home", "wg:a", "ac:x", "axgate:y"] {
            assert!(check_via(ok).is_ok(), "{ok}");
        }
        for bad in ["mesh", "mesh:x", "forti:", "", "other:x"] {
            assert!(check_via(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn store_roundtrip_and_duplicates() {
        let tmp = tempfile::tempdir().unwrap();
        let s = UserRouteStore::new(tmp.path());
        assert!(s.load().is_empty());
        let r = |p: &str, v: &str| UserRoute { prefix: p.parse().unwrap(), via: v.into(), enabled: true };
        s.save(&[r("10.0.0.0/8", "ts:home")]).unwrap();
        assert_eq!(s.load(), vec![r("10.0.0.0/8", "ts:home")]);
        assert!(validate(&[r("10.0.0.0/8", "ts:a"), r("10.0.0.0/8", "direct")]).is_err());
    }

    #[test]
    fn off_claims_and_items_are_saved_independently() {
        let tmp = tempfile::tempdir().unwrap();
        let s = UserRouteStore::new(tmp.path());
        let p: IpNet = "172.16.141.0/24".parse().unwrap();
        s.save_off(&[p]).unwrap();
        let r = UserRoute { prefix: "10.1.0.0/16".parse().unwrap(), via: "direct".into(), enabled: true };
        s.save(std::slice::from_ref(&r)).unwrap();
        assert_eq!(s.load_off(), vec![p]);
        assert_eq!(s.load(), vec![r]);
        s.save_off(&[]).unwrap();
        assert!(s.load_off().is_empty() && s.load().len() == 1);
    }

    #[test]
    fn enabled_defaults_to_true_and_survives_the_file() {
        // 이전 판이 쓴 파일(enabled 없음)은 켜진 규칙이다.
        let old: UserRoute = serde_json::from_str(r#"{"prefix":"10.0.0.0/8","via":"direct"}"#).unwrap();
        assert!(old.enabled);
        let tmp = tempfile::tempdir().unwrap();
        let s = UserRouteStore::new(tmp.path());
        let off = UserRoute { prefix: "10.1.0.0/16".parse().unwrap(), via: "direct".into(), enabled: false };
        s.save(std::slice::from_ref(&off)).unwrap();
        assert_eq!(s.load(), vec![off]);
    }
}
