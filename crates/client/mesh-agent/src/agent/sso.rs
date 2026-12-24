//! 비밀번호 없는 원격 로그인을 이 PC에서 허용할지 정한다(설계: `docs/remote-sso-login.md` 4.2).
//!
//! 원격 호스트(term-cli 서비스)가 서명까지 확인한 일회용 키를 들고 묻는다. 다음이 모두 맞아야 허용한다.
//! 1. 이 PC에서 스위치를 켰고, 켠 사람(SSO 사용자)이 지금 이 기기의 사용자다.
//! 2. 연결이 메시 주소로 들어왔고, 출발 주소의 피어가 같은 사용자의 기기다(태그 기기는 안 된다).
//! 3. 서버가 그 키의 허가를 확인하고 없앴다.
//! 4. 믿는 장비 목록에 있다. 없으면 이 PC의 비밀번호를 한 번 받은 뒤 넣는다.
//!
//! 모르거나 묻지 못한 것은 모두 거절이다. 스위치와 목록은 관리자만 읽고 쓰는 비밀 저장소에 있다.

use crate::control::ControlApi;
use crate::secrets::SecretStore;
use mesh_proto::control::{NetMap, Node};
use mesh_proto::remote::{normalize_key, RedeemRequest};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SECRET: &str = "remote_sso";
/// 비밀번호를 넣는 동안 기다리는 시간.
const TICKET_TTL: Duration = Duration::from_secs(120);
/// 원격 호스트가 접속 중인 세션을 5초마다 묻는다. 이만큼 묻지 않으면 끝난 것으로 본다.
const ACTIVE_TTL: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trusted {
    /// 기기를 다시 등록해 노드 키가 바뀌면 새 장비로 보고 비밀번호를 다시 받는다.
    pub node_key: String,
    pub name: String,
    pub added_at: i64,
}

/// 저장하는 값. 있으면 켜진 것이다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Saved {
    /// 스위치를 켠 때의 사용자. 이 기기의 사용자가 바뀌면 효력이 없다.
    sub: String,
    #[serde(default)]
    trusted: Vec<Trusted>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Active {
    pub name: String,
    /// 접속을 처음 본 시각(Unix 초).
    pub since: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SsoStatus {
    pub enabled: bool,
    pub trusted: Vec<Trusted>,
    pub active: Vec<Active>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum Verdict {
    Allowed { device: String, name: String },
    /// 처음 온 장비다. 비밀번호를 확인한 뒤 `ticket`으로 [`Gate::trust`]를 부른다.
    Password { device: String, name: String, ticket: String },
}

struct Ticket {
    node_key: String,
    name: String,
    sub: String,
    until: Instant,
}

pub struct Gate {
    secrets: Arc<dyn SecretStore>,
    /// 최신 맵의 이 기기와 피어. 연결되어 있지 않으면 없다.
    map: Mutex<Option<(Node, Vec<Node>)>>,
    tickets: Mutex<HashMap<String, Ticket>>,
    active: Mutex<BTreeMap<String, (Active, Instant)>>,
    /// 저장소를 읽고 고쳐 쓰는 동안 잡는다.
    saving: Mutex<()>,
    /// 서버에 알릴 상태가 바뀌었다.
    pub changed: tokio::sync::Notify,
}

fn user_of(n: &Node) -> Option<&str> {
    n.user.as_ref().map(|u| u.sub.as_str()).filter(|s| !s.is_empty() && n.tags.is_empty())
}

impl Gate {
    pub fn new(secrets: Arc<dyn SecretStore>) -> Self {
        Self {
            secrets,
            map: Mutex::default(),
            tickets: Mutex::default(),
            active: Mutex::default(),
            saving: Mutex::default(),
            changed: tokio::sync::Notify::new(),
        }
    }

    pub fn set_map(&self, map: Option<&NetMap>) {
        let new = map.map(|m| (m.self_node.clone(), m.peers.iter().map(|p| p.node.clone()).collect::<Vec<_>>()));
        let mut cur = self.map.lock().unwrap();
        let sub = |m: &Option<(Node, Vec<Node>)>| m.as_ref().map(|(me, _)| user_of(me).map(str::to_owned));
        let changed = new.is_some() && sub(&cur) != sub(&new);
        *cur = new;
        if changed {
            self.changed.notify_one();
        }
    }

    pub fn has_map(&self) -> bool {
        self.map.lock().unwrap().is_some()
    }

    pub(super) fn my_sub(&self) -> Option<String> {
        self.map.lock().unwrap().as_ref().and_then(|(me, _)| user_of(me).map(str::to_owned))
    }

    fn saved(&self) -> anyhow::Result<Option<Saved>> {
        Ok(match self.secrets.get(SECRET)? {
            Some(b) => Some(serde_json::from_slice(&b)?),
            None => None,
        })
    }

    /// 켜져 있고 지금 사용자가 켠 것일 때만 저장된 값.
    fn valid(&self) -> anyhow::Result<Option<(String, Saved)>> {
        let sub = self.my_sub();
        Ok(self.saved()?.and_then(|s| (sub.as_deref() == Some(&s.sub)).then(|| (s.sub.clone(), s))))
    }

    /// 켜져 있는가. 읽지 못하면 꺼진 것으로 본다.
    pub fn enabled(&self) -> bool {
        matches!(self.valid(), Ok(Some(_)))
    }

    /// 켜거나 끈다. 끄면 믿는 장비 목록도 지운다.
    pub fn set(&self, enabled: bool) -> anyhow::Result<()> {
        let _saving = self.saving.lock().unwrap();
        if enabled {
            let sub = self.my_sub().ok_or_else(|| anyhow::anyhow!("먼저 수문장에 로그인하고 연결하세요"))?;
            if self.valid().ok().flatten().is_none() {
                self.save(&Saved { sub, trusted: vec![] })?;
            }
        } else {
            self.tickets.lock().unwrap().clear();
            self.secrets.delete(SECRET)?;
        }
        self.changed.notify_one();
        Ok(())
    }

    fn save(&self, s: &Saved) -> anyhow::Result<()> {
        Ok(self.secrets.set(SECRET, &serde_json::to_vec(s)?)?)
    }

    /// 믿는 장비에서 뺀다. 접속 중이면 원격 호스트가 다음 확인 때 끊는다.
    pub fn forget(&self, node_key: &str) -> anyhow::Result<()> {
        let _saving = self.saving.lock().unwrap();
        if let Some(mut s) = self.saved()? {
            s.trusted.retain(|t| t.node_key != node_key);
            self.save(&s)?;
        }
        Ok(())
    }

    pub fn status(&self) -> SsoStatus {
        let saved = self.valid().ok().flatten();
        let mut active = self.active.lock().unwrap();
        active.retain(|_, (_, seen)| seen.elapsed() < ACTIVE_TTL);
        SsoStatus {
            enabled: saved.is_some(),
            trusted: saved.map(|(_, s)| s.trusted).unwrap_or_default(),
            active: active.values().map(|(a, _)| a.clone()).collect(),
        }
    }

    /// `from`이 이 기기 사용자의 다른 기기인가. `to`가 있으면 이 기기의 메시 주소여야 한다.
    fn own_peer(&self, from: IpAddr, to: Option<IpAddr>) -> Option<Node> {
        let map = self.map.lock().unwrap();
        let (me, peers) = map.as_ref()?;
        let has = |n: &Node, ip: IpAddr| n.addresses.iter().any(|a| a.addr() == ip);
        if to.is_some_and(|to| !has(me, to)) || has(me, from) {
            return None;
        }
        let sub = user_of(me)?;
        peers.iter().find(|p| has(p, from)).filter(|p| user_of(p) == Some(sub)).cloned()
    }

    /// 서명을 확인한 일회용 키로 들어온 연결을 판정한다. `Err`는 거절이다.
    pub async fn check(&self, control: &dyn ControlApi, token: &str, public_key: &str, from: IpAddr, to: IpAddr) -> anyhow::Result<Verdict> {
        let public_key = normalize_key(public_key).ok_or_else(|| anyhow::anyhow!("공개키 형식이 올바르지 않습니다"))?;
        anyhow::ensure!(self.valid()?.is_some(), "이 PC는 비밀번호 없는 접속을 허용하지 않습니다");
        let peer = self.own_peer(from, Some(to)).ok_or_else(|| anyhow::anyhow!("내 장비에서 온 연결이 아닙니다"))?;
        control.redeem_grant(token, &RedeemRequest { from_device: peer.device_id.clone(), public_key }).await?;
        // 서버에 묻는 동안 바뀌었을 수 있다.
        let now = self.own_peer(from, Some(to)).filter(|p| p.node_key == peer.node_key);
        let (Some(peer), Some((sub, saved))) = (now, self.valid()?) else {
            anyhow::bail!("확인하는 동안 상태가 바뀌었습니다");
        };
        let (device, name) = (peer.node_key.to_string(), peer.name);
        if saved.trusted.iter().any(|t| t.node_key == device) {
            return Ok(Verdict::Allowed { device, name });
        }
        let ticket: String = engine_mesh::engine::generate_private_key().iter().map(|b| format!("{b:02x}")).collect();
        let mut tickets = self.tickets.lock().unwrap();
        tickets.retain(|_, t| t.until > Instant::now());
        let until = Instant::now() + TICKET_TTL;
        tickets.insert(ticket.clone(), Ticket { node_key: device.clone(), name: name.clone(), sub, until });
        Ok(Verdict::Password { device, name, ticket })
    }

    /// 이 PC의 비밀번호를 맞힌 장비를 믿는다. 저장까지 되어야 성공이다.
    pub fn trust(&self, ticket: &str) -> anyhow::Result<()> {
        let t = self.tickets.lock().unwrap().remove(ticket).filter(|t| t.until > Instant::now());
        let t = t.ok_or_else(|| anyhow::anyhow!("확인 시간이 지났습니다"))?;
        let _saving = self.saving.lock().unwrap();
        let (sub, mut saved) = self.valid()?.ok_or_else(|| anyhow::anyhow!("이 PC는 비밀번호 없는 접속을 허용하지 않습니다"))?;
        anyhow::ensure!(sub == t.sub, "이 기기의 사용자가 바뀌었습니다");
        saved.trusted.retain(|x| x.node_key != t.node_key);
        saved.trusted.push(Trusted { node_key: t.node_key, name: t.name, added_at: super::now_unix() });
        self.save(&saved)
    }

    /// 접속 중인 세션이 계속되어도 되는가. 맵이 없어 알 수 없으면 `Err`.
    pub fn alive(&self, from: IpAddr, device: &str) -> anyhow::Result<bool> {
        anyhow::ensure!(self.has_map(), "서버와 연결되어 있지 않습니다");
        let trusted = self.valid()?.is_some_and(|(_, s)| s.trusted.iter().any(|t| t.node_key == device));
        let peer = self.own_peer(from, None).filter(|p| trusted && p.node_key.to_string() == device);
        let mut active = self.active.lock().unwrap();
        match peer {
            Some(p) => {
                active.retain(|_, (_, seen)| seen.elapsed() < ACTIVE_TTL);
                let e = active.entry(device.into()).or_insert_with(|| (Active { name: p.name, since: super::now_unix() }, Instant::now()));
                e.1 = Instant::now();
                Ok(true)
            }
            None => {
                active.remove(device);
                Ok(false)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::ControlError;
    use crate::secrets::MemorySecretStore;
    use async_trait::async_trait;
    use mesh_proto::control::{EndpointUpdate, Peer, RegisterRequest, RegisterResponse, UserRef};
    use mesh_proto::keys::NodeKey;

    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC";

    /// 허가를 확인해 달라는 요청을 적어 두고 `ok`로 답한다.
    struct Server {
        ok: bool,
        asked: Mutex<Vec<RedeemRequest>>,
    }

    #[async_trait]
    impl ControlApi for Server {
        async fn register(&self, _: &str, _: &RegisterRequest) -> Result<RegisterResponse, ControlError> {
            unreachable!()
        }
        async fn map(&self, _: &str, _: u64, _: u32) -> Result<Option<NetMap>, ControlError> {
            unreachable!()
        }
        async fn endpoints(&self, _: &str, _: &EndpointUpdate) -> Result<(), ControlError> {
            unreachable!()
        }
        async fn redeem_grant(&self, token: &str, r: &RedeemRequest) -> Result<(), ControlError> {
            assert_eq!(token, "tok");
            self.asked.lock().unwrap().push(r.clone());
            if self.ok { Ok(()) } else { Err(ControlError::Transport("거절".into())) }
        }
        async fn logout(&self, _: &str) -> Result<(), ControlError> {
            unreachable!()
        }
    }

    fn server(ok: bool) -> Server {
        Server { ok, asked: Mutex::default() }
    }

    fn node(n: u8, sub: Option<&str>) -> Node {
        Node {
            device_id: format!("d{n}"),
            name: format!("pc{n}"),
            node_key: NodeKey([n; 32]),
            addresses: vec![format!("100.64.0.{n}/32").parse().unwrap()],
            key_expiry: 0,
            user: sub.map(|s| UserRef { sub: s.into(), login: String::new(), display_name: String::new() }),
            tags: vec![],
        }
    }

    /// 이 기기는 1번(alice). 2번은 alice, 3번은 bob, 4번은 태그 기기.
    fn map() -> NetMap {
        let mut tagged = node(4, Some("alice"));
        tagged.tags = vec!["tag:server".into()];
        NetMap {
            version: 1,
            self_node: node(1, Some("alice")),
            peers: [node(2, Some("alice")), node(3, Some("bob")), tagged]
                .map(|node| Peer { allowed_ips: node.addresses.clone(), node, endpoints: vec![], home_relay: None, online: true, last_seen: None })
                .into(),
            packet_filter: vec![],
            egress_routes: vec![],
            egress_grants: vec![],
            dns: Default::default(),
            relays: vec![],
            keepalive_secs: 0,
            update: None,
        }
    }

    fn gate() -> Gate {
        let g = Gate::new(Arc::new(MemorySecretStore::default()));
        g.set_map(Some(&map()));
        g
    }

    fn ip(n: u8) -> IpAddr {
        format!("100.64.0.{n}").parse().unwrap()
    }

    async fn check(g: &Gate, s: &Server, from: IpAddr, to: IpAddr) -> anyhow::Result<Verdict> {
        g.check(s, "tok", KEY, from, to).await
    }

    fn ticket(v: Verdict) -> String {
        match v {
            Verdict::Password { ticket, .. } => ticket,
            v => panic!("{v:?}"),
        }
    }

    #[tokio::test]
    async fn off_by_default_and_only_after_the_password_once() {
        let (g, s) = (gate(), server(true));
        assert!(!g.status().enabled && check(&g, &s, ip(2), ip(1)).await.is_err());
        assert!(s.asked.lock().unwrap().is_empty(), "꺼져 있으면 서버의 허가를 쓰지 않는다");
        g.set(true).unwrap();
        let t = ticket(check(&g, &s, ip(2), ip(1)).await.unwrap());
        assert_eq!(s.asked.lock().unwrap()[0], RedeemRequest { from_device: "d2".into(), public_key: KEY.into() });
        assert!(!g.alive(ip(2), &NodeKey([2; 32]).to_string()).unwrap(), "아직 믿는 장비가 아니다");
        g.trust(&t).unwrap();
        assert!(g.trust(&t).is_err(), "표는 한 번만 쓴다");
        let v = check(&g, &s, ip(2), ip(1)).await.unwrap();
        assert_eq!(v, Verdict::Allowed { device: NodeKey([2; 32]).to_string(), name: "pc2".into() });
        // 다시 켜도 목록은 그대로, 끄면 지운다.
        g.set(true).unwrap();
        assert_eq!(g.status().trusted.len(), 1);
        g.set(false).unwrap();
        g.set(true).unwrap();
        assert!(g.status().trusted.is_empty());
    }

    #[tokio::test]
    async fn refuses_everything_that_is_not_my_own_device() {
        let (g, s) = (gate(), server(true));
        g.set(true).unwrap();
        for (from, to, why) in [
            (ip(3), ip(1), "다른 사용자"),
            (ip(4), ip(1), "태그 기기"),
            (ip(9), ip(1), "모르는 주소"),
            (ip(1), ip(1), "자기 자신"),
            (ip(2), "192.168.0.5".parse().unwrap(), "메시가 아닌 주소로 들어옴"),
            ("192.168.0.7".parse().unwrap(), ip(1), "메시가 아닌 출발 주소"),
        ] {
            assert!(check(&g, &s, from, to).await.is_err(), "{why}");
        }
        assert!(g.check(&s, "tok", "ssh-rsa AAAA", ip(2), ip(1)).await.is_err(), "다른 종류의 키");
        assert!(s.asked.lock().unwrap().is_empty());
        assert!(check(&g, &server(false), ip(2), ip(1)).await.is_err(), "서버가 거절하거나 답하지 않음");
        g.set_map(None);
        assert!(check(&g, &s, ip(2), ip(1)).await.is_err(), "연결되어 있지 않음");
    }

    #[tokio::test]
    async fn a_new_owner_does_not_inherit_the_switch() {
        let (g, s) = (gate(), server(true));
        g.set(true).unwrap();
        let t = ticket(check(&g, &s, ip(2), ip(1)).await.unwrap());
        let mut m = map();
        for n in [&mut m.self_node, &mut m.peers[0].node] {
            n.user.as_mut().unwrap().sub = "carol".into();
        }
        g.set_map(Some(&m));
        assert!(!g.enabled() && g.trust(&t).is_err());
        assert!(check(&g, &s, ip(2), ip(1)).await.is_err());
        g.set(true).unwrap();
        assert!(g.enabled() && g.status().trusted.is_empty());
    }

    #[tokio::test]
    async fn sessions_end_when_the_reason_for_them_ends() {
        let (g, s) = (gate(), server(true));
        g.set(true).unwrap();
        g.trust(&ticket(check(&g, &s, ip(2), ip(1)).await.unwrap())).unwrap();
        let dev = NodeKey([2; 32]).to_string();
        assert!(g.alive(ip(2), &dev).unwrap());
        assert_eq!(g.status().active[0].name, "pc2");
        assert!(!g.alive(ip(3), &dev).unwrap(), "다른 주소");
        assert!(g.alive(ip(2), &dev).unwrap());
        // 서버가 피어를 뺐다(정책, 기기 삭제, 사용자 비활성).
        let mut m = map();
        m.peers.remove(0);
        g.set_map(Some(&m));
        assert!(!g.alive(ip(2), &dev).unwrap() && g.status().active.is_empty());
        g.set_map(None);
        assert!(g.alive(ip(2), &dev).is_err(), "연결이 끊기면 모른다고 답한다");
        g.set_map(Some(&map()));
        assert!(g.alive(ip(2), &dev).unwrap());
        g.forget(&dev).unwrap();
        assert!(!g.alive(ip(2), &dev).unwrap(), "목록에서 뺀 장비");
    }

    /// crates/term/term-cli/src/agent_ipc.rs가 읽는 모양. 함께 바꾼다.
    #[test]
    fn verdicts_have_the_shape_the_host_reads() {
        let (device, name) = ("d".to_string(), "n".to_string());
        let json = |v: &Verdict| serde_json::to_value(v).unwrap();
        let allowed = Verdict::Allowed { device: device.clone(), name: name.clone() };
        assert_eq!(json(&allowed), serde_json::json!({"verdict": "allowed", "device": "d", "name": "n"}));
        let password = Verdict::Password { device, name, ticket: "t".into() };
        assert_eq!(json(&password), serde_json::json!({"verdict": "password", "device": "d", "name": "n", "ticket": "t"}));
    }

    #[tokio::test]
    async fn a_damaged_record_means_off() {
        let store = Arc::new(MemorySecretStore::default());
        store.set(SECRET, b"{").unwrap();
        let g = Gate::new(store);
        g.set_map(Some(&map()));
        assert!(!g.enabled() && check(&g, &server(true), ip(2), ip(1)).await.is_err());
        assert!(g.alive(ip(2), "x").is_err());
        g.set(true).unwrap();
        assert!(g.enabled(), "다시 켜면 새로 쓴다");
    }
}
