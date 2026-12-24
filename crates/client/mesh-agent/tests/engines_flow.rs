//! 엔진 여러 개: sumunjang mesh(서버 규칙, 잠김)와 가져온 표준 WireGuard(사용자 규칙)가 어댑터 하나와 규칙표 하나를 나눠 쓴다.
//! 출구 노드 조합표는 `mesh-gateway` 백엔드(가짜)로 적용된다.

use async_trait::async_trait;
use mesh_agent::agent::{Agent, Phase};
use mesh_agent::config::AgentConfig;
use mesh_agent::control::{ControlApi, ControlError};
use mesh_agent::ipc::{Handler, Request};
use mesh_agent::secrets::{MemorySecretStore, SecretStore};
use mesh_agent::wireguard::ImportOptions;
use mesh_gateway::{GatewayBackend, GatewayConfig, GatewayPlan};
use mesh_proto::control::{DnsConfig, EndpointUpdate, NetMap, Node, Peer, RegisterRequest, RegisterResponse};
use mesh_proto::keys::NodeKey;
use mesh_proto::policy::{EgressGrant, EgressRoute, OnFailure};
use platform::fake::FakePlatform;
use platform::RouteKind;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

struct FakeControl {
    maps: tokio::sync::Mutex<mpsc::UnboundedReceiver<NetMap>>,
}

#[async_trait]
impl ControlApi for FakeControl {
    async fn register(&self, _sso: &str, _req: &RegisterRequest) -> Result<RegisterResponse, ControlError> {
        Ok(RegisterResponse {
            device_id: "me".into(),
            name: "exit-gw".into(),
            addresses: vec!["100.64.0.1/32".parse().unwrap()],
            device_token: "dev-tok".into(),
            key_expiry: 0,
        })
    }
    async fn map(&self, _token: &str, _since: u64, _timeout: u32) -> Result<Option<NetMap>, ControlError> {
        let mut rx = self.maps.lock().await;
        Ok(tokio::time::timeout(Duration::from_millis(200), rx.recv()).await.ok().flatten())
    }
    async fn endpoints(&self, _token: &str, _u: &EndpointUpdate) -> Result<(), ControlError> {
        Ok(())
    }
    async fn logout(&self, _token: &str) -> Result<(), ControlError> {
        Ok(())
    }
}

#[derive(Default)]
struct FakeGateway {
    calls: Mutex<Vec<String>>,
}

impl GatewayBackend for FakeGateway {
    fn apply(&self, plan: &GatewayPlan, cfg: &GatewayConfig) -> mesh_gateway::Result<()> {
        self.calls.lock().unwrap().push(format!("apply {} {} wan={:?}", cfg.tun, plan.forwards.len(), cfg.wan));
        Ok(())
    }
    fn clear(&self, cfg: &GatewayConfig) -> mesh_gateway::Result<()> {
        self.calls.lock().unwrap().push(format!("clear {}", cfg.tun));
        Ok(())
    }
}

fn net(s: &str) -> ipnet::IpNet {
    s.parse().unwrap()
}

/// 이 기기(me)는 출구 노드다: nas(100.64.0.2)가 198.51.100.0/24로 나가는 것을 SNAT로 내보낸다.
/// 이 기기 자신은 203.0.113.0/24를 gw로 보낸다(서버 출구 규칙, 잠김).
fn netmap(self_key: NodeKey) -> NetMap {
    let node = |id: &str, k: u8, ip: &str| Node {
        device_id: id.into(),
        name: id.into(),
        node_key: NodeKey([k; 32]),
        addresses: vec![net(ip)],
        key_expiry: 0,
        user: None,
        tags: vec![],
    };
    let mut me = node("me", 0, "100.64.0.1/32");
    me.node_key = self_key;
    me.tags = vec!["tag:exit".into()];
    NetMap {
        version: 1,
        self_node: me,
        peers: vec![
            Peer { node: node("nas", 2, "100.64.0.2/32"), allowed_ips: vec![net("100.64.0.2/32")], endpoints: vec![], home_relay: None, online: true, last_seen: None },
            Peer {
                node: node("gw", 3, "100.64.0.3/32"),
                allowed_ips: vec![net("100.64.0.3/32"), net("203.0.113.0/24")],
                endpoints: vec![],
                home_relay: None,
                online: true,
                last_seen: None,
            },
        ],
        packet_filter: vec![],
        egress_routes: vec![EgressRoute {
            rule_id: "customer".into(),
            priority: 10,
            prefixes: vec![net("203.0.113.0/24")],
            via: vec!["gw".into()],
            on_failure: OnFailure::Block,
            locked: true,
        }],
        egress_grants: vec![EgressGrant { rule_id: "r-nas".into(), src: vec![net("100.64.0.2/32")], dst: vec![net("198.51.100.0/24")], snat: true }],
        dns: DnsConfig { suffix: "mesh.sumunjang.internal".into(), nameservers: vec!["100.64.0.53".parse().unwrap()], routes: vec![] },
        relays: vec![],
        keepalive_secs: 25,
        update: None,
    }
}

const PRIV: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const PUB1: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

fn office_conf(allowed: &str) -> String {
    format!(
        "[Interface]\nPrivateKey = {PRIV}\nAddress = 10.192.122.3/32\nDNS = 10.192.122.1, office.example\n\
         [Peer]\nPublicKey = {PUB1}\nAllowedIPs = {allowed}\nEndpoint = 127.0.0.1:9\nPersistentKeepalive = 25\n"
    )
}

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("기다렸지만 되지 않음: {what}");
}

fn routes(p: &FakePlatform) -> Vec<(ipnet::IpNet, RouteKind)> {
    p.state().routes.iter().map(|(_, r)| (r.prefix, r.kind)).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_and_wireguard_share_one_adapter_and_one_rule_table() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AgentConfig {
        server_url: "https://mesh.example.com".into(),
        state_dir: tmp.path().to_path_buf(),
        listen_port: 0,
        gateway_wan: Some("eth0".into()),
        ..Default::default()
    };
    let platform = FakePlatform::new();
    let (map_tx, map_rx) = mpsc::unbounded_channel();
    let control = Arc::new(FakeControl { maps: tokio::sync::Mutex::new(map_rx) });
    let secrets = Arc::new(MemorySecretStore::default());
    let agent = Agent::new(cfg, platform.clone(), control, secrets.clone());
    let gw = Arc::new(FakeGateway::default());
    agent.set_gateway_backend(gw.clone());
    let h: Arc<dyn Handler> = Arc::new(agent.clone());

    // 0/0이 든 .conf는 IPC로도 거부되고 비밀이 남지 않는다.
    let r = h.handle(Request::WgImport { name: "full".into(), conf: office_conf("0.0.0.0/0"), options: Default::default() }).await;
    assert!(!r.ok && r.error.unwrap().contains("0/0"));
    assert!(secrets.get("wg.full.private_key").unwrap().is_none());

    // 서버 규칙과 겹치는 접두사(203.0.113.0/24)를 일부러 넣는다.
    let r = h.handle(Request::WgImport { name: "office".into(), conf: office_conf("10.0.0.0/8, 203.0.113.0/24"), options: ImportOptions::default() }).await;
    assert!(r.ok, "{r:?}");
    let r = h.handle(Request::WgList).await;
    let items = r.data.unwrap()["items"].clone();
    assert_eq!(items[0]["profile"]["name"], "office");
    assert_eq!(items[0]["connected"], false);
    assert!(!items.to_string().contains(PRIV), "목록에 비밀키가 없다");

    // 1) mesh 먼저 연결
    agent.login("sso-ok").await.unwrap();
    let key: [u8; 32] = secrets.get(mesh_agent::secrets::NODE_PRIVATE_KEY).unwrap().unwrap().try_into().unwrap();
    map_tx.send(netmap(engine_mesh::engine::public_key(&key))).unwrap();
    wait_for("mesh 경로", || routes(&platform).len() == 3).await;
    let ifname = platform.state().tuns[0].clone();
    wait_for("출구 노드 규칙 적용", || gw.calls.lock().unwrap().iter().any(|c| c.starts_with("apply"))).await;
    // 첫 반영(맵 전)에는 조합표가 비어 남아 있을지 모를 옛 규칙을 지우고, 맵이 오면 적용한다.
    assert_eq!(gw.calls.lock().unwrap()[..2], [format!("clear {ifname}"), format!("apply {ifname} 1 wan=Some(\"eth0\")")]);

    // 2) WireGuard를 붙인다: 어댑터는 그대로 하나.
    let r = h.handle(Request::WgConnect { name: "office".into() }).await;
    assert!(r.ok, "{r:?}");
    let s = platform.state();
    assert_eq!(s.tuns.len(), 1, "어댑터는 하나");
    assert_eq!(s.addresses[&ifname], vec![net("100.64.0.1/32"), net("10.192.122.3/32")]);
    let rs = routes(&platform);
    assert!(rs.contains(&(net("10.0.0.0/8"), RouteKind::Tun)));
    assert!(rs.contains(&(net("203.0.113.0/24"), RouteKind::Tun)), "서버 출구 경로");
    assert_eq!(rs.len(), 4, "사용자 규칙의 203.0.113.0/24는 서버 규칙에 덮여 경로가 늘지 않는다: {rs:?}");
    assert!(s.dns.domains.iter().any(|d| d.domain == "office.example"));
    assert!(s.dns.domains.iter().any(|d| d.domain == "mesh.sumunjang.internal"));

    // 규칙표: 서버 규칙이 먼저, 겹친 곳은 서버가 이긴다.
    let r = h.handle(Request::Whereis { ip: "203.0.113.7".parse().unwrap() }).await.data.unwrap();
    assert_eq!(r["destination"]["kind"], "egress");
    assert_eq!(r["rule"]["engine"], "mesh");
    assert_eq!(r["rule"]["locked"], true);
    let r = h.handle(Request::Whereis { ip: "10.1.2.3".parse().unwrap() }).await.data.unwrap();
    assert_eq!(r["destination"], serde_json::json!({"kind": "engine", "engine": "wg:office"}));
    assert_eq!(r["rule"]["locked"], false);
    let r = h.handle(Request::Routes).await.data.unwrap();
    let rules = r["rules"].as_array().unwrap();
    assert_eq!(rules.first().unwrap()["engine"], "mesh");
    assert!(rules.iter().skip_while(|x| x["locked"] == true).all(|x| x["locked"] == false), "잠긴 규칙이 모두 앞");
    let r = h.handle(Request::WgList).await.data.unwrap();
    assert_eq!(r["items"][0]["connected"], true);
    assert_eq!(r["items"][0]["status"]["routes"][0], "10.0.0.0/8");

    // 3) WireGuard만 끊기: 그 경로·주소·DNS만 빠지고 mesh는 그대로.
    assert!(h.handle(Request::WgDisconnect { name: "office".into() }).await.ok);
    let s = platform.state();
    assert!(!platform.tun_handle(&ifname).unwrap().is_closed());
    assert_eq!(s.addresses[&ifname], vec![net("100.64.0.1/32")]);
    assert!(!routes(&platform).contains(&(net("10.0.0.0/8"), RouteKind::Tun)));
    assert_eq!(routes(&platform).len(), 3);
    assert!(!s.dns.domains.iter().any(|d| d.domain == "office.example"));

    // 4) 다시 붙이고 mesh를 끊기: WireGuard 경로는 남고 서버 규칙·출구 노드 규칙은 지워진다.
    assert!(h.handle(Request::WgConnect { name: "office".into() }).await.ok);
    agent.disconnect().await;
    assert_eq!(agent.status().await.phase, Phase::Disconnected);
    assert!(!platform.tun_handle(&ifname).unwrap().is_closed(), "남은 엔진이 있으면 어댑터는 열려 있다");
    let rs = routes(&platform);
    assert!(rs.contains(&(net("10.0.0.0/8"), RouteKind::Tun)));
    assert!(rs.contains(&(net("203.0.113.0/24"), RouteKind::Tun)), "서버 규칙이 빠지면 사용자 규칙의 203.0.113.0/24가 쓰인다");
    assert!(!rs.contains(&(net("100.64.0.2/32"), RouteKind::Tun)));
    assert!(platform.state().firewall.is_empty());
    assert_eq!(gw.calls.lock().unwrap().last().unwrap(), &format!("clear {ifname}"));
    assert!(!rs.iter().any(|(p, _)| p.prefix_len() == 0));

    // 5) 마지막 엔진을 떼면 모두 지우고 어댑터를 닫는다. 설정을 지우면 비밀도 사라진다.
    assert!(h.handle(Request::WgRemove { name: "office".into() }).await.ok);
    let s = platform.state();
    assert!(s.routes.is_empty() && s.dns.domains.is_empty() && s.firewall.is_empty());
    assert!(platform.tun_handle(&ifname).unwrap().is_closed());
    assert!(secrets.get("wg.office.private_key").unwrap().is_none());
    assert!(!h.handle(Request::WgConnect { name: "office".into() }).await.ok);
    assert!(h.handle(Request::Routes).await.error.unwrap().contains("연결되지 않았습니다"));
}
