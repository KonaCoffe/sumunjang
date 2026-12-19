//! 가짜 AXGate 서버(로컬 TLS)를 상대로 로그인 → 터널 → DHCP → 패킷 왕복 → 끊기를 본다.
//! 실제 게이트웨이와 실제 계정은 쓰지 않는다. 가짜 서버는 이 crate가 이해한 프로토콜을 흉내 낼 뿐이다.

use engine_axgate::crypto::convert_key;
use engine_axgate::dhcp::MsgType;
use engine_axgate::fake_server::{Event, FakeAxgate, FakeConfig};
use engine_axgate::tls::TlsPolicy;
use engine_axgate::{wire, AxgateEngine, AxgateRuntime, Phase, Profile, Secret};
use engine_mesh::packet::build as tp;
use engine_mesh::packet::PacketInfo;
use ipnet::IpNet;
use platform::fake::{FakeTun, FakeTunHandle};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

const MAC: &str = "CA:FE:01:02:03:04";
const VPN_KEY: &str = "group-key-1";

fn runtime(fake: &FakeAxgate, pin: Option<String>, extra: impl FnOnce(&mut Profile)) -> AxgateRuntime {
    let mut p: Profile = serde_json::from_value(serde_json::json!({
        "host": "127.0.0.1",
        "port": fake.tunnel_addr.port(),
        "username": "me",
        "setup_url": format!("https://127.0.0.1:{}/", fake.auth_addr.port()),
        "virtual_mac": MAC,
        "heartbeat_secs": 1,
        "heartbeat_timeout_secs": 5,
    }))
    .unwrap();
    p.server_cert_sha256 = pin;
    p.name = "office".into();
    extra(&mut p);
    let pin = p.pin().unwrap();
    AxgateRuntime {
        id: "axgate:office".into(),
        priority: 1,
        profile: p,
        password: Secret::new("test-password"),
        vpn_key: Secret::new(VPN_KEY),
        tunnel_key: None,
        tls: TlsPolicy { pin, extra_roots: vec![] },
    }
}

async fn wait_phase(e: &AxgateEngine, want: Phase) {
    for _ in 0..300 {
        if e.phase() == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{want:?}에 이르지 못함: {:?}", e.status());
}

async fn take(h: &FakeTunHandle, ms: u64) -> Option<Vec<u8>> {
    let h = h.clone();
    tokio::task::spawn_blocking(move || h.take(Duration::from_millis(ms))).await.unwrap()
}

async fn stop(e: Arc<AxgateEngine>) {
    tokio::task::spawn_blocking(move || e.stop()).await.unwrap();
}

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

/// 로그인, 등록, DHCP, 경로·DNS, 패킷 왕복, 기본 거부, ARP, 끊기(release + 탈퇴)를 한 번에 본다.
async fn full_flow(fake: FakeAxgate, rt: AxgateRuntime, want_sub: u8) {
    let (tun, os) = FakeTun::pair("axg");
    let engine = Arc::new(AxgateEngine::start(rt, Arc::new(tun)).unwrap());
    let mut changes = engine.os_changes();
    wait_phase(&engine, Phase::Connected).await;

    let ev = fake.events();
    assert!(ev.contains(&Event::KeyRequested));
    assert!(ev.contains(&Event::SignIn { username: "me".into(), ok: true }));
    let enroll = ev.iter().find_map(|e| match e {
        Event::Enroll { sub, h2, h3 } => Some((*sub, *h2, *h3)),
        _ => None,
    });
    assert_eq!(enroll, Some((want_sub, [1, 2, 3, 4], convert_key(VPN_KEY).to_be_bytes())), "등록 헤더: subtype, MAC 뒤 4바이트, convertKey");
    assert!(ev.contains(&Event::Dhcp(MsgType::Discover)) && ev.contains(&Event::Dhcp(MsgType::Request)));
    assert!(ev.contains(&Event::Heartbeat));

    // 주소·경로·DNS
    let st = engine.status();
    assert_eq!(st.address, Some("10.77.0.9/24".parse().unwrap()));
    assert_eq!(st.server_mac.as_deref(), Some("CA:FE:0A:0B:0C:0D"));
    assert_eq!(engine.addresses(), vec![net("10.77.0.9/32")]);
    let claims = engine.claims();
    assert!(claims.contains(&net("10.88.0.0/16")) && claims.contains(&net("10.77.0.0/24")), "{claims:?}");
    assert!(claims.iter().all(|c| c.prefix_len() > 1), "DHCP가 준 0/0은 규칙표에 들어가지 않는다: {claims:?}");
    let dns = engine.split_dns();
    assert_eq!(dns.domains.len(), 1);
    assert_eq!(dns.domains[0].domain, "corp.example");
    assert_eq!(dns.domains[0].nameservers, vec!["10.77.0.53".parse::<std::net::IpAddr>().unwrap()]);
    assert!(changes.has_changed().unwrap(), "OS 상태가 바뀌었음을 알린다");
    changes.borrow_and_update();

    // 나가는 패킷 → 서버 → 반사된 응답이 어댑터로 돌아온다.
    os.inject(tp::udp4("10.77.0.9", 5000, "10.88.1.1", 53));
    let back = take(&os, 3000).await.expect("응답이 어댑터로 와야 한다");
    let info = PacketInfo::parse(&back).unwrap();
    assert_eq!((info.src.to_string(), info.dst.to_string(), info.src_port, info.dst_port), ("10.88.1.1".into(), "10.77.0.9".into(), Some(53), Some(5000)));
    assert!(fake.events().iter().any(|e| matches!(e, Event::Ip(p) if PacketInfo::parse(p).unwrap().dst.to_string() == "10.88.1.1")));

    // 먼저 열지 않은 흐름은 들이지 않는다(기본 거부).
    let unsolicited = tp::udp4("10.88.1.1", 53, "10.77.0.9", 6000);
    assert!(fake.inject_frame(wire::eth_frame(wire::parse_mac(MAC).unwrap(), wire::server_mac([0x0a, 0x0b, 0x0c, 0x0d]), wire::ETHERTYPE_IPV4, &unsolicited)));
    assert!(take(&os, 300).await.is_none());
    // OS가 다른 어댑터 주소(예: 메시 주소)를 출발지로 고르면 내 주소로 바꿔 보내고, 응답은 원래 주소로 되돌린다.
    os.inject(tp::udp4("10.1.1.1", 5001, "10.88.1.1", 53));
    let back = take(&os, 3000).await.expect("SNAT 흐름의 응답이 어댑터로 와야 한다");
    let info = PacketInfo::parse(&back).unwrap();
    assert_eq!((info.src.to_string(), info.dst.to_string(), info.dst_port), ("10.88.1.1".into(), "10.1.1.1".into(), Some(5001)));
    assert!(
        fake.events().iter().any(|e| matches!(e, Event::Ip(p) if PacketInfo::parse(p).is_some_and(|i| i.src.to_string() == "10.77.0.9" && i.src_port == Some(5001)))),
        "서버는 내 주소를 출발지로 받는다"
    );
    // ARP 요청(내 주소)에 답한다.
    let arp = wire::Arp { op: wire::ARP_REQUEST, sha: [0xca, 0xfe, 0x0a, 0x0b, 0x0c, 0x0d], spa: Ipv4Addr::new(10, 77, 0, 1), tha: [0; 6], tpa: Ipv4Addr::new(10, 77, 0, 9) };
    assert!(fake.inject_frame(wire::eth_frame(wire::BROADCAST, arp.sha, wire::ETHERTYPE_ARP, &wire::encode_arp(&arp))));
    fake.wait_for("ARP 응답", Duration::from_secs(3), |ev| ev.contains(&Event::ArpReply { spa: Ipv4Addr::new(10, 77, 0, 9) })).await;
    let c = engine.status().counters;
    assert_eq!((c.tx_packets, c.rx_packets, c.snat_rewritten, c.drops.unsolicited, c.drops.bad_source, c.arp_replies), (2, 2, 1, 1, 0, 1), "{c:?}");
    assert!(c.heartbeats_received >= 1);

    // 끊기: release와 탈퇴를 보내고, 주소를 내려놓는다.
    stop(engine.clone()).await;
    fake.wait_for("탈퇴", Duration::from_secs(3), |ev| ev.contains(&Event::Leave)).await;
    assert!(fake.events().contains(&Event::Dhcp(MsgType::Release)));
    assert_eq!(engine.phase(), Phase::Stopped);
    assert!(engine.addresses().is_empty() && engine.claims().is_empty());
    assert!(os.is_closed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_tunnel_with_pinned_certificate() {
    let fake = FakeAxgate::start(FakeConfig::default()).await;
    let rt = runtime(&fake, Some(fake.pin()), |_| {});
    full_flow(fake, rt, wire::SUB_ENROLL_TLS).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ciphered_tunnel_with_tunnel_key() {
    let fake = FakeAxgate::start(FakeConfig { tls_tunnel: false, key_bits: 256, tunnel_key: vec![0x5a; 32], ..Default::default() }).await;
    let mut rt = runtime(&fake, Some(fake.pin()), |p| {
        p.tls_tunnel = false;
        p.encryption.key_size = 256;
        p.transport.key_size = 256;
    });
    rt.tunnel_key = Some(vec![0x5a; 32]);
    full_flow(fake, rt, wire::SUB_ENROLL_V4).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn system_trust_is_the_default_and_extra_roots_work() {
    let fake = FakeAxgate::start(FakeConfig::default()).await;
    // 지문 없이: 자체 서명이라 OS 신뢰 저장소로는 통과하지 못한다. 로그인 요청조차 닿지 않는다.
    let (tun, _os) = FakeTun::pair("axg");
    let e = AxgateEngine::start(runtime(&fake, None, |_| {}), Arc::new(tun)).unwrap();
    wait_phase(&e, Phase::Failed).await;
    assert!(fake.events().is_empty(), "{:?}", fake.events());
    tokio::task::spawn_blocking(move || e.stop()).await.unwrap();

    // 신뢰 저장소에 그 인증서가 있으면(시험 전용 extra_roots) 지문 없이도 붙는다.
    let mut rt = runtime(&fake, None, |_| {});
    rt.tls.extra_roots = vec![fake.cert.clone()];
    let (tun, _os) = FakeTun::pair("axg");
    let e = Arc::new(AxgateEngine::start(rt, Arc::new(tun)).unwrap());
    wait_phase(&e, Phase::Connected).await;
    stop(e).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_pin_is_refused() {
    let fake = FakeAxgate::start(FakeConfig::default()).await;
    let (tun, _os) = FakeTun::pair("axg");
    let e = AxgateEngine::start(runtime(&fake, Some("ab".repeat(32)), |_| {}), Arc::new(tun)).unwrap();
    wait_phase(&e, Phase::Failed).await;
    let err = e.status().last_error.unwrap();
    assert!(err.contains("지문"), "{err}");
    assert!(fake.events().is_empty(), "지문이 다르면 아무것도 보내지 않는다");
    tokio::task::spawn_blocking(move || e.stop()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_sign_in_is_reported_once_and_never_retried() {
    let fake = FakeAxgate::start(FakeConfig { refuse: true, ..Default::default() }).await;
    let (tun, _os) = FakeTun::pair("axg");
    let rt = runtime(&fake, Some(fake.pin()), |p| {
        p.reconnect_count = 3;
        p.reconnect_secs = 1;
    });
    let e = AxgateEngine::start(rt, Arc::new(tun)).unwrap();
    wait_phase(&e, Phase::Failed).await;
    let err = e.status().last_error.unwrap();
    assert!(err.contains("HTTP 400") && err.contains("실패 3회") && err.contains("120초"), "{err}");
    assert!(!err.contains("test-password"), "오류에 비밀번호가 없다");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let sign_ins = fake.events().iter().filter(|e| matches!(e, Event::SignIn { .. })).count();
    assert_eq!(sign_ins, 1, "거절은 다시 시도하지 않는다");
    assert_eq!(e.status().counters.reconnects, 0);
    tokio::task::spawn_blocking(move || e.stop()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_server_times_out_and_reconnects() {
    let fake = FakeAxgate::start(FakeConfig { answer_heartbeat: false, ..Default::default() }).await;
    let (tun, _os) = FakeTun::pair("axg");
    let rt = runtime(&fake, Some(fake.pin()), |p| {
        p.heartbeat_secs = 1;
        p.heartbeat_timeout_secs = 2;
        p.reconnect_count = 1;
        p.reconnect_secs = 1;
    });
    let e = AxgateEngine::start(rt, Arc::new(tun)).unwrap();
    wait_phase(&e, Phase::Connected).await;
    wait_phase(&e, Phase::Failed).await;
    let st = e.status();
    assert_eq!(st.counters.reconnects, 1);
    assert!(st.last_error.unwrap().contains("응답이 없습니다"));
    assert!(e.addresses().is_empty(), "끊기면 주소를 내려놓는다");
    let enrolls = fake.events().iter().filter(|e| matches!(e, Event::Enroll { .. })).count();
    assert_eq!(enrolls, 2, "한 번 다시 붙는다");
    tokio::task::spawn_blocking(move || e.stop()).await.unwrap();
}
