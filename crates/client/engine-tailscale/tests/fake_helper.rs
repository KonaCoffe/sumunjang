//! 가짜 보조 프로그램으로: 로그인 링크 → 연결 → 대역·주소 → 패킷 왕복(기본 거부, SNAT) → 보조 프로그램 죽음과 다시 띄우기 → 끊기.

use engine_mesh::packet::build as tp;
use engine_mesh::packet::PacketInfo;
use engine_tailscale::fake::FakeHelper;
use engine_tailscale::{TsEngine, TsPhase};
use platform::fake::FakeTun;
use serde_json::json;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..300 {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("기다렸지만 오지 않았습니다: {what}");
}

fn running() -> serde_json::Value {
    json!({
        "phase": "running", "self": "ts-mac.tail1.ts.net", "addresses": ["100.114.45.115/32"],
        "routes": ["100.90.1.2/32", "172.16.141.0/24", "192.168.100.0/24", "0.0.0.0/0", "10.0.0.0/1"],
        "peers": [{"name": "jetson", "address": "100.90.1.2", "online": true, "routes": ["192.168.100.0/24"]}]
    })
}

#[test]
fn login_connect_roundtrip_restart_and_stop() {
    let fake = FakeHelper::new();
    let (tun, os) = FakeTun::pair("sumunjang0");
    let e = TsEngine::start("ts:home".into(), 3, fake.spawner(), Arc::new(tun), None).unwrap();
    let changes = e.os_changes();
    assert_eq!(fake.spawns(), 1);

    // 로그인이 필요하면 링크를 낸다. 대역은 아직 없다.
    fake.status(json!({"phase": "needs_login", "auth_url": "https://login.tailscale.com/a/abc"}));
    wait_until("로그인 필요", || e.phase() == TsPhase::NeedsLogin);
    assert_eq!(e.status().auth_url.as_deref(), Some("https://login.tailscale.com/a/abc"));
    assert!(e.claims().is_empty() && e.addresses().is_empty());
    // 로그인 전 패킷은 보내지 않는다.
    os.inject(tp::udp4("100.114.45.115", 5000, "172.16.141.10", 53));
    wait_until("연결 전 버림", || e.status().drops.not_running == 1);

    // 연결되면 대역·주소를 낸다. /0·/1은 규칙표에 넣지 않는다.
    fake.status(running());
    wait_until("연결", || e.phase() == TsPhase::Running);
    assert!(changes.has_changed().unwrap());
    let claims: Vec<String> = e.claims().iter().map(|c| c.to_string()).collect();
    assert_eq!(claims, vec!["100.90.1.2/32", "172.16.141.0/24", "192.168.100.0/24"]);
    assert_eq!(e.addresses().iter().map(|a| a.to_string()).collect::<Vec<_>>(), vec!["100.114.45.115/32"]);
    let st = e.status();
    assert_eq!(st.auth_url, None, "연결되면 로그인 링크는 내지 않는다");
    assert_eq!(st.self_name.as_deref(), Some("ts-mac.tail1.ts.net"));
    assert_eq!(st.peers[0].name, "jetson");

    // 이 기기가 연 흐름: 보조 프로그램으로 가고, 응답은 들어온다.
    os.inject(tp::udp4("100.114.45.115", 5000, "172.16.141.10", 53));
    let sent = fake.take(Duration::from_secs(3)).expect("보조 프로그램이 패킷을 받아야 한다");
    let i = PacketInfo::parse(&sent).unwrap();
    assert_eq!(i.dst, "172.16.141.10".parse::<IpAddr>().unwrap());
    fake.packet(&tp::udp4("172.16.141.10", 53, "100.114.45.115", 5000));
    let got = os.take(Duration::from_secs(3)).expect("응답이 와야 한다");
    assert_eq!(PacketInfo::parse(&got).unwrap().dst_port, Some(5000));

    // OS가 메시 주소를 출발지로 골랐으면 tailnet 주소로 바꿔 보내고, 응답은 원래 주소로 되돌린다.
    os.inject(tp::udp4("100.100.0.7", 5001, "192.168.100.20", 3389));
    let sent = fake.take(Duration::from_secs(3)).expect("SNAT한 패킷");
    assert_eq!(PacketInfo::parse(&sent).unwrap().src, "100.114.45.115".parse::<IpAddr>().unwrap());
    fake.packet(&tp::udp4("192.168.100.20", 3389, "100.114.45.115", 5001));
    let got = os.take(Duration::from_secs(3)).expect("SNAT 흐름의 응답");
    assert_eq!(PacketInfo::parse(&got).unwrap().dst, "100.100.0.7".parse::<IpAddr>().unwrap());

    // tailnet 쪽이 먼저 여는 연결은 버린다(기본 거부).
    fake.packet(&tp::tcp4("100.90.1.2", 4444, "100.114.45.115", 22));
    wait_until("먼저 연 연결 버림", || e.status().drops.unsolicited == 1);
    let st = e.status();
    assert_eq!((st.tx_packets, st.rx_packets, st.snat_rewritten), (2, 2, 1));

    // 로그아웃·로그인 명령이 보조 프로그램에 간다.
    e.login().unwrap();
    e.logout().unwrap();
    wait_until("명령", || fake.commands() == vec!["login", "logout"]);

    // 보조 프로그램이 죽으면 대역을 빼고 다시 띄운다.
    let mut changes = e.os_changes();
    changes.mark_unchanged();
    fake.crash();
    wait_until("다시 띄움", || fake.spawns() == 2);
    assert!(changes.has_changed().unwrap());
    assert!(e.claims().is_empty());
    assert_eq!(e.status().restarts, 1);
    wait_until("새 보조 프로그램", || fake.is_up());
    fake.status(running());
    wait_until("다시 연결", || e.phase() == TsPhase::Running);

    // 끊기: 표준 입력을 닫고(보조 프로그램이 스스로 끝난다) 어댑터 몫을 닫는다.
    e.stop();
    assert!(fake.stdin_closed());
    assert_eq!(e.phase(), TsPhase::Stopped);
    assert!(e.claims().is_empty());
    assert!(os.is_closed());
    assert_eq!(fake.spawns(), 2, "끊은 뒤에는 다시 띄우지 않는다");
}

#[test]
fn missing_helper_fails_start() {
    let fake = FakeHelper::new();
    fake.fail_spawn(true);
    let (tun, _os) = FakeTun::pair("sumunjang0");
    assert!(TsEngine::start("ts:x".into(), 1, fake.spawner(), Arc::new(tun), None).is_err());
}
