//! 가짜 AnyConnect 게이트웨이(로컬 TLS, 자체 서명 인증서)를 상대로 한 통합 시험.
//! 인증(그룹 + 비밀번호 + 2단계 토큰) → 터널 → 패킷 왕복 → DPD → 끊기·다시 연결 → 정지.
//! 실제 게이트웨이와 실제 계정은 쓰지 않는다.

use engine_anyconnect::cstp;
use engine_anyconnect::testgw::{Cmd, Ev, Gw, GwOpts, PASSWORD, TOKEN};
use engine_anyconnect::tls::Trust;
use engine_anyconnect::{AcEngine, AcState};
use engine_mesh::packet::build as tp;
use engine_mesh::packet::PacketInfo;
use platform::fake::FakeTun;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn wait_state(e: &AcEngine, want: AcState, within: Duration) {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if e.state() == want {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("상태가 {want:?}가 되지 않았습니다: {:?}", e.ac_status());
}

#[test]
fn login_tunnel_packets_dpd_reconnect_and_stop() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let gw = rt.block_on(Gw::start(GwOpts { two_factor: true, split: true, dpd_secs: 2 }));

    let engine = AcEngine::start(gw.config(Trust::Pinned(gw.pin), PASSWORD, Some(TOKEN))).unwrap();
    engine.wait_ready(Duration::from_secs(10)).expect("연결돼야 한다");
    assert_eq!(gw.wait_for("그룹", |e| matches!(e, Ev::Group(_))), Ev::Group("Staff".into()));
    gw.wait_for("비밀번호", |e| *e == Ev::PasswordTried { ok: true });
    gw.wait_for("토큰", |e| *e == Ev::TokenTried { ok: true });
    gw.wait_for("터널", |e| *e == Ev::TunnelOpened);

    // 받은 경로: 분할 경로에서 제외 대역과 게이트웨이 주소(127.0.0.1)를 뺀 것.
    let st = engine.ac_status();
    assert_eq!(st.state, AcState::Connected);
    assert_eq!(st.address, Some("10.20.0.9/32".parse().unwrap()));
    let covers = |ip: &str| engine.routes().iter().any(|r| r.contains(&ip.parse::<IpAddr>().unwrap()));
    assert!(covers("10.20.1.1") && !covers("10.20.9.1"));
    assert!(covers("127.0.0.2") && !covers("127.0.0.1"), "게이트웨이 주소는 규칙표에 넣지 않는다");
    assert_eq!(engine.dns().domains[0].domain, "corp.example");
    assert_eq!(engine.addresses(), vec!["10.20.0.9/32".parse().unwrap()]);
    assert_eq!((st.mtu, st.dpd_secs, st.keepalive_secs), (Some(1300), Some(2), Some(1)));

    // 어댑터를 붙이고 패킷 왕복. 출발지가 다른 어댑터 주소(메시 주소)여도 터널 주소로 바꿔 보낸다.
    let (tun, os) = FakeTun::pair("sumunjang0");
    engine.attach(Arc::new(tun)).unwrap();
    os.inject(tp::udp4("100.64.0.1", 5353, "10.20.1.5", 53));
    let Ev::Frame(_, sent) = gw.wait_for("DATA", |e| matches!(e, Ev::Frame(cstp::DATA, _))) else { unreachable!() };
    let info = PacketInfo::parse(&sent).unwrap();
    assert_eq!((info.src, info.dst), ("10.20.0.9".parse().unwrap(), "10.20.1.5".parse().unwrap()));
    // 응답은 원래 출발지로 돌아온다.
    gw.send(Cmd::Frame(cstp::DATA, tp::udp4("10.20.1.5", 53, "10.20.0.9", 5353)));
    let got = os.take(Duration::from_secs(5)).expect("응답이 어댑터로 와야 한다");
    let info = PacketInfo::parse(&got).unwrap();
    assert_eq!((info.src, info.dst), ("10.20.1.5".parse().unwrap(), "100.64.0.1".parse().unwrap()));
    // 이 기기가 먼저 열지 않은 흐름과 다른 주소로 가는 것은 버린다.
    gw.send(Cmd::Frame(cstp::DATA, tp::udp4("10.20.1.5", 53, "10.20.0.9", 6000)));
    gw.send(Cmd::Frame(cstp::DATA, tp::udp4("10.20.1.5", 53, "10.20.0.99", 5353)));
    std::thread::sleep(Duration::from_millis(300));
    assert!(os.take(Duration::from_millis(100)).is_none());
    let st = engine.ac_status();
    assert_eq!((st.drops.unsolicited, st.drops.not_for_me), (1, 1));
    assert!(st.counters.snat_rewritten >= 1);

    // 게이트웨이의 DPD 요청에 답한다.
    gw.drain();
    gw.send(Cmd::Frame(cstp::DPD_REQUEST, vec![1, 2, 3]));
    gw.wait_for("DPD 응답", |e| *e == Ev::Frame(cstp::DPD_RESPONSE, vec![1, 2, 3]));
    // 보낸 것이 없으면 keepalive(1초), 받은 것이 없으면 DPD(2초)를 보낸다.
    gw.wait_for("keepalive", |e| matches!(e, Ev::Frame(cstp::KEEPALIVE, _)));
    gw.wait_for("엔진의 DPD 요청", |e| matches!(e, Ev::Frame(cstp::DPD_REQUEST, _)));
    assert!(engine.ac_status().counters.dpd_sent >= 1);

    // TCP가 끊기면 세션 쿠키로 터널만 다시 연다(다시 로그인하지 않으므로 토큰도 다시 묻지 않는다).
    gw.send(Cmd::Close);
    gw.wait_for("다시 연 터널", |e| *e == Ev::TunnelOpened);
    wait_state(&engine, AcState::Connected, Duration::from_secs(5));
    assert_eq!((gw.logins.load(Ordering::SeqCst), gw.tunnels.load(Ordering::SeqCst)), (1, 2));
    assert_eq!(engine.ac_status().reconnects, 1);

    // 게이트웨이가 DPD에 답하지 않으면 2.5배(5초) 뒤 끊고 다시 연결한다.
    gw.silent.store(true, Ordering::SeqCst);
    gw.wait_for("DPD로 끊김", |e| *e == Ev::TunnelClosed);
    gw.silent.store(false, Ordering::SeqCst);
    gw.wait_for("다시 연 터널", |e| *e == Ev::TunnelOpened);
    wait_state(&engine, AcState::Connected, Duration::from_secs(5));
    assert_eq!(gw.tunnels.load(Ordering::SeqCst), 3);

    // 다시 연결된 뒤에도 패킷이 간다.
    gw.drain();
    os.inject(tp::tcp4("10.20.0.9", 40000, "10.20.2.2", 443));
    gw.wait_for("다시 연결 뒤 DATA", |e| matches!(e, Ev::Frame(cstp::DATA, _)));

    // 정지: 게이트웨이에 DISCONNECT를 보내고 어댑터 몫을 닫는다.
    gw.drain();
    engine.stop();
    gw.wait_for("DISCONNECT", |e| matches!(e, Ev::Frame(cstp::DISCONNECT, _)));
    assert_eq!(engine.state(), AcState::Stopped);
    assert!(os.is_closed());
    engine.stop();
    drop(rt);
}

#[test]
fn gateway_ending_the_session_needs_a_new_token_so_it_fails_closed() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let gw = rt.block_on(Gw::start(GwOpts { two_factor: true, split: true, dpd_secs: 30 }));
    let engine = AcEngine::start(gw.config(Trust::Pinned(gw.pin), PASSWORD, Some(TOKEN))).unwrap();
    engine.wait_ready(Duration::from_secs(10)).unwrap();
    gw.wait_for("터널", |e| *e == Ev::TunnelOpened);
    let (tun, os) = FakeTun::pair("sumunjang0");
    engine.attach(Arc::new(tun)).unwrap();
    // 게이트웨이가 세션을 끝내면 쿠키를 버리고 다시 로그인한다. 토큰은 한 번만 쓰므로 2단계에서 멈춘다.
    gw.send(Cmd::Frame(cstp::DISCONNECT, vec![]));
    wait_state(&engine, AcState::Failed, Duration::from_secs(5));
    let st = engine.ac_status();
    assert!(st.last_error.as_deref().unwrap().contains("2단계 토큰"), "{st:?}");
    // 실패한 동안에도 대역은 규칙표에 남고, 어댑터로 온 패킷은 버린다(새지 않는다).
    assert!(!engine.routes().is_empty());
    os.inject(tp::udp4("10.20.0.9", 1, "10.20.1.5", 2));
    std::thread::sleep(Duration::from_millis(200));
    assert!(engine.ac_status().drops.tunnel_down >= 1);
    engine.stop();
    drop(rt);
}

#[test]
fn refusals_are_not_retried() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let gw = rt.block_on(Gw::start(GwOpts { two_factor: false, split: true, dpd_secs: 30 }));

    // 틀린 비밀번호: 한 번만 시도하고 멈춘다(계정 잠금 방지).
    let e = AcEngine::start(gw.config(Trust::Pinned(gw.pin), "wrong", None)).unwrap();
    let err = e.wait_ready(Duration::from_secs(10)).unwrap_err();
    assert!(err.to_string().contains("거절") && err.to_string().contains("Login failed."), "{err}");
    assert_eq!(e.state(), AcState::Failed);
    std::thread::sleep(Duration::from_millis(300));
    let tries: Vec<Ev> = gw.drain().into_iter().filter(|e| matches!(e, Ev::PasswordTried { .. })).collect();
    assert_eq!(tries, vec![Ev::PasswordTried { ok: false }]);
    assert!(!err.to_string().contains("wrong"), "오류에 비밀번호가 없다");
    e.stop();

    // 고정한 지문과 다른 인증서.
    let e = AcEngine::start(gw.config(Trust::Pinned([7u8; 32]), PASSWORD, None)).unwrap();
    let err = e.wait_ready(Duration::from_secs(10)).unwrap_err();
    assert!(err.to_string().contains("지문"), "{err}");
    e.stop();

    // 시스템 신뢰 저장소는 자체 서명 인증서를 믿지 않는다.
    let e = AcEngine::start(gw.config(Trust::System, PASSWORD, None)).unwrap();
    let err = e.wait_ready(Duration::from_secs(10)).unwrap_err();
    assert!(matches!(err, engine_anyconnect::AcError::Certificate(_)), "{err}");
    e.stop();
    assert_eq!(gw.logins.load(Ordering::SeqCst), 0);
    drop(rt);
}

#[test]
fn second_factor_without_token_and_tunnel_all_without_routes() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let gw = rt.block_on(Gw::start(GwOpts { two_factor: true, split: false, dpd_secs: 30 }));
    let e = AcEngine::start(gw.config(Trust::Pinned(gw.pin), PASSWORD, None)).unwrap();
    let err = e.wait_ready(Duration::from_secs(10)).unwrap_err();
    assert!(err.to_string().contains("2단계 토큰") && err.to_string().contains("Enter the code"), "{err}");
    e.stop();

    // 분할 경로 없는 게이트웨이: 0/0을 설치하지 않고 연결을 거절한다. 게이트웨이에는 끊기를 알린다.
    gw.drain();
    let e = AcEngine::start(gw.config(Trust::Pinned(gw.pin), PASSWORD, Some(TOKEN))).unwrap();
    let err = e.wait_ready(Duration::from_secs(10)).unwrap_err();
    assert!(err.to_string().contains("0/0"), "{err}");
    gw.wait_for("DISCONNECT", |e| matches!(e, Ev::Frame(cstp::DISCONNECT, _)));
    assert!(e.routes().is_empty());
    e.stop();

    // 사용자가 접두사를 고르면 그것만 보낸다.
    let mut c = gw.config(Trust::Pinned(gw.pin), PASSWORD, Some(TOKEN));
    c.user_routes = vec!["10.30.0.0/16".parse().unwrap(), "0.0.0.0/0".parse().unwrap()];
    let e = AcEngine::start(c).unwrap();
    e.wait_ready(Duration::from_secs(10)).unwrap();
    assert_eq!(e.routes(), vec!["10.30.0.0/16".parse().unwrap()]);
    assert!(e.ac_status().tunnel_all);
    e.stop();
    drop(rt);
}
