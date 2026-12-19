//! 가짜 FortiGate(로컬 TLS)를 상대로 로그인 → 설정 → 터널 → 패킷 왕복 → 끊김·다시 연결 → 끊기.
//! 실제 게이트웨이와 실제 계정은 쓰지 않는다.

use engine_fortinet::fake::{Fake, Mode, ASSIGNED, GW_PEER, OTP, PASS};
use engine_fortinet::{CertPin, FortiEngine, FortiError, FortiPhase, Trust};
use engine_mesh::packet::build as tp;
use engine_mesh::packet::PacketInfo;
use platform::fake::FakeTun;
use rustls_pki_types::CertificateDer;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

/// 자체 서명 인증서(localhost, 127.0.0.1)로 가짜 게이트웨이를 띄운다.
async fn start(mode: Mode) -> Arc<Fake> {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    Fake::start(mode, ck.cert.der().to_vec(), ck.key_pair.serialize_der()).await
}

async fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("기다렸지만 오지 않았습니다: {what}");
}

async fn take(os: &platform::fake::FakeTunHandle) -> Option<Vec<u8>> {
    let os = os.clone();
    tokio::task::spawn_blocking(move || os.take(Duration::from_secs(3))).await.unwrap()
}

/// 인증서 가져오기: 자체 서명 게이트웨이의 지문을 읽고, OS가 믿지 않는 인증서임을 알린다. 읽은 지문으로 고정하면 붙는다.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe_reads_self_signed_cert_and_the_pin_connects() {
    let g = start(Mode::Normal).await;
    let c = engine_fortinet::probe_server_cert("127.0.0.1", g.port, Duration::from_secs(5)).await.unwrap();
    assert_eq!(c.fingerprint, g.pin().to_colon_hex());
    assert!(!c.trusted, "자체 서명 인증서는 OS가 믿지 않는다");
    assert!(!c.subject.is_empty() && !c.issuer.is_empty() && !c.not_after.is_empty());
    let pin = CertPin::parse(&c.fingerprint).unwrap();
    FortiEngine::connect(g.params(Trust::Pin(pin), PASS, None)).await.expect("읽은 지문으로 고정하면 붙는다");
    assert!(engine_fortinet::probe_server_cert("127.0.0.1", 1, Duration::from_secs(2)).await.is_err(), "닫힌 포트는 오류");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_tunnel_roundtrip_reconnect_and_stop() {
    let g = start(Mode::Normal).await;
    let est = FortiEngine::connect(g.params(Trust::Pin(g.pin()), PASS, None)).await.unwrap();
    let plan = est.plan().clone();
    assert_eq!(plan.address, ASSIGNED);
    let routes: Vec<String> = plan.routes.iter().map(|r| r.to_string()).collect();
    assert_eq!(routes, vec!["10.10.0.0/16", "192.168.7.0/24"], "DNS 서버 10.10.0.53은 이미 경로 안에 있다");
    assert_eq!(plan.dns_domains, vec!["corp.example", "lab.example"]);

    let (tun, os) = FakeTun::pair("sumunjang0");
    let e = FortiEngine::start(est, Arc::new(tun)).unwrap();
    assert_eq!(e.phase(), FortiPhase::Connected);
    assert_eq!(e.status().peer_address, Some(GW_PEER));
    assert_eq!(e.split_dns().domains.len(), 2);

    // 이 기기가 먼저 보낸 질의의 응답은 들어온다.
    os.inject(tp::udp4("10.212.134.7", 5000, "10.10.1.1", 53));
    let got = take(&os).await.unwrap_or_else(|| panic!("응답이 와야 한다: {:?} got={}", e.status(), g.got.lock().unwrap().len()));
    let info = PacketInfo::parse(&got).unwrap();
    assert_eq!((info.src, info.dst, info.dst_port), ("10.10.1.1".parse::<IpAddr>().unwrap(), IpAddr::V4(ASSIGNED), Some(5000)));
    // 게이트웨이 쪽이 먼저 여는 연결은 버린다(기본 거부).
    g.inject(tp::tcp4("10.10.1.1", 4444, "10.212.134.7", 22));
    // 다른 주소로 온 것도 버린다.
    g.inject(tp::udp4("10.10.1.1", 53, "10.212.134.99", 5000));
    wait_until("들어온 패킷 버림", || {
        let d = e.status().drops;
        d.unsolicited == 1 && d.not_for_me == 1
    })
    .await;
    // OS가 다른 어댑터 주소(예: 메시 주소)를 출발지로 고르면 터널 주소로 바꿔 보내고, 응답은 원래 주소로 되돌린다.
    os.inject(tp::udp4("100.64.0.1", 5001, "10.10.1.1", 53));
    let got = take(&os).await.unwrap_or_else(|| panic!("SNAT 흐름의 응답이 와야 한다: {:?}", e.status()));
    let info = PacketInfo::parse(&got).unwrap();
    assert_eq!((info.src, info.dst, info.dst_port), ("10.10.1.1".parse::<IpAddr>().unwrap(), "100.64.0.1".parse::<IpAddr>().unwrap(), Some(5001)));
    let sent = PacketInfo::parse(&g.got.lock().unwrap()[1]).unwrap();
    assert_eq!(sent.src, IpAddr::V4(ASSIGNED), "게이트웨이는 터널 주소를 출발지로 받는다");
    // IPv6는 나르지 않는다.
    os.inject(tp::tcp6("fd00::1", 1, "fd00::2", 2));
    wait_until("나가는 IPv6 버림", || e.status().drops.not_ipv4 == 1).await;
    assert_eq!(g.got.lock().unwrap().len(), 2, "게이트웨이는 IPv4 패킷 둘만 받았다");
    let st = e.status();
    assert_eq!((st.tx_packets, st.rx_packets, st.snat_rewritten, st.drops.wrong_source), (2, 2, 1, 0));

    // LCP Echo가 오간다(keepalive 400ms).
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(e.phase(), FortiPhase::Connected);

    // 게이트웨이가 터널을 끊으면 같은 쿠키로 터널만 다시 연다(로그인은 다시 하지 않는다).
    let os_changes = e.os_changes();
    g.kill_tunnels();
    wait_until("다시 연결", || e.status().reconnects == 1 && e.phase() == FortiPhase::Connected).await;
    assert_eq!(g.logins.load(Ordering::SeqCst), 1);
    assert_eq!(g.tunnels.load(Ordering::SeqCst), 2);
    assert!(!os_changes.has_changed().unwrap(), "같은 주소·경로라 OS 상태는 그대로");
    os.inject(tp::udp4("10.212.134.7", 5001, "10.10.1.1", 53));
    assert!(take(&os).await.is_some(), "다시 연결한 뒤에도 패킷이 오간다");

    // 세션이 끝났으면(쿠키 무효) 다시 로그인한다.
    g.expire_sessions();
    g.kill_tunnels();
    wait_until("다시 로그인", || e.status().reconnects == 2 && e.phase() == FortiPhase::Connected).await;
    assert_eq!(g.logins.load(Ordering::SeqCst), 2);

    // 끊기: LCP Terminate와 로그아웃, 어댑터 몫 닫기.
    let e = Arc::new(e);
    let e2 = e.clone();
    tokio::task::spawn_blocking(move || e2.stop()).await.unwrap();
    assert_eq!(e.phase(), FortiPhase::Stopped);
    wait_until("Terminate", || g.terms.load(Ordering::SeqCst) == 1).await;
    assert_eq!(g.logouts.load(Ordering::SeqCst), 1);
    assert!(os.is_closed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn certificate_checks() {
    let g = start(Mode::Normal).await;
    // 기본(OS 신뢰 저장소)은 자체 서명 인증서를 받지 않는다. 로그인 요청은 가지 않는다.
    let roots_only_system = Trust::Roots(Arc::new(rustls::RootCertStore::empty()));
    let e = FortiEngine::connect(g.params(roots_only_system, PASS, None)).await.err().unwrap();
    assert!(matches!(e, FortiError::Tls(_)), "{e:?}");
    assert!(FortiEngine::connect(g.params(Trust::System, PASS, None)).await.is_err(), "OS 신뢰 저장소가 자체 서명 인증서를 받았습니다");
    // 지문이 다르면 상대가 게이트웨이가 아니다(다시 시도하지 않는 오류).
    let wrong = CertPin::Cert([7u8; 32]);
    let e = FortiEngine::connect(g.params(Trust::Pin(wrong), PASS, None)).await.err().unwrap();
    assert_eq!(e, FortiError::PinMismatch);
    assert!(e.is_fatal());
    assert_eq!(g.logins.load(Ordering::SeqCst), 0, "검증 전에는 비밀번호를 보내지 않는다");
    // 그 인증서를 루트로 믿으면 체인 검증(127.0.0.1 IP SAN)으로도 붙는다.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(g.cert_der.clone())).unwrap();
    let est = FortiEngine::connect(g.params(Trust::Roots(Arc::new(roots)), PASS, None)).await.unwrap();
    est.abort().await;
    wait_until("로그아웃", || g.logouts.load(Ordering::SeqCst) == 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_login_is_not_retried() {
    let g = start(Mode::Normal).await;
    let e = FortiEngine::connect(g.params(Trust::Pin(g.pin()), "wrong", None)).await.err().unwrap();
    assert_eq!(e, FortiError::AuthRefused);
    assert!(e.is_fatal());
    assert_eq!(g.logins.load(Ordering::SeqCst), 1);
    // 오류 문구에 비밀번호가 없다.
    assert!(!e.to_string().contains("wrong") && !e.to_string().contains(PASS));
    let e = FortiEngine::connect(g.params(Trust::Pin(g.pin()), "", None)).await.err().unwrap();
    assert!(matches!(e, FortiError::Config(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_factor_token() {
    let g = start(Mode::TwoFactor).await;
    let e = FortiEngine::connect(g.params(Trust::Pin(g.pin()), PASS, None)).await.err().unwrap();
    assert_eq!(e, FortiError::NeedOtp("Enter, FortiToken code".into()));
    let e = FortiEngine::connect(g.params(Trust::Pin(g.pin()), PASS, Some("000000"))).await.err().unwrap();
    assert_eq!(e, FortiError::OtpRefused);
    let est = FortiEngine::connect(g.params(Trust::Pin(g.pin()), PASS, Some(OTP))).await.unwrap();
    let (tun, _os) = FakeTun::pair("sumunjang0");
    let e = FortiEngine::start(est, Arc::new(tun)).unwrap();
    let logins = g.logins.load(Ordering::SeqCst);
    // 토큰을 쓴 세션이 끝나면 다시 로그인할 수 없으므로 실패로 멈춘다(계정 잠김을 부르는 재시도를 하지 않는다).
    g.expire_sessions();
    g.kill_tunnels();
    wait_until("실패", || e.phase() == FortiPhase::Failed).await;
    assert!(e.status().last_error.unwrap().contains("2단계"));
    assert_eq!(g.logins.load(Ordering::SeqCst), logins);
    let e = Arc::new(e);
    let e2 = e.clone();
    tokio::task::spawn_blocking(move || e2.stop()).await.unwrap();
    assert_eq!(e.phase(), FortiPhase::Stopped);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_tunnel_without_routes_is_refused() {
    // 게이트웨이 경로를 쓰지 않고 프로필 경로도 없으면 보낼 것이 없다 → 연결하지 않고 로그아웃한다.
    let g = start(Mode::Normal).await;
    let mut p = g.params(Trust::Pin(g.pin()), PASS, None);
    p.routes.use_gateway_routes = false;
    let e = FortiEngine::connect(p).await.err().unwrap();
    assert!(matches!(e, FortiError::Config(_)), "{e:?}");
    wait_until("로그아웃", || g.logouts.load(Ordering::SeqCst) == 1).await;
    wait_until("Terminate", || g.terms.load(Ordering::SeqCst) == 1).await;
}
