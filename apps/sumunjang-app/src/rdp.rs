//! RDP 시제품: IronRDP로 직접 접속하고, 화면은 방식 (a)로 그린다(design.md 4.5).
//!
//! - 연결: TCP → X.224 → TLS(서버 인증서 **처음 본 것을 고정**, TOFU) → CredSSP(NLA, NTLM) → 활성 단계.
//! - 화면: 활성 단계가 알려 주는 갱신 사각형을 PDU 하나 단위로 합쳐 `[x, y, w, h, 전체 폭, 전체 높이]`(u16 LE 6개)
//!   + RGBA 바이트로 channel에 보낸다. 화면은 canvas `putImageData`.
//! - 입력: 화면이 보낸 마우스·키(`KeyboardEvent.code`)를 PC 스캔 코드로 바꿔 `ironrdp-input` 상태표에 넣고,
//!   나온 fast-path 이벤트를 활성 단계로 보낸다.
//!
//! - 창 크기: 연결할 때 화면 영역 크기로 시작하고, 크기가 바뀌면 Display Control 가상 채널(MS-RDPEDISP)로
//!   원격 해상도를 바꾼다. 서버가 보내는 Deactivate All 뒤의 재활성화 절차도 처리한다. 서버가 이 채널을
//!   지원하지 않으면 해상도는 그대로 두고 화면 쪽에서 비율을 지켜 늘이거나 줄인다.
//!
//! 시제품 한계(design.md 4.5.1): 클립보드·소리·드라이브 전달·Kerberos·서버 재지정 없음,
//! 1080p 30fps는 아직 측정 전, 실제 Windows 서버와의 접속은 이 세션에서 확인하지 못했다.

use ironrdp_connector::connection_activation::ConnectionActivationState;
use ironrdp_connector::{ClientConnector, ConnectionOutcome, Credentials, DesktopSize};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use ironrdp_pdu::geometry::InclusiveRectangle;
use ironrdp_pdu::input::fast_path::FastPathInputEvent;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStageBuilder, ActiveStageOutput, GracefulDisconnectReason};
use ironrdp_tokio::{FramedWrite, TokioFramed};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RdpError {
    #[error("RDP 설정 오류: {0}")]
    Config(String),
    #[error("RDP 세션이 없습니다: {0}")]
    NoSession(u64),
}

pub use crate::desktop::{ChannelFrames, FrameSink, InputEvent};

/// 두 사각형을 덮는 가장 작은 사각형.
pub fn union(a: Option<InclusiveRectangle>, b: &InclusiveRectangle) -> InclusiveRectangle {
    match a {
        None => b.clone(),
        Some(a) => InclusiveRectangle { left: a.left.min(b.left), top: a.top.min(b.top), right: a.right.max(b.right), bottom: a.bottom.max(b.bottom) },
    }
}

/// `[x, y, w, h, 전체 폭, 전체 높이]`(u16 LE) + 사각형의 RGBA. `rgba`는 전체 화면(폭 × 4바이트 줄).
/// 사각형이 화면 밖으로 나가면 잘라 낸다. 남는 것이 없으면 `None`.
pub fn encode_rect(rgba: &[u8], width: u16, height: u16, r: &InclusiveRectangle) -> Option<Vec<u8>> {
    let (fw, fh) = (usize::from(width), usize::from(height));
    if fw == 0 || fh == 0 || rgba.len() < fw * fh * 4 {
        return None;
    }
    let (x0, y0) = (usize::from(r.left), usize::from(r.top));
    let (x1, y1) = (usize::from(r.right).min(fw - 1), usize::from(r.bottom).min(fh - 1));
    if x0 > x1 || y0 > y1 {
        return None;
    }
    let (w, h) = (x1 - x0 + 1, y1 - y0 + 1);
    let mut out = Vec::with_capacity(12 + w * h * 4);
    for v in [x0, y0, w, h, fw, fh] {
        out.extend_from_slice(&(v as u16).to_le_bytes());
    }
    for y in y0..=y1 {
        let s = (y * fw + x0) * 4;
        out.extend_from_slice(&rgba[s..s + w * 4]);
    }
    // 서버가 주는 알파는 의미가 없으므로 불투명으로 맞춘다.
    for px in out[12..].chunks_exact_mut(4) {
        px[3] = 255;
    }
    Some(out)
}

/// DOM `KeyboardEvent.code` → PC/AT 스캔 코드(set 1). 확장 키는 `extended = true`.
pub fn scancode(code: &str) -> Option<Scancode> {
    crate::desktop::scancode(code).map(|(ext, sc)| Scancode::from_u8(ext, sc))
}

/// 화면 입력을 `ironrdp-input` 연산으로 바꾼다. 모르는 키는 버린다.
pub fn operations(ev: &InputEvent) -> Vec<Operation> {
    match ev {
        InputEvent::Move { x, y } => vec![Operation::MouseMove(MousePosition { x: *x, y: *y })],
        InputEvent::Button { button, down } => match MouseButton::from_web_button(*button) {
            Some(b) if *down => vec![Operation::MouseButtonPressed(b)],
            Some(b) => vec![Operation::MouseButtonReleased(b)],
            None => vec![],
        },
        InputEvent::Wheel { vertical, units } => vec![Operation::WheelRotations(WheelRotations { is_vertical: *vertical, rotation_units: *units })],
        InputEvent::Key { code, down } => match scancode(code) {
            Some(sc) if *down => vec![Operation::KeyPressed(sc)],
            Some(sc) => vec![Operation::KeyReleased(sc)],
            None => vec![],
        },
        InputEvent::ReleaseAll => vec![],
        InputEvent::Cad => {
            let keys = [Scancode::from_u8(false, 0x1D), Scancode::from_u8(false, 0x38), Scancode::from_u8(true, 0x53)];
            keys.iter().map(|k| Operation::KeyPressed(*k)).chain(keys.iter().rev().map(|k| Operation::KeyReleased(*k))).collect()
        }
    }
}

// ---------- 인증서 고정(TOFU) ----------

/// `host:port SHA256(인증서 DER, hex)` 한 줄에 하나. 처음 보는 서버는 적고, 바뀐 인증서는 거절한다.
pub struct Pins {
    path: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PinCheck {
    New,
    Match,
    Changed { pinned: String },
}

pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der).iter().map(|b| format!("{b:02x}")).collect()
}

impl Pins {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn read(&self) -> Vec<(String, String)> {
        std::fs::read_to_string(&self.path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split_once(' ').map(|(a, b)| (a.to_string(), b.trim().to_string())))
            .collect()
    }

    pub fn check(&self, target: &str, fp: &str) -> PinCheck {
        match self.read().into_iter().find(|(t, _)| t == target) {
            None => PinCheck::New,
            Some((_, p)) if p == fp => PinCheck::Match,
            Some((_, p)) => PinCheck::Changed { pinned: p },
        }
    }

    pub fn add(&self, target: &str, fp: &str) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut s = std::fs::read_to_string(&self.path).unwrap_or_default();
        s.push_str(&format!("{target} {fp}\n"));
        std::fs::write(&self.path, s)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

mod tls {
    use super::{fingerprint, PinCheck, Pins};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error, SignatureScheme};
    use std::sync::Arc;

    /// RDP 서버 인증서는 대개 자체 서명이라 웹 PKI로 검증할 수 없다. 대신 처음 본 인증서를 고정한다(SSH known_hosts와 같은 방식).
    /// 서명 검증(TLS 핸드셰이크의 소유 증명)은 rustls 기본 구현으로 그대로 한다.
    #[derive(Debug)]
    pub struct PinVerifier {
        pub target: String,
        pub pins: Arc<std::sync::Mutex<Pins>>,
        pub provider: Arc<rustls::crypto::CryptoProvider>,
    }

    impl std::fmt::Debug for Pins {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Pins").field("path", &self.path()).finish()
        }
    }

    impl ServerCertVerifier for PinVerifier {
        fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, Error> {
            let fp = fingerprint(end_entity.as_ref());
            let pins = self.pins.lock().unwrap();
            match pins.check(&self.target, &fp) {
                PinCheck::Match => Ok(ServerCertVerified::assertion()),
                PinCheck::New => {
                    pins.add(&self.target, &fp).map_err(|e| Error::General(format!("인증서 고정 파일에 쓰지 못했습니다: {e}")))?;
                    tracing::info!(target = %self.target, %fp, "RDP 서버 인증서를 처음 보아 고정했습니다");
                    Ok(ServerCertVerified::assertion())
                }
                PinCheck::Changed { pinned } => Err(Error::General(format!(
                    "서버 인증서가 바뀌었습니다(고정 {}…, 지금 {}…). 의도한 변경이면 {}에서 해당 줄을 지우세요",
                    &pinned[..12.min(pinned.len())],
                    &fp[..12],
                    pins.path().display()
                ))),
            }
        }

        fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
        }

        fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.provider.signature_verification_algorithms.supported_schemes()
        }
    }

    pub fn config(target: String, pins: Arc<std::sync::Mutex<Pins>>) -> rustls::ClientConfig {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("ring 기본 프로토콜")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerifier { target, pins, provider }))
            .with_no_client_auth();
        // CredSSP는 TLS 세션 재개를 지원하지 않는다(MS-CSSP).
        cfg.resumption = rustls::client::Resumption::disabled();
        cfg
    }
}

/// 인증서 DER에서 SubjectPublicKey 비트열(CredSSP 공개키 바인딩용)을 꺼낸다.
fn server_public_key(der: &[u8]) -> Result<Vec<u8>, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|e| format!("서버 인증서를 읽지 못했습니다: {e}"))?;
    Ok(cert.tbs_certificate.subject_pki.subject_public_key.data.to_vec())
}

/// CredSSP가 Kerberos KDC에 갈 때 쓰는 네트워크 클라이언트. 이 시제품은 NTLM만 쓰므로 거절한다.
struct NoNetwork;
impl ironrdp_tokio::NetworkClient for NoNetwork {
    async fn send(&mut self, _: &ironrdp_connector::sspi::generator::NetworkRequest) -> ironrdp_connector::ConnectorResult<Vec<u8>> {
        Err(ironrdp_connector::general_err!("Kerberos(KDC) 접속은 아직 지원하지 않습니다"))
    }
}

// ---------- 세션 ----------

enum Cmd {
    Input(Vec<FastPathInputEvent>),
    Resize { width: u16, height: u16 },
    Close,
}

/// 원격 해상도로 쓸 크기. Display Control 규칙(폭은 짝수, 200~8192)에 맞춘다.
pub fn display_size(width: u16, height: u16) -> (u32, u32) {
    ironrdp_displaycontrol::pdu::MonitorLayoutEntry::adjust_display_size(u32::from(width), u32::from(height))
}

struct Session {
    tx: mpsc::UnboundedSender<Cmd>,
    db: Mutex<Database>,
}

pub struct RdpService {
    sessions: Arc<Mutex<HashMap<u64, Session>>>,
    next: AtomicU64,
    pins: Arc<Mutex<Pins>>,
}

/// 엔진 설정. 비밀번호는 저장하지 않고 이 호출에만 쓴다.
pub struct Target {
    pub host: String,
    pub port: u16,
    pub config: ironrdp_connector::Config,
}

pub fn build_config(conn: &term_model::Conn, password: String, width: u16, height: u16) -> Result<Target, RdpError> {
    let host = conn.host.trim().to_string();
    if host.is_empty() {
        return Err(RdpError::Config("호스트가 없습니다".into()));
    }
    let port = u16::try_from(conn.effective_port()).map_err(|_| RdpError::Config("포트가 올바르지 않습니다".into()))?;
    // 사용자 이름은 `DOMAIN\user`도 받는다. 옵션의 domain이 있으면 그것이 먼저다.
    let (mut domain, user) = match conn.user.split_once('\\') {
        Some((d, u)) => (Some(d.to_string()), u.to_string()),
        None => (None, conn.user.clone()),
    };
    if !conn.str("domain").is_empty() {
        domain = Some(conn.str("domain").to_string());
    }
    // 스키마의 colorDepth는 "16" | "24" | "32" 문자열.
    let color_depth = if conn.str("colorDepth") == "16" { 16 } else { 32 };
    #[cfg(target_os = "macos")]
    let platform = ironrdp_pdu::rdp::capability_sets::MajorPlatformType::MACINTOSH;
    #[cfg(windows)]
    let platform = ironrdp_pdu::rdp::capability_sets::MajorPlatformType::WINDOWS;
    #[cfg(not(any(target_os = "macos", windows)))]
    let platform = ironrdp_pdu::rdp::capability_sets::MajorPlatformType::UNIX;
    let config = ironrdp_connector::Config {
        desktop_size: DesktopSize { width: width.clamp(640, 8192) & !1, height: height.clamp(480, 8192) },
        monitor_layout: None,
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_tls: true,
        enable_credssp: conn.opt("nla").and_then(|v| v.as_bool()).unwrap_or(true),
        enable_standard_rdp_security: false,
        credentials: Credentials::UsernamePassword { username: user, password },
        domain,
        client_build: 0,
        client_name: "sumunjang-app".into(),
        keyboard_type: ironrdp_pdu::gcc::KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0,
        connection_type: ironrdp_pdu::gcc::ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: Some(ironrdp_connector::BitmapConfig { lossy_compression: true, color_depth, codecs: Default::default() }),
        dig_product_id: String::new(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".into(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: ironrdp_pdu::rdp::capability_sets::RailSupportLevel::empty(),
        platform,
        hardware_id: None,
        request_data: None,
        autologon: false,
        enable_audio_playback: false,
        enable_audio_capture: false,
        performance_flags: ironrdp_pdu::rdp::client_info::PerformanceFlags::default(),
        license_cache: None,
        timezone_info: ironrdp_pdu::rdp::client_info::TimezoneInfo::default(),
        compression_type: None,
        enable_server_pointer: false,
        pointer_software_rendering: true,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
    };
    Ok(Target { host, port, config })
}

async fn run(target: Target, pins: Arc<Mutex<Pins>>, mut rx: mpsc::UnboundedReceiver<Cmd>, sink: &dyn FrameSink) -> Result<(), String> {
    let Target { host, port, config } = target;
    let addr = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| format!("주소를 찾지 못했습니다: {e}"))?
        .next()
        .ok_or("주소를 찾지 못했습니다")?;
    let tcp = tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| "연결 시간이 지났습니다".to_string())?
        .map_err(|e| format!("연결하지 못했습니다: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let client_addr = tcp.local_addr().map_err(|e| e.to_string())?;
    let mut framed = TokioFramed::new(tcp);
    // Display Control 가상 채널: 연결 뒤 창 크기가 바뀌면 원격 해상도를 바꾸는 데 쓴다.
    let drdynvc = ironrdp_dvc::DrdynvcClient::new().with_dynamic_channel(ironrdp_displaycontrol::client::DisplayControlClient::new(|_| Ok(Vec::new())));
    let mut connector = ClientConnector::new(config, client_addr).with_static_channel(drdynvc);
    let should_upgrade = ironrdp_tokio::connect_begin(&mut framed, &mut connector).await.map_err(|e| format!("연결 시작 실패: {e}"))?;
    let tcp = framed.into_inner_no_leftover();

    let tls_cfg = tls::config(format!("{host}:{port}"), pins);
    let server_name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg)).connect(server_name, tcp).await.map_err(|e| format!("TLS 실패: {e}"))?;
    let cert = tls.get_ref().1.peer_certificates().and_then(|c| c.first()).ok_or("서버 인증서가 없습니다")?.as_ref().to_vec();
    let public_key = server_public_key(&cert)?;
    let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed = TokioFramed::new(tls);
    let outcome = ironrdp_tokio::connect_finalize(upgraded, connector, &mut framed, &mut NoNetwork, host.as_str().into(), public_key, None)
        .await
        .map_err(|e| login_failure(&with_causes(&e)))?;
    let result = match outcome {
        ConnectionOutcome::Connected(r) => r,
        ConnectionOutcome::Redirected(_) => return Err("서버 재지정(연결 브로커)은 아직 지원하지 않습니다".into()),
    };

    let (w, h) = (result.desktop_size.width, result.desktop_size.height);
    let mut image = DecodedImage::new(PixelFormat::RgbA32, w, h);
    let activation = result.activation_factory;
    // 연결 직후 Display Control이 아직 준비되지 않아 못 보낸 크기. 준비되면 보낸다.
    let mut pending_size: Option<(u16, u16)> = None;
    let mut active = ActiveStageBuilder {
        static_channels: result.static_channels,
        user_channel_id: result.user_channel_id,
        io_channel_id: result.io_channel_id,
        message_channel_id: result.message_channel_id,
        share_id: result.share_id,
        compression_type: result.compression_type,
        enable_server_pointer: result.enable_server_pointer,
        pointer_software_rendering: result.pointer_software_rendering,
    }
    .build();
    // 첫 화면이 오기 전에 빈 화면 크기를 알린다.
    send_full(&image, sink);

    loop {
        let outputs = tokio::select! {
            r = framed.read_pdu() => {
                let (action, payload) = r.map_err(|e| format!("수신 실패: {e}"))?;
                active.process(&mut image, action, &payload, framed.last_read_at()).map_err(|e| format!("화면 처리 실패: {e}"))?
            }
            cmd = rx.recv() => match cmd {
                Some(Cmd::Input(events)) => active.process_fastpath_input(&mut image, &events).map_err(|e| format!("입력 처리 실패: {e}"))?,
                Some(Cmd::Resize { width, height }) => {
                    pending_size = Some((width, height));
                    Vec::new()
                }
                Some(Cmd::Close) | None => {
                    for out in active.graceful_shutdown().unwrap_or_default() {
                        if let ActiveStageOutput::ResponseFrame(f) = out {
                            let _ = framed.write_all(&f).await;
                        }
                    }
                    return Ok(());
                }
            },
        };
        let mut dirty: Option<InclusiveRectangle> = None;
        for out in outputs {
            match out {
                ActiveStageOutput::ResponseFrame(f) => framed.write_all(&f).await.map_err(|e| format!("송신 실패: {e}"))?,
                ActiveStageOutput::GraphicsUpdate(r) => dirty = Some(union(dirty, &r)),
                ActiveStageOutput::DeactivateAll => {
                    // 해상도가 바뀌면 서버가 Deactivate All을 보낸다. 재활성화 절차를 마치고 새 크기로 다시 그린다.
                    let mut seq = activation.create();
                    let mut buf = ironrdp_pdu::WriteBuf::new();
                    let fin = loop {
                        ironrdp_tokio::single_sequence_step(&mut framed, &mut seq, &mut buf).await.map_err(|e| format!("화면 재활성화 실패: {e}"))?;
                        match seq.connection_activation_state() {
                            ConnectionActivationState::Finalized { desktop_size, share_id, static_channel_chunk_size, enable_server_pointer, pointer_software_rendering, .. } => {
                                break (desktop_size, share_id, static_channel_chunk_size, enable_server_pointer, pointer_software_rendering)
                            }
                            ConnectionActivationState::Redirected { .. } => return Err("서버 재지정(연결 브로커)은 아직 지원하지 않습니다".into()),
                            _ => {}
                        }
                    };
                    let (size, share_id, chunk, server_pointer, soft_pointer) = fin;
                    if !active.reactivate(seq.io_channel_id(), seq.user_channel_id(), share_id, server_pointer, soft_pointer, chunk) {
                        return Err("화면 재활성화 실패: 가상 채널 크기가 올바르지 않습니다".into());
                    }
                    image = DecodedImage::new(PixelFormat::RgbA32, size.width, size.height);
                    dirty = None;
                    send_full(&image, sink);
                }
                ActiveStageOutput::Terminate(reason) => {
                    return match reason {
                        GracefulDisconnectReason::UserInitiated => Ok(()),
                        other => Err(format!("세션 종료: {}", other.description())),
                    }
                }
                _ => {}
            }
        }
        if let Some(r) = dirty {
            if let Some(b) = encode_rect(image.data(), image.width(), image.height(), &r) {
                sink.frame(b);
            }
        }
        if let Some((width, height)) = pending_size {
            let (w, h) = display_size(width, height);
            if (w, h) == (u32::from(image.width()), u32::from(image.height())) {
                pending_size = None;
            } else if let Some(frame) = active.encode_resize(w, h, None, None) {
                // Display Control이 준비됐으면 보낸다. 아직이면 다음 수신 뒤에 다시 시도한다.
                framed.write_all(&frame.map_err(|e| format!("크기 바꾸기 실패: {e}"))?).await.map_err(|e| format!("송신 실패: {e}"))?;
                pending_size = None;
            }
        }
    }
}

/// 화면 전체를 보낸다(처음, 해상도가 바뀐 뒤).
fn send_full(image: &DecodedImage, sink: &dyn FrameSink) {
    let (w, h) = (image.width(), image.height());
    if w == 0 || h == 0 {
        return;
    }
    if let Some(b) = encode_rect(image.data(), w, h, &InclusiveRectangle { left: 0, top: 0, right: w - 1, bottom: h - 1 }) {
        sink.frame(b);
    }
}

impl RdpService {
    pub fn new(pins: PathBuf) -> Self {
        Self { sessions: Arc::new(Mutex::new(HashMap::new())), next: AtomicU64::new(1 << 32), pins: Arc::new(Mutex::new(Pins::new(pins))) }
    }

    pub fn open(&self, conn: &term_model::Conn, password: String, width: u16, height: u16, sink: Box<dyn FrameSink>) -> Result<u64, RdpError> {
        let target = build_config(conn, password, width, height)?;
        let (tx, rx) = mpsc::unbounded_channel();
        let sid = self.next.fetch_add(1, Ordering::Relaxed);
        self.sessions.lock().unwrap().insert(sid, Session { tx, db: Mutex::new(Database::new()) });
        let sessions = self.sessions.clone();
        let pins = self.pins.clone();
        tauri::async_runtime::spawn(async move {
            let r = run(target, pins, rx, sink.as_ref()).await;
            sessions.lock().unwrap().remove(&sid);
            if let Err(e) = &r {
                tracing::warn!(error = %e, "RDP 세션이 끝났습니다");
            }
            sink.closed(r.err());
        });
        Ok(sid)
    }

    pub fn input(&self, sid: u64, events: Vec<InputEvent>) -> Result<(), RdpError> {
        let sessions = self.sessions.lock().unwrap();
        let s = sessions.get(&sid).ok_or(RdpError::NoSession(sid))?;
        let mut db = s.db.lock().unwrap();
        let mut out = Vec::new();
        for ev in &events {
            if *ev == InputEvent::ReleaseAll {
                out.extend(db.release_all());
            } else {
                out.extend(db.apply(operations(ev)));
            }
        }
        if !out.is_empty() {
            let _ = s.tx.send(Cmd::Input(out));
        }
        Ok(())
    }

    /// 화면 영역 크기가 바뀌었다. 원격 해상도를 맞춘다(서버가 지원할 때).
    pub fn resize(&self, sid: u64, width: u16, height: u16) -> Result<(), RdpError> {
        let sessions = self.sessions.lock().unwrap();
        let s = sessions.get(&sid).ok_or(RdpError::NoSession(sid))?;
        let _ = s.tx.send(Cmd::Resize { width, height });
        Ok(())
    }

    pub fn close(&self, sid: u64) {
        if let Some(s) = self.sessions.lock().unwrap().remove(&sid) {
            let _ = s.tx.send(Cmd::Close);
        }
    }

    pub fn active_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }
}

/// 화면에 보일 로그인 실패 문장. 흔한 NTSTATUS는 뜻을 앞에 붙이고, 원문은 괄호에 둔다.
/// 화면(RdpView)은 `로그인 실패:`로 시작하면 비밀번호를 다시 묻는다.
pub(crate) fn login_failure(detail: &str) -> String {
    const KNOWN: &[(&str, &str)] = &[
        ("STATUS_LOGON_FAILURE", "사용자 이름이나 비밀번호가 맞지 않습니다"),
        ("STATUS_WRONG_PASSWORD", "비밀번호가 맞지 않습니다"),
        ("STATUS_NO_SUCH_USER", "그런 사용자가 없습니다"),
        ("STATUS_ACCOUNT_RESTRICTION", "이 계정은 원격 로그인이 막혀 있습니다(빈 비밀번호 계정 등)"),
        ("STATUS_ACCOUNT_LOCKED_OUT", "계정이 잠겼습니다"),
        ("STATUS_ACCOUNT_DISABLED", "계정이 사용 중지되어 있습니다"),
        ("STATUS_PASSWORD_EXPIRED", "비밀번호가 만료되었습니다"),
        ("STATUS_PASSWORD_MUST_CHANGE", "비밀번호를 바꿔야 로그인할 수 있습니다"),
        ("STATUS_LOGON_TYPE_NOT_GRANTED", "이 계정에는 원격 데스크톱 로그인 권한이 없습니다"),
    ];
    match KNOWN.iter().find(|(code, _)| detail.contains(code)) {
        Some((_, meaning)) => format!("로그인 실패: {meaning} ({detail})"),
        None => format!("로그인 실패: {detail}"),
    }
}

/// 오류와 그 원인들을 `: `로 잇는다. ironrdp 오류의 Display는 종류만 보여서 실제 이유(CredSSP·NTLM 등)가 빠진다.
fn with_causes(e: &(dyn std::error::Error + 'static)) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let text = c.to_string();
        if !text.is_empty() && !out.contains(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        cur = c.source();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn union_and_encode() {
        let a = InclusiveRectangle { left: 2, top: 1, right: 3, bottom: 1 };
        let b = InclusiveRectangle { left: 1, top: 0, right: 2, bottom: 2 };
        let u = union(Some(a.clone()), &b);
        assert_eq!((u.left, u.top, u.right, u.bottom), (1, 0, 3, 2));
        assert_eq!(union(None, &a), a);

        // 3×2 화면, 픽셀 i의 RGBA = [i, i, i, 0]
        let rgba: Vec<u8> = (0..6u8).flat_map(|i| [i, i, i, 0]).collect();
        let out = encode_rect(&rgba, 3, 2, &InclusiveRectangle { left: 1, top: 0, right: 2, bottom: 1 }).unwrap();
        assert_eq!(&out[..12], &[1, 0, 0, 0, 2, 0, 2, 0, 3, 0, 2, 0]);
        assert_eq!(&out[12..], &[1, 1, 1, 255, 2, 2, 2, 255, 4, 4, 4, 255, 5, 5, 5, 255]);
        // 화면 밖은 잘라 낸다.
        let out = encode_rect(&rgba, 3, 2, &InclusiveRectangle { left: 2, top: 1, right: 99, bottom: 99 }).unwrap();
        assert_eq!(&out[..8], &[2, 0, 1, 0, 1, 0, 1, 0]);
        assert!(encode_rect(&rgba, 3, 2, &InclusiveRectangle { left: 5, top: 0, right: 6, bottom: 0 }).is_none());
        assert!(encode_rect(&rgba[..4], 3, 2, &a).is_none());
    }

    #[test]
    fn scancodes_and_operations() {
        assert_eq!(scancode("KeyA").unwrap().as_u16(), 0x1E);
        assert_eq!(scancode("ArrowUp").unwrap().as_u16(), 0xE048);
        assert_eq!(scancode("Delete").unwrap().as_u16(), 0xE053);
        assert!(scancode("Unidentified").is_none());
        assert!(matches!(operations(&InputEvent::Key { code: "Enter".into(), down: true }).as_slice(), [Operation::KeyPressed(sc)] if sc.as_u16() == 0x1C));
        assert!(operations(&InputEvent::Key { code: "Foo".into(), down: true }).is_empty());
        assert!(matches!(operations(&InputEvent::Button { button: 0, down: true }).as_slice(), [Operation::MouseButtonPressed(MouseButton::Left)]));
        assert_eq!(operations(&InputEvent::Cad).len(), 6);
        let ev: InputEvent = serde_json::from_value(serde_json::json!({"type": "key", "code": "KeyB", "down": false})).unwrap();
        assert_eq!(ev, InputEvent::Key { code: "KeyB".into(), down: false });
        let ev: InputEvent = serde_json::from_value(serde_json::json!({"type": "releaseall"})).unwrap();
        assert_eq!(ev, InputEvent::ReleaseAll);
        let mut db = Database::new();
        assert!(!db.apply(operations(&InputEvent::Move { x: 10, y: 20 })).is_empty());
        assert!(!db.apply(operations(&InputEvent::Key { code: "KeyA".into(), down: true })).is_empty());
        assert!(!db.release_all().is_empty(), "눌린 키를 떼는 이벤트가 나온다");
    }

    fn conn(host: &str, user: &str) -> term_model::Conn {
        term_model::Conn { protocol: term_model::Protocol::Rdp, host: host.into(), port: 0, user: user.into(), key_file: String::new(), options: BTreeMap::new() }
    }

    #[test]
    fn config_from_conn() {
        assert!(build_config(&conn("", "u"), "pw".into(), 1280, 800).is_err());
        let t = build_config(&conn("office.mesh", "CORP\\ops"), "pw".into(), 101, 100).unwrap();
        assert_eq!((t.host.as_str(), t.port), ("office.mesh", 3389));
        assert_eq!((t.config.desktop_size.width, t.config.desktop_size.height), (640, 480), "최소 크기로 맞춘다");
        assert_eq!(t.config.domain.as_deref(), Some("CORP"));
        assert!(matches!(&t.config.credentials, Credentials::UsernamePassword { username, .. } if username == "ops"));
        assert!(t.config.enable_credssp, "NLA 기본값은 켬");
        assert!(super::login_failure("x; status is STATUS_LOGON_FAILURE [0xc000006d]").starts_with("로그인 실패: 사용자 이름이나 비밀번호가 맞지 않습니다 ("));
        assert_eq!(super::login_failure("무언가"), "로그인 실패: 무언가");
        let mut c = conn("h", "u");
        c.options.insert("domain".into(), "OPT".into());
        c.options.insert("colorDepth".into(), "16".into());
        c.port = 13389;
        let t = build_config(&c, "pw".into(), 1921, 1080).unwrap();
        assert_eq!((t.port, t.config.domain.as_deref(), t.config.desktop_size.width), (13389, Some("OPT"), 1920));
        assert_eq!(t.config.bitmap.as_ref().unwrap().color_depth, 16);
    }

    #[test]
    fn pins_tofu() {
        let dir = tempfile::tempdir().unwrap();
        let p = Pins::new(dir.path().join("rdp_pins"));
        let a = fingerprint(b"cert-a");
        assert_eq!(a.len(), 64);
        assert_eq!(p.check("h:3389", &a), PinCheck::New);
        p.add("h:3389", &a).unwrap();
        assert_eq!(p.check("h:3389", &a), PinCheck::Match);
        assert_eq!(p.check("h:3390", &a), PinCheck::New, "포트마다 따로");
        assert!(matches!(p.check("h:3389", &fingerprint(b"cert-b")), PinCheck::Changed { pinned } if pinned == a));
    }

    #[test]
    fn input_to_missing_session() {
        let svc = RdpService::new(PathBuf::new());
        assert_eq!(svc.input(9, vec![]), Err(RdpError::NoSession(9)));
        svc.close(9);
        assert_eq!(svc.active_count(), 0);
    }
}
