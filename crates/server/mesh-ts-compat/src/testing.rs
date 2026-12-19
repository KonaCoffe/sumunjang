//! 시험용 Tailscale 클라이언트 흉내(Go 없이). `test-util` 기능에서만 있다.
//!
//! 실제 `tailscaled`가 하는 순서를 그대로 따른다:
//! `GET /key` → `POST /ts2021`(HTTP/1.1 업그레이드, 핸드셰이크 헤더) → Noise 응답 → HTTP/2 →
//! `/machine/register`(AuthURL을 받고 `Followup`으로 기다림) → `/machine/map`(길이 접두 zstd 메시지).

use crate::noise::{self, ClientHandshake, RESPONSE_LEN};
use crate::tailcfg::{DiscoKey, Hostinfo, MapRequest, MapResponse, NodePublic, OverTlsPublicKeyResponse, RegisterRequest, RegisterResponse};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::{Buf, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone)]
pub struct TsClient {
    /// `http://host:port`(평문 시험 서버).
    pub base: String,
    pub capver: u32,
    pub machine: StaticSecret,
    pub node: StaticSecret,
    pub disco: [u8; 32],
    pub hostinfo: Hostinfo,
    sender: SendRequest<Full<Bytes>>,
}

impl TsClient {
    pub fn node_key(&self) -> NodePublic {
        NodePublic(PublicKey::from(&self.node).to_bytes())
    }

    pub fn machine_public(&self) -> [u8; 32] {
        PublicKey::from(&self.machine).to_bytes()
    }

    /// 서버에 Noise 연결을 연다. 키는 시험이 정한다(같은 키로 다시 붙으면 같은 기기다).
    pub async fn connect(base: &str, machine: [u8; 32], node: [u8; 32], capver: u32, hostname: &str) -> Result<Self, BoxError> {
        let keys: OverTlsPublicKeyResponse = reqwest::get(format!("{base}/key?v={capver}")).await?.error_for_status()?.json().await?;
        let machine = StaticSecret::from(machine);
        let (hs, init) = ClientHandshake::start(machine.clone(), &keys.public_key.0, capver as u16)?;

        let hostport = base.trim_start_matches("http://").trim_end_matches('/').to_string();
        let mut tcp = TcpStream::connect(&hostport).await?;
        let req = format!(
            "POST /ts2021 HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\n\
             X-Tailscale-Handshake: {}\r\nContent-Length: 0\r\n\r\n",
            STANDARD.encode(init)
        );
        tcp.write_all(req.as_bytes()).await?;
        // 응답 헤더를 한 바이트씩 읽는다(그 뒤 바이트는 Noise 응답이다).
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let b = tcp.read_u8().await?;
            head.push(b);
            if head.len() > 8192 {
                return Err("응답 헤더가 너무 깁니다".into());
            }
        }
        let head = String::from_utf8_lossy(&head).to_string();
        if !head.starts_with("HTTP/1.1 101") {
            return Err(format!("업그레이드 실패: {head}").into());
        }
        let mut resp = [0u8; RESPONSE_LEN];
        tcp.read_exact(&mut resp[..3]).await?;
        if resp[0] == noise::MSG_ERROR {
            let n = usize::from(u16::from_be_bytes([resp[1], resp[2]]));
            let mut m = vec![0u8; n];
            tcp.read_exact(&mut m).await?;
            return Err(format!("서버 오류: {}", String::from_utf8_lossy(&m)).into());
        }
        tcp.read_exact(&mut resp[3..]).await?;
        let (tx, rx) = hs.finish(&resp)?;
        let stream = noise::spawn_transport(tcp, tx, rx);
        let (sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut disco = [0u8; 32];
        disco[0] = 0xd1;
        disco[1..].copy_from_slice(&node[1..]);
        Ok(Self {
            base: base.trim_end_matches('/').into(),
            capver,
            machine,
            node: StaticSecret::from(node),
            disco,
            hostinfo: Hostinfo {
                ipn_version: "1.104.4-sumunjang-test".into(),
                os: "iOS".into(),
                hostname: hostname.into(),
                ..Default::default()
            },
            sender,
        })
    }

    async fn post(&mut self, path: &str, body: Vec<u8>) -> Result<hyper::Response<Incoming>, BoxError> {
        let req = hyper::Request::post(format!("http://{}{path}", self.base.trim_start_matches("http://")))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))?;
        self.sender.ready().await?;
        Ok(self.sender.send_request(req).await?)
    }

    pub async fn register_raw(&mut self, req: &RegisterRequest) -> Result<RegisterResponse, BoxError> {
        let r = self.post("/machine/register", serde_json::to_vec(req)?).await?;
        let status = r.status();
        let body = r.into_body().collect().await?.to_bytes();
        if !status.is_success() {
            return Err(format!("register {status}: {}", String::from_utf8_lossy(&body)).into());
        }
        Ok(serde_json::from_slice(&body)?)
    }

    pub fn register_request(&self, followup: &str) -> RegisterRequest {
        RegisterRequest {
            version: self.capver,
            node_key: self.node_key(),
            followup: followup.into(),
            hostinfo: Some(self.hostinfo.clone()),
            expiry: Some("0001-01-01T00:00:00Z".into()),
            ..Default::default()
        }
    }

    pub async fn register(&mut self, followup: &str) -> Result<RegisterResponse, BoxError> {
        let req = self.register_request(followup);
        self.register_raw(&req).await
    }

    pub async fn logout(&mut self) -> Result<RegisterResponse, BoxError> {
        let mut req = self.register_request("");
        req.expiry = Some("1970-01-01T00:02:03Z".into());
        self.register_raw(&req).await
    }

    pub fn map_request(&self, stream: bool, endpoints: &[&str]) -> MapRequest {
        MapRequest {
            version: self.capver,
            compress: "zstd".into(),
            keep_alive: true,
            node_key: self.node_key(),
            disco_key: DiscoKey(self.disco),
            stream,
            hostinfo: Some(self.hostinfo.clone()),
            endpoints: endpoints.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    /// `/machine/map`을 연다. 성공이면 메시지를 차례로 읽는 [`MapStream`].
    pub async fn map(&mut self, req: &MapRequest) -> Result<MapStream, BoxError> {
        let r = self.post("/machine/map", serde_json::to_vec(req)?).await?;
        let status = r.status();
        if !status.is_success() {
            let body = r.into_body().collect().await?.to_bytes();
            return Err(format!("map {status}: {}", String::from_utf8_lossy(&body)).into());
        }
        Ok(MapStream { body: r.into_body(), buf: BytesMut::new() })
    }
}

pub struct MapStream {
    body: Incoming,
    buf: BytesMut,
}

impl MapStream {
    /// 다음 메시지. 스트림이 끝나면 `None`.
    pub async fn next(&mut self) -> Result<Option<MapResponse>, BoxError> {
        loop {
            if self.buf.len() >= 4 {
                let n = u32::from_le_bytes(self.buf[..4].try_into().unwrap()) as usize;
                if self.buf.len() >= 4 + n {
                    self.buf.advance(4);
                    let msg = self.buf.split_to(n);
                    let json = zstd::bulk::decompress(&msg, 64 << 20)?;
                    return Ok(Some(serde_json::from_slice(&json)?));
                }
            }
            match self.body.frame().await {
                Some(f) => {
                    if let Ok(d) = f?.into_data() {
                        self.buf.extend_from_slice(&d);
                    }
                }
                None => return Ok(None),
            }
        }
    }
}

/// 로그인 URL(`.../ts/login/<id>`)을 브라우저처럼 열어 OIDC 인가 URL을 얻는다(리디렉트를 따라가지 않는다).
pub async fn open_login(auth_url: &str) -> Result<url::Url, BoxError> {
    let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build()?;
    let r = http.get(auth_url).send().await?;
    let loc = r.headers().get("location").ok_or_else(|| format!("리디렉트가 없습니다: {}", r.status()))?.to_str()?;
    Ok(url::Url::parse(loc)?)
}
