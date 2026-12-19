//! ts2021 제어 채널의 Noise IK.
//!
//! Tailscale `control/controlbase`(BSD-3-Clause, Copyright (c) Tailscale Inc & AUTHORS)의
//! 규칙을 Rust로 다시 쓴 것이다. 코드를 옮기지 않고 동작만 맞췄다.
//!
//! - 프로토콜: `Noise_IK_25519_ChaChaPoly_BLAKE2s`, prologue는 `"Tailscale Control Protocol v<capver>"`.
//! - 시작 메시지(101바이트): `[버전 u16 BE][종류 1][길이 u16 BE][임시 공개키 32][암호화된 기기 키 48][태그 16]`.
//! - 응답(51바이트): `[종류 2][길이 u16 BE][임시 공개키 32][태그 16]`.
//! - 전송 메시지: `[종류 4][길이 u16 BE][암호문]`, 한 메시지 최대 4096바이트.
//! - **표준 Noise와 다른 점**: 전송 단계 ChaCha20-Poly1305 nonce는 `0 0 0 0` 뒤에 **big-endian** 카운터다.
//!   핸드셰이크 중에는 키마다 한 번만 쓰므로 nonce가 0이다.

use blake2::{Blake2s256, Digest};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Mac, SimpleHmac};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use x25519_dalek::{PublicKey, StaticSecret};

pub const PROTOCOL_NAME: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
pub const VERSION_PREFIX: &str = "Tailscale Control Protocol v";

pub const MSG_INITIATION: u8 = 1;
pub const MSG_RESPONSE: u8 = 2;
pub const MSG_ERROR: u8 = 3;
pub const MSG_RECORD: u8 = 4;

pub const INITIATION_LEN: usize = 101;
pub const RESPONSE_LEN: usize = 51;
const HEADER_LEN: usize = 3;
pub const MAX_MESSAGE: usize = 4096;
const MAX_CIPHERTEXT: usize = MAX_MESSAGE - HEADER_LEN;
pub const MAX_PLAINTEXT: usize = MAX_CIPHERTEXT - 16;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NoiseError {
    #[error("핸드셰이크 메시지 길이가 맞지 않습니다")]
    Length,
    #[error("핸드셰이크 메시지 종류가 맞지 않습니다({0})")]
    Type(u8),
    #[error("복호화에 실패했습니다")]
    Decrypt,
    #[error("약한 공개키입니다")]
    WeakKey,
    #[error("nonce를 다 썼습니다")]
    NonceExhausted,
    #[error("서버 오류: {0}")]
    Server(String),
}

pub fn prologue(version: u16) -> Vec<u8> {
    format!("{VERSION_PREFIX}{version}").into_bytes()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <SimpleHmac<Blake2s256> as Mac>::new_from_slice(key).expect("HMAC는 모든 키 길이를 받는다");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// HKDF(HMAC-BLAKE2s), 출력 2개. `ck`가 salt, `ikm`이 입력 키.
fn hkdf2(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac(ck, &[ikm]);
    let t1 = hmac(&prk, &[&[1]]);
    let t2 = hmac(&prk, &[&t1, &[2]]);
    (t1, t2)
}

fn dh(secret: &StaticSecret, public: &[u8; 32]) -> Result<[u8; 32], NoiseError> {
    let shared = secret.diffie_hellman(&PublicKey::from(*public));
    // Go의 curve25519.X25519는 결과가 모두 0(작은 위수 점)이면 오류를 낸다. 같게 거부한다.
    if shared.as_bytes().iter().all(|b| *b == 0) {
        return Err(NoiseError::WeakKey);
    }
    Ok(*shared.as_bytes())
}

#[derive(Clone)]
struct Symmetric {
    h: [u8; 32],
    ck: [u8; 32],
}

impl Symmetric {
    fn new(version: u16, responder_static: &[u8; 32]) -> Self {
        let h: [u8; 32] = Blake2s256::digest(PROTOCOL_NAME.as_bytes()).into();
        let mut s = Self { h, ck: h };
        s.mix_hash(&prologue(version));
        s.mix_hash(responder_static);
        s
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut d = Blake2s256::new();
        d.update(self.h);
        d.update(data);
        self.h = d.finalize().into();
    }

    fn mix_dh(&mut self, secret: &StaticSecret, public: &[u8; 32]) -> Result<[u8; 32], NoiseError> {
        let (ck, k) = hkdf2(&self.ck, &dh(secret, public)?);
        self.ck = ck;
        Ok(k)
    }

    fn encrypt_and_hash(&mut self, key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
        let c = ChaCha20Poly1305::new(key.into());
        let ct = c.encrypt(&[0u8; 12].into(), Payload { msg: plaintext, aad: &self.h }).expect("암호화는 실패하지 않는다");
        self.mix_hash(&ct);
        ct
    }

    fn decrypt_and_hash(&mut self, key: &[u8; 32], ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let c = ChaCha20Poly1305::new(key.into());
        let pt = c
            .decrypt(&[0u8; 12].into(), Payload { msg: ciphertext, aad: &self.h })
            .map_err(|_| NoiseError::Decrypt)?;
        self.mix_hash(ciphertext);
        Ok(pt)
    }

    fn split(&self) -> (CipherState, CipherState) {
        let (k1, k2) = hkdf2(&self.ck, &[]);
        (CipherState::new(k1), CipherState::new(k2))
    }
}

/// 전송 단계 암호 상태(한 방향).
pub struct CipherState {
    aead: ChaCha20Poly1305,
    nonce: u64,
}

impl CipherState {
    fn new(key: [u8; 32]) -> Self {
        Self { aead: ChaCha20Poly1305::new(&key.into()), nonce: 0 }
    }

    fn next_nonce(&mut self) -> Result<[u8; 12], NoiseError> {
        if self.nonce == u64::MAX {
            return Err(NoiseError::NonceExhausted);
        }
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&self.nonce.to_be_bytes());
        self.nonce += 1;
        Ok(n)
    }

    /// 평문(최대 [`MAX_PLAINTEXT`]) → 전송 메시지 하나(헤더 포함).
    pub fn seal_record(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        assert!(plaintext.len() <= MAX_PLAINTEXT);
        let n = self.next_nonce()?;
        let ct = self.aead.encrypt(&n.into(), plaintext).map_err(|_| NoiseError::Decrypt)?;
        let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
        out.push(MSG_RECORD);
        out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let n = self.next_nonce()?;
        self.aead.decrypt(&n.into(), ciphertext).map_err(|_| NoiseError::Decrypt)
    }
}

/// 서버가 받아들인 핸드셰이크.
pub struct Accepted {
    /// 클라이언트의 기기 키(Tailscale "machine key").
    pub machine_key: [u8; 32],
    /// 클라이언트가 보낸 버전(= capability version).
    pub version: u16,
    /// 클라이언트에 보낼 응답 메시지.
    pub response: [u8; RESPONSE_LEN],
    pub tx: CipherState,
    pub rx: CipherState,
}

/// 서버 쪽 핸드셰이크. `init`은 `X-Tailscale-Handshake` 헤더에서 꺼낸 101바이트다.
pub fn server_handshake(control: &StaticSecret, init: &[u8]) -> Result<Accepted, NoiseError> {
    if init.len() != INITIATION_LEN {
        return Err(NoiseError::Length);
    }
    let version = u16::from_be_bytes([init[0], init[1]]);
    if init[2] != MSG_INITIATION {
        return Err(NoiseError::Type(init[2]));
    }
    if usize::from(u16::from_be_bytes([init[3], init[4]])) != INITIATION_LEN - 5 {
        return Err(NoiseError::Length);
    }
    let control_pub = PublicKey::from(control).to_bytes();
    let mut s = Symmetric::new(version, &control_pub);
    let eph: [u8; 32] = init[5..37].try_into().unwrap();
    s.mix_hash(&eph);
    let k = s.mix_dh(control, &eph)?;
    let mk = s.decrypt_and_hash(&k, &init[37..85])?;
    let machine_key: [u8; 32] = mk.as_slice().try_into().map_err(|_| NoiseError::Length)?;
    let k = s.mix_dh(control, &machine_key)?;
    s.decrypt_and_hash(&k, &init[85..101])?;

    let control_eph = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let control_eph_pub = PublicKey::from(&control_eph).to_bytes();
    let mut response = [0u8; RESPONSE_LEN];
    response[0] = MSG_RESPONSE;
    response[1..3].copy_from_slice(&((RESPONSE_LEN - HEADER_LEN) as u16).to_be_bytes());
    response[3..35].copy_from_slice(&control_eph_pub);
    s.mix_hash(&control_eph_pub);
    s.mix_dh(&control_eph, &eph)?;
    let k = s.mix_dh(&control_eph, &machine_key)?;
    let tag = s.encrypt_and_hash(&k, &[]);
    response[35..].copy_from_slice(&tag);
    let (c1, c2) = s.split();
    Ok(Accepted { machine_key, version, response, tx: c2, rx: c1 })
}

/// 클라이언트 쪽 핸드셰이크(시험용 Tailscale 클라이언트 흉내가 쓴다).
pub struct ClientHandshake {
    s: Symmetric,
    eph: StaticSecret,
    machine: StaticSecret,
}

impl ClientHandshake {
    pub fn start(machine: StaticSecret, control_pub: &[u8; 32], version: u16) -> Result<(Self, [u8; INITIATION_LEN]), NoiseError> {
        Self::start_with(machine, StaticSecret::random_from_rng(rand::rngs::OsRng), control_pub, version)
    }

    /// 임시 키를 직접 준다(시험 벡터용).
    pub fn start_with(
        machine: StaticSecret,
        eph: StaticSecret,
        control_pub: &[u8; 32],
        version: u16,
    ) -> Result<(Self, [u8; INITIATION_LEN]), NoiseError> {
        let mut s = Symmetric::new(version, control_pub);
        let mut init = [0u8; INITIATION_LEN];
        init[..2].copy_from_slice(&version.to_be_bytes());
        init[2] = MSG_INITIATION;
        init[3..5].copy_from_slice(&((INITIATION_LEN - 5) as u16).to_be_bytes());
        let eph_pub = PublicKey::from(&eph).to_bytes();
        init[5..37].copy_from_slice(&eph_pub);
        s.mix_hash(&eph_pub);
        let k = s.mix_dh(&eph, control_pub)?;
        let ct = s.encrypt_and_hash(&k, PublicKey::from(&machine).as_bytes());
        init[37..85].copy_from_slice(&ct);
        let k = s.mix_dh(&machine, control_pub)?;
        let tag = s.encrypt_and_hash(&k, &[]);
        init[85..].copy_from_slice(&tag);
        Ok((Self { s, eph, machine }, init))
    }

    /// 서버 응답을 받아 (보내는 쪽, 받는 쪽) 암호 상태를 만든다.
    pub fn finish(mut self, resp: &[u8]) -> Result<(CipherState, CipherState), NoiseError> {
        if resp.len() < HEADER_LEN {
            return Err(NoiseError::Length);
        }
        if resp[0] == MSG_ERROR {
            return Err(NoiseError::Server(String::from_utf8_lossy(&resp[HEADER_LEN..]).into_owned()));
        }
        if resp[0] != MSG_RESPONSE {
            return Err(NoiseError::Type(resp[0]));
        }
        if resp.len() != RESPONSE_LEN {
            return Err(NoiseError::Length);
        }
        let ceph: [u8; 32] = resp[3..35].try_into().unwrap();
        self.s.mix_hash(&ceph);
        self.s.mix_dh(&self.eph, &ceph)?;
        let k = self.s.mix_dh(&self.machine, &ceph)?;
        self.s.decrypt_and_hash(&k, &resp[35..])?;
        let (c1, c2) = self.s.split();
        Ok((c1, c2))
    }
}

/// 암호화된 연결 `io` 위에 평문 스트림을 만든다.
///
/// 읽기 작업과 쓰기 작업을 하나씩 띄워 `io`의 전송 메시지와 돌려주는 [`DuplexStream`]의 평문을 잇는다.
/// HTTP/2(hyper)는 돌려받은 스트림 위에서 그대로 돈다.
pub fn spawn_transport<IO>(io: IO, mut tx: CipherState, mut rx: CipherState) -> DuplexStream
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (app, inner) = tokio::io::duplex(64 * 1024);
    let (mut net_r, mut net_w) = tokio::io::split(io);
    let (mut app_r, mut app_w) = tokio::io::split(inner);
    tokio::spawn(async move {
        let mut hdr = [0u8; HEADER_LEN];
        let mut buf = vec![0u8; MAX_CIPHERTEXT];
        loop {
            if net_r.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let len = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
            if hdr[0] != MSG_RECORD || len > MAX_CIPHERTEXT {
                tracing::debug!(kind = hdr[0], len, "ts2021: 잘못된 전송 메시지, 연결 종료");
                break;
            }
            if net_r.read_exact(&mut buf[..len]).await.is_err() {
                break;
            }
            let Ok(pt) = rx.open(&buf[..len]) else {
                tracing::debug!("ts2021: 복호화 실패, 연결 종료");
                break;
            };
            if app_w.write_all(&pt).await.is_err() {
                break;
            }
        }
        let _ = app_w.shutdown().await;
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_PLAINTEXT];
        loop {
            let n = match app_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let Ok(rec) = tx.seal_record(&buf[..n]) else { break };
            if net_w.write_all(&rec).await.is_err() {
                break;
            }
        }
        let _ = net_w.shutdown().await;
    });
    app
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> StaticSecret {
        StaticSecret::from([b; 32])
    }

    #[test]
    fn handshake_roundtrip_and_transport() {
        let control = key(7);
        let control_pub = PublicKey::from(&control).to_bytes();
        let machine = key(9);
        let machine_pub = PublicKey::from(&machine).to_bytes();
        let (hs, init) = ClientHandshake::start(machine, &control_pub, 139).unwrap();
        assert_eq!(&init[..5], &[0, 139, 1, 0, 96]);
        let acc = server_handshake(&control, &init).unwrap();
        assert_eq!(acc.machine_key, machine_pub);
        assert_eq!(acc.version, 139);
        let (mut ctx, mut crx) = hs.finish(&acc.response).unwrap();
        let (mut stx, mut srx) = (acc.tx, acc.rx);
        for i in 0..3u8 {
            let rec = ctx.seal_record(&[i; 10]).unwrap();
            assert_eq!(rec[0], MSG_RECORD);
            assert_eq!(srx.open(&rec[3..]).unwrap(), vec![i; 10]);
            let rec = stx.seal_record(b"pong").unwrap();
            assert_eq!(crx.open(&rec[3..]).unwrap(), b"pong");
        }
    }

    #[test]
    fn nonce_is_big_endian_counter() {
        let mut c = CipherState::new([1; 32]);
        c.nonce = 0x0102;
        assert_eq!(c.next_nonce().unwrap(), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2]);
        c.nonce = u64::MAX;
        assert_eq!(c.next_nonce(), Err(NoiseError::NonceExhausted));
    }

    #[test]
    fn rejects_tampering_and_wrong_server_key() {
        let control = key(7);
        let control_pub = PublicKey::from(&control).to_bytes();
        let (_, init) = ClientHandshake::start(key(9), &control_pub, 130).unwrap();
        for i in [0usize, 2, 4, 10, 50, 100] {
            let mut bad = init;
            bad[i] ^= 1;
            assert!(server_handshake(&control, &bad).is_err(), "바이트 {i} 변조");
        }
        assert!(server_handshake(&key(8), &init).is_err(), "다른 서버 키");
        assert_eq!(server_handshake(&control, &init[..100]).err(), Some(NoiseError::Length));

        let (hs, init) = ClientHandshake::start(key(9), &control_pub, 130).unwrap();
        let acc = server_handshake(&control, &init).unwrap();
        let mut resp = acc.response;
        resp[40] ^= 1;
        assert_eq!(hs.finish(&resp).err(), Some(NoiseError::Decrypt));
    }

    #[test]
    fn transport_rejects_replay() {
        let control = key(3);
        let (hs, init) = ClientHandshake::start(key(4), &PublicKey::from(&control).to_bytes(), 120).unwrap();
        let acc = server_handshake(&control, &init).unwrap();
        let (mut ctx, _) = hs.finish(&acc.response).unwrap();
        let mut srx = acc.rx;
        let rec = ctx.seal_record(b"once").unwrap();
        assert!(srx.open(&rec[3..]).is_ok());
        assert_eq!(srx.open(&rec[3..]), Err(NoiseError::Decrypt), "같은 메시지를 다시 받으면 nonce가 달라 실패");
    }

    #[tokio::test]
    async fn spawn_transport_carries_bytes_both_ways() {
        let control = key(5);
        let (hs, init) = ClientHandshake::start(key(6), &PublicKey::from(&control).to_bytes(), 139).unwrap();
        let acc = server_handshake(&control, &init).unwrap();
        let (ctx, crx) = hs.finish(&acc.response).unwrap();
        let (a, b) = tokio::io::duplex(1024);
        let mut server = spawn_transport(a, acc.tx, acc.rx);
        let mut client = spawn_transport(b, ctx, crx);
        let big = vec![42u8; MAX_PLAINTEXT * 3 + 17];
        client.write_all(&big).await.unwrap();
        let mut got = vec![0u8; big.len()];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(got, big);
        server.write_all(b"hello").await.unwrap();
        let mut got = [0u8; 5];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
    }
}
