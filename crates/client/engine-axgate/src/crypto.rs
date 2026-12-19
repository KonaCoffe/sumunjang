//! AXGate 클라이언트가 쓰는 변환들. 근거는 공식 클라이언트 1.6.12 정적 분석이다.
//!
//! | 함수 | 근거 | 확인 정도 |
//! |---|---|---|
//! | [`session_key`], [`encrypt_param`] | 본 앱 디컴파일 + openssl·Python으로 대조, 실제 서버가 형식을 알아들음 | 형식 확인, 올바른 계정으로 성공한 적은 없음 |
//! | [`evp_encrypt`], [`evp_decrypt`] | 터널 확장의 `AESEvpEncrypt` 디컴파일 | **미검증**(실제 서버와 주고받은 적 없음) |
//! | [`convert_key`] | `convertKey` 디컴파일. 문자 집합 판정은 추정 | **미검증** |
//! | [`svpn_key`] | `generateSvpnKey:byteLen:` = 바이트열의 SHA-256 | **미검증**(어느 바이트를 넣는지 불확실) |

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

pub const BLOCK: usize = 16;

/// 16바이트 조각을 AES 블록으로 본다.
fn block(b: &mut [u8]) -> &mut aes::Block {
    let a: &mut [u8; BLOCK] = b.try_into().expect("16바이트 블록");
    a.into()
}

/// PBKDF2-HMAC-SHA256.
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) {
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(password).expect("HMAC은 어떤 길이의 키든 받는다");
        mac.update(salt);
        mac.update(&(i as u32 + 1).to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;
        for _ in 1..rounds {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(password).expect("HMAC 키");
            m.update(&u);
            u = m.finalize().into_bytes();
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
}

/// 로그인 비밀번호를 암호화할 AES-256 키: 서버 키 문자열을 PBKDF2(HMAC-SHA256, 솔트 = 앞 8글자, 1000회, 16바이트)로 늘리고
/// 그 결과를 소문자 16진수 32글자로 쓴 ASCII 32바이트를 그대로 키로 쓴다.
pub fn session_key(server_key: &str) -> [u8; 32] {
    let salt = if server_key.len() > 8 { &server_key.as_bytes()[..8] } else { server_key.as_bytes() };
    let mut raw = [0u8; 16];
    pbkdf2_sha256(server_key.as_bytes(), salt, 1000, &mut raw);
    let mut out = [0u8; 32];
    for (i, b) in raw.iter().enumerate() {
        out[2 * i] = HEX[(b >> 4) as usize];
        out[2 * i + 1] = HEX[(b & 15) as usize];
    }
    out
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// 요청 파라미터 암호화: 0으로 다음 16바이트 배수까지 채우고(이미 배수면 한 블록 더), AES-256-CBC(IV 0, 패딩 블록 없음), base64.
pub fn encrypt_param(plain: &[u8], key: &[u8; 32]) -> String {
    let c = aes::Aes256::new_from_slice(key).expect("32바이트 키");
    let n = (plain.len() / BLOCK + 1) * BLOCK;
    let mut buf = vec![0u8; n];
    buf[..plain.len()].copy_from_slice(plain);
    let mut prev = [0u8; BLOCK];
    for blk in buf.chunks_exact_mut(BLOCK) {
        for (a, b) in blk.iter_mut().zip(prev.iter()) {
            *a ^= b;
        }
        c.encrypt_block(block(blk));
        prev.copy_from_slice(blk);
    }
    base64::engine::general_purpose::STANDARD.encode(buf)
}

/// [`encrypt_param`]의 역(가짜 서버와 시험용). 끝의 0은 지운다.
pub fn decrypt_param(b64: &str, key: &[u8; 32]) -> Option<Vec<u8>> {
    let mut buf = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    if buf.is_empty() || buf.len() % BLOCK != 0 {
        return None;
    }
    let c = aes::Aes256::new_from_slice(key).expect("32바이트 키");
    let mut prev = [0u8; BLOCK];
    for blk in buf.chunks_exact_mut(BLOCK) {
        let cur: [u8; BLOCK] = blk.try_into().ok()?;
        c.decrypt_block(block(blk));
        for (a, b) in blk.iter_mut().zip(prev.iter()) {
            *a ^= b;
        }
        prev = cur;
    }
    while buf.last() == Some(&0) {
        buf.pop();
    }
    Some(buf)
}

/// 터널 암호 하나(헤더·본문 보호). 지금은 AES만 구현한다. 3DES·SEED·ARIA·LEA는 분석 문서에도 세부가 없다.
#[derive(Clone)]
pub enum TunnelCipher {
    Aes128(aes::Aes128),
    Aes192(aes::Aes192),
    Aes256(aes::Aes256),
}

impl TunnelCipher {
    /// `key`의 앞 16/24/32바이트를 키로 쓴다(고정 키 `__szKey`를 키 크기만큼 앞에서 자르는 공식 클라이언트와 같은 꼴).
    pub fn aes(key_bits: u16, key: &[u8]) -> Result<TunnelCipher, String> {
        let need = key_bits as usize / 8;
        if key.len() < need {
            return Err(format!("AES-{key_bits} 키는 {need}바이트 이상이어야 합니다(받은 길이 {})", key.len()));
        }
        let k = &key[..need];
        Ok(match key_bits {
            128 => TunnelCipher::Aes128(aes::Aes128::new_from_slice(k).map_err(|e| e.to_string())?),
            192 => TunnelCipher::Aes192(aes::Aes192::new_from_slice(k).map_err(|e| e.to_string())?),
            256 => TunnelCipher::Aes256(aes::Aes256::new_from_slice(k).map_err(|e| e.to_string())?),
            _ => return Err(format!("AES 키 크기 {key_bits}는 128, 192, 256이 아닙니다")),
        })
    }

    fn enc(&self, b: &mut [u8]) {
        let b = block(b);
        match self {
            TunnelCipher::Aes128(c) => c.encrypt_block(b),
            TunnelCipher::Aes192(c) => c.encrypt_block(b),
            TunnelCipher::Aes256(c) => c.encrypt_block(b),
        }
    }

    fn dec(&self, b: &mut [u8]) {
        let b = block(b);
        match self {
            TunnelCipher::Aes128(c) => c.decrypt_block(b),
            TunnelCipher::Aes192(c) => c.decrypt_block(b),
            TunnelCipher::Aes256(c) => c.decrypt_block(b),
        }
    }
}

/// `AESEvpEncrypt`(**미검증**): 16바이트 미만은 그대로. 아니면 앞 `((n-16) & !15) + 16`바이트를 ECB로 암호화하고,
/// 이어서 마지막 16바이트(`n-16..n`, 앞 단계에서 바뀐 상태)를 다시 ECB로 암호화해 덮어쓴다. 길이는 그대로다.
/// 길이가 16의 배수이면 마지막 블록이 두 번 암호화된다(디컴파일에 그렇게 보인다).
pub fn evp_encrypt(c: &TunnelCipher, data: &mut [u8]) {
    let n = data.len();
    if n < BLOCK {
        return;
    }
    let m = ((n - BLOCK) & !(BLOCK - 1)) + BLOCK;
    for blk in data[..m].chunks_exact_mut(BLOCK) {
        c.enc(blk);
    }
    c.enc(&mut data[n - BLOCK..]);
}

/// [`evp_encrypt`]의 역순.
pub fn evp_decrypt(c: &TunnelCipher, data: &mut [u8]) {
    let n = data.len();
    if n < BLOCK {
        return;
    }
    let m = ((n - BLOCK) & !(BLOCK - 1)) + BLOCK;
    c.dec(&mut data[n - BLOCK..]);
    for blk in data[..m].chunks_exact_mut(BLOCK) {
        c.dec(blk);
    }
}

/// `convertKey(vpnKey)`(**미검증**, 헤더 h3): 63자를 넘으면 0. 1..=8자이고 모두 16진수이면 그 수.
/// 아니면 바이트(0으로 채운 64바이트)를 빅엔디언 4바이트 워드 16개로 읽어 32비트로 더한 값.
pub fn convert_key(vpn_key: &str) -> u32 {
    let b = vpn_key.as_bytes();
    if b.len() > 63 {
        return 0;
    }
    if !b.is_empty() && b.len() <= 8 && b.iter().all(u8::is_ascii_hexdigit) {
        return u32::from_str_radix(vpn_key, 16).unwrap_or(0);
    }
    let mut buf = [0u8; 64];
    buf[..b.len()].copy_from_slice(b);
    buf.chunks_exact(4).fold(0u32, |acc, w| acc.wrapping_add(u32::from_be_bytes([w[0], w[1], w[2], w[3]])))
}

/// `generateSvpnKey:byteLen:`(**미검증**): 키 재료 바이트의 SHA-256. 터널 버전 5의 세션 키 데이터.
pub fn svpn_key(material: &[u8]) -> [u8; 32] {
    Sha256::digest(material).into()
}

/// 인증서 DER의 SHA-256(지문 고정용).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 기대값은 독립 도구에서 왔다: PBKDF2는 Python hashlib, 암호는 openssl.
    #[test]
    fn password_is_encrypted_like_the_official_client() {
        let key = session_key("33f1172030636a34e9d1fa5f1c8f0862");
        assert_eq!(&key, b"62dd5b6ed44a6f9f6a3af4229718806f");
        assert_eq!(encrypt_param(b"hunter2", &key), "fJFzBRQt4cOU3xYRGuaF7g==");
        // 이미 블록 배수이면 0 블록이 하나 더 붙는다.
        let long = encrypt_param(&[b'x'; 16], &key);
        assert_eq!(base64::engine::general_purpose::STANDARD.decode(&long).unwrap().len(), 32);
        assert_eq!(decrypt_param(&long, &key).unwrap(), vec![b'x'; 16]);
        assert_eq!(decrypt_param("fJFzBRQt4cOU3xYRGuaF7g==", &key).unwrap(), b"hunter2");
        assert!(decrypt_param("abc", &key).is_none());
    }

    #[test]
    fn pbkdf2_rfc7914_vector() {
        // RFC 7914 11장의 PBKDF2-HMAC-SHA256("passwd", "salt", 1, 64). 두 블록(64바이트)을 넘겨 블록 번호도 본다.
        let mut out = [0u8; 64];
        pbkdf2_sha256(b"passwd", b"salt", 1, &mut out);
        assert_eq!(&out[..8], &[0x55, 0xac, 0x04, 0x6e, 0x56, 0xe3, 0x08, 0x9f]);
        assert_eq!(&out[56..], &[0x09, 0x11, 0x20, 0x41, 0xd3, 0xa1, 0x97, 0x83], "Python hashlib과 같다");
    }

    #[test]
    fn evp_roundtrip_and_shape() {
        let c = TunnelCipher::aes(256, &[7u8; 32]).unwrap();
        for n in [0usize, 5, 15, 16, 17, 31, 32, 33, 100, 1514] {
            let plain: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let mut d = plain.clone();
            evp_encrypt(&c, &mut d);
            assert_eq!(d.len(), n);
            if n < 16 {
                assert_eq!(d, plain, "16바이트 미만은 그대로");
            } else {
                assert_ne!(d, plain);
            }
            evp_decrypt(&c, &mut d);
            assert_eq!(d, plain, "길이 {n}");
        }
        // 16바이트 하나는 ECB 두 번과 같다.
        let mut one = [1u8; 16];
        evp_encrypt(&c, &mut one);
        let mut twice = [1u8; 16];
        c.enc(&mut twice);
        c.enc(&mut twice);
        assert_eq!(one, twice);
        // 17바이트: 앞 16을 암호화한 뒤 1..17을 다시 암호화한다.
        let mut seventeen = [2u8; 17];
        evp_encrypt(&c, &mut seventeen);
        let mut want = [2u8; 17];
        c.enc(&mut want[..16]);
        c.enc(&mut want[1..]);
        assert_eq!(seventeen, want);
    }

    #[test]
    fn cipher_key_sizes() {
        assert!(TunnelCipher::aes(128, &[0u8; 16]).is_ok());
        assert!(TunnelCipher::aes(192, &[0u8; 32]).is_ok(), "긴 키는 앞에서 자른다");
        assert!(TunnelCipher::aes(256, &[0u8; 16]).is_err());
        assert!(TunnelCipher::aes(100, &[0u8; 32]).is_err());
    }

    #[test]
    fn convert_key_rules() {
        assert_eq!(convert_key("1a2B"), 0x1a2b);
        assert_eq!(convert_key("deadbeef"), 0xdead_beef);
        // 9자 이상이거나 16진수가 아니면 워드 합.
        assert_eq!(convert_key("ABCD"), 0xabcd, "16진수 문자로만 된 짧은 값은 수로 읽는다");
        assert_eq!(convert_key("WXYZ"), u32::from_be_bytes(*b"WXYZ"));
        assert_eq!(convert_key("WXYZabc"), u32::from_be_bytes(*b"WXYZ").wrapping_add(u32::from_be_bytes([b'a', b'b', b'c', 0])));
        assert_eq!(convert_key(""), 0);
        assert_eq!(convert_key(&"k".repeat(64)), 0, "63자를 넘으면 0");
        let k63 = "k".repeat(63);
        assert_ne!(convert_key(&k63), 0);
    }

    #[test]
    fn svpn_is_sha256() {
        assert_eq!(
            svpn_key(b"abc")[..4],
            [0xba, 0x78, 0x16, 0xbf],
            "SHA-256(\"abc\") = ba7816bf..."
        );
    }
}
