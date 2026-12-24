//! AXGate 프로필(비밀 없음). 비밀번호·VPN Key·터널 키는 [`crate::store`]가 금고(`mesh-vault`)에만 둔다.

use crate::tls::{parse_pin, Pin};
use crate::wire::parse_mac;
use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// 공식 클라이언트의 Setup URL 기본 포트(분석 문서: "공식 클라이언트는 8882").
pub const DEFAULT_SETUP_PORT: u16 = 8882;
pub const DEFAULT_HEARTBEAT_SECS: u32 = 10;
pub const DEFAULT_HEARTBEAT_TIMEOUT_SECS: u32 = 30;

/// 터널 암호 하나. 공식 클라이언트의 `encryptionCipher`/`transportCipher`에 해당한다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CipherSpec {
    /// `aes`만 구현했다. `3des`, `seed`, `aria`, `lea`는 분석 문서에도 세부가 없어 거부한다.
    #[serde(rename = "type", default = "aes")]
    pub kind: String,
    /// 128, 192, 256. 0이면 128(공식 클라이언트의 키 크기 번호 0).
    #[serde(default)]
    pub key_size: u16,
}

fn aes() -> String {
    "aes".into()
}

impl Default for CipherSpec {
    fn default() -> Self {
        Self { kind: aes(), key_size: 0 }
    }
}

impl CipherSpec {
    pub fn bits(&self) -> u16 {
        if self.key_size == 0 {
            128
        } else {
            self.key_size
        }
    }

    fn validate(&self, what: &str) -> Result<(), String> {
        match self.kind.as_str() {
            "aes" => {}
            "3des" | "seed" | "aria" | "lea" => return Err(format!("{what} 암호 {}는 아직 지원하지 않습니다(AES만 구현)", self.kind)),
            k => return Err(format!("{what} 암호 {k:?}는 aes, 3des, seed, aria, lea가 아닙니다")),
        }
        match self.key_size {
            0 | 128 | 192 | 256 => Ok(()),
            n => Err(format!("{what} 키 크기 {n}는 128, 192, 256이 아닙니다")),
        }
    }
}

fn yes() -> bool {
    true
}
fn v4() -> u8 {
    4
}

/// AXGate 게이트웨이 하나.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// 저장소가 채운다(가져오기 이름).
    #[serde(default)]
    pub name: String,
    /// 사용자 엔진끼리의 순서. 저장소가 가져온 순서대로 채운다.
    #[serde(default)]
    pub priority: u32,
    /// VPN 서버 주소(이름 또는 IP). 터널과, `setup_url`이 없을 때 로그인 주소로 쓴다.
    pub host: String,
    /// 터널 포트(공식 클라이언트 `vpnServerPort`). 기본값을 알 수 없어 필수다.
    pub port: u16,
    /// 터널을 TLS로 감싼다(`useTlsTunnel`). 기본 true. false이면 헤더·본문을 터널 암호로 보호하고 `tunnel_key`가 필요하다.
    #[serde(default = "yes")]
    pub tls_tunnel: bool,
    /// 터널 전에 로그인하는 주소(공식 클라이언트의 Setup URL). 비우면 `https://<host>:8882/`. **https만** 받는다.
    #[serde(default)]
    pub setup_url: Option<String>,
    /// 자체 서명 서버의 인증서 SHA-256 지문(`AB:CD:…`). 비우면 OS 신뢰 저장소로 검증한다. 검증을 끄는 방법은 없다.
    #[serde(default)]
    pub server_cert_sha256: Option<String>,
    pub username: String,
    /// 터널 안에서 쓰는 가상 MAC(`CA:FE:…`). 비우면 가져올 때 `CA:FE` + 난수 4바이트로 정해 저장한다.
    #[serde(default)]
    pub virtual_mac: Option<String>,
    /// 터널 버전(서버 설정 `TunnelVer`): 4 또는 5. 기본 4. **5는 미검증.**
    #[serde(default = "v4")]
    pub tunnel_version: u8,
    #[serde(default)]
    pub encryption: CipherSpec,
    #[serde(default)]
    pub transport: CipherSpec,
    /// 규칙표에 낼 접두사. `/0`·`/1`은 받지 않는다(0/0 설치 금지).
    #[serde(default)]
    pub routes: Vec<IpNet>,
    /// DHCP가 준 경로(옵션 121)와 같은 서브넷을 규칙표에 더한다. 기본 true. 0/0은 언제나 뺀다.
    #[serde(default = "yes")]
    pub use_dhcp_routes: bool,
    /// split DNS 도메인. DHCP 도메인(옵션 15)도 더해진다. 도메인이 없으면 DNS를 바꾸지 않는다(전역 DNS는 건드리지 않는다).
    #[serde(default)]
    pub dns_domains: Vec<String>,
    /// DNS 서버. 비우면 DHCP가 준 것(옵션 6).
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
    /// 고정 주소(공식 클라이언트의 고정 IP 설정). 있으면 DHCP를 건너뛴다.
    #[serde(default)]
    pub static_address: Option<Ipv4Net>,
    /// 하트비트 주기와 응답 대기(초). 0이면 10초, 30초.
    #[serde(default)]
    pub heartbeat_secs: u32,
    #[serde(default)]
    pub heartbeat_timeout_secs: u32,
    /// 터널이 끊겼을 때 다시 시도할 횟수와 간격(초). 로그인 거절은 다시 시도하지 않는다(계정 잠금을 늘리지 않게).
    #[serde(default)]
    pub reconnect_count: u32,
    #[serde(default)]
    pub reconnect_secs: u32,
    /// 서비스가 시작될 때 저장된 비밀번호로 연결한다. 켜져 있고 `reconnect_count`를 정하지 않았으면 끊겨도 계속 다시 붙는다.
    /// 저장소의 `set_auto`로만 바뀐다(가져오기는 저장된 값을 지킨다).
    #[serde(default)]
    pub auto_connect: bool,
}

/// 로그인 주소.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInTarget {
    pub host: String,
    pub port: u16,
}

impl SignInTarget {
    pub fn base_url(&self) -> String {
        if self.host.contains(':') {
            format!("https://[{}]:{}", self.host, self.port)
        } else {
            format!("https://{}:{}", self.host, self.port)
        }
    }
}

fn check_host(what: &str, h: &str) -> Result<(), String> {
    if h.is_empty() || h.len() > 253 || h.chars().any(|c| c == '/' || c == '@' || c.is_whitespace() || c.is_control()) {
        return Err(format!("{what}는 경로 없이 이름이나 주소여야 합니다: {h:?}"));
    }
    Ok(())
}

pub fn check_domain(d: &str) -> Result<(), String> {
    let ok = !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    if ok {
        Ok(())
    } else {
        Err(format!("DNS 도메인이 올바르지 않습니다: {d:?}"))
    }
}

impl Profile {
    pub fn heartbeat_secs(&self) -> u32 {
        if self.heartbeat_secs == 0 {
            DEFAULT_HEARTBEAT_SECS
        } else {
            self.heartbeat_secs
        }
    }

    pub fn heartbeat_timeout_secs(&self) -> u32 {
        if self.heartbeat_timeout_secs == 0 {
            DEFAULT_HEARTBEAT_TIMEOUT_SECS
        } else {
            self.heartbeat_timeout_secs
        }
    }

    pub fn pin(&self) -> Result<Option<Pin>, String> {
        self.server_cert_sha256.as_deref().filter(|s| !s.trim().is_empty()).map(parse_pin).transpose()
    }

    pub fn mac(&self) -> Option<[u8; 6]> {
        self.virtual_mac.as_deref().and_then(parse_mac)
    }

    /// `setup_url`을 로그인 주소로 나눈다.
    pub fn sign_in_target(&self) -> Result<SignInTarget, String> {
        let Some(raw) = self.setup_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(SignInTarget { host: self.host.clone(), port: DEFAULT_SETUP_PORT });
        };
        let bad = || format!("setup_url은 https://vpn.example.com:8882/ 꼴이어야 합니다: {raw:?}");
        let rest = raw.strip_prefix("https://").ok_or_else(|| {
            if raw.starts_with("http://") {
                "setup_url은 https만 받습니다(평문 http로는 로그인하지 않습니다)".to_string()
            } else {
                bad()
            }
        })?;
        let authority = rest.split('/').next().unwrap_or("");
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, after) = v6.split_once(']').ok_or_else(bad)?;
            (h.to_string(), after.strip_prefix(':'))
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), Some(p)),
                None => (authority.to_string(), None),
            }
        };
        let port = match port {
            Some(p) => p.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| format!("setup_url 포트가 올바르지 않습니다: {p:?}"))?,
            None => 443,
        };
        check_host("setup_url 호스트", &host).map_err(|_| bad())?;
        Ok(SignInTarget { host, port })
    }

    pub fn validate(&self) -> Result<(), String> {
        check_host("host", &self.host)?;
        if self.port == 0 {
            return Err("port(터널 포트)를 정하세요".into());
        }
        if self.username.trim().is_empty() || self.username.len() > 256 || self.username.chars().any(char::is_control) {
            return Err("username을 정하세요".into());
        }
        self.sign_in_target()?;
        self.pin()?;
        if let Some(m) = &self.virtual_mac {
            let mac = parse_mac(m).ok_or("virtual_mac은 CA:FE:00:00:00:01 꼴이어야 합니다")?;
            if mac[0] & 1 == 1 || mac == [0; 6] {
                return Err("virtual_mac은 유니캐스트 주소여야 합니다".into());
            }
        }
        if !matches!(self.tunnel_version, 4 | 5) {
            return Err(format!("tunnel_version {}은 4나 5가 아닙니다", self.tunnel_version));
        }
        self.encryption.validate("encryption")?;
        self.transport.validate("transport")?;
        for r in &self.routes {
            if r.prefix_len() <= 1 {
                return Err(format!("경로 {r}는 받지 않습니다(0/0과 그 반쪽은 설치하지 않습니다)"));
            }
        }
        for d in &self.dns_domains {
            check_domain(d)?;
        }
        if let Some(a) = self.static_address {
            if a.addr().is_unspecified() || a.addr().is_broadcast() || a.addr().is_multicast() {
                return Err(format!("static_address {a}는 쓸 수 없는 주소입니다"));
            }
        }
        if self.heartbeat_secs() >= self.heartbeat_timeout_secs() {
            return Err("heartbeat_timeout_secs는 heartbeat_secs보다 커야 합니다".into());
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn sample() -> Profile {
    serde_json::from_value(serde_json::json!({"host": "vpn.example.com", "port": 10443, "username": "me"})).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_validate() {
        let p = sample();
        assert!(p.tls_tunnel && p.use_dhcp_routes);
        assert_eq!((p.tunnel_version, p.encryption.bits(), p.heartbeat_secs(), p.heartbeat_timeout_secs()), (4, 128, 10, 30));
        p.validate().unwrap();
        type Mutation = Box<dyn Fn(&mut Profile)>;
        let cases: Vec<(&str, Mutation)> = vec![
            ("빈 host", Box::new(|p| p.host.clear())),
            ("host에 경로", Box::new(|p| p.host = "a/b".into())),
            ("포트 0", Box::new(|p| p.port = 0)),
            ("빈 사용자", Box::new(|p| p.username = " ".into())),
            ("http setup", Box::new(|p| p.setup_url = Some("http://vpn.example.com:8882/".into()))),
            ("scheme 없음", Box::new(|p| p.setup_url = Some("vpn.example.com:8882".into()))),
            ("setup 포트", Box::new(|p| p.setup_url = Some("https://vpn.example.com:99999/".into()))),
            ("지문", Box::new(|p| p.server_cert_sha256 = Some("abcd".into()))),
            ("MAC", Box::new(|p| p.virtual_mac = Some("CAFE".into()))),
            ("멀티캐스트 MAC", Box::new(|p| p.virtual_mac = Some("CB:FE:00:00:00:01".into()))),
            ("버전", Box::new(|p| p.tunnel_version = 3)),
            ("암호", Box::new(|p| p.encryption.kind = "rc4".into())),
            ("SEED 미지원", Box::new(|p| p.transport.kind = "seed".into())),
            ("키 크기", Box::new(|p| p.transport.key_size = 100)),
            ("0/0", Box::new(|p| p.routes = vec!["0.0.0.0/0".parse().unwrap()])),
            ("/1", Box::new(|p| p.routes = vec!["128.0.0.0/1".parse().unwrap()])),
            ("도메인", Box::new(|p| p.dns_domains = vec!["bad domain".into()])),
            ("하트비트", Box::new(|p| p.heartbeat_secs = 40)),
        ];
        for (what, mutate) in cases {
            let mut p = sample();
            mutate(&mut p);
            assert!(p.validate().is_err(), "{what} 통과");
        }
    }

    #[test]
    fn sign_in_targets() {
        let mut p = sample();
        for (setup, host, port) in [
            (None, "vpn.example.com", 8882),
            (Some("https://10.0.0.1:8882/"), "10.0.0.1", 8882),
            (Some("https://other.example.com/"), "other.example.com", 443),
            (Some("https://[fd00::1]:9443/x"), "fd00::1", 9443),
        ] {
            p.setup_url = setup.map(String::from);
            let t = p.sign_in_target().unwrap();
            assert_eq!((t.host.as_str(), t.port), (host, port), "{setup:?}");
        }
        assert_eq!(SignInTarget { host: "fd00::1".into(), port: 1 }.base_url(), "https://[fd00::1]:1");
        assert_eq!(SignInTarget { host: "a.example".into(), port: 2 }.base_url(), "https://a.example:2");
    }
}
