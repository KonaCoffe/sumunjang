//! 표준 WireGuard `.conf`(wg-quick 형식) 파서와 경로 판단. 순수 함수다.
//!
//! 받는 키
//! - `[Interface]`: `PrivateKey`(필수), `Address`(필수), `DNS`, `ListenPort`, `MTU`
//! - `[Peer]`: `PublicKey`(필수), `PresharedKey`, `AllowedIPs`(필수), `Endpoint`, `PersistentKeepalive`
//!
//! 받되 쓰지 않는 키(경고): `Table`, `FwMark`, `SaveConfig`, 그리고 `PreUp`/`PostUp`/`PreDown`/`PostDown`.
//! 스크립트 키는 **절대 실행하지 않는다**(특권 서비스가 가져온 파일의 셸 명령을 돌리면 안 된다).
//! 모르는 키와 절은 오류다(wg-quick과 같다).
//!
//! 0/0 판단([`routing_prefixes`], 설계 원칙 "0/0은 설치하지 않는다")
//! - `AllowedIPs`에 `/0` 또는 `/1`(0.0.0.0/1 + 128.0.0.0/1처럼 0/0을 둘로 쪼갠 흔한 우회)이 있으면 기본은 **가져오기 거부**.
//! - 사용자가 `allow_default_route`를 명시하면 받아들이되, 그 접두사는 OS 경로·규칙표에 넣지 않는다.
//!   피어의 AllowedIPs(암호 경로·출발지 검사)에는 남겨 두므로, 사용자가 `routes`로 고른 접두사의 응답은 받는다.
//!   결과에 경고를 붙인다. 즉 0/0이 든 `.conf`는 "사용자가 고른 접두사만 보내는 터널"이 된다.

use base64::Engine as _;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfError {
    #[error("{line}번째 줄: {msg}")]
    Syntax { line: usize, msg: String },
    #[error("설정 오류: {0}")]
    Invalid(String),
    #[error(
        "AllowedIPs에 모든 트래픽 경로({0})가 있습니다. sumunjang는 0/0을 설치하지 않습니다. \
         보낼 접두사를 routes로 고르고 allow_default_route를 켜서 다시 가져오세요"
    )]
    DefaultRoute(String),
}

/// 키 32바이트. 직렬화하지 않는다(비밀키가 실수로 파일·로그로 나가지 않게).
#[derive(Clone, PartialEq, Eq)]
pub struct Key32(pub [u8; 32]);

impl std::fmt::Debug for Key32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key32(..)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgInterface {
    pub private_key: Key32,
    pub addresses: Vec<IpNet>,
    /// `DNS`의 주소 항목.
    pub dns_servers: Vec<IpAddr>,
    /// `DNS`의 이름 항목(wg-quick에서는 검색 도메인).
    pub dns_search: Vec<String>,
    pub listen_port: Option<u16>,
    pub mtu: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgPeer {
    pub public_key: [u8; 32],
    pub preshared_key: Option<Key32>,
    pub allowed_ips: Vec<IpNet>,
    /// `host:port` 또는 `[v6]:port`. 이름은 연결할 때 푼다.
    pub endpoint: Option<String>,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgConf {
    pub interface: WgInterface,
    pub peers: Vec<WgPeer>,
    /// 받았지만 쓰지 않는 키 등.
    pub warnings: Vec<String>,
}

/// 가져오기 선택.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ImportOptions {
    /// `AllowedIPs`의 0/0(/1 쪼개기 포함)을 받아들인다. 그래도 OS 경로로는 설치하지 않는다.
    pub allow_default_route: bool,
    /// 이 엔진으로 보낼 접두사를 더한다(사용자 규칙). 0/0·/1은 받지 않는다.
    pub routes: Vec<IpNet>,
}

pub fn decode_key(s: &str) -> Result<[u8; 32], String> {
    let b = base64::engine::general_purpose::STANDARD.decode(s.trim()).map_err(|_| "base64 키가 아닙니다".to_string())?;
    b.as_slice().try_into().map_err(|_| format!("키 길이가 32바이트가 아닙니다({}바이트)", b.len()))
}

pub fn encode_key(k: &[u8; 32]) -> String {
    base64::engine::general_purpose::STANDARD.encode(k)
}

fn parse_net(s: &str) -> Result<IpNet, String> {
    let s = s.trim();
    if let Ok(n) = s.parse::<IpNet>() {
        return Ok(n);
    }
    s.parse::<IpAddr>().map(IpNet::from).map_err(|_| format!("주소가 아닙니다: {s:?}"))
}

fn list(v: &str) -> impl Iterator<Item = &str> {
    v.split(',').map(str::trim).filter(|s| !s.is_empty())
}

/// `host:port`를 검사한다. 이름 풀기는 하지 않는다.
pub fn check_endpoint(s: &str) -> Result<(), String> {
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once("]:").ok_or("IPv6 엔드포인트는 [주소]:포트 형식입니다")?;
        h.parse::<std::net::Ipv6Addr>().map_err(|_| format!("IPv6 주소가 아닙니다: {h:?}"))?;
        (h, p)
    } else {
        s.rsplit_once(':').ok_or("엔드포인트는 호스트:포트 형식입니다")?
    };
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'));
    if !host_ok {
        return Err(format!("호스트가 올바르지 않습니다: {host:?}"));
    }
    match port.parse::<u16>() {
        Ok(p) if p != 0 => Ok(()),
        _ => Err(format!("포트가 올바르지 않습니다: {port:?}")),
    }
}

#[derive(PartialEq)]
enum Section {
    None,
    Interface,
    Peer,
}

#[derive(Default)]
struct PeerDraft {
    line: usize,
    public_key: Option<[u8; 32]>,
    preshared_key: Option<Key32>,
    allowed_ips: Vec<IpNet>,
    endpoint: Option<String>,
    keepalive: Option<u16>,
}

/// `.conf` 텍스트를 읽는다.
pub fn parse(text: &str) -> Result<WgConf, ConfError> {
    let mut section = Section::None;
    let mut seen_interface = false;
    let mut private_key: Option<Key32> = None;
    let mut iface = WgInterface {
        private_key: Key32([0; 32]),
        addresses: vec![],
        dns_servers: vec![],
        dns_search: vec![],
        listen_port: None,
        mtu: None,
    };
    let mut peers: Vec<PeerDraft> = vec![];
    let mut warnings = vec![];

    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let err = |msg: String| ConfError::Syntax { line, msg };
        let l = raw.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        if l.starts_with('[') {
            match l.to_ascii_lowercase().as_str() {
                "[interface]" => {
                    if seen_interface {
                        return Err(err("[Interface]가 두 번 있습니다".into()));
                    }
                    seen_interface = true;
                    section = Section::Interface;
                }
                "[peer]" => {
                    section = Section::Peer;
                    peers.push(PeerDraft { line, ..Default::default() });
                }
                _ => return Err(err(format!("모르는 절입니다: {l}"))),
            }
            continue;
        }
        let (k, v) = l.split_once('=').ok_or_else(|| err("키 = 값 형식이 아닙니다".into()))?;
        let (key, v) = (k.trim().to_ascii_lowercase(), v.trim());
        match section {
            Section::None => return Err(err("절([Interface]/[Peer]) 밖의 키입니다".into())),
            Section::Interface => match key.as_str() {
                "privatekey" => private_key = Some(Key32(decode_key(v).map_err(err)?)),
                "address" => {
                    for a in list(v) {
                        iface.addresses.push(parse_net(a).map_err(err)?);
                    }
                }
                "dns" => {
                    for d in list(v) {
                        match d.parse::<IpAddr>() {
                            Ok(ip) => iface.dns_servers.push(ip),
                            Err(_) => iface.dns_search.push(
                                platform::dns::normalize_domain(d).map_err(|_| err(format!("DNS 항목이 올바르지 않습니다: {d:?}")))?,
                            ),
                        }
                    }
                }
                "listenport" => iface.listen_port = Some(v.parse().map_err(|_| err(format!("포트가 아닙니다: {v:?}")))?),
                "mtu" => {
                    let m: u16 = v.parse().map_err(|_| err(format!("MTU가 아닙니다: {v:?}")))?;
                    if !(576..=9000).contains(&m) {
                        return Err(err(format!("MTU 범위(576..=9000) 밖입니다: {m}")));
                    }
                    iface.mtu = Some(m);
                }
                "table" | "fwmark" | "saveconfig" => warnings.push(format!("{line}번째 줄: {k}는 쓰지 않습니다(무시)", k = k.trim())),
                "preup" | "postup" | "predown" | "postdown" => {
                    warnings.push(format!("{line}번째 줄: {k} 스크립트는 실행하지 않습니다(무시)", k = k.trim()))
                }
                _ => return Err(err(format!("[Interface]에 모르는 키입니다: {}", k.trim()))),
            },
            Section::Peer => {
                let p = peers.last_mut().expect("[Peer] 절 안");
                match key.as_str() {
                    "publickey" => p.public_key = Some(decode_key(v).map_err(err)?),
                    "presharedkey" => p.preshared_key = Some(Key32(decode_key(v).map_err(err)?)),
                    "allowedips" => {
                        for a in list(v) {
                            p.allowed_ips.push(parse_net(a).map_err(err)?.trunc());
                        }
                    }
                    "endpoint" => {
                        check_endpoint(v).map_err(err)?;
                        p.endpoint = Some(v.to_string());
                    }
                    "persistentkeepalive" => {
                        p.keepalive = if v.eq_ignore_ascii_case("off") {
                            None
                        } else {
                            match v.parse::<u16>() {
                                Ok(0) => None,
                                Ok(n) => Some(n),
                                Err(_) => return Err(err(format!("PersistentKeepalive가 아닙니다: {v:?}"))),
                            }
                        }
                    }
                    _ => return Err(err(format!("[Peer]에 모르는 키입니다: {}", k.trim()))),
                }
            }
        }
    }

    if !seen_interface {
        return Err(ConfError::Invalid("[Interface]가 없습니다".into()));
    }
    iface.private_key = private_key.ok_or_else(|| ConfError::Invalid("PrivateKey가 없습니다".into()))?;
    if iface.addresses.is_empty() {
        return Err(ConfError::Invalid("Address가 없습니다".into()));
    }
    if iface.addresses.iter().any(|a| a.prefix_len() == 0) {
        return Err(ConfError::Invalid("Address에 /0을 쓸 수 없습니다".into()));
    }
    if peers.is_empty() {
        return Err(ConfError::Invalid("[Peer]가 없습니다".into()));
    }
    let mut out = vec![];
    for d in peers {
        let pk = d.public_key.ok_or_else(|| ConfError::Invalid(format!("{}번째 줄의 [Peer]에 PublicKey가 없습니다", d.line)))?;
        if d.allowed_ips.is_empty() {
            return Err(ConfError::Invalid(format!("{}번째 줄의 [Peer]에 AllowedIPs가 없습니다", d.line)));
        }
        if out.iter().any(|p: &WgPeer| p.public_key == pk) {
            return Err(ConfError::Invalid(format!("{}번째 줄: 같은 PublicKey의 [Peer]가 또 있습니다", d.line)));
        }
        out.push(WgPeer {
            public_key: pk,
            preshared_key: d.preshared_key,
            allowed_ips: d.allowed_ips,
            endpoint: d.endpoint,
            persistent_keepalive: d.keepalive,
        });
    }
    Ok(WgConf { interface: iface, peers: out, warnings })
}

/// 0/0과 같은 범위인가(`/0`, 그리고 0/0을 둘로 쪼개는 `/1`).
pub fn is_default_like(p: &IpNet) -> bool {
    p.prefix_len() <= 1
}

/// 이 엔진이 규칙표·OS 경로로 가져갈 접두사(사용자 규칙)와 경고. 모듈 설명의 0/0 판단을 따른다.
pub fn routing_prefixes(conf: &WgConf, opts: &ImportOptions) -> Result<(Vec<IpNet>, Vec<String>), ConfError> {
    let mut warnings = vec![];
    let defaults: Vec<IpNet> = conf.peers.iter().flat_map(|p| p.allowed_ips.iter()).filter(|p| is_default_like(p)).copied().collect();
    if !defaults.is_empty() {
        let names = defaults.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
        if !opts.allow_default_route {
            return Err(ConfError::DefaultRoute(names));
        }
        warnings.push(format!("모든 트래픽 경로({names})는 설치하지 않습니다. 고른 접두사만 이 터널로 보냅니다"));
    }
    if let Some(bad) = opts.routes.iter().find(|p| is_default_like(p)) {
        return Err(ConfError::Invalid(format!("routes에 {bad}를 넣을 수 없습니다(0/0 금지)")));
    }
    let mut out: Vec<IpNet> = vec![];
    for p in conf.peers.iter().flat_map(|p| p.allowed_ips.iter()).chain(opts.routes.iter()).map(|p| p.trunc()) {
        if !is_default_like(&p) && !out.contains(&p) {
            out.push(p);
        }
    }
    if out.is_empty() {
        return Err(ConfError::Invalid("이 터널로 보낼 접두사가 없습니다. routes로 고르세요".into()));
    }
    Ok((out, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIV: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const PUB1: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
    const PUB2: &str = "TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=";
    const PSK: &str = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=";

    fn sample() -> String {
        format!(
            "# 사무실\n[Interface]\nPrivateKey = {PRIV}\nAddress = 10.192.122.3/32, fd00::3/128\nDNS = 10.192.122.1, corp.example\n\
             ListenPort = 51820\nMTU = 1420\nPostUp = iptables -A FORWARD -j ACCEPT\n\n\
             [Peer]\nPublicKey = {PUB1}\nPresharedKey = {PSK}\nAllowedIPs = 10.192.122.0/24, 10.10.0.5\n\
             Endpoint = vpn.example.com:51820\nPersistentKeepalive = 25\n\n\
             [peer]\npublickey = {PUB2}\nallowedips = 10.20.0.0/16\nendpoint = [2001:db8::1]:51820\n"
        )
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn parses_normal_conf() {
        let c = parse(&sample()).unwrap();
        assert_eq!(c.interface.private_key.0, decode_key(PRIV).unwrap());
        assert_eq!(c.interface.addresses, vec![net("10.192.122.3/32"), net("fd00::3/128")]);
        assert_eq!(c.interface.dns_servers, vec!["10.192.122.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(c.interface.dns_search, vec!["corp.example".to_string()]);
        assert_eq!((c.interface.listen_port, c.interface.mtu), (Some(51820), Some(1420)));
        assert_eq!(c.peers.len(), 2);
        let p = &c.peers[0];
        assert_eq!(encode_key(&p.public_key), PUB1);
        assert_eq!(p.preshared_key.as_ref().unwrap().0, decode_key(PSK).unwrap());
        assert_eq!(p.allowed_ips, vec![net("10.192.122.0/24"), net("10.10.0.5/32")]);
        assert_eq!(p.endpoint.as_deref(), Some("vpn.example.com:51820"));
        assert_eq!(p.persistent_keepalive, Some(25));
        assert_eq!(c.peers[1].endpoint.as_deref(), Some("[2001:db8::1]:51820"));
        assert_eq!(c.peers[1].persistent_keepalive, None);
        // 스크립트는 실행하지 않고 경고만 남긴다.
        assert_eq!(c.warnings.len(), 1);
        assert!(c.warnings[0].contains("PostUp") && c.warnings[0].contains("실행하지 않습니다"));
        // 비밀키는 Debug로 새지 않는다.
        assert!(!format!("{c:?}").contains(PRIV));
    }

    #[test]
    fn rejects_broken_confs() {
        let cases: Vec<(String, &str)> = vec![
            (String::new(), "[Interface]가 없습니다"),
            (format!("[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {PUB1}\nAllowedIPs = 10.0.0.0/24\n"), "PrivateKey"),
            (format!("[Interface]\nPrivateKey = {PRIV}\n[Peer]\nPublicKey = {PUB1}\nAllowedIPs = 10.0.0.0/24\n"), "Address"),
            (format!("[Interface]\nPrivateKey = {PRIV}\nAddress = 10.0.0.2/32\n"), "[Peer]가 없습니다"),
            (format!("[Interface]\nPrivateKey = {PRIV}\nAddress = 10.0.0.2/32\n[Peer]\nAllowedIPs = 10.0.0.0/24\n"), "PublicKey가 없습니다"),
            (format!("[Interface]\nPrivateKey = {PRIV}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {PUB1}\n"), "AllowedIPs가 없습니다"),
            ("[Interface]\nPrivateKey = abc\n".to_string(), "base64"),
            ("[Interface]\nPrivateKey = AAAA\n".to_string(), "32바이트"),
            (format!("[Interface]\nPrivateKey = {PRIV}\nFoo = 1\n"), "모르는 키"),
            ("[Wat]\n".to_string(), "모르는 절"),
            (format!("PrivateKey = {PRIV}\n"), "절"),
            ("[Interface]\nPrivateKey\n".to_string(), "키 = 값"),
            ("[Interface]\n[Interface]\n".to_string(), "두 번"),
            (format!("[Interface]\nPrivateKey = {PRIV}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {PUB1}\nAllowedIPs = 10.0.0.0/24\nEndpoint = host\n"), "호스트:포트"),
            (format!("[Interface]\nPrivateKey = {PRIV}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {PUB1}\nAllowedIPs = 10.0.0.0/24\nEndpoint = a b:1\n"), "호스트"),
            (format!("[Interface]\nPrivateKey = {PRIV}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {PUB1}\nAllowedIPs = 10.0.0.0/24\nEndpoint = h:0\n"), "포트"),
            (format!("[Interface]\nPrivateKey = {PRIV}\nAddress = nope\n"), "주소가 아닙니다"),
            (format!("[Interface]\nPrivateKey = {PRIV}\nMTU = 10\n"), "MTU"),
            (format!("[Interface]\nPrivateKey = {PRIV}\nDNS = ../etc\n"), "DNS"),
            (
                format!("[Interface]\nPrivateKey = {PRIV}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {PUB1}\nAllowedIPs = 10.0.0.0/24\n[Peer]\nPublicKey = {PUB1}\nAllowedIPs = 10.1.0.0/24\n"),
                "같은 PublicKey",
            ),
        ];
        for (text, want) in cases {
            let e = parse(&text).expect_err(&text).to_string();
            assert!(e.contains(want), "{text:?} → {e}");
        }
    }

    fn with_allowed(allowed: &str) -> WgConf {
        parse(&format!("[Interface]\nPrivateKey = {PRIV}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {PUB1}\nAllowedIPs = {allowed}\n")).unwrap()
    }

    #[test]
    fn default_route_is_rejected_unless_explicit() {
        for allowed in ["0.0.0.0/0", "::/0, 10.0.0.0/8", "0.0.0.0/1, 128.0.0.0/1"] {
            let c = with_allowed(allowed);
            assert!(matches!(routing_prefixes(&c, &ImportOptions::default()), Err(ConfError::DefaultRoute(_))), "{allowed}");
        }
        // 명시하면 받아들이지만 0/0은 경로로 쓰지 않는다.
        let c = with_allowed("0.0.0.0/0, ::/0, 10.0.0.0/8");
        let opts = ImportOptions { allow_default_route: true, routes: vec![net("203.0.113.0/24")] };
        let (routes, warn) = routing_prefixes(&c, &opts).unwrap();
        assert_eq!(routes, vec![net("10.0.0.0/8"), net("203.0.113.0/24")]);
        assert_eq!(warn.len(), 1);
        assert!(warn[0].contains("0.0.0.0/0") && warn[0].contains("설치하지 않습니다"));
        // 0/0만 있고 고른 접두사가 없으면 보낼 것이 없다.
        let only = with_allowed("0.0.0.0/0");
        let e = routing_prefixes(&only, &ImportOptions { allow_default_route: true, routes: vec![] }).unwrap_err();
        assert!(e.to_string().contains("보낼 접두사가 없습니다"));
        // routes로 0/0을 몰래 넣을 수 없다.
        let e = routing_prefixes(&with_allowed("10.0.0.0/8"), &ImportOptions { allow_default_route: true, routes: vec![net("0.0.0.0/0")] });
        assert!(e.is_err());
        let e = routing_prefixes(&with_allowed("10.0.0.0/8"), &ImportOptions { allow_default_route: false, routes: vec![net("128.0.0.0/1")] });
        assert!(e.is_err());
    }

    #[test]
    fn normal_routes_dedup_and_trunc() {
        let c = with_allowed("10.0.0.0/8, 10.0.0.0/8, 192.168.1.7/24");
        let (routes, warn) = routing_prefixes(&c, &ImportOptions::default()).unwrap();
        assert_eq!(routes, vec![net("10.0.0.0/8"), net("192.168.1.0/24")]);
        assert!(warn.is_empty());
    }
}
