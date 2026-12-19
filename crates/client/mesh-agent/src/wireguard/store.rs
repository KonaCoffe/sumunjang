//! 가져온 WireGuard 설정 보관.
//!
//! - 비밀이 아닌 것(주소, 피어 공개키, AllowedIPs, 엔드포인트, 경로 판단 결과)은 `state_dir/wireguard/<이름>.json`.
//! - 비밀키와 PresharedKey는 에이전트 비밀 저장소(`SecretStore`: macOS System Keychain, Windows DPAPI(LocalSystem),
//!   Linux systemd-creds)에만 둔다. 이름은 `wg.<이름>.private_key`, `wg.<이름>.psk.<피어 번호>`.
//!   `mesh-vault`는 사용자 범위 금고(SSO 세션)라 특권 서비스의 키에는 쓰지 않는다. **평문 저장은 없다.**
//! - 가져온 `.conf` 원문은 저장하지 않는다.

use super::conf::{self, encode_key, ImportOptions, WgConf};
use super::engine::{WgPeerRuntime, WgRuntimeConfig};
use crate::secrets::SecretStore;
use ipnet::IpNet;
use platform::{DnsDomain, SplitDns};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgPeerProfile {
    pub public_key: String,
    #[serde(default)]
    pub has_preshared_key: bool,
    pub allowed_ips: Vec<IpNet>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub persistent_keepalive: Option<u16>,
}

/// 가져온 설정 하나(비밀 없음). `wg_list`가 이것을 돌려준다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgProfile {
    pub name: String,
    /// 사용자 엔진끼리의 순서(작을수록 앞). 가져온 순서대로 붙는다.
    pub priority: u32,
    pub addresses: Vec<IpNet>,
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
    #[serde(default)]
    pub dns_search: Vec<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub mtu: Option<u16>,
    pub peers: Vec<WgPeerProfile>,
    /// 규칙표에 들어가는 접두사(0/0 판단 뒤).
    pub routes: Vec<IpNet>,
    #[serde(default)]
    pub allow_default_route: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl WgProfile {
    pub fn engine_id(&self) -> String {
        engine_id(&self.name)
    }

    /// `.conf`의 DNS를 split DNS로 바꾼다. 검색 도메인이 있을 때만 그 도메인을 DNS 서버로 보낸다.
    /// 도메인 없이 서버만 있으면 전역 DNS를 바꾸지 않는다(가져올 때 경고).
    pub fn split_dns(&self) -> SplitDns {
        if self.dns_servers.is_empty() {
            return SplitDns::default();
        }
        SplitDns {
            domains: self.dns_search.iter().map(|d| DnsDomain { domain: d.clone(), nameservers: self.dns_servers.clone() }).collect(),
        }
    }
}

pub fn engine_id(name: &str) -> String {
    format!("wg:{name}")
}

/// 이름: 소문자·숫자로 시작, `[a-z0-9_-]`, 1..=32자. 파일 이름과 비밀 저장소 이름에 쓰인다.
pub fn check_name(name: &str) -> anyhow::Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        anyhow::bail!("이름은 소문자·숫자·'_'·'-'로 1..=32자여야 합니다: {name:?}")
    }
}

fn key_name(name: &str) -> String {
    format!("wg.{name}.private_key")
}

fn psk_name(name: &str, i: usize) -> String {
    format!("wg.{name}.psk.{i}")
}

pub struct WgStore {
    dir: PathBuf,
    secrets: Arc<dyn SecretStore>,
}

impl WgStore {
    pub fn new(state_dir: &Path, secrets: Arc<dyn SecretStore>) -> Self {
        Self { dir: state_dir.join("wireguard"), secrets }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.json"))
    }

    pub fn list(&self) -> Vec<WgProfile> {
        let mut out: Vec<WgProfile> = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd
                .flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
                .filter_map(|e| serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok())
                .collect(),
            Err(_) => vec![],
        };
        out.sort_by(|a, b| (a.priority, &a.name).cmp(&(b.priority, &b.name)));
        out
    }

    pub fn get(&self, name: &str) -> anyhow::Result<WgProfile> {
        check_name(name)?;
        let b = std::fs::read(self.file(name)).map_err(|_| anyhow::anyhow!("가져온 WireGuard 설정이 없습니다: {name}"))?;
        Ok(serde_json::from_slice(&b)?)
    }

    /// `.conf`를 가져온다. 같은 이름이 있으면 바꾼다(순서는 지킨다).
    pub fn import(&self, name: &str, text: &str, opts: &ImportOptions) -> anyhow::Result<WgProfile> {
        check_name(name)?;
        let c: WgConf = conf::parse(text)?;
        let (routes, mut warnings) = conf::routing_prefixes(&c, opts)?;
        warnings.extend(c.warnings.iter().cloned());
        if !c.interface.dns_servers.is_empty() && c.interface.dns_search.is_empty() {
            warnings.push("DNS에 도메인이 없어 전역 DNS는 바꾸지 않습니다(도메인을 적으면 그 도메인만 이 서버로 보냅니다)".into());
        }
        if c.interface.mtu.is_some() {
            warnings.push("MTU는 어댑터 하나를 함께 쓰므로 에이전트 설정(mtu)을 따릅니다".into());
        }
        let old = self.get(name).ok();
        let priority = match &old {
            Some(p) => p.priority,
            None => self.list().iter().map(|p| p.priority + 1).max().unwrap_or(1),
        };
        // 비밀부터 쓴다. 옛 PSK 중 남는 번호는 지운다.
        self.secrets.set(&key_name(name), &c.interface.private_key.0)?;
        for (i, p) in c.peers.iter().enumerate() {
            match &p.preshared_key {
                Some(k) => self.secrets.set(&psk_name(name, i), &k.0)?,
                None => self.secrets.delete(&psk_name(name, i))?,
            }
        }
        if let Some(o) = &old {
            for i in c.peers.len()..o.peers.len() {
                self.secrets.delete(&psk_name(name, i))?;
            }
        }
        let profile = WgProfile {
            name: name.to_string(),
            priority,
            addresses: c.interface.addresses.clone(),
            dns_servers: c.interface.dns_servers.clone(),
            dns_search: c.interface.dns_search.clone(),
            listen_port: c.interface.listen_port,
            mtu: c.interface.mtu,
            peers: c
                .peers
                .iter()
                .map(|p| WgPeerProfile {
                    public_key: encode_key(&p.public_key),
                    has_preshared_key: p.preshared_key.is_some(),
                    allowed_ips: p.allowed_ips.clone(),
                    endpoint: p.endpoint.clone(),
                    persistent_keepalive: p.persistent_keepalive,
                })
                .collect(),
            routes,
            allow_default_route: opts.allow_default_route,
            warnings,
        };
        std::fs::create_dir_all(&self.dir)?;
        let tmp = self.dir.join(format!("{name}.json.tmp"));
        std::fs::write(&tmp, serde_json::to_vec_pretty(&profile)?)?;
        std::fs::rename(&tmp, self.file(name))?;
        tracing::info!(name, peers = profile.peers.len(), routes = profile.routes.len(), "WireGuard 설정을 가져왔습니다");
        Ok(profile)
    }

    pub fn remove(&self, name: &str) -> anyhow::Result<()> {
        let p = self.get(name)?;
        self.secrets.delete(&key_name(name))?;
        for i in 0..p.peers.len() {
            self.secrets.delete(&psk_name(name, i))?;
        }
        std::fs::remove_file(self.file(name))?;
        Ok(())
    }

    /// 엔진을 띄울 설정. 비밀 저장소에서 키를 읽고 엔드포인트 이름을 푼다(막히는 호출).
    pub fn runtime_config(&self, p: &WgProfile) -> anyhow::Result<WgRuntimeConfig> {
        let key = self.secrets.get(&key_name(&p.name))?.ok_or_else(|| anyhow::anyhow!("{}의 비밀키가 비밀 저장소에 없습니다. 다시 가져오세요", p.name))?;
        let private_key: [u8; 32] = key.as_slice().try_into().map_err(|_| anyhow::anyhow!("저장된 비밀키 길이가 잘못됐습니다"))?;
        let mut peers = vec![];
        for (i, pp) in p.peers.iter().enumerate() {
            let preshared_key = if pp.has_preshared_key {
                let k = self.secrets.get(&psk_name(&p.name, i))?.ok_or_else(|| anyhow::anyhow!("{}의 PresharedKey가 없습니다", p.name))?;
                Some(k.as_slice().try_into().map_err(|_| anyhow::anyhow!("저장된 PresharedKey 길이가 잘못됐습니다"))?)
            } else {
                None
            };
            let endpoint = match &pp.endpoint {
                Some(e) => Some(resolve(e)?),
                None => None,
            };
            peers.push(WgPeerRuntime {
                public_key: conf::decode_key(&pp.public_key).map_err(anyhow::Error::msg)?,
                preshared_key,
                allowed_ips: pp.allowed_ips.clone(),
                endpoint,
                persistent_keepalive: pp.persistent_keepalive,
            });
        }
        Ok(WgRuntimeConfig {
            id: p.engine_id(),
            priority: p.priority,
            private_key,
            listen_port: p.listen_port,
            bind_v4: Ipv4Addr::UNSPECIFIED,
            addresses: p.addresses.clone(),
            dns: p.split_dns(),
            routes: p.routes.clone(),
            peers,
        })
    }
}

/// `host:port`(또는 `[v6]:port`)를 푼다. IPv4를 먼저 고른다.
fn resolve(ep: &str) -> anyhow::Result<SocketAddr> {
    let addrs: Vec<SocketAddr> = ep.to_socket_addrs()?.collect();
    addrs.iter().find(|a| a.is_ipv4()).or_else(|| addrs.first()).copied().ok_or_else(|| anyhow::anyhow!("엔드포인트 주소를 풀지 못했습니다: {ep}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::MemorySecretStore;

    const PRIV: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const PUB1: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
    const PSK: &str = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=";

    fn conf_text(allowed: &str) -> String {
        format!(
            "[Interface]\nPrivateKey = {PRIV}\nAddress = 10.192.122.3/32\nDNS = 10.192.122.1, corp.example\n\
             [Peer]\nPublicKey = {PUB1}\nPresharedKey = {PSK}\nAllowedIPs = {allowed}\nEndpoint = 127.0.0.1:51820\nPersistentKeepalive = 25\n"
        )
    }

    #[test]
    fn import_keeps_secrets_out_of_files() {
        let dir = tempfile::tempdir().unwrap();
        let secrets = Arc::new(MemorySecretStore::default());
        let store = WgStore::new(dir.path(), secrets.clone());
        let p = store.import("office", &conf_text("10.192.122.0/24"), &ImportOptions::default()).unwrap();
        assert_eq!(p.priority, 1);
        assert_eq!(p.routes, vec!["10.192.122.0/24".parse::<IpNet>().unwrap()]);
        assert_eq!(p.split_dns().domains[0].domain, "corp.example");
        // 파일에는 비밀키·PSK가 없다.
        let text = std::fs::read_to_string(dir.path().join("wireguard/office.json")).unwrap();
        assert!(!text.contains(PRIV) && !text.contains(PSK) && text.contains(PUB1));
        assert_eq!(secrets.get("wg.office.private_key").unwrap().unwrap(), conf::decode_key(PRIV).unwrap());
        assert!(secrets.get("wg.office.psk.0").unwrap().is_some());

        let rt = store.runtime_config(&p).unwrap();
        assert_eq!(rt.id, "wg:office");
        assert_eq!(rt.private_key, conf::decode_key(PRIV).unwrap());
        assert_eq!(rt.peers[0].preshared_key, Some(conf::decode_key(PSK).unwrap()));
        assert_eq!(rt.peers[0].endpoint, Some("127.0.0.1:51820".parse().unwrap()));
        assert_eq!(rt.peers[0].persistent_keepalive, Some(25));

        // 두 번째 설정은 뒤 순서, 같은 이름 다시 가져오기는 순서를 지킨다.
        assert_eq!(store.import("home", &conf_text("192.168.1.0/24"), &ImportOptions::default()).unwrap().priority, 2);
        assert_eq!(store.import("office", &conf_text("10.0.0.0/8"), &ImportOptions::default()).unwrap().priority, 1);
        assert_eq!(store.list().iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), vec!["office", "home"]);

        store.remove("office").unwrap();
        assert!(secrets.get("wg.office.private_key").unwrap().is_none());
        assert!(secrets.get("wg.office.psk.0").unwrap().is_none());
        assert!(store.get("office").is_err());
        assert_eq!(store.list().len(), 1);
    }

    #[test]
    fn import_rejects_default_route_and_bad_names() {
        let dir = tempfile::tempdir().unwrap();
        let secrets = Arc::new(MemorySecretStore::default());
        let store = WgStore::new(dir.path(), secrets.clone());
        let e = store.import("full", &conf_text("0.0.0.0/0, ::/0"), &ImportOptions::default()).unwrap_err();
        assert!(e.to_string().contains("0/0"), "{e}");
        assert!(secrets.get("wg.full.private_key").unwrap().is_none(), "거부하면 비밀도 남기지 않는다");
        assert!(store.list().is_empty());
        // 명시하면 경고와 함께, 고른 접두사만.
        let opts = ImportOptions { allow_default_route: true, routes: vec!["203.0.113.0/24".parse().unwrap()] };
        let p = store.import("full", &conf_text("0.0.0.0/0"), &opts).unwrap();
        assert_eq!(p.routes, vec!["203.0.113.0/24".parse::<IpNet>().unwrap()]);
        assert!(p.allow_default_route && p.warnings.iter().any(|w| w.contains("설치하지 않습니다")));
        assert_eq!(p.peers[0].allowed_ips, vec!["0.0.0.0/0".parse::<IpNet>().unwrap()], "피어 AllowedIPs(출발지 검사)에는 남는다");
        for bad in ["", "Office", "../x", "a b", "-x", &"x".repeat(33)] {
            assert!(store.import(bad, &conf_text("10.0.0.0/8"), &ImportOptions::default()).is_err(), "{bad:?}");
        }
    }
}
