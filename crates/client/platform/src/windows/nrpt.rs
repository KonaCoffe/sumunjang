//! NRPT(이름 해석 정책 표)로 하는 split DNS.
//!
//! 규칙은 DNS 클라이언트 정책 키 아래 하위 키 하나다. DNS 클라이언트가 키를 지켜보므로
//! 따로 새로 고칠 필요가 없다. `DisplayName = "sumunjang:<domain>"`으로 이 프로그램의 규칙만 고른다.

use crate::dns::normalize_domain;
use crate::{PlatformError, Result, SplitDns};
use sha1::{Digest, Sha1};
use std::collections::BTreeMap;

const POLICY_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const DISPLAY_PREFIX: &str = "sumunjang:";
/// ConfigOptions: 0x8 = GenericDNSServers를 쓴다.
const OPTION_DNS_SERVERS: u32 = 0x8;

/// 도메인마다 고정된 GUID 모양 키 이름. 같은 도메인을 다시 쓰면 같은 규칙을 덮는다.
pub fn rule_key(domain: &str) -> String {
    let h = Sha1::digest(format!("{DISPLAY_PREFIX}{domain}").as_bytes());
    let hex = |r: std::ops::Range<usize>| h[r].iter().map(|b| format!("{b:02x}")).collect::<String>();
    format!("{{{}-{}-{}-{}-{}}}", hex(0..4), hex(4..6), hex(6..8), hex(8..10), hex(10..16))
}

fn os(e: impl std::fmt::Display) -> PlatformError {
    PlatformError::Os(format!("레지스트리: {e}"))
}

#[derive(Default)]
pub struct NrptStore;

impl NrptStore {
    pub fn new() -> Self {
        Self
    }

    /// 키 이름 → 도메인(이 프로그램 것만).
    fn owned(&self) -> Result<BTreeMap<String, String>> {
        let root = match windows_registry::LOCAL_MACHINE.open(POLICY_KEY) {
            Ok(k) => k,
            Err(_) => return Ok(BTreeMap::new()),
        };
        let mut out = BTreeMap::new();
        for name in root.keys().map_err(os)? {
            if let Ok(k) = root.open(&name) {
                if let Ok(d) = k.get_string("DisplayName") {
                    if let Some(dom) = d.strip_prefix(DISPLAY_PREFIX) {
                        out.insert(name, dom.to_string());
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn apply(&self, dns: &SplitDns) -> Result<()> {
        let mut want: BTreeMap<String, (String, String)> = BTreeMap::new();
        for d in dns.domains.iter().filter(|d| !d.nameservers.is_empty()) {
            let dom = normalize_domain(&d.domain)?;
            let servers = d.nameservers.iter().map(|s| s.to_string()).collect::<Vec<_>>().join(";");
            want.insert(rule_key(&dom), (dom, servers));
        }
        let owned = self.owned()?;
        let root = windows_registry::LOCAL_MACHINE.create(POLICY_KEY).map_err(os)?;
        for key in owned.keys().filter(|k| !want.contains_key(*k)) {
            root.remove_tree(key).map_err(os)?;
        }
        for (key, (dom, servers)) in &want {
            let k = root.create(key).map_err(os)?;
            k.set_u32("Version", 1).map_err(os)?;
            k.set_multi_string("Name", &[format!(".{dom}").as_str()]).map_err(os)?;
            k.set_string("GenericDNSServers", servers).map_err(os)?;
            k.set_u32("ConfigOptions", OPTION_DNS_SERVERS).map_err(os)?;
            k.set_string("DisplayName", format!("{DISPLAY_PREFIX}{dom}")).map_err(os)?;
        }
        Ok(())
    }
}
