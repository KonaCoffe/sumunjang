//! Windows 구현: Wintun, IP Helper API(주소·MTU·경로), NRPT(split DNS), WFP(골격).
//!
//! - `wintun.dll`은 실행 파일 옆에서만 읽는다(검색 경로를 쓰면 DLL 바꿔치기에 노출된다).
//! - 블랙홀 경로가 없으므로 `RouteKind::Blackhole`도 어댑터로 보낸다. 버리는 일은 엔진이 한다
//!   (엔진 경로표에서 그 접두사는 `Block`이라 어느 피어로도 나가지 않는다).
//! - WFP 규칙은 아직 없다. `set_firewall`은 빈 규칙이 아니면 `Unsupported`를 돌려준다.

mod iphlp;
mod nrpt;
mod tun;

use crate::{FirewallRules, Platform, PlatformError, Result, Route, SplitDns, Tun, TunRequest};
use ipnet::IpNet;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub use nrpt::{rule_key, NrptStore};

pub struct WindowsPlatform {
    wintun: wintun::Wintun,
    /// 어댑터 이름 → LUID.
    luids: Mutex<HashMap<String, u64>>,
    addrs: Mutex<HashMap<String, Vec<IpNet>>>,
    nrpt: NrptStore,
}

impl WindowsPlatform {
    pub fn new() -> Result<Self> {
        let exe = std::env::current_exe()?;
        let dll = exe.with_file_name("wintun.dll");
        // SAFETY: 우리가 배포한 서명된 wintun.dll만 읽는다(실행 파일과 같은 폴더).
        let wintun = unsafe { wintun::load_from_path(&dll) }
            .map_err(|e| PlatformError::Os(format!("{} 를 읽지 못했습니다: {e}", dll.display())))?;
        Ok(Self { wintun, luids: Mutex::new(HashMap::new()), addrs: Mutex::new(HashMap::new()), nrpt: NrptStore::new() })
    }

    fn luid(&self, ifname: &str) -> Result<u64> {
        self.luids
            .lock()
            .unwrap()
            .get(ifname)
            .copied()
            .ok_or_else(|| PlatformError::InvalidInput(format!("모르는 어댑터 {ifname}")))
    }
}

impl Platform for WindowsPlatform {
    fn create_tun(&self, req: &TunRequest) -> Result<Arc<dyn Tun>> {
        let t = tun::WintunTun::create(&self.wintun, &req.name)?;
        self.luids.lock().unwrap().insert(req.name.clone(), t.luid());
        Ok(Arc::new(t))
    }

    fn configure_interface(&self, ifname: &str, addrs: &[IpNet], mtu: u16) -> Result<()> {
        let luid = self.luid(ifname)?;
        let old = self.addrs.lock().unwrap().get(ifname).cloned().unwrap_or_default();
        for a in old.iter().filter(|a| !addrs.contains(a)) {
            if let Err(e) = iphlp::delete_address(luid, a) {
                tracing::warn!(%a, error = %e, "주소를 지우지 못했습니다");
            }
        }
        for a in addrs.iter().filter(|a| !old.contains(a)) {
            iphlp::add_address(luid, a)?;
        }
        iphlp::set_mtu(luid, false, mtu)?;
        if addrs.iter().any(|a| matches!(a, IpNet::V6(_))) {
            iphlp::set_mtu(luid, true, mtu)?;
        }
        self.addrs.lock().unwrap().insert(ifname.into(), addrs.to_vec());
        Ok(())
    }

    fn add_route(&self, ifname: &str, route: &Route) -> Result<()> {
        route.validate()?;
        iphlp::add_route(self.luid(ifname)?, &route.prefix)
    }

    fn remove_route(&self, ifname: &str, route: &Route) -> Result<()> {
        iphlp::delete_route(self.luid(ifname)?, &route.prefix)
    }

    fn set_dns(&self, _ifname: &str, dns: &SplitDns) -> Result<()> {
        self.nrpt.apply(dns)
    }

    fn set_firewall(&self, _ifname: &str, rules: &FirewallRules) -> Result<()> {
        if rules.is_empty() {
            return Ok(());
        }
        // TODO(WFP): FWPM 세션(동적) + 하위 계층 필터로 tun_only/block을 구현한다.
        Err(PlatformError::Unsupported("WFP 방화벽은 아직 구현하지 않았습니다"))
    }
}
