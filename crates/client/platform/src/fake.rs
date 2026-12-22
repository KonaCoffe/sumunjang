//! 시험용 메모리 구현. OS를 건드리지 않고 무엇이 설치됐는지 기록한다.
//!
//! [`FakeTun`]은 두 개의 통로를 가진다. 시험 코드는 [`FakeTunHandle`]로
//! "OS가 어댑터로 보낸 패킷"을 넣고(`inject`), "엔진이 어댑터에 쓴 패킷"을 꺼낸다(`take`).

use crate::{FirewallRules, Platform, PlatformError, Result, Route, SplitDns, Tun, TunRequest};
use ipnet::IpNet;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FakeState {
    pub tuns: Vec<String>,
    pub addresses: BTreeMap<String, Vec<IpNet>>,
    pub mtu: BTreeMap<String, u16>,
    pub routes: BTreeSet<(String, Route)>,
    pub dns: SplitDns,
    pub firewall: FirewallRules,
    /// 호출 순서 기록.
    pub log: Vec<String>,
}

#[derive(Default)]
pub struct FakePlatform {
    state: Mutex<FakeState>,
    handles: Mutex<BTreeMap<String, FakeTunHandle>>,
    /// 시험에서 방화벽 미지원 OS를 흉내 낸다.
    pub firewall_unsupported: AtomicBool,
    /// 시험에서 어댑터를 만들지 못하는 OS를 흉내 낸다.
    pub tun_unavailable: AtomicBool,
}

impl FakePlatform {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn state(&self) -> FakeState {
        self.state.lock().unwrap().clone()
    }

    pub fn tun_handle(&self, name: &str) -> Option<FakeTunHandle> {
        self.handles.lock().unwrap().get(name).cloned()
    }

    fn log(&self, s: String) {
        self.state.lock().unwrap().log.push(s);
    }
}

impl Platform for FakePlatform {
    fn create_tun(&self, req: &TunRequest) -> Result<Arc<dyn Tun>> {
        if self.tun_unavailable.load(Ordering::Relaxed) {
            return Err(PlatformError::Os("어댑터를 만들지 못했습니다".into()));
        }
        let name = {
            let mut st = self.state.lock().unwrap();
            let name = format!("utun{}", 10 + st.tuns.len());
            st.tuns.push(name.clone());
            st.mtu.insert(name.clone(), req.mtu);
            st.log.push(format!("create_tun {name}"));
            name
        };
        let (tun, handle) = FakeTun::pair(&name);
        self.handles.lock().unwrap().insert(name, handle);
        Ok(Arc::new(tun))
    }

    fn configure_interface(&self, ifname: &str, addrs: &[IpNet], mtu: u16) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        st.addresses.insert(ifname.into(), addrs.to_vec());
        st.mtu.insert(ifname.into(), mtu);
        st.log.push(format!("configure {ifname} {addrs:?} mtu={mtu}"));
        Ok(())
    }

    fn add_route(&self, ifname: &str, route: &Route) -> Result<()> {
        route.validate()?;
        let mut st = self.state.lock().unwrap();
        st.routes.insert((ifname.into(), *route));
        st.log.push(format!("add_route {} {:?}", route.prefix, route.kind));
        Ok(())
    }

    fn remove_route(&self, ifname: &str, route: &Route) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        st.routes.remove(&(ifname.to_string(), *route));
        st.log.push(format!("remove_route {} {:?}", route.prefix, route.kind));
        Ok(())
    }

    fn set_dns(&self, _ifname: &str, dns: &SplitDns) -> Result<()> {
        for d in &dns.domains {
            crate::dns::normalize_domain(&d.domain)?;
        }
        let mut st = self.state.lock().unwrap();
        st.dns = dns.clone();
        st.log.push(format!("set_dns {}", dns.domains.len()));
        Ok(())
    }

    fn set_firewall(&self, _ifname: &str, rules: &FirewallRules) -> Result<()> {
        if self.firewall_unsupported.load(Ordering::Relaxed) && !rules.is_empty() {
            self.log("set_firewall unsupported".into());
            return Err(PlatformError::Unsupported("방화벽(시험)"));
        }
        let mut st = self.state.lock().unwrap();
        st.firewall = rules.clone();
        st.log.push(format!("set_firewall tun_only={} block={}", rules.tun_only.len(), rules.block.len()));
        Ok(())
    }
}

pub struct FakeTun {
    name: String,
    from_os: Mutex<Receiver<Vec<u8>>>,
    to_os: Sender<Vec<u8>>,
    closed: Arc<AtomicBool>,
}

/// 시험 코드 쪽 손잡이.
#[derive(Clone)]
pub struct FakeTunHandle {
    to_engine: Sender<Vec<u8>>,
    from_engine: Arc<Mutex<Receiver<Vec<u8>>>>,
    closed: Arc<AtomicBool>,
}

impl FakeTun {
    pub fn pair(name: &str) -> (FakeTun, FakeTunHandle) {
        let (a_tx, a_rx) = mpsc::channel();
        let (b_tx, b_rx) = mpsc::channel();
        let closed = Arc::new(AtomicBool::new(false));
        (
            FakeTun { name: name.into(), from_os: Mutex::new(a_rx), to_os: b_tx, closed: closed.clone() },
            FakeTunHandle { to_engine: a_tx, from_engine: Arc::new(Mutex::new(b_rx)), closed },
        )
    }
}

impl FakeTunHandle {
    /// OS가 어댑터로 패킷을 보낸 것처럼 넣는다(엔진이 `read`로 받는다).
    pub fn inject(&self, packet: Vec<u8>) {
        let _ = self.to_engine.send(packet);
    }

    /// 엔진이 어댑터에 쓴 패킷을 기다려 꺼낸다.
    pub fn take(&self, timeout: Duration) -> Option<Vec<u8>> {
        self.from_engine.lock().unwrap().recv_timeout(timeout).ok()
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
}

fn closed_err() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "어댑터가 닫혔습니다")
}

impl Tun for FakeTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn read(&self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<usize>> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(closed_err());
        }
        match self.from_os.lock().unwrap().recv_timeout(timeout) {
            Ok(p) => {
                let n = p.len().min(buf.len());
                buf[..n].copy_from_slice(&p[..n]);
                Ok(Some(n))
            }
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(closed_err()),
        }
    }

    fn write(&self, packet: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(closed_err());
        }
        self.to_os.send(packet.to_vec()).map_err(|_| closed_err())
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_tun_roundtrip() {
        let p = FakePlatform::new();
        let tun = p.create_tun(&TunRequest::default()).unwrap();
        let h = p.tun_handle(tun.name()).unwrap();
        h.inject(vec![0x45, 1, 2]);
        let mut buf = [0u8; 64];
        assert_eq!(tun.read(&mut buf, Duration::from_millis(100)).unwrap(), Some(3));
        assert_eq!(tun.read(&mut buf, Duration::from_millis(10)).unwrap(), None);
        tun.write(&[9, 9]).unwrap();
        assert_eq!(h.take(Duration::from_millis(100)), Some(vec![9, 9]));
        tun.close();
        assert!(h.is_closed() && tun.read(&mut buf, Duration::ZERO).is_err());
    }

    #[test]
    fn fake_rejects_default_route() {
        let p = FakePlatform::new();
        assert!(p.add_route("utun10", &Route::tun("0.0.0.0/0".parse().unwrap())).is_err());
        assert!(p.state().routes.is_empty());
    }
}
