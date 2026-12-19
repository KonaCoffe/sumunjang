//! OS 차이를 숨기는 층.
//!
//! `mesh-agent`는 가상 어댑터, 주소, 경로, split DNS, 방화벽을 이 crate의 [`Platform`] trait으로만 바꾼다.
//! 구현은 macOS(utun, `route`, `/etc/resolver`, pf anchor), Windows(Wintun, IP Helper, NRPT, WFP 골격),
//! Linux(`/dev/net/tun`, `ip`, systemd-resolved, nftables — 출구 노드 호스트용),
//! 그리고 시험용 메모리 구현 [`fake::FakePlatform`]이 있다.
//!
//! 원칙
//! - 가상 어댑터는 하나만 쓴다. 0/0 경로는 이 층에서도 거절한다.
//! - 이 층은 "무엇을 설치할지" 계산하지 않는다. 계산은 `engine-mesh`가 하고, 여기서는 그대로 적용만 한다.
//! - 이 프로그램이 만든 것만 지운다(경로·DNS·방화벽 모두 표식으로 구분).

use ipnet::IpNet;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

pub mod dns;
pub mod fake;
/// Linux 구현. 명령 생성은 순수 함수라 모든 OS에서 컴파일·시험하고, TUN 장치만 Linux 전용이다.
pub mod linux;
pub mod runner;

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
pub mod windows;

#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
    #[error("입출력 오류: {0}")]
    Io(#[from] io::Error),
    #[error("명령 실패: {cmd} ({status}): {stderr}")]
    Command { cmd: String, status: String, stderr: String },
    #[error("잘못된 입력: {0}")]
    InvalidInput(String),
    /// 이 OS에서 아직 구현하지 않은 기능. 호출자는 경고로 다룰지 실패로 다룰지 정한다.
    #[error("이 플랫폼에서 지원하지 않습니다: {0}")]
    Unsupported(&'static str),
    #[error("OS 오류: {0}")]
    Os(String),
}

pub type Result<T> = std::result::Result<T, PlatformError>;

/// 가상 어댑터(utun, Wintun). IP 패킷 하나 단위로 읽고 쓴다(OS별 머리말은 구현이 붙이고 뗀다).
pub trait Tun: Send + Sync {
    fn name(&self) -> &str;
    /// 패킷 하나를 읽는다. `timeout` 안에 없으면 `Ok(None)`. 닫혔으면 오류.
    fn read(&self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<usize>>;
    fn write(&self, packet: &[u8]) -> io::Result<()>;
    /// 어댑터를 닫는다. 이후 `read`/`write`는 오류를 낸다.
    fn close(&self);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunRequest {
    /// Windows 어댑터 이름. macOS는 커널이 `utunN`을 고르므로 무시한다.
    pub name: String,
    pub mtu: u16,
}

impl Default for TunRequest {
    fn default() -> Self {
        Self { name: "Sumunjang".into(), mtu: DEFAULT_MTU }
    }
}

/// WireGuard 머리말(IPv6 기준 80바이트)을 뺀 기본 MTU. 1280은 IPv6 최소값이라 어디서나 안전하다.
pub const DEFAULT_MTU: u16 = 1280;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouteKind {
    /// 가상 어댑터로 보낸다.
    Tun,
    /// 버린다(출구 장애 시 `block`). Windows에는 블랙홀 경로가 없어 어댑터로 보내고 엔진이 버린다.
    Blackhole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Route {
    pub prefix: IpNet,
    pub kind: RouteKind,
}

impl Route {
    pub fn tun(prefix: IpNet) -> Self {
        Self { prefix, kind: RouteKind::Tun }
    }
    pub fn blackhole(prefix: IpNet) -> Self {
        Self { prefix, kind: RouteKind::Blackhole }
    }

    /// 0/0(과 ::/0)은 설치하지 않는다(설계 결정).
    pub fn validate(&self) -> Result<()> {
        if self.prefix.prefix_len() == 0 {
            return Err(PlatformError::InvalidInput(format!("기본 경로 {}는 설치하지 않습니다", self.prefix)));
        }
        Ok(())
    }
}

/// 도메인별 DNS 서버(split DNS). 빈 목록이면 이 프로그램이 넣은 설정을 모두 지운다.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SplitDns {
    pub domains: Vec<DnsDomain>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsDomain {
    /// 점 없이 소문자(`mesh.sumunjang.internal`).
    pub domain: String,
    pub nameservers: Vec<IpAddr>,
}

/// 방화벽 규칙(밖으로 나가는 방향). 빈 값이면 이 프로그램의 규칙을 모두 지운다.
///
/// 경로만으로는 다른 프로그램이 더 구체적인 경로를 넣으면 샐 수 있으므로 한 번 더 막는다.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallRules {
    /// 가상 어댑터로만 나가야 하는 목적지(출구 경로). 다른 인터페이스로 나가면 버린다.
    pub tun_only: Vec<IpNet>,
    /// 어디로도 나가면 안 되는 목적지(출구 장애 시 `block`).
    pub block: Vec<IpNet>,
}

impl FirewallRules {
    pub fn is_empty(&self) -> bool {
        self.tun_only.is_empty() && self.block.is_empty()
    }
}

/// OS 네트워크 설정을 바꾸는 유일한 창구. 모든 메서드는 같은 입력에 여러 번 불려도 결과가 같아야 한다.
pub trait Platform: Send + Sync {
    fn create_tun(&self, req: &TunRequest) -> Result<Arc<dyn Tun>>;
    /// 어댑터 주소와 MTU를 정한다. 주소는 이 값으로 바꾼다(있던 것 중 없는 것은 지운다).
    fn configure_interface(&self, ifname: &str, addrs: &[IpNet], mtu: u16) -> Result<()>;
    fn add_route(&self, ifname: &str, route: &Route) -> Result<()>;
    fn remove_route(&self, ifname: &str, route: &Route) -> Result<()>;
    /// split DNS를 이 값으로 바꾼다.
    fn set_dns(&self, ifname: &str, dns: &SplitDns) -> Result<()>;
    /// 방화벽 규칙을 이 값으로 바꾼다.
    fn set_firewall(&self, ifname: &str, rules: &FirewallRules) -> Result<()>;
}

impl<T: Platform + ?Sized> Platform for Arc<T> {
    fn create_tun(&self, req: &TunRequest) -> Result<Arc<dyn Tun>> {
        (**self).create_tun(req)
    }
    fn configure_interface(&self, ifname: &str, addrs: &[IpNet], mtu: u16) -> Result<()> {
        (**self).configure_interface(ifname, addrs, mtu)
    }
    fn add_route(&self, ifname: &str, route: &Route) -> Result<()> {
        (**self).add_route(ifname, route)
    }
    fn remove_route(&self, ifname: &str, route: &Route) -> Result<()> {
        (**self).remove_route(ifname, route)
    }
    fn set_dns(&self, ifname: &str, dns: &SplitDns) -> Result<()> {
        (**self).set_dns(ifname, dns)
    }
    fn set_firewall(&self, ifname: &str, rules: &FirewallRules) -> Result<()> {
        (**self).set_firewall(ifname, rules)
    }
}

/// 이 OS의 실제 구현. 지원하지 않는 OS에서는 `Unsupported`.
pub fn native() -> Result<Arc<dyn Platform>> {
    #[cfg(target_os = "macos")]
    {
        Ok(Arc::new(macos::MacPlatform::new()))
    }
    #[cfg(windows)]
    {
        Ok(Arc::new(windows::WindowsPlatform::new()?))
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Arc::new(linux::LinuxPlatform::new()))
    }
    #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
    {
        Err(PlatformError::Unsupported("macOS, Windows, Linux만 지원합니다"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_route_rejected() {
        assert!(Route::tun("0.0.0.0/0".parse().unwrap()).validate().is_err());
        assert!(Route::blackhole("::/0".parse().unwrap()).validate().is_err());
        assert!(Route::tun("10.0.0.0/8".parse().unwrap()).validate().is_ok());
    }
}
