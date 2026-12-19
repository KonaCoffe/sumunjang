//! 피어마다 패킷을 어디로 보낼지(직접 UDP / 중계)와 피어가 살아 있는지. 시간은 인자로 받는 순수 상태 기계다.
//!
//! 경로
//! - `Trying`: 직접 후보 주소 전부와 중계로 함께 보낸다. WireGuard는 같은 핸드셰이크·데이터의 중복을 거절하므로 안전하다.
//! - 직접 주소에서 인증된 패킷을 받으면 `Direct`.
//! - `Trying`이 [`DIRECT_TIMEOUT`] 안에 직접 응답을 못 받으면 `Relay`. [`PROBE_INTERVAL`]마다 다시 `Trying`.
//! - `Direct`인데 [`DIRECT_STALE`] 동안 직접 받은 것이 없으면 다시 `Trying`.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

pub const DIRECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const PROBE_INTERVAL: Duration = Duration::from_secs(30);
pub const DIRECT_STALE: Duration = Duration::from_secs(60);

/// WireGuard REJECT_AFTER_TIME. 이보다 오래된 핸드셰이크는 세션이 없는 것과 같다.
pub const HANDSHAKE_FRESH: Duration = Duration::from_secs(180);
/// 보내려고 한 지 이만큼 지나도 핸드셰이크가 안 되면 죽은 것으로 본다.
pub const HANDSHAKE_FAIL_AFTER: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Udp(SocketAddr),
    Relay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Trying { until: Instant },
    Direct { addr: SocketAddr, last_rx: Instant },
    Relay { next_probe: Instant },
}

#[derive(Debug, Clone)]
pub struct PathState {
    endpoints: Vec<SocketAddr>,
    mode: Mode,
}

impl PathState {
    pub fn new(endpoints: Vec<SocketAddr>, now: Instant) -> Self {
        let mode = if endpoints.is_empty() { Mode::Relay { next_probe: now + PROBE_INTERVAL } } else { Mode::Trying { until: now + DIRECT_TIMEOUT } };
        Self { endpoints, mode }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn set_endpoints(&mut self, endpoints: Vec<SocketAddr>, now: Instant) {
        if endpoints == self.endpoints {
            return;
        }
        let had_none = self.endpoints.is_empty();
        self.endpoints = endpoints;
        if had_none && !self.endpoints.is_empty() && matches!(self.mode, Mode::Relay { .. }) {
            self.mode = Mode::Trying { until: now + DIRECT_TIMEOUT };
        }
    }

    /// 직접 UDP에서 이 피어의 인증된 패킷을 받았다.
    pub fn on_direct_rx(&mut self, addr: SocketAddr, now: Instant) {
        self.mode = Mode::Direct { addr, last_rx: now };
    }

    pub fn tick(&mut self, now: Instant) {
        self.mode = match self.mode {
            Mode::Trying { until } if now >= until => Mode::Relay { next_probe: now + PROBE_INTERVAL },
            Mode::Relay { next_probe } if now >= next_probe && !self.endpoints.is_empty() => Mode::Trying { until: now + DIRECT_TIMEOUT },
            Mode::Relay { next_probe } if now >= next_probe => Mode::Relay { next_probe: now + PROBE_INTERVAL },
            Mode::Direct { last_rx, .. } if now.duration_since(last_rx) > DIRECT_STALE => Mode::Trying { until: now + DIRECT_TIMEOUT },
            m => m,
        };
    }

    /// 보낼 곳. 중계를 못 쓰면 `Relay` 상태에서도 직접 후보로 보낸다.
    pub fn targets(&self, relay_available: bool) -> Vec<Target> {
        let udp = || self.endpoints.iter().map(|a| Target::Udp(*a));
        match self.mode {
            Mode::Direct { addr, .. } => vec![Target::Udp(addr)],
            Mode::Trying { .. } => udp().chain(relay_available.then_some(Target::Relay)).collect(),
            Mode::Relay { .. } if relay_available => vec![Target::Relay],
            Mode::Relay { .. } => udp().collect(),
        }
    }

    pub fn describe(&self) -> String {
        match self.mode {
            Mode::Direct { addr, .. } => format!("direct {addr}"),
            Mode::Trying { .. } => "trying".into(),
            Mode::Relay { .. } => "relay".into(),
        }
    }
}

/// 피어 생존 판정.
#[derive(Debug, Clone, Default)]
pub struct Health {
    /// 핸드셰이크 없이 보내기 시작한 때.
    pending_since: Option<Instant>,
}

impl Health {
    /// 이 피어로 무언가 보내려 했다(데이터 또는 탐침).
    pub fn on_tx(&mut self, handshake_age: Option<Duration>, now: Instant) {
        let fresh = handshake_age.is_some_and(|a| a < HANDSHAKE_FRESH);
        if fresh {
            self.pending_since = None;
        } else if self.pending_since.is_none() {
            self.pending_since = Some(now);
        }
    }

    pub fn is_up(&mut self, server_online: bool, handshake_age: Option<Duration>, now: Instant) -> bool {
        if handshake_age.is_some_and(|a| a < HANDSHAKE_FRESH) {
            self.pending_since = None;
        }
        peer_up(server_online, handshake_age, self.pending_since.map(|t| now.duration_since(t)))
    }
}

/// 순수 판정: 서버가 오프라인이라 하면 죽음, 최근 핸드셰이크가 있으면 삶,
/// 보내기 시작한 지 [`HANDSHAKE_FAIL_AFTER`]가 지나도 핸드셰이크가 없으면 죽음, 나머지는 삶(아직 모름).
pub fn peer_up(server_online: bool, handshake_age: Option<Duration>, pending_age: Option<Duration>) -> bool {
    if !server_online {
        return false;
    }
    if handshake_age.is_some_and(|a| a < HANDSHAKE_FRESH) {
        return true;
    }
    pending_age.is_none_or(|p| p <= HANDSHAKE_FAIL_AFTER)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn trying_then_relay_then_probe() {
        let t0 = Instant::now();
        let mut p = PathState::new(vec![a("203.0.113.5:41641")], t0);
        assert_eq!(p.targets(true), vec![Target::Udp(a("203.0.113.5:41641")), Target::Relay]);
        p.tick(t0 + DIRECT_TIMEOUT);
        assert!(matches!(p.mode(), Mode::Relay { .. }));
        assert_eq!(p.targets(true), vec![Target::Relay]);
        assert_eq!(p.targets(false), vec![Target::Udp(a("203.0.113.5:41641"))], "중계가 없으면 직접이라도 시도");
        p.tick(t0 + DIRECT_TIMEOUT + PROBE_INTERVAL);
        assert!(matches!(p.mode(), Mode::Trying { .. }), "주기적으로 직접 연결을 다시 시도");
    }

    #[test]
    fn direct_after_rx_and_stale_fallback() {
        let t0 = Instant::now();
        let mut p = PathState::new(vec![a("203.0.113.5:41641")], t0);
        // NAT가 바꾼 주소에서 받으면 그 주소를 쓴다
        p.on_direct_rx(a("203.0.113.5:60000"), t0);
        assert_eq!(p.targets(true), vec![Target::Udp(a("203.0.113.5:60000"))]);
        p.tick(t0 + DIRECT_STALE);
        assert!(matches!(p.mode(), Mode::Direct { .. }));
        p.tick(t0 + DIRECT_STALE + Duration::from_secs(1));
        assert!(matches!(p.mode(), Mode::Trying { .. }));
    }

    #[test]
    fn no_endpoints_means_relay() {
        let t0 = Instant::now();
        let mut p = PathState::new(vec![], t0);
        assert_eq!(p.targets(true), vec![Target::Relay]);
        p.tick(t0 + PROBE_INTERVAL);
        assert!(matches!(p.mode(), Mode::Relay { .. }));
        p.set_endpoints(vec![a("198.51.100.1:1")], t0 + PROBE_INTERVAL);
        assert!(matches!(p.mode(), Mode::Trying { .. }));
    }

    #[test]
    fn health_rules() {
        assert!(!peer_up(false, Some(Duration::from_secs(1)), None), "서버가 오프라인이라 하면 죽음");
        assert!(peer_up(true, Some(Duration::from_secs(10)), Some(Duration::from_secs(100))));
        assert!(peer_up(true, None, None), "아직 모르면 살아 있다고 보고 시도한다");
        assert!(peer_up(true, None, Some(Duration::from_secs(5))));
        assert!(!peer_up(true, None, Some(Duration::from_secs(16))));
        assert!(!peer_up(true, Some(HANDSHAKE_FRESH), Some(Duration::from_secs(16))), "오래된 핸드셰이크는 없는 것과 같다");

        let t0 = Instant::now();
        let mut h = Health::default();
        h.on_tx(None, t0);
        h.on_tx(None, t0 + Duration::from_secs(10)); // 처음 시각을 유지
        assert!(h.is_up(true, None, t0 + Duration::from_secs(15)));
        assert!(!h.is_up(true, None, t0 + Duration::from_secs(16)));
        assert!(h.is_up(true, Some(Duration::from_secs(1)), t0 + Duration::from_secs(17)), "핸드셰이크 성공으로 회복");
        assert!(h.is_up(true, None, t0 + Duration::from_secs(40)), "대기 시각이 지워졌다");
    }
}
