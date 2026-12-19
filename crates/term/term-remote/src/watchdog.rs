//! Decides when a capture that keeps failing should end the session instead of hanging the viewer.

use std::time::{Duration, Instant};

/// Consecutive failures that end the session.
pub const MAX_FAILURES: u32 = 3;
/// Time without a good frame that ends the session.
pub const MAX_SILENCE: Duration = Duration::from_secs(5);

pub struct Watchdog {
    failures: u32,
    last_ok: Instant,
}

impl Watchdog {
    pub fn new(now: Instant) -> Watchdog {
        Watchdog { failures: 0, last_ok: now }
    }

    pub fn ok(&mut self, now: Instant) {
        self.failures = 0;
        self.last_ok = now;
    }

    /// Records a failure; `true` means give up.
    pub fn failed(&mut self, now: Instant) -> bool {
        self.failures += 1;
        self.failures >= MAX_FAILURES || now.duration_since(self.last_ok) >= MAX_SILENCE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_failures_in_a_row_give_up_but_a_good_frame_resets() {
        let t = Instant::now();
        let mut w = Watchdog::new(t);
        assert!(!w.failed(t));
        assert!(!w.failed(t));
        w.ok(t);
        assert!(!w.failed(t));
        assert!(!w.failed(t));
        assert!(w.failed(t));
    }

    #[test]
    fn five_quiet_seconds_give_up_even_after_one_failure() {
        let t = Instant::now();
        let mut w = Watchdog::new(t);
        assert!(w.failed(t + MAX_SILENCE));
    }
}
