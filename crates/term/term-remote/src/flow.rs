//! 보는 쪽의 `Ack`로 보내는 속도를 맞춘다.
//!
//! 보낸 메시지(`Hello`와 `Frame`)마다 크기와 보낸 시각을 기억하고, `Ack`가 오면 가장 오래된 것을 지운다. 그 간격으로
//! 왕복 시간과 링크가 실제로 넘긴 속도를 재고, 링크에 쌓아 둘 바이트를 "속도 × 목표 지연"으로 제한한다. 밀릴 때는
//! 캡처를 쉬므로 중간 화면은 버려지고, 다음 프레임은 마지막으로 보낸 화면과의 차분, 곧 버린 프레임들의 변경 영역
//! 합집합을 담는다.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// 응답을 기다리는 프레임 수의 상한. 링크를 채우는 데 쓰는 것은 바이트 예산이고, 이것은 작은 프레임이 왕복 지연이 큰
/// 링크를 채울 수 있을 만큼만 둔다.
pub const MAX_FRAMES: usize = 4;
/// 왕복 시간 위로 링크 대기열에 더 머물러도 되는 시간.
pub const TARGET_QUEUE: Duration = Duration::from_millis(40);
/// 속도를 아직 모를 때나 아주 느릴 때도 허용하는 바이트.
pub const MIN_BUDGET: u64 = 64 * 1024;
/// 응답하지 않는 보는 쪽(버전 3 이전)에 대해 기억하는 항목 수의 상한.
const MAX_REMEMBERED: usize = 64;

#[derive(Default)]
pub struct Flow {
    in_flight: VecDeque<(u64, Instant)>,
    in_flight_bytes: u64,
    acked_any: bool,
    last_ack: Option<Instant>,
    /// 초당 바이트, 지수 이동 평균.
    rate: Option<f64>,
    /// 가장 짧게 잰 왕복 시간.
    min_rtt: Option<Duration>,
    /// 최근 왕복 시간, 지수 이동 평균.
    srtt: Option<Duration>,
}

impl Flow {
    /// 응답을 기다릴 메시지 하나를 보냈다.
    pub fn sent(&mut self, bytes: u64, now: Instant) {
        if !self.acked_any
            && self.in_flight.len() >= MAX_REMEMBERED
            && let Some((b, _)) = self.in_flight.pop_front()
        {
            self.in_flight_bytes -= b;
        }
        self.in_flight.push_back((bytes, now));
        self.in_flight_bytes += bytes;
    }

    pub fn acked(&mut self, now: Instant) {
        self.acked_any = true;
        let Some((bytes, sent)) = self.in_flight.pop_front() else { return };
        self.in_flight_bytes -= bytes;
        let rtt = now.saturating_duration_since(sent);
        self.min_rtt = Some(self.min_rtt.map_or(rtt, |m| m.min(rtt)));
        self.srtt = Some(self.srtt.map_or(rtt, |s| (s * 7 + rtt) / 8));
        // 링크가 이 메시지를 넘기는 데 쓴 시간: 보낸 때와 앞 응답 중 늦은 때부터. 왕복의 고정 지연은 뺀다.
        let busy_from = self.last_ack.map_or(sent, |a| a.max(sent));
        let busy = now.saturating_duration_since(busy_from).saturating_sub(if busy_from == sent { self.min_rtt.unwrap_or_default() } else { Duration::ZERO });
        // 작은 메시지는 시계 정밀도에 묻혀 속도를 부풀리므로 재지 않는다.
        if bytes >= 16 * 1024 && busy >= Duration::from_millis(1) {
            let sample = bytes as f64 / busy.as_secs_f64();
            self.rate = Some(self.rate.map_or(sample, |r| r * 0.75 + sample * 0.25));
        }
        self.last_ack = Some(now);
    }

    /// 응답하는 보는 쪽인가. 아니면 속도를 맞추지 않는다.
    pub fn paced(&self) -> bool {
        self.acked_any
    }

    /// 지금 프레임을 하나 더 보내도 되는가.
    pub fn may_send(&self) -> bool {
        if !self.acked_any || self.in_flight.is_empty() {
            return true;
        }
        self.in_flight.len() < MAX_FRAMES && self.in_flight_bytes < self.budget()
    }

    /// 링크 위에 둘 수 있는 바이트: 링크를 채우는 양(속도 × 최소 왕복)에 대기열 몫(속도 × [`TARGET_QUEUE`])을 더한 것.
    /// 그보다 많이 쌓으면 화면은 더 빨리 오지 않고 늦게만 온다.
    pub fn budget(&self) -> u64 {
        let Some(rate) = self.rate else { return MIN_BUDGET };
        let window = self.min_rtt.unwrap_or_default() + TARGET_QUEUE;
        ((rate * window.as_secs_f64()) as u64).max(MIN_BUDGET)
    }

    /// 링크가 넘기는 초당 바이트. 아직 모르면 `None`.
    pub fn rate(&self) -> Option<f64> {
        self.rate
    }

    pub fn srtt(&self) -> Option<Duration> {
        self.srtt
    }

    pub fn in_flight(&self) -> (usize, u64) {
        (self.in_flight.len(), self.in_flight_bytes)
    }
}

/// 보낼 그림의 배율 단계. 넓은 영역이 계속 바뀌어 링크가 못 따라가면 낮추고, 잠잠해지면 되돌린다.
pub const SCALES: [f64; 3] = [1.0, 0.75, 0.5];
/// 프레임 하나를 링크가 넘기는 데 이보다 오래 걸리면 배율을 낮춘다.
pub const SLOW_FRAME: Duration = Duration::from_millis(120);
/// 이보다 빨리 넘기면 배율을 되돌린다.
pub const FAST_FRAME: Duration = Duration::from_millis(30);
/// 배율을 낮춘 뒤 다시 바꾸기까지 기다리는 시간. 바꿀 때마다 화면 전체를 다시 보내므로 자주 바꾸지 않는다.
const DOWN_HOLD: Duration = Duration::from_secs(1);
const UP_HOLD: Duration = Duration::from_secs(3);
/// 올린 뒤 이 시간 안에 다시 내리면 올리기가 실패한 것으로 보고, 다음에 올리기까지 기다리는 시간을 두 배로 늘린다.
/// 그러지 않으면 잠잠할 때 올리고 바쁠 때 내리기를 몇 초마다 되풀이하며 화면 전체를 다시 보낸다(깜빡임).
const UP_FAILED: Duration = Duration::from_secs(15);
const MAX_UP_HOLD: Duration = Duration::from_secs(60);

/// 링크 속도에 맞춰 보낼 해상도를 고른다.
#[derive(Default)]
pub struct Adapt {
    level: usize,
    /// 프레임 하나를 넘기는 데 드는 초, 지수 이동 평균.
    cost: Option<f64>,
    changed: Option<Instant>,
    /// 마지막 변경이 올리기였다.
    raised: bool,
    /// 지금 올리기 전에 기다릴 시간. `None`이면 [`UP_HOLD`].
    up_hold: Option<Duration>,
    /// 배율을 바꾼 직후의 전체 화면 프레임은 재지 않는다.
    skip: bool,
}

impl Adapt {
    pub fn scale(&self) -> f64 {
        SCALES[self.level]
    }

    /// 보낸 프레임 하나를 기록한다. 배율이 바뀌면 `true`.
    pub fn frame(&mut self, bytes: u64, rate: Option<f64>, now: Instant) -> bool {
        let Some(rate) = rate.filter(|r| *r > 0.0) else { return false };
        if std::mem::take(&mut self.skip) {
            return false;
        }
        let sample = bytes as f64 / rate;
        let cost = self.cost.map_or(sample, |c| c * 0.7 + sample * 0.3);
        self.cost = Some(cost);
        let since = |c: Option<Instant>| c.map(|c| now.duration_since(c));
        let held = |hold: Duration| since(self.changed).is_none_or(|d| d >= hold);
        let up_hold = self.up_hold.unwrap_or(UP_HOLD);
        let next = if cost > SLOW_FRAME.as_secs_f64() && self.level + 1 < SCALES.len() && held(DOWN_HOLD) {
            // 올리자마자 못 따라가면 다음 올리기를 더 미룬다. 한동안 버텼으면 처음 값으로 돌린다.
            self.up_hold = if self.raised && since(self.changed).is_some_and(|d| d < UP_FAILED) {
                Some((up_hold * 2).min(MAX_UP_HOLD))
            } else {
                None
            };
            self.level + 1
        } else if cost < FAST_FRAME.as_secs_f64() && self.level > 0 && held(up_hold) {
            self.level - 1
        } else {
            return false;
        };
        self.raised = next < self.level;
        self.level = next;
        self.cost = None;
        self.changed = Some(now);
        self.skip = true;
        true
    }

    /// `(w, h)`를 지금 배율로.
    pub fn apply(&self, (w, h): (u32, u32)) -> (u32, u32) {
        let f = self.scale();
        if f >= 1.0 {
            return (w, h);
        }
        (((f64::from(w) * f) as u32).max(1), ((f64::from(h) * f) as u32).max(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_that_cannot_keep_up_lowers_the_resolution_and_a_calm_one_restores_it() {
        let t = Instant::now();
        let mut a = Adapt::default();
        let rate = Some(1_000_000.0);
        assert!(!a.frame(10_000_000, None, t), "nothing is decided before the rate is known");
        // 프레임 하나에 300ms: 바로 한 단계, 1초 안에는 더 내리지 않는다.
        assert!(a.frame(300_000, rate, t));
        assert_eq!(a.scale(), 0.75);
        assert!(!a.frame(300_000, rate, t), "the full frame after a change is not measured");
        assert!(!a.frame(300_000, rate, t + Duration::from_millis(500)));
        assert!(a.frame(300_000, rate, t + Duration::from_millis(1100)));
        assert_eq!(a.scale(), 0.5);
        assert_eq!(a.apply((1920, 1080)), (960, 540));
        a.frame(300_000, rate, t + Duration::from_secs(5));
        assert!(!a.frame(300_000, rate, t + Duration::from_secs(5)), "never below the last step");
        // 잠잠한 화면: 3초가 지난 뒤에야 한 단계씩 올린다.
        let mut now = t + Duration::from_secs(5);
        let mut ups = 0;
        for _ in 0..100 {
            now += Duration::from_millis(100);
            ups += a.frame(1_000, rate, now) as u32;
        }
        assert_eq!((ups, a.scale()), (2, 1.0));
    }

    #[test]
    fn raising_that_fails_at_once_waits_longer_each_time() {
        let rate = Some(1_000_000.0);
        let mut now = Instant::now();
        let mut a = Adapt::default();
        // 큰 프레임이 오면 내리고, 잠잠하면 올린다. 올린 뒤 기다린 시간을 잰다.
        let mut waits = Vec::new();
        for _ in 0..4 {
            assert!(a.frame(300_000, rate, now));
            assert_eq!(a.scale(), 0.75);
            a.frame(300_000, rate, now); // 바꾼 직후의 전체 화면은 재지 않는다
            let lowered = now;
            while !a.frame(1_000, rate, now) {
                now += Duration::from_millis(100);
            }
            assert_eq!(a.scale(), 1.0);
            waits.push((now - lowered).as_secs());
            a.frame(300_000, rate, now); // 올린 직후의 전체 화면
            now += Duration::from_secs(1);
        }
        assert_eq!(waits, vec![3, 6, 12, 24]);
        // 올린 뒤 한참 버티다 내리면 다시 3초부터.
        now += UP_FAILED;
        assert!(a.frame(300_000, rate, now));
        a.frame(300_000, rate, now);
        let lowered = now;
        while !a.frame(1_000, rate, now) {
            now += Duration::from_millis(100);
        }
        assert_eq!((now - lowered).as_secs(), 3);
    }

    #[test]
    fn a_viewer_that_never_acknowledges_is_not_paced_and_not_remembered_forever() {
        let t = Instant::now();
        let mut f = Flow::default();
        for _ in 0..1000 {
            f.sent(1 << 20, t);
            assert!(f.may_send());
        }
        assert_eq!(f.in_flight().0, MAX_REMEMBERED);
    }

    #[test]
    fn at_most_two_frames_wait_and_one_big_frame_blocks_the_next() {
        let t = Instant::now();
        let mut f = Flow::default();
        f.sent(10, t);
        f.acked(t + Duration::from_millis(10));
        for _ in 1..MAX_FRAMES {
            f.sent(1000, t);
            assert!(f.may_send(), "small frames may overlap");
        }
        f.sent(1000, t);
        assert!(!f.may_send(), "never more than {MAX_FRAMES}");
        for _ in 0..MAX_FRAMES {
            f.acked(t + Duration::from_millis(20));
        }
        f.sent(MIN_BUDGET * 4, t);
        assert!(!f.may_send(), "a frame bigger than the budget waits alone");
    }

    #[test]
    fn the_rate_follows_what_the_link_delivers() {
        let t = Instant::now();
        let mut f = Flow::default();
        // 10ms 왕복, 1MB/s 링크: 100KB는 100ms 걸린다.
        f.sent(10, t);
        f.acked(t + Duration::from_millis(10));
        let mut now = t + Duration::from_millis(10);
        for _ in 0..20 {
            f.sent(100_000, now);
            now += Duration::from_millis(110);
            f.acked(now);
        }
        let rate = f.rate().unwrap();
        assert!((900_000.0..1_100_000.0).contains(&rate), "rate {rate}");
        assert_eq!(f.budget(), ((rate * (Duration::from_millis(10) + TARGET_QUEUE).as_secs_f64()) as u64).max(MIN_BUDGET));
    }
}
