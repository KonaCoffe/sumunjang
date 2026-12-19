//! Sumunjang Remote 프레임 지연 측정 벤치.
//!
//! 에이전트(`agent::run`)를 합성 화면과 흉내 낸 링크(대역폭·왕복 지연·손실, 송신 버퍼) 위에서 돌리고, 보는 쪽이
//! 그린 순간까지의 지연(캡처→표시), 표시 초당 프레임, 전송 바이트, 링크 대기열 최대 길이를 잰다.
//!
//! 실행: `cargo run --release -p term-remote --example remote_bench [-- 초] [--v4]`
//! `--v4`는 보는 쪽을 버전 4(Hello를 보내지 않는 보는 쪽)처럼 동작시킨다: 자기 Hello를 보내지 않는다.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use term_remote::agent::{self, Capture, CursorState, Input, NoClipboard, Screen};
use term_remote::codec::BPP;
use term_remote::view::View;
use term_remote::wire::{CursorImage, Decoder, Message};

const W: usize = 1920;
const H: usize = 1080;

#[derive(Clone, Copy)]
struct Link {
    name: &'static str,
    /// 초당 바이트.
    bytes_per_sec: f64,
    rtt: Duration,
    /// 0..1. 잃은 조각은 재전송으로 왕복 시간 하나만큼 줄 전체를 막는다(TCP의 머리 막힘).
    loss: f64,
    /// 보내는 쪽이 막히기 전까지 쌓을 수 있는 바이트(SSH 채널 창 + TCP 송신 버퍼).
    send_buffer: u64,
}

const LINKS: [Link; 3] = [
    Link { name: "LAN 100Mbps/2ms", bytes_per_sec: 100e6 / 8.0, rtt: Duration::from_millis(2), loss: 0.0, send_buffer: 4 << 20 },
    Link { name: "WAN 20Mbps/40ms", bytes_per_sec: 20e6 / 8.0, rtt: Duration::from_millis(40), loss: 0.0, send_buffer: 4 << 20 },
    Link { name: "손실 10Mbps/80ms/1%", bytes_per_sec: 10e6 / 8.0, rtt: Duration::from_millis(80), loss: 0.01, send_buffer: 4 << 20 },
];

#[derive(Clone, Copy, PartialEq)]
enum Scenario {
    Typing,
    Drag,
    TwoDrag,
    Scroll,
    Video,
}

const SCENARIOS: [(Scenario, &str); 5] =
    [(Scenario::Typing, "타이핑"), (Scenario::Drag, "창 드래그"), (Scenario::TwoDrag, "두 창 드래그"), (Scenario::Scroll, "스크롤"), (Scenario::Video, "동영상 영역")];

/// 글자 같은 무늬: 흰 바탕에 짙은 점이 드문드문. 실제 UI처럼 잘 압축된다.
fn text_px(x: usize, y: usize) -> [u8; 4] {
    let gx = x % 9;
    let gy = y % 18;
    let glyph = (x / 9).wrapping_mul(2654435761) ^ (y / 18).wrapping_mul(40503);
    let ink = gy > 3 && gy < 15 && gx < 7 && (glyph >> (gx + gy % 7)) & 1 == 1 && !(x / 9).is_multiple_of(13);
    if ink { [40, 40, 40, 255] } else { [250, 250, 250, 255] }
}

struct SynthScreen {
    scenario: Scenario,
    start: Instant,
    seq: u32,
    stamps: Arc<Mutex<HashMap<u32, Instant>>>,
    base: Vec<u8>,
    rng: u64,
}

impl SynthScreen {
    fn new(scenario: Scenario, stamps: Arc<Mutex<HashMap<u32, Instant>>>) -> Self {
        let mut base = vec![0u8; W * H * BPP];
        for y in 0..H {
            for x in 0..W {
                base[(y * W + x) * BPP..][..BPP].copy_from_slice(&text_px(x, y));
            }
        }
        SynthScreen { scenario, start: Instant::now(), seq: 0, stamps, base, rng: 0x9e3779b97f4a7c15 }
    }

    fn rand(&mut self) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng
    }
}

fn fill(buf: &mut [u8], x0: usize, y0: usize, w: usize, h: usize, mut f: impl FnMut(usize, usize) -> [u8; 4]) {
    for y in y0..(y0 + h).min(H) {
        for x in x0..(x0 + w).min(W) {
            buf[(y * W + x) * BPP..][..BPP].copy_from_slice(&f(x - x0, y - y0));
        }
    }
}

impl Screen for SynthScreen {
    /// 커서 x는 시작부터 지난 밀리초라, 보는 쪽이 커서 지연을 잰다.
    fn cursor(&mut self) -> Option<CursorState> {
        let ms = self.start.elapsed().as_millis() as i32;
        Some(CursorState { x: ms, y: 0, visible: true, shape: 1 })
    }

    fn cursor_image(&mut self, _: u64) -> Option<CursorImage> {
        Some(CursorImage { hot_x: 0, hot_y: 0, w: 1, h: 1, bgra: vec![0, 0, 0, 255] })
    }

    fn grab(&mut self) -> io::Result<Capture> {
        // 장면은 시각으로 정해진다: 늦게 잡은 프레임은 중간 장면을 건너뛴다.
        let t = self.start.elapsed().as_secs_f64();
        let mut bgra = self.base.clone();
        match self.scenario {
            Scenario::Typing => {
                // 초당 10글자, 줄 끝에서 다음 줄로.
                let typed = (t * 10.0) as usize;
                let per_line = 80;
                for i in 0..typed.min(per_line * 20) {
                    let (cx, cy) = (200 + (i % per_line) * 9, 200 + (i / per_line) * 18);
                    fill(&mut bgra, cx, cy, 9, 18, |x, y| if x < 7 && y % 3 != 0 { [0, 0, 200, 255] } else { [255, 255, 255, 255] });
                }
            }
            Scenario::Drag => {
                let px = ((t * 500.0) as usize) % (W - 600);
                let py = 150 + ((t * 3.0).sin() * 100.0 + 100.0) as usize;
                fill(&mut bgra, px, py, 600, 400, |x, y| if y < 30 { [180, 120, 60, 255] } else { text_px(x + 3, y + 5) });
            }
            Scenario::TwoDrag => {
                // 두 창이 서로 반대로 움직인다.
                let a = ((t * 400.0) as usize) % (W - 1000);
                fill(&mut bgra, 100 + a, 120, 450, 300, |x, y| if y < 30 { [180, 120, 60, 255] } else { text_px(x + 3, y + 5) });
                fill(&mut bgra, W - 550 - a, 560, 450, 300, |x, y| if y < 30 { [60, 120, 180, 255] } else { text_px(x + 11, y + 2) });
            }
            Scenario::Scroll => {
                let off = (t * 600.0) as usize;
                fill(&mut bgra, 300, 100, 1300, 900, |x, y| text_px(x, y + off));
            }
            Scenario::Video => {
                let frame = (t * 30.0) as usize;
                let noise: Vec<u8> = (0..1280 * 720 / 4).map(|_| (self.rand() & 0x0f) as u8).collect();
                fill(&mut bgra, 320, 180, 1280, 720, |x, y| {
                    let n = noise[(y / 2) * 640 + x / 2];
                    [((x + frame * 7) % 256) as u8 ^ n, ((y + frame * 3) % 256) as u8, ((x + y + frame) % 256) as u8 ^ n, 255]
                });
            }
        }
        self.seq += 1;
        // 매 프레임 바뀌는 왼쪽 위에 순번을 넣어, 보는 쪽이 어느 캡처를 그렸는지 안다.
        // 해상도를 줄여도(평균) 읽히도록 8x8 칸 전체에, 알파는 빼고 3바이트로.
        let seq = self.seq.to_le_bytes();
        fill(&mut bgra, 0, 0, 8, 8, |_, _| [seq[0], seq[1], seq[2], 255]);
        self.stamps.lock().unwrap().insert(self.seq, Instant::now());
        Ok(Capture { width: W as u32, height: H as u32, bgra })
    }
}

struct NoInput;
impl Input for NoInput {
    fn apply(&mut self, _: &Message) -> io::Result<()> {
        Ok(())
    }
}

/// 흉내 낸 링크의 보내는 쪽. 송신 버퍼가 차면 막힌다.
struct LinkWriter {
    tx: Sender<(Instant, Vec<u8>)>,
    outstanding: Arc<(Mutex<u64>, Condvar)>,
    limit: u64,
    max_queue: Arc<AtomicU64>,
    sent: Arc<AtomicU64>,
}

impl Write for LinkWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let (m, cv) = &*self.outstanding;
        let mut o = m.lock().unwrap();
        while *o > 0 && *o + buf.len() as u64 > self.limit {
            o = cv.wait(o).unwrap();
        }
        *o += buf.len() as u64;
        self.max_queue.fetch_max(*o, Ordering::Relaxed);
        drop(o);
        self.sent.fetch_add(buf.len() as u64, Ordering::Relaxed);
        self.tx.send((Instant::now(), buf.to_vec())).map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ChanReader {
    rx: Receiver<Vec<u8>>,
    pending: VecDeque<u8>,
}
impl Read for ChanReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pending.is_empty() {
            match self.rx.recv() {
                Ok(c) => self.pending.extend(c),
                Err(_) => return Ok(0),
            }
        }
        let n = buf.len().min(self.pending.len());
        for (i, b) in self.pending.drain(..n).enumerate() {
            buf[i] = b;
        }
        Ok(n)
    }
}

/// 들어온 조각을 대역폭과 지연에 맞춰 내보낸다.
fn link_thread(link: Link, rx: Receiver<(Instant, Vec<u8>)>, out: Sender<Vec<u8>>, outstanding: Arc<(Mutex<u64>, Condvar)>) {
    let mut free_at = Instant::now();
    let mut rng = 0x2545f4914f6cdd1du64;
    let one_way = link.rtt / 2;
    // 전송이 끝난 조각을 지연만큼 뒤에 내보낸다.
    let (deliver_tx, deliver_rx) = mpsc::channel::<(Instant, Vec<u8>)>();
    thread::spawn(move || {
        for (due, bytes) in deliver_rx {
            if let Some(d) = due.checked_duration_since(Instant::now()) {
                thread::sleep(d);
            }
            if out.send(bytes).is_err() {
                return;
            }
        }
    });
    for (at, bytes) in rx {
        let start = free_at.max(at);
        let mut done = start + Duration::from_secs_f64(bytes.len() as f64 / link.bytes_per_sec);
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let segments = bytes.len().div_ceil(1400) as f64;
        // 조각 안 세그먼트 하나라도 잃으면 재전송 한 번.
        if link.loss > 0.0 && ((rng % 1_000_000) as f64 / 1e6) < 1.0 - (1.0 - link.loss).powf(segments) {
            done += link.rtt;
        }
        free_at = done;
        if let Some(d) = done.checked_duration_since(Instant::now()) {
            thread::sleep(d);
        }
        {
            let (m, cv) = &*outstanding;
            *m.lock().unwrap() -= bytes.len() as u64;
            cv.notify_all();
        }
        if deliver_tx.send((done + one_way, bytes)).is_err() {
            return;
        }
    }
}

struct Result {
    fps: f64,
    avg_ms: f64,
    p95_ms: f64,
    kbps: f64,
    max_queue_kb: f64,
    cursor_ms: Option<f64>,
}

fn run_one(scenario: Scenario, link: Link, secs: f64, v5_viewer: bool) -> Result {
    let stamps = Arc::new(Mutex::new(HashMap::new()));
    let screen = SynthScreen::new(scenario, stamps.clone());
    let screen_start = screen.start;

    // 에이전트 → 보는 쪽
    let (a_tx, a_rx) = mpsc::channel();
    let (v_tx, v_rx) = mpsc::channel();
    let outstanding = Arc::new((Mutex::new(0u64), Condvar::new()));
    let max_queue = Arc::new(AtomicU64::new(0));
    let sent = Arc::new(AtomicU64::new(0));
    let writer = LinkWriter { tx: a_tx, outstanding: outstanding.clone(), limit: link.send_buffer, max_queue: max_queue.clone(), sent: sent.clone() };
    thread::spawn(move || link_thread(link, a_rx, v_tx, outstanding));

    // 보는 쪽 → 에이전트: 작은 메시지뿐이라 지연만 준다.
    let (back_tx, back_rx) = mpsc::channel::<(Instant, Vec<u8>)>();
    let (agent_in_tx, agent_in_rx) = mpsc::channel::<Vec<u8>>();
    thread::spawn(move || {
        for (due, b) in back_rx {
            if let Some(d) = due.checked_duration_since(Instant::now()) {
                thread::sleep(d);
            }
            if agent_in_tx.send(b).is_err() {
                return;
            }
        }
    });
    let one_way = link.rtt / 2;
    let send_back = move |m: Message| {
        let _ = back_tx.send((Instant::now() + one_way, m.encode()));
    };
    if v5_viewer {
        send_back(View::greeting());
    }

    let agent = thread::spawn(move || {
        agent::run(screen, NoInput, NoClipboard, ChanReader { rx: agent_in_rx, pending: VecDeque::new() }, writer, Duration::from_millis(33))
    });

    let mut decoder = Decoder::default();
    let mut view = View::default();
    let mut lat = Vec::new();
    let mut cursor_lat = Vec::new();
    let begin = Instant::now();
    let warmup = Duration::from_millis(500);
    let end = begin + Duration::from_secs_f64(secs) + warmup;
    let mut bytes_at_warm = None;
    while Instant::now() < end {
        let Ok(chunk) = v_rx.recv_timeout(Duration::from_millis(50)) else { continue };
        for m in decoder.push(&chunk).expect("valid stream") {
            let is_frame = matches!(m, Message::Frame { .. });
            let o = view.handle(m).expect("valid frame");
            o.reply.into_iter().for_each(&send_back);
            let now = Instant::now();
            if o.cursor && now > begin + warmup
                && let Some((c, _)) = view.cursor()
            {
                // 보낸 그림을 줄였으면 커서 좌표도 줄어 있다.
                let ms = c.x as u64 * W as u64 / u64::from(view.fb.width.max(1));
                let at = screen_start + Duration::from_millis(ms);
                cursor_lat.push(now.duration_since(at).as_secs_f64() * 1000.0);
            }
            if is_frame && now > begin + warmup {
                let p = &view.fb.pixels;
                let seq = u32::from_le_bytes([p[0], p[1], p[2], 0]);
                bytes_at_warm.get_or_insert(sent.load(Ordering::Relaxed));
                if let Some(t) = stamps.lock().unwrap().get(&seq) {
                    lat.push(now.duration_since(*t).as_secs_f64() * 1000.0);
                }
            }
        }
    }
    let total = sent.load(Ordering::Relaxed) - bytes_at_warm.unwrap_or(0);
    send_back(Message::Bye);
    // 에이전트가 Bye를 읽을 때까지 링크를 비워 준다.
    thread::spawn(move || while v_rx.recv().is_ok() {});
    let _ = agent.join();
    lat.sort_by(f64::total_cmp);
    let n = lat.len().max(1) as f64;
    Result {
        fps: lat.len() as f64 / secs,
        avg_ms: lat.iter().sum::<f64>() / n,
        p95_ms: lat.get(((lat.len() as f64) * 0.95) as usize).or(lat.last()).copied().unwrap_or(f64::NAN),
        kbps: total as f64 / 1024.0 / secs,
        max_queue_kb: max_queue.load(Ordering::Relaxed) as f64 / 1024.0,
        cursor_ms: (!cursor_lat.is_empty()).then(|| cursor_lat.iter().sum::<f64>() / cursor_lat.len() as f64),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let secs = args.iter().find_map(|a| a.parse::<f64>().ok()).unwrap_or(4.0);
    let v5 = !args.iter().any(|a| a == "--v4");
    // `--only 글자`: 이름에 그 글자가 든 시나리오만.
    let only = args.iter().position(|a| a == "--only").and_then(|i| args.get(i + 1)).cloned();
    println!("| 시나리오 | 링크 | 표시 fps | 평균 지연 ms | p95 지연 ms | 전송 KB/s | 최대 대기열 KB | 커서 지연 ms |");
    println!("|---|---|---:|---:|---:|---:|---:|---:|");
    for (s, sname) in SCENARIOS {
        if only.as_ref().is_some_and(|o| !sname.contains(o.as_str())) {
            continue;
        }
        for link in LINKS {
            let r = run_one(s, link, secs, v5);
            println!(
                "| {sname} | {} | {:.1} | {:.0} | {:.0} | {:.0} | {:.0} | {} |",
                link.name,
                r.fps,
                r.avg_ms,
                r.p95_ms,
                r.kbps,
                r.max_queue_kb,
                r.cursor_ms.map_or("-".into(), |c| format!("{c:.0}"))
            );
        }
    }
}
