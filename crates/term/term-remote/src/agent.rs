//! The machine being controlled: sends its screen as frames and carries out the viewer's mouse and keyboard.

use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::clip::{Content, Inbox, Outbox};
use crate::codec::{Encoder, RectFormat};
use crate::flow::{Adapt, Flow};
use crate::scale;
use crate::update::{NoUpdates, Reply, Updater, Updates};
use crate::wire::{CursorImage, Decoder, LEGACY_VERSION, MAX_MONITORS, Message, Monitor, VERSION};

/// File chunks sent per pass of the main loop, so a big copy shares the link with the picture.
const CHUNKS_PER_PASS: usize = 8;
/// Text beyond this is not synchronized.
const MAX_CLIP_TEXT: usize = 8 << 20;

/// One grab of the screen.
pub struct Capture {
    pub width: u32,
    pub height: u32,
    /// BGRA, `width * height * 4` bytes.
    pub bgra: Vec<u8>,
}

/// 커서가 지금 있는 곳. `shape`는 모양을 가리키는 값으로, 같은 모양이면 같은 값이다(Windows의 `HCURSOR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorState {
    /// 실제 화면 좌표.
    pub x: i32,
    pub y: i32,
    pub visible: bool,
    pub shape: u64,
}

pub trait Screen: Send {
    /// 화면을 잡는다. 커서는 그려 넣지 않는다: 커서는 [`Screen::cursor`]로 따로 간다.
    fn grab(&mut self) -> io::Result<Capture>;

    /// 커서 위치와 모양. 모르는 화면은 `None`이고, 그러면 보는 쪽은 자기 커서만 보인다.
    fn cursor(&mut self) -> Option<CursorState> {
        None
    }

    /// `shape`의 그림.
    fn cursor_image(&mut self, _shape: u64) -> Option<CursorImage> {
        None
    }

    /// 바탕화면의 모니터들과 지금 잡는 모니터의 이름. 모니터를 고를 수 없는 화면은 비어 있다.
    fn monitors(&mut self) -> (Vec<Monitor>, String) {
        (Vec::new(), String::new())
    }

    /// 다음부터 잡을 모니터. 없는 이름이면 주 모니터.
    fn select_monitor(&mut self, _name: &str) {}

    /// 마지막으로 잡은 그림의 왼쪽 위가 바탕화면에서 놓인 곳. 커서 위치와 마우스 입력이 이 만큼 옮겨진다.
    fn origin(&self) -> (i32, i32) {
        (0, 0)
    }
}

pub trait Input: Send {
    /// Carries out a viewer message. Messages that are not input are ignored. `MouseMove`는 바탕화면 좌표로 온다
    /// (주 모니터의 왼쪽 위가 0,0이고, 그 왼쪽·위의 모니터는 음수).
    fn apply(&mut self, msg: &Message) -> io::Result<()>;
}

/// This machine's clipboard. Used from the main loop only, which is the thread that follows the input desktop.
pub trait Clipboard: Send {
    /// What the user copied since the last call, or `None`. What `set` stored is not reported back.
    fn poll(&mut self) -> Option<Content>;
    fn set(&mut self, content: &Content) -> io::Result<()>;
    /// Where received files are kept until they are pasted.
    fn scratch(&self) -> PathBuf {
        std::env::temp_dir().join("sumunjang-clip")
    }
}

/// No clipboard sharing.
pub struct NoClipboard;

impl Clipboard for NoClipboard {
    fn poll(&mut self) -> Option<Content> {
        None
    }

    fn set(&mut self, _: &Content) -> io::Result<()> {
        Ok(())
    }
}

/// The clipboard messages in flight in either direction. The viewer uses it too, with its own [`Clipboard`].
#[derive(Default)]
pub struct ClipSync {
    outbox: Option<Outbox>,
    inbox: Option<Inbox>,
    next_id: u32,
}

impl ClipSync {
    /// Applies a clipboard message from the other side. Anything else is ignored.
    pub fn incoming(&mut self, clipboard: &mut dyn Clipboard, msg: Message) {
        match msg {
            Message::ClipText(text) => {
                self.inbox = None;
                let _ = clipboard.set(&Content::Text(text));
            }
            Message::ClipFiles { id, entries } => {
                self.inbox = Inbox::begin(&clipboard.scratch(), id, entries).ok();
                self.finish_if_complete(clipboard);
            }
            Message::FileChunk { id, index, offset, data } => {
                let failed = self.inbox.as_mut().filter(|i| i.id() == id).is_some_and(|i| i.chunk(index, offset, &data).is_err());
                if failed {
                    self.inbox = None;
                }
                self.finish_if_complete(clipboard);
            }
            _ => {}
        }
    }

    fn finish_if_complete(&mut self, clipboard: &mut dyn Clipboard) {
        if self.inbox.as_ref().is_some_and(Inbox::is_complete) {
            let inbox = self.inbox.take().expect("checked above");
            let _ = clipboard.set(&Content::Files(inbox.top_level()));
        }
    }

    /// Messages announcing what the user just copied here.
    pub fn local_change(&mut self, content: Content) -> Option<Message> {
        self.outbox = None;
        match content {
            Content::Text(t) if t.len() <= MAX_CLIP_TEXT => Some(Message::ClipText(t)),
            Content::Text(_) => None,
            Content::Files(paths) => {
                self.next_id = self.next_id.wrapping_add(1);
                let outbox = match Outbox::new(self.next_id, &paths) {
                    Ok(outbox) => outbox,
                    Err(e) => {
                        term_session::log::line("clip", format!("a copied selection is not offered: {e}"));
                        return None;
                    }
                };
                let offer = outbox.offer();
                self.outbox = Some(outbox);
                Some(offer)
            }
        }
    }

    /// The next piece of the files being offered, if any are still in flight.
    pub fn next_chunk(&mut self) -> Option<Message> {
        match self.outbox.as_mut()?.next_chunk() {
            Ok(Some(m)) => Some(m),
            Ok(None) | Err(_) => {
                self.outbox = None;
                None
            }
        }
    }
}

/// 연결 직후 보는 쪽의 버전을 기다리는 시간. 버전 4까지의 보는 쪽은 아무것도 보내지 않으니 이만큼 늦게 시작한다.
const GREETING_WAIT: Duration = Duration::from_millis(100);

/// 모니터 목록을 다시 살피는 간격.
const MONITOR_INTERVAL: Duration = Duration::from_secs(1);

/// 커서 위치보다 자주 보내지 않는 간격.
const CURSOR_INTERVAL: Duration = Duration::from_millis(8);

/// 보는 쪽에 알린 커서 상태.
#[derive(Default)]
struct CursorSync {
    /// 보낸 모양과 그 번호.
    ids: HashMap<u64, u32>,
    last: Option<(i32, i32, bool, u32)>,
    at: Option<Instant>,
}

impl CursorSync {
    /// 바뀐 것이 있으면 보낼 메시지. `screen_size`는 실제 화면, `sent`는 보낸 그림의 크기, `origin`은 잡는 모니터가
    /// 바탕화면에서 놓인 곳. 다른 모니터에 있는 커서는 보이지 않는 것으로 알린다.
    fn poll(&mut self, screen: &mut impl Screen, screen_size: (u32, u32), sent: (u32, u32), origin: (i32, i32)) -> Vec<Message> {
        let now = Instant::now();
        if self.at.is_some_and(|a| now.duration_since(a) < CURSOR_INTERVAL) {
            return Vec::new();
        }
        let Some(mut c) = screen.cursor() else { return Vec::new() };
        (c.x, c.y) = (c.x - origin.0, c.y - origin.1);
        let inside = |v: i32, extent: u32| v >= 0 && i64::from(v) < i64::from(extent);
        if screen_size.0 > 0 && !(inside(c.x, screen_size.0) && inside(c.y, screen_size.1)) {
            c.visible = false;
        }
        let mut out = Vec::new();
        let id = match self.ids.get(&c.shape) {
            Some(&id) => id,
            None => match screen.cursor_image(c.shape) {
                Some(image) => {
                    // 모양이 끝없이 바뀌는 프로그램(움직이는 커서)도 기억은 조금만.
                    if self.ids.len() >= 64 {
                        self.ids.clear();
                    }
                    let id = self.ids.len() as u32 + 1;
                    self.ids.insert(c.shape, id);
                    out.push(Message::CursorShape { id, image });
                    id
                }
                None => 0,
            },
        };
        let map = |v: i32, s: u32, real: u32| if real == 0 || s == real { v } else { (i64::from(v) * i64::from(s) / i64::from(real)) as i32 };
        let state = (map(c.x, sent.0, screen_size.0), map(c.y, sent.1, screen_size.1), c.visible && id != 0, id);
        if self.last != Some(state) || !out.is_empty() {
            self.last = Some(state);
            self.at = Some(now);
            out.push(Message::CursorPos { x: state.0, y: state.1, visible: state.2, id: state.3 });
        }
        out
    }
}

#[derive(Clone, Copy, Default)]
struct Geometry {
    view: Option<(u32, u32)>,
    screen: (u32, u32),
    /// 보낸 그림의 크기. 보는 쪽의 좌표는 이 크기로 온다.
    sent: (u32, u32),
    /// 잡는 모니터가 바탕화면에서 놓인 곳.
    origin: (i32, i32),
}

/// Serves one viewer until it says `Bye`, closes its side, or the output fails.
///
/// `reader` and `writer` are the two directions of the session, for example stdin and stdout over an SSH channel.
/// The reader runs on its own thread because a blocking read cannot be interrupted; that thread ends with the process.
pub fn run<R, W>(
    screen: impl Screen,
    input: impl Input + 'static,
    clipboard: impl Clipboard,
    reader: R,
    writer: W,
    interval: Duration,
) -> io::Result<()>
where
    R: Read + Send + 'static,
    W: Write,
{
    run_updatable(
        screen,
        input,
        clipboard,
        reader,
        writer,
        interval,
        Box::new(NoUpdates(env!("CARGO_PKG_VERSION").into())),
    )
}

/// [`run`] for an agent whose program a viewer may replace: `updater` installs one that passed the checks in [`Updates`].
pub fn run_updatable<R, W>(
    mut screen: impl Screen,
    mut input: impl Input + 'static,
    mut clipboard: impl Clipboard,
    mut reader: R,
    mut writer: W,
    interval: Duration,
    updater: Box<dyn Updater>,
) -> io::Result<()>
where
    R: Read + Send + 'static,
    W: Write,
{
    let mut updates = Updates::new(updater);
    let done = Arc::new(AtomicBool::new(false));
    let viewer_done = done.clone();
    // What the viewer can show, and the real screen size: the reader maps the viewer's positions with both.
    let geometry = Arc::new(Mutex::new(Geometry::default()));
    let reader_geometry = geometry.clone();
    // 보는 쪽이 알린 버전. 알리지 않은 보는 쪽(버전 4 이전)은 0.
    let peer_version = Arc::new(AtomicU16::new(0));
    let reader_peer = peer_version.clone();
    // 보는 쪽이 고른 모니터. 본 루프가 가져가 화면에 알린다.
    let chosen_monitor = Arc::new(Mutex::new(None::<String>));
    let reader_chosen = chosen_monitor.clone();
    // 응답이 온 시각. 흐름 제어는 본 루프가 한다.
    let (ack_tx, ack_rx) = mpsc::channel::<Instant>();
    let (clip_tx, clip_rx) = mpsc::channel::<Message>();
    thread::spawn(move || {
        let mut decoder = Decoder::default();
        let mut buf = [0u8; 4096];
        'read: loop {
            let n = match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let Ok(msgs) = decoder.push(&buf[..n]) else { break };
            for m in msgs {
                if m == Message::Bye {
                    break 'read;
                }
                let m = match m {
                    Message::View { width, height } => {
                        reader_geometry.lock().unwrap_or_else(PoisonError::into_inner).view = Some((width, height));
                        continue;
                    }
                    Message::Hello { version, .. } => {
                        reader_peer.store(version, Ordering::Relaxed);
                        continue;
                    }
                    Message::Ack => {
                        let _ = ack_tx.send(Instant::now());
                        continue;
                    }
                    Message::SelectMonitor(name) => {
                        *reader_chosen.lock().unwrap_or_else(PoisonError::into_inner) = Some(name);
                        continue;
                    }
                    m @ (Message::ClipText(_) | Message::ClipFiles { .. } | Message::FileChunk { .. }) => {
                        let _ = clip_tx.send(m);
                        continue;
                    }
                    m @ (Message::Version(_)
                    | Message::UpdateOffer { .. }
                    | Message::UpdateChunk { .. }
                    | Message::UpdateEnd) => {
                        for reply in updates.handle(&m) {
                            match reply {
                                Reply::Send(msg) => {
                                    let _ = clip_tx.send(msg);
                                }
                                // The program was replaced: tell the viewer, then leave so it reconnects to the new one.
                                Reply::SendAndEnd(msg) => {
                                    let _ = clip_tx.send(msg);
                                    break 'read;
                                }
                            }
                        }
                        continue;
                    }
                    Message::MouseMove { x, y } => {
                        let g = *reader_geometry.lock().unwrap_or_else(PoisonError::into_inner);
                        Message::MouseMove {
                            x: g.origin.0.saturating_add(scale::to_screen(x, g.sent.0, g.screen.0)),
                            y: g.origin.1.saturating_add(scale::to_screen(y, g.sent.1, g.screen.1)),
                        }
                    }
                    other => other,
                };
                // One key the OS refuses (a secure desktop, say) must not end the whole session. A request the viewer
                // is waiting on is answered, so it can say why nothing happened.
                if let Err(e) = input.apply(&m) {
                    if matches!(m, Message::Sas | Message::Resolution { .. }) {
                        let _ = clip_tx.send(Message::Notice(e.to_string()));
                    }
                }
            }
        }
        viewer_done.store(true, Ordering::Relaxed);
    });

    let mut encoder: Option<Encoder> = None;
    let mut sent = (0, 0);
    let mut last_screen: Option<Vec<u8>> = None;
    let mut clip = ClipSync::default();
    let mut flow = Flow::default();
    let mut adapt = Adapt::default();
    let mut announced = 0u16;
    let mut cursor = CursorSync::default();
    let mut resume_at: Option<Instant> = None;
    // 보는 쪽에 알린 모니터 목록과 그때.
    let mut monitors_sent: Option<(Vec<Monitor>, String)> = None;
    let mut monitors_at: Option<Instant> = None;
    // 새 보는 쪽은 연결하자마자 자기 버전을 보낸다. 잠깐 기다려, 옛 버전으로 첫 화면을 보냈다가 다시 보내는 일을 던다.
    let greet_until = Instant::now() + GREETING_WAIT;
    while peer_version.load(Ordering::Relaxed) == 0 && Instant::now() < greet_until && !done.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(2));
    }
    while !done.load(Ordering::Relaxed) {
        let started = Instant::now();
        while let Ok(m) = clip_rx.try_recv() {
            match m {
                Message::Notice(_) | Message::Version(_) | Message::UpdateStatus { .. } => {
                    writer.write_all(&m.encode())?
                }
                m => clip.incoming(&mut clipboard, m),
            }
        }
        if let Some(m) = clipboard.poll().and_then(|c| clip.local_change(c)) {
            writer.write_all(&m.encode())?;
        }
        while let Ok(at) = ack_rx.try_recv() {
            flow.acked(at);
        }
        // 보는 쪽과 이쪽 중 낮은 버전으로 말한다. 버전을 알리지 않은 보는 쪽(4까지)에는 옛 버전으로.
        let peer = peer_version.load(Ordering::Relaxed);
        let version = if peer >= 5 { peer.min(VERSION) } else { LEGACY_VERSION };
        if let Some(name) = chosen_monitor.lock().unwrap_or_else(PoisonError::into_inner).take() {
            screen.select_monitor(&name);
            monitors_at = None;
        }
        // 모니터 목록: 고르기를 아는 보는 쪽(6)에만, 바뀌었을 때만.
        if announced >= 6 && monitors_at.is_none_or(|at| started.duration_since(at) >= MONITOR_INTERVAL) {
            monitors_at = Some(started);
            let (mut list, current) = screen.monitors();
            list.truncate(MAX_MONITORS);
            if monitors_sent.as_ref() != Some(&(list.clone(), current.clone())) {
                writer.write_all(&Message::Monitors { list: list.clone(), current: current.clone() }.encode())?;
                monitors_sent = Some((list, current));
            }
        }
        // 커서는 프레임이 밀려도 따로 바로 보낸다. 몇 바이트뿐이다.
        if announced >= 5 {
            let g = *geometry.lock().unwrap_or_else(PoisonError::into_inner);
            for m in cursor.poll(&mut screen, g.screen, sent, g.origin) {
                writer.write_all(&m.encode())?;
            }
        }
        // 응답하지 않는 보는 쪽(버전 3 이전)은 속도를 맞추지 않는다. 밀리면 캡처를 쉬므로 중간 화면은 버려진다.
        let paced = !flow.may_send();
        if !paced {
            for _ in 0..CHUNKS_PER_PASS {
                let Some(m) = clip.next_chunk() else { break };
                writer.write_all(&m.encode())?;
            }
        }
        writer.flush()?;
        // 다음 캡처까지 쉬는 동안에도 커서와 응답은 짧은 간격으로 본다.
        if let Some(until) = resume_at {
            let now = Instant::now();
            if now < until {
                if let Ok(at) = ack_rx.recv_timeout((until - now).min(CURSOR_INTERVAL)) {
                    flow.acked(at);
                }
                continue;
            }
            resume_at = None;
        }
        if paced {
            if let Ok(at) = ack_rx.recv_timeout(Duration::from_millis(2)) {
                flow.acked(at);
            }
            continue;
        }
        let cap = match screen.grab() {
            Ok(cap) => cap,
            Err(e) => {
                // End the viewer's wait with an answer instead of leaving it on a frozen first frame.
                let _ = writer.write_all(&Message::Bye.encode());
                let _ = writer.flush();
                return Err(e);
            }
        };
        let view = {
            let mut g = geometry.lock().unwrap_or_else(PoisonError::into_inner);
            g.screen = (cap.width, cap.height);
            g.origin = screen.origin();
            g.view
        };
        // 보는 쪽 창에 맞추고, 링크가 못 따라가면 더 줄인다.
        let target = adapt.apply(scale::fit(cap.width, cap.height, view));
        let resized = encoder.is_none() || sent != target || announced != version;
        if resized {
            sent = target;
            geometry.lock().unwrap_or_else(PoisonError::into_inner).sent = target;
            announced = version;
            cursor = CursorSync::default();
            encoder = Some(Encoder::with_format(target.0, target.1, RectFormat::for_version(version)));
            let hello = Message::Hello { version, width: target.0, height: target.1 }.encode();
            writer.write_all(&hello)?;
            flow.sent(hello.len() as u64, Instant::now());
        } else if last_screen.as_deref() == Some(cap.bgra.as_slice()) {
            // Nothing moved on the real screen, so there is nothing to shrink or compare.
            resume_at = Some(started + interval);
            continue;
        }
        let picture = if target == (cap.width, cap.height) {
            None
        } else {
            Some(scale::downscale(&cap.bgra, cap.width as usize, cap.height as usize, target.0 as usize, target.1 as usize))
        };
        let encoder = encoder.as_mut().expect("set above");
        let pixels = picture.as_deref().unwrap_or(&cap.bgra);
        // 버전 5 보는 쪽에는 스크롤을 픽셀 대신 이동 하나로 보낸다.
        let moved = if announced >= 5 { encoder.find_moves(pixels) } else { Vec::new() };
        for c in &moved {
            writer.write_all(&Message::CopyRect { sx: c.sx, sy: c.sy, x: c.x, y: c.y, w: c.w, h: c.h }.encode())?;
        }
        let rects = encoder.encode(pixels);
        last_screen = Some(cap.bgra);
        if !rects.is_empty() || !moved.is_empty() {
            let frame = Message::Frame { rects }.encode();
            writer.write_all(&frame)?;
            let now = Instant::now();
            flow.sent(frame.len() as u64, now);
            // 배율이 바뀌면 다음 캡처에서 새 Hello와 함께 전체 화면을 보낸다.
            adapt.frame(frame.len() as u64, flow.rate(), now);
        }
        writer.flush()?;
        resume_at = Some(started + interval);
    }
    // What the reader queued last (an update's outcome) goes out before the goodbye.
    while let Ok(m) = clip_rx.try_recv() {
        if matches!(
            m,
            Message::Notice(_) | Message::Version(_) | Message::UpdateStatus { .. }
        ) {
            let _ = writer.write_all(&m.encode());
        }
    }
    // Tell the viewer this was deliberate; a failure here only means it already left.
    let _ = writer.write_all(&Message::Bye.encode());
    let _ = writer.flush();
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::sync::Mutex;

    use super::*;
    use crate::codec::{BPP, Framebuffer};
    use crate::wire::Button;

    struct ChanReader(Receiver<Vec<u8>>);
    impl Read for ChanReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.0.recv() {
                Ok(chunk) => {
                    buf[..chunk.len()].copy_from_slice(&chunk);
                    Ok(chunk.len())
                }
                Err(_) => Ok(0),
            }
        }
    }

    struct ChanWriter(Sender<Vec<u8>>);
    impl Write for ChanWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.send(buf.to_vec()).map_err(|_| io::ErrorKind::BrokenPipe)?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A 100x70 screen whose first pixel is a counter, plus a wider one after `resize_after` grabs.
    struct FakeScreen {
        n: u8,
        resize_after: u8,
    }
    impl FakeScreen {
        fn frame(w: u32, h: u32, n: u8) -> Capture {
            let mut bgra = vec![9; (w * h) as usize * BPP];
            bgra[0] = n;
            Capture { width: w, height: h, bgra }
        }
    }
    impl Screen for FakeScreen {
        fn grab(&mut self) -> io::Result<Capture> {
            self.n += 1;
            Ok(if self.n > self.resize_after { Self::frame(120, 80, self.n) } else { Self::frame(100, 70, self.n) })
        }
    }

    /// 커서를 아는 화면: 잡을 때마다 커서가 한 칸 움직이고, 세 번째부터 모양이 바뀐다.
    struct CursorScreen(FakeScreen);
    impl Screen for CursorScreen {
        fn grab(&mut self) -> io::Result<Capture> {
            self.0.grab()
        }
        fn cursor(&mut self) -> Option<CursorState> {
            Some(CursorState { x: i32::from(self.0.n) * 2, y: 10, visible: true, shape: if self.0.n < 3 { 100 } else { 200 } })
        }
        fn cursor_image(&mut self, shape: u64) -> Option<CursorImage> {
            Some(CursorImage { hot_x: 0, hot_y: 0, w: 1, h: 1, bgra: vec![shape as u8, 0, 0, 255] })
        }
    }

    #[test]
    fn a_version_5_viewer_is_upgraded_and_gets_the_cursor_apart_from_the_picture() {
        let (to_agent, agent_in) = mpsc::channel();
        let (agent_out, from_agent) = mpsc::channel();
        to_agent.send(Message::Hello { version: VERSION, width: 0, height: 0 }.encode()).unwrap();
        let agent = thread::spawn(move || {
            run(CursorScreen(FakeScreen { n: 0, resize_after: 255 }), Recorder(Default::default()), NoClipboard, ChanReader(agent_in), ChanWriter(agent_out), Duration::from_millis(1))
        });
        let mut decoder = Decoder::default();
        let (mut versions, mut shapes, mut positions) = (Vec::new(), Vec::new(), 0);
        let deadline = Instant::now() + Duration::from_secs(5);
        while (!shapes.iter().any(|s: &(u32, u8)| s.1 == 200) || positions < 3) && Instant::now() < deadline {
            let Ok(chunk) = from_agent.recv_timeout(Duration::from_millis(50)) else { continue };
            for m in decoder.push(&chunk).unwrap() {
                match m {
                    Message::Hello { version, .. } => versions.push(version),
                    Message::CursorShape { id, image } => shapes.push((id, image.bgra[0])),
                    Message::CursorPos { visible, id, .. } => {
                        assert!(visible);
                        assert!(shapes.iter().any(|&(s, _)| s == id), "a position names a shape already sent");
                        positions += 1;
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(versions.last(), Some(&VERSION));
        assert!(versions.iter().all(|&v| v == VERSION || v == LEGACY_VERSION));
        assert!(shapes.iter().any(|s| s.1 == 200), "a new shape is sent when it changes: {shapes:?}");
        to_agent.send(Message::Bye.encode()).unwrap();
        agent.join().unwrap().unwrap();
    }

    struct Recorder(Arc<Mutex<Vec<Message>>>);
    impl Input for Recorder {
        fn apply(&mut self, msg: &Message) -> io::Result<()> {
            self.0.lock().unwrap().push(msg.clone());
            Ok(())
        }
    }

    #[test]
    fn a_viewer_sees_the_screen_follow_changes_and_its_input_arrives() {
        let (to_agent, agent_in) = mpsc::channel();
        let (agent_out, from_agent) = mpsc::channel();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let agent = thread::spawn({
            let seen = seen.clone();
            move || run(FakeScreen { n: 0, resize_after: 3 }, Recorder(seen), NoClipboard, ChanReader(agent_in), ChanWriter(agent_out), Duration::from_millis(1))
        });

        to_agent.send(Message::MouseMove { x: 5, y: 6 }.encode()).unwrap();
        to_agent.send(Message::MouseButton { button: Button::Left, down: true }.encode()).unwrap();

        let mut decoder = Decoder::default();
        let mut fb = Framebuffer::new(0, 0);
        let (mut hellos, mut frames) = (0, 0);
        // Run until the screen has been resized and the counter pixel has moved past the resize.
        while fb.width != 120 || fb.pixels.first().is_none_or(|&p| p <= 4) {
            let chunk = from_agent.recv_timeout(Duration::from_secs(5)).expect("agent stopped sending");
            for m in decoder.push(&chunk).unwrap() {
                match m {
                    Message::Hello { version, width, height } => {
                        assert_eq!(version, LEGACY_VERSION, "a viewer that did not say its version is spoken to as before");
                        fb = Framebuffer::new(width, height);
                        hellos += 1;
                    }
                    Message::Frame { rects } => {
                        rects.iter().for_each(|r| fb.apply(r).unwrap());
                        frames += 1;
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
        }
        assert_eq!(hellos, 2, "one Hello at the start and one after the resize");
        assert!(frames >= 3);
        assert_eq!(fb.pixels[BPP], 9, "untouched pixels carry over");

        to_agent.send(Message::Bye.encode()).unwrap();
        agent.join().unwrap().unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            vec![Message::MouseMove { x: 5, y: 6 }, Message::MouseButton { button: Button::Left, down: true }]
        );
    }

    /// 모니터 둘: 주 모니터 `A`(0,0, 100x70, 점 값 1)와 그 왼쪽 위의 `B`(-120,-10, 120x80, 점 값 2). 커서는 B 위에 있다.
    struct TwoMonitors {
        chosen: String,
    }
    impl TwoMonitors {
        fn list() -> Vec<Monitor> {
            vec![
                Monitor { name: "A".into(), x: 0, y: 0, w: 100, h: 70, primary: true },
                Monitor { name: "B".into(), x: -120, y: -10, w: 120, h: 80, primary: false },
            ]
        }
        fn current(&self) -> Monitor {
            let list = Self::list();
            list.iter().find(|m| m.name == self.chosen).unwrap_or(&list[0]).clone()
        }
    }
    impl Screen for TwoMonitors {
        fn grab(&mut self) -> io::Result<Capture> {
            let m = self.current();
            let value = if m.name == "A" { 1 } else { 2 };
            Ok(Capture { width: m.w, height: m.h, bgra: [value, value, value, 255].repeat((m.w * m.h) as usize) })
        }
        fn cursor(&mut self) -> Option<CursorState> {
            Some(CursorState { x: -50, y: 5, visible: true, shape: 1 })
        }
        fn cursor_image(&mut self, _: u64) -> Option<CursorImage> {
            Some(CursorImage { hot_x: 0, hot_y: 0, w: 1, h: 1, bgra: vec![0, 0, 0, 255] })
        }
        fn monitors(&mut self) -> (Vec<Monitor>, String) {
            (Self::list(), self.current().name)
        }
        fn select_monitor(&mut self, name: &str) {
            self.chosen = name.into();
        }
        fn origin(&self) -> (i32, i32) {
            let m = self.current();
            (m.x, m.y)
        }
    }

    /// 보는 쪽: 받은 것을 `view`에 그리고, 마지막 커서 표시 여부를 `cursor`에 둔다. `done`이 참이면 멈춘다.
    fn pump(rx: &Receiver<Vec<u8>>, decoder: &mut Decoder, view: &mut crate::view::View, cursor: &mut Option<bool>, done: impl Fn(&crate::view::View, Option<bool>) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !done(view, *cursor) {
            assert!(Instant::now() < deadline, "the agent did not get there");
            let Ok(chunk) = rx.recv_timeout(Duration::from_millis(50)) else { continue };
            for m in decoder.push(&chunk).unwrap() {
                if let Message::CursorPos { visible, .. } = m {
                    *cursor = Some(visible);
                }
                view.handle(m).unwrap();
            }
        }
    }

    /// 보는 쪽이 `name` 모니터를, 모든 점이 `value`인 그림으로 보고 있다.
    fn showing(v: &crate::view::View, name: &str, value: u8) -> bool {
        v.monitors().1 == name && !v.fb.pixels.is_empty() && v.fb.pixels.chunks_exact(BPP).all(|p| p == [value, value, value, 255])
    }

    #[test]
    fn a_version_6_viewer_picks_a_monitor_sees_it_and_clicks_land_on_it() {
        let (to_agent, agent_in) = mpsc::channel();
        let (agent_out, from_agent) = mpsc::channel();
        let seen = Arc::new(Mutex::new(Vec::new()));
        to_agent.send(crate::view::View::greeting().encode()).unwrap();
        let agent = thread::spawn({
            let seen = seen.clone();
            move || run(TwoMonitors { chosen: String::new() }, Recorder(seen), NoClipboard, ChanReader(agent_in), ChanWriter(agent_out), Duration::from_millis(1))
        });
        let (mut decoder, mut view, mut cursor) = (Decoder::default(), crate::view::View::default(), None);

        pump(&from_agent, &mut decoder, &mut view, &mut cursor, |v, c| showing(v, "A", 1) && c.is_some());
        assert_eq!(view.agent_version, VERSION);
        assert!(view.can_select_monitor());
        assert_eq!(view.monitors().0, TwoMonitors::list().as_slice());
        assert_eq!((view.fb.width, view.fb.height), (100, 70));
        assert_eq!(cursor, Some(false), "the cursor is over B, which is not the one sent");

        to_agent.send(Message::SelectMonitor("B".into()).encode()).unwrap();
        pump(&from_agent, &mut decoder, &mut view, &mut cursor, |v, c| showing(v, "B", 2) && c == Some(true));
        assert_eq!((view.fb.width, view.fb.height), (120, 80), "the picture is the chosen monitor, in the new rect format");

        // B의 (10, 20)은 바탕화면의 (-110, 10)이다.
        to_agent.send(Message::MouseMove { x: 10, y: 20 }.encode()).unwrap();
        to_agent.send(Message::Bye.encode()).unwrap();
        agent.join().unwrap().unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![Message::MouseMove { x: -110, y: 10 }]);
    }

    #[test]
    fn a_version_5_viewer_keeps_bgra_rects_and_hears_nothing_of_monitors() {
        let (to_agent, agent_in) = mpsc::channel();
        let (agent_out, from_agent) = mpsc::channel();
        to_agent.send(Message::Hello { version: 5, width: 0, height: 0 }.encode()).unwrap();
        let agent = thread::spawn(move || {
            run(TwoMonitors { chosen: String::new() }, Recorder(Default::default()), NoClipboard, ChanReader(agent_in), ChanWriter(agent_out), Duration::from_millis(1))
        });
        let mut decoder = Decoder::default();
        let mut fb = Framebuffer::new(0, 0);
        let (mut version, mut frames) = (0, 0);
        // 첫 화면이 온 뒤로도 모니터 목록(1초마다 살핀다)이 오지 않는지 조금 더 본다.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut quiet_until = None;
        while quiet_until.is_none_or(|q| Instant::now() < q) && Instant::now() < deadline {
            if quiet_until.is_none() && version == 5 && frames > 0 {
                quiet_until = Some(Instant::now() + MONITOR_INTERVAL + Duration::from_millis(300));
            }
            let Ok(chunk) = from_agent.recv_timeout(Duration::from_millis(50)) else { continue };
            for m in decoder.push(&chunk).unwrap() {
                match m {
                    Message::Hello { version: v, width, height } => {
                        version = v;
                        fb = Framebuffer::new(width, height);
                    }
                    Message::Frame { rects } => {
                        rects.iter().for_each(|r| fb.apply(r).unwrap());
                        frames += 1;
                    }
                    Message::Monitors { .. } | Message::SelectMonitor(_) => panic!("a version 5 viewer would hang up on this"),
                    _ => {}
                }
            }
        }
        assert_eq!(version, 5, "spoken to in its own version, not the newest");
        assert!(fb.pixels.chunks_exact(BPP).all(|p| p == [1, 1, 1, 255]), "the primary monitor, as BGRA");
        to_agent.send(Message::Bye.encode()).unwrap();
        agent.join().unwrap().unwrap();
    }

    #[test]
    fn closing_the_viewer_side_stops_the_agent() {
        let (to_agent, agent_in) = mpsc::channel::<Vec<u8>>();
        let (agent_out, _from_agent) = mpsc::channel();
        let agent = thread::spawn(move || {
            run(FakeScreen { n: 0, resize_after: 255 }, Recorder(Default::default()), NoClipboard, ChanReader(agent_in), ChanWriter(agent_out), Duration::from_millis(1))
        });
        drop(to_agent);
        agent.join().unwrap().unwrap();
    }

    struct FakeClipboard {
        local: Arc<Mutex<Option<Content>>>,
        stored: Arc<Mutex<Vec<Content>>>,
        scratch: PathBuf,
    }
    impl Clipboard for FakeClipboard {
        fn poll(&mut self) -> Option<Content> {
            self.local.lock().unwrap().take()
        }
        fn set(&mut self, content: &Content) -> io::Result<()> {
            self.stored.lock().unwrap().push(content.clone());
            Ok(())
        }
        fn scratch(&self) -> PathBuf {
            self.scratch.clone()
        }
    }

    #[test]
    fn the_clipboard_travels_both_ways() {
        let dir = std::env::temp_dir().join(format!("mesh-agent-clip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hello.txt"), "from the agent").unwrap();

        let local = Arc::new(Mutex::new(Some(Content::Text("copied on the agent".into()))));
        let stored = Arc::new(Mutex::new(Vec::new()));
        let clipboard = FakeClipboard { local: local.clone(), stored: stored.clone(), scratch: dir.join("scratch") };
        let (to_agent, agent_in) = mpsc::channel();
        let (agent_out, from_agent) = mpsc::channel();
        let agent = thread::spawn(move || {
            run(FakeScreen { n: 0, resize_after: 255 }, Recorder(Default::default()), clipboard, ChanReader(agent_in), ChanWriter(agent_out), Duration::from_millis(1))
        });

        to_agent.send(Message::ClipText("copied on the viewer".into()).encode()).unwrap();
        to_agent.send(Message::ClipFiles { id: 5, entries: vec![crate::wire::ClipEntry { path: "a.txt".into(), size: 3, dir: false }] }.encode()).unwrap();
        to_agent.send(Message::FileChunk { id: 5, index: 0, offset: 0, data: b"abc".to_vec() }.encode()).unwrap();

        let mut decoder = Decoder::default();
        let mut texts = Vec::new();
        let mut offers = Vec::new();
        let mut chunks = Vec::new();
        let mut files_set = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && (texts.is_empty() || !files_set) {
            if let Ok(chunk) = from_agent.recv_timeout(Duration::from_millis(50)) {
                for m in decoder.push(&chunk).unwrap() {
                    match m {
                        Message::ClipText(t) => texts.push(t),
                        Message::ClipFiles { entries, .. } => offers.push(entries),
                        Message::FileChunk { data, .. } => chunks.push(data),
                        _ => {}
                    }
                }
            }
            files_set = stored.lock().unwrap().iter().any(|c| matches!(c, Content::Files(_)));
        }
        assert_eq!(texts, vec!["copied on the agent".to_string()]);

        *local.lock().unwrap() = Some(Content::Files(vec![dir.join("hello.txt")]));
        let deadline = Instant::now() + Duration::from_secs(5);
        while chunks.is_empty() && Instant::now() < deadline {
            if let Ok(chunk) = from_agent.recv_timeout(Duration::from_millis(50)) {
                for m in decoder.push(&chunk).unwrap() {
                    match m {
                        Message::ClipFiles { entries, .. } => offers.push(entries),
                        Message::FileChunk { data, .. } => chunks.push(data),
                        _ => {}
                    }
                }
            }
        }
        assert_eq!(offers.last().unwrap()[0].path, "hello.txt");
        assert_eq!(chunks, vec![b"from the agent".to_vec()]);

        to_agent.send(Message::Bye.encode()).unwrap();
        agent.join().unwrap().unwrap();
        let stored = stored.lock().unwrap();
        assert_eq!(stored[0], Content::Text("copied on the viewer".into()));
        let Content::Files(paths) = &stored[1] else { panic!("files were set") };
        assert_eq!(std::fs::read(&paths[0]).unwrap(), b"abc");
    }

    #[test]
    fn a_viewer_that_acknowledges_is_not_sent_more_than_a_few_frames_ahead() {
        let (to_agent, agent_in) = mpsc::channel();
        let (agent_out, from_agent) = mpsc::channel();
        let agent = thread::spawn(move || {
            run(FakeScreen { n: 0, resize_after: 255 }, Recorder(Default::default()), NoClipboard, ChanReader(agent_in), ChanWriter(agent_out), Duration::from_millis(1))
        });
        let count_frames = |decoder: &mut Decoder, wait: Duration| {
            let mut frames = 0;
            let until = Instant::now() + wait;
            while Instant::now() < until {
                if let Ok(chunk) = from_agent.recv_timeout(Duration::from_millis(20)) {
                    frames += decoder.push(&chunk).unwrap().iter().filter(|m| matches!(m, Message::Frame { .. })).count();
                }
            }
            frames
        };
        let mut decoder = Decoder::default();
        to_agent.send(Message::Ack.encode()).unwrap();
        // The frames sent before the first acknowledgement arrived are not paced; after them the agent must stall.
        count_frames(&mut decoder, Duration::from_millis(300));
        let stalled = count_frames(&mut decoder, Duration::from_millis(300));
        assert!(stalled <= 1, "{stalled} frames went out with none acknowledged");
        to_agent.send(Message::Ack.encode()).unwrap();
        to_agent.send(Message::Ack.encode()).unwrap();
        // Generous: on a loaded machine the released frames can take longer than 300 ms to come out, and the pacing, not the clock, is what is checked.
        let more = count_frames(&mut decoder, Duration::from_millis(1000));
        assert!((1..=3).contains(&more), "two acks should release about two more frames, got {more}");
        to_agent.send(Message::Bye.encode()).unwrap();
        agent.join().unwrap().unwrap();
    }
}
