//! Sumunjang Remote 보기: 원격 데스크톱(`term-remote`, `sumunjang-remote` 프로토콜)을 앱 안 canvas에 그린다.
//!
//! - 연결: `term-proto-remote`가 SSH로 대상에 붙어 에이전트를 실행하거나(`agentPort` 0) 이미 떠 있는 에이전트의
//!   loopback 포트로 들어간다. 인증과 암호화는 SSH가 맡는다.
//! - 화면: 에이전트가 보낸 메시지를 `term_remote::view::View`로 풀어 BGRA 화면을 유지하고, 바뀐 부분을
//!   RDP와 같은 프레임 형식(`crate::desktop`)으로 보낸다. 커서는 원격 모양을 그리지 않고 이 컴퓨터의 커서를 쓴다.
//! - 크기: 화면 영역의 장치 픽셀을 `View` 메시지로 알린다. 에이전트는 그보다 큰 화면을 줄여서 보낸다(링크가 느리면
//!   더 줄인다). 크기가 바뀌는 `Hello`는 그리지 않고, 뒤따르는 전체 화면 프레임이 새 크기로 앞 그림을 바꾼다.
//!   원격 모니터의 해상도는 바꾸지 않는다(다른 사람이 보고 있을 수 있는 실제 화면이다).
//! - 클립보드: 이 컴퓨터의 클립보드(`crate::clipboard`)를 원격과 양쪽으로 맞춘다. 글자는 바로, 파일은 복사한 순간
//!   조각으로 보내 원격에서 붙여넣을 수 있게 한다(`term_remote::agent::ClipSync`, 에이전트와 같은 규칙).
//!   화면에 끌어다 놓은 파일도 같은 길로 보낸다.
//! - 바깥 제어: 마지막으로 쓴 세션에 글자·키·클립보드·파일을 보낼 수 있다(`sumunjang-app remote ...`, [`crate::remote_cli`]).

use crate::desktop::{frame_from_bgra, scancode, FrameSink, InputEvent};
use term_remote::agent::ClipSync;
use term_remote::clip::Content;
use term_remote::view::View;
use term_remote::wire::{Button, Decoder, Message};
use term_session::{Control, Stream};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::time::Duration;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SumunjangError {
    #[error("Sumunjang Remote 세션이 없습니다: {0}")]
    NoSession(u64),
    #[error("열린 Sumunjang Remote 세션이 없습니다")]
    NoActive,
}

enum Cmd {
    Input(Vec<InputEvent>),
    View { width: u32, height: u32 },
    /// 원격에서 글자를 그대로 친다(키보드 배치와 상관없이).
    Text(String),
    /// 원격 클립보드에 글자를 넣는다.
    Clip(String),
    /// 파일·폴더를 원격 클립보드로 보낸다. 원격에서 붙여넣으면 나온다.
    Files(Vec<PathBuf>),
    /// 이 이름의 원격 모니터를 보인다.
    SelectMonitor(String),
    Close,
}

pub struct SumunjangService {
    sessions: Arc<Mutex<HashMap<u64, mpsc::UnboundedSender<Cmd>>>>,
    next: AtomicU64,
    /// 마지막으로 열거나 입력을 받은 세션. 바깥 제어가 이 세션에 보낸다.
    last: Arc<AtomicU64>,
}

impl Default for SumunjangService {
    fn default() -> Self {
        // RDP 세션 번호(1 << 32부터)와 겹치지 않게 한다.
        Self { sessions: Arc::new(Mutex::new(HashMap::new())), next: AtomicU64::new(2 << 32), last: Arc::new(AtomicU64::new(0)) }
    }
}

impl SumunjangService {
    /// 열린 스트림으로 보기를 시작한다. `width`·`height`: 화면 영역의 장치 픽셀.
    pub fn start(&self, stream: Stream, width: u32, height: u32, sink: Box<dyn FrameSink>) -> u64 {
        let (tx, rx) = mpsc::unbounded_channel();
        let sid = self.next.fetch_add(1, Ordering::Relaxed);
        self.sessions.lock().unwrap().insert(sid, tx);
        self.last.store(sid, Ordering::Relaxed);
        let sessions = self.sessions.clone();
        tauri::async_runtime::spawn(async move {
            let r = run(stream, rx, sink.as_ref(), width, height).await;
            sessions.lock().unwrap().remove(&sid);
            if let Err(e) = &r {
                tracing::warn!(error = %e, "Sumunjang Remote 세션이 끝났습니다");
            }
            sink.closed(r.err());
        });
        sid
    }

    fn send(&self, sid: u64, cmd: Cmd) -> Result<(), SumunjangError> {
        let sessions = self.sessions.lock().unwrap();
        let tx = sessions.get(&sid).ok_or(SumunjangError::NoSession(sid))?;
        let _ = tx.send(cmd);
        Ok(())
    }

    pub fn input(&self, sid: u64, events: Vec<InputEvent>) -> Result<(), SumunjangError> {
        self.send(sid, Cmd::Input(events))?;
        self.last.store(sid, Ordering::Relaxed);
        Ok(())
    }

    pub fn send_files(&self, sid: u64, paths: Vec<PathBuf>) -> Result<(), SumunjangError> {
        self.send(sid, Cmd::Files(paths))
    }

    /// 바깥 제어가 보낼 세션: 마지막으로 쓴 세션이 아직 열려 있으면 그것, 아니면 열린 것 하나.
    fn active(&self) -> Result<u64, SumunjangError> {
        let sessions = self.sessions.lock().unwrap();
        let last = self.last.load(Ordering::Relaxed);
        if sessions.contains_key(&last) {
            return Ok(last);
        }
        sessions.keys().max().copied().ok_or(SumunjangError::NoActive)
    }

    pub fn active_input(&self, events: Vec<InputEvent>) -> Result<(), SumunjangError> {
        self.send(self.active()?, Cmd::Input(events))
    }

    pub fn active_text(&self, text: String) -> Result<(), SumunjangError> {
        self.send(self.active()?, Cmd::Text(text))
    }

    pub fn active_clip(&self, text: String) -> Result<(), SumunjangError> {
        self.send(self.active()?, Cmd::Clip(text))
    }

    pub fn active_files(&self, paths: Vec<PathBuf>) -> Result<(), SumunjangError> {
        self.send(self.active()?, Cmd::Files(paths))
    }

    pub fn select_monitor(&self, sid: u64, name: String) -> Result<(), SumunjangError> {
        self.send(sid, Cmd::SelectMonitor(name))
    }

    pub fn resize(&self, sid: u64, width: u32, height: u32) -> Result<(), SumunjangError> {
        self.send(sid, Cmd::View { width, height })
    }

    pub fn close(&self, sid: u64) {
        if let Some(tx) = self.sessions.lock().unwrap().remove(&sid) {
            let _ = tx.send(Cmd::Close);
        }
    }
}

/// 눌린 키와 버튼. 포커스를 잃으면(`ReleaseAll`) 모두 뗀다.
#[derive(Default)]
pub struct Pressed {
    keys: BTreeSet<(bool, u8)>,
    buttons: BTreeSet<u8>,
}

fn button(b: u8) -> Option<Button> {
    match b {
        0 => Some(Button::Left),
        1 => Some(Button::Middle),
        2 => Some(Button::Right),
        _ => None,
    }
}

/// 화면 입력 → 에이전트에 보낼 메시지. 모르는 키와 버튼은 버린다.
pub fn messages(ev: &InputEvent, pressed: &mut Pressed) -> Vec<Message> {
    match ev {
        InputEvent::Move { x, y } => vec![Message::MouseMove { x: i32::from(*x), y: i32::from(*y) }],
        InputEvent::Button { button: b, down } => match button(*b) {
            Some(btn) => {
                if *down {
                    pressed.buttons.insert(*b);
                } else {
                    pressed.buttons.remove(b);
                }
                vec![Message::MouseButton { button: btn, down: *down }]
            }
            None => vec![],
        },
        // 둘 다 한 칸 120, 위·오른쪽이 양수다.
        InputEvent::Wheel { vertical: true, units } => vec![Message::Wheel { dx: 0, dy: i32::from(*units) }],
        InputEvent::Wheel { vertical: false, units } => vec![Message::Wheel { dx: i32::from(*units), dy: 0 }],
        InputEvent::Key { code, down } => match scancode(code) {
            Some((extended, sc)) => {
                if *down {
                    pressed.keys.insert((extended, sc));
                } else {
                    pressed.keys.remove(&(extended, sc));
                }
                vec![Message::Key { scancode: u16::from(sc), extended, down: *down }]
            }
            None => vec![],
        },
        InputEvent::ReleaseAll => {
            let keys = std::mem::take(&mut pressed.keys).into_iter().map(|(extended, sc)| Message::Key { scancode: u16::from(sc), extended, down: false });
            let buttons = std::mem::take(&mut pressed.buttons).into_iter().filter_map(button).map(|b| Message::MouseButton { button: b, down: false });
            keys.chain(buttons).collect()
        }
        InputEvent::Cad => vec![Message::Sas],
    }
}

async fn write(control: &Arc<dyn Control>, m: &Message) -> Result<(), String> {
    control.write(&m.encode()).await.map_err(|e| format!("송신 실패: {e}"))
}

/// 메시지가 바꿀 화면 영역. `None`: 화면 전체(크기가 바뀜). 그림과 상관없는 메시지는 빈 목록.
fn touched(m: &Message) -> Option<Vec<(u32, u32, u32, u32)>> {
    match m {
        Message::Hello { .. } => None,
        Message::Frame { rects } => Some(rects.iter().map(|r| (r.x, r.y, r.w, r.h)).collect()),
        Message::CopyRect { x, y, w, h, .. } => Some(vec![(*x, *y, *w, *h)]),
        _ => Some(vec![]),
    }
}

fn monitor_info(m: &term_remote::wire::Monitor) -> crate::commands::MonitorInfo {
    crate::commands::MonitorInfo { name: m.name.clone(), x: m.x, y: m.y, w: m.w, h: m.h, primary: m.primary }
}

/// 사각형들을 덮는 사각형.
fn bounds(rects: &[(u32, u32, u32, u32)]) -> Option<(u32, u32, u32, u32)> {
    let x0 = rects.iter().map(|r| r.0).min()?;
    let y0 = rects.iter().map(|r| r.1).min()?;
    let x1 = rects.iter().map(|r| r.0.saturating_add(r.2)).max()?;
    let y1 = rects.iter().map(|r| r.1.saturating_add(r.3)).max()?;
    Some((x0, y0, x1 - x0, y1 - y0))
}

/// 클립보드를 살피는 간격. 파일 조각도 이 간격마다 [`CHUNKS_PER_TICK`]개씩 보낸다(화면을 막지 않게).
const CLIP_TICK: Duration = Duration::from_millis(50);
/// 한 번에 보낼 파일 조각(32 KiB씩). 50ms마다 2 MiB, 초당 최대 40 MiB.
const CHUNKS_PER_TICK: usize = 64;

/// 이 컴퓨터 클립보드와 원격 사이에서 오가는 것.
struct ClipBridge {
    board: Box<dyn term_remote::agent::Clipboard>,
    sync: ClipSync,
    /// 처음 살필 때: 접속 전에 복사해 둔 글자만 보낸다(예전에 복사한 큰 폴더가 접속하자마자 넘어가지 않게).
    first: bool,
    /// 보내는 파일 묶음이 있으면 그 개수(다 보내면 알린다).
    sending: Option<usize>,
}

impl ClipBridge {
    fn new() -> Self {
        Self { board: crate::clipboard::system(), sync: ClipSync::default(), first: true, sending: None }
    }

    /// 보낼 파일을 정한다. 성공하면 원격에 알리는 메시지.
    fn offer_files(&mut self, paths: Vec<PathBuf>) -> Option<Message> {
        let n = paths.len();
        let m = self.sync.local_change(Content::Files(paths));
        self.sending = m.as_ref().map(|_| n);
        m
    }
}

async fn run(stream: Stream, mut rx: mpsc::UnboundedReceiver<Cmd>, sink: &dyn FrameSink, width: u32, height: u32) -> Result<(), String> {
    let control = stream.control;
    let mut output = stream.output;
    write(&control, &View::greeting()).await?;
    write(&control, &Message::View { width, height }).await?;
    let mut decoder = Decoder::default();
    let mut view = View::default();
    let mut pressed = Pressed::default();
    let mut buf = vec![0u8; 64 * 1024];
    let mut clip = ClipBridge::new();
    let mut tick = tokio::time::interval(CLIP_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            r = output.read(&mut buf) => {
                let n = r.map_err(|e| format!("수신 실패: {e}"))?;
                if n == 0 {
                    return Ok(());
                }
                for m in decoder.push(&buf[..n]).map_err(|e| format!("에이전트 응답 형식 오류: {e}"))? {
                    match m {
                        Message::Bye => return Ok(()),
                        Message::Notice(ref text) => tracing::info!(notice = %text, "Sumunjang Remote 에이전트 알림"),
                        Message::ClipText(_) | Message::ClipFiles { .. } | Message::FileChunk { .. } => {
                            let files = matches!(m, Message::ClipFiles { .. });
                            clip.sync.incoming(clip.board.as_mut(), m);
                            if files {
                                sink.notice("원격에서 복사한 파일을 받는 중입니다. 다 받으면 붙여넣을 수 있습니다".into());
                            }
                            continue;
                        }
                        _ => {}
                    }
                    let area = touched(&m);
                    let out = view.handle(m).map_err(|e| format!("화면 처리 실패: {e}"))?;
                    if out.monitors {
                        let (list, current) = view.monitors();
                        sink.monitors(list.iter().map(monitor_info).collect(), current.to_owned());
                    }
                    let fb = &view.fb;
                    let rect = match area {
                        // 크기가 바뀌었다(`Hello`): 새 화면은 아직 비어 있고, 에이전트가 바로 뒤에 화면 전체를 보낸다.
                        // 빈 화면을 그리면 그 프레임이 올 때까지 검게 깜빡이므로 앞 그림을 그대로 둔다.
                        None => None,
                        Some(rects) => bounds(&rects),
                    };
                    if let Some((x, y, w, h)) = rect {
                        if let Some(f) = frame_from_bgra(&fb.pixels, fb.width, fb.height, x, y, w, h) {
                            sink.frame(f);
                        }
                    }
                    for reply in &out.reply {
                        write(&control, reply).await?;
                    }
                }
            }
            cmd = rx.recv() => match cmd {
                Some(Cmd::Input(events)) => {
                    for ev in &events {
                        for m in messages(ev, &mut pressed) {
                            write(&control, &m).await?;
                        }
                    }
                }
                Some(Cmd::View { width, height }) => write(&control, &Message::View { width, height }).await?,
                Some(Cmd::Text(text)) => write(&control, &Message::Text(text)).await?,
                Some(Cmd::Clip(text)) => write(&control, &Message::ClipText(text)).await?,
                // 모르는 메시지에 끊는 옛 에이전트(버전 6 전)에는 보내지 않는다. 그런 에이전트는 모니터 목록도 보내지 않는다.
                Some(Cmd::SelectMonitor(name)) if view.can_select_monitor() => write(&control, &Message::SelectMonitor(name)).await?,
                Some(Cmd::SelectMonitor(_)) => {}
                Some(Cmd::Files(paths)) => match clip.offer_files(paths) {
                    Some(m) => {
                        write(&control, &m).await?;
                        sink.notice("파일을 원격 클립보드로 보내는 중입니다".into());
                    }
                    None => sink.notice("파일을 보낼 수 없습니다(없는 파일이거나 1 GiB·2만 개를 넘습니다)".into()),
                },
                Some(Cmd::Close) | None => {
                    let _ = write(&control, &Message::Bye).await;
                    control.close().await;
                    return Ok(());
                }
            },
            _ = tick.tick() => {
                if let Some(content) = clip.board.poll() {
                    let first = std::mem::replace(&mut clip.first, false);
                    let m = match content {
                        Content::Files(_) if first => None,
                        Content::Files(paths) => clip.offer_files(paths),
                        text => clip.sync.local_change(text),
                    };
                    if let Some(m) = m {
                        write(&control, &m).await?;
                    }
                }
                let mut sent = 0;
                while sent < CHUNKS_PER_TICK {
                    let Some(m) = clip.sync.next_chunk() else { break };
                    write(&control, &m).await?;
                    sent += 1;
                }
                if sent < CHUNKS_PER_TICK {
                    if let Some(n) = clip.sending.take() {
                        sink.notice(format!("파일 {n}개를 보냈습니다. 원격에서 Ctrl+V로 붙여넣으세요"));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_becomes_messages_and_release_all_lifts_what_is_down() {
        let mut p = Pressed::default();
        assert_eq!(messages(&InputEvent::Move { x: 3, y: 4 }, &mut p), vec![Message::MouseMove { x: 3, y: 4 }]);
        assert_eq!(messages(&InputEvent::Key { code: "KeyA".into(), down: true }, &mut p), vec![Message::Key { scancode: 0x1E, extended: false, down: true }]);
        messages(&InputEvent::Button { button: 2, down: true }, &mut p);
        assert!(messages(&InputEvent::Button { button: 4, down: true }, &mut p).is_empty(), "뒤로·앞으로 버튼은 없다");
        assert_eq!(
            messages(&InputEvent::ReleaseAll, &mut p),
            vec![Message::Key { scancode: 0x1E, extended: false, down: false }, Message::MouseButton { button: Button::Right, down: false }]
        );
        assert!(messages(&InputEvent::ReleaseAll, &mut p).is_empty());
        assert_eq!(messages(&InputEvent::Wheel { vertical: true, units: -120 }, &mut p), vec![Message::Wheel { dx: 0, dy: -120 }]);
        assert_eq!(messages(&InputEvent::Cad, &mut p), vec![Message::Sas]);
    }

    #[test]
    fn touched_area() {
        assert_eq!(touched(&Message::Hello { version: 5, width: 10, height: 10 }), None);
        assert_eq!(bounds(&touched(&Message::CopyRect { sx: 0, sy: 0, x: 2, y: 3, w: 4, h: 5 }).unwrap()), Some((2, 3, 4, 5)));
        assert_eq!(bounds(&[(0, 0, 2, 2), (5, 5, 1, 1)]), Some((0, 0, 6, 6)));
        assert_eq!(touched(&Message::Ack), Some(vec![]));
    }
}
