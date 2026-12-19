//! The bytes of a remote-desktop session. Both directions are a stream of messages, each
//! `u32 length | u8 type | payload` with big-endian integers, so it rides any ordered byte pipe such as an SSH
//! channel and a reader can resync nowhere: a malformed message ends the session.

/// Bumped when a message changes shape. The viewer refuses a different major version.
/// 2 added `View`; a viewer that knows only 1 still reads everything an agent sends except that it refuses the version.
/// 3 added `Ack`, the clipboard messages, `Sas`, `Resolution` and `Notice`. A viewer that never sends `Ack` is sent frames without pacing.
/// 4 added `Version` and the `Update*` messages. A viewer sends them only to an agent that announced 4: an older agent
/// ends the session on a message it does not know.
/// 5 added `CursorShape`, `CursorPos` and `CopyRect`. 버전 4까지의 보는 쪽은 Hello의 버전이 자기보다 높으면 세션을 끝내므로,
/// 에이전트는 먼저 [`LEGACY_VERSION`]을 알리고, 보는 쪽이 자기 `Hello`(버전 5 이상, 크기 0)를 보내 온 뒤에야
/// 버전 5의 `Hello`를 다시 보내고 새 메시지를 쓴다. 버전 4 에이전트는 보는 쪽의 `Hello`를 입력이 아닌 메시지로 보고
/// 무시하므로, 새 보는 쪽은 처음부터 보내도 된다.
///
/// 6: 사각형을 알파 없이 예측해 압축한다([`crate::codec::RectFormat`]). 모니터 목록(`Monitors`)과 고르기(`SelectMonitor`).
/// 에이전트는 보는 쪽과 자기 버전 중 낮은 것으로 말한다. 버전 5 보는 쪽에는 지금까지처럼 주 모니터를 BGRA로 보낸다.
pub const VERSION: u16 = 6;

/// 보는 쪽이 자기 버전을 알리기 전까지 에이전트가 알리는 버전.
pub const LEGACY_VERSION: u16 = 4;

/// Larger than any real frame, small enough that a corrupt length cannot make the reader allocate gigabytes.
pub const MAX_MESSAGE: usize = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WireError {
    #[error("message of {0} bytes is larger than the {MAX_MESSAGE} byte limit")]
    TooLarge(usize),
    #[error("unknown message type {0}")]
    UnknownType(u8),
    #[error("message type {0} is truncated or malformed")]
    Malformed(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Button {
    Left,
    Middle,
    Right,
}

impl Button {
    fn code(self) -> u8 {
        match self {
            Button::Left => 0,
            Button::Middle => 1,
            Button::Right => 2,
        }
    }

    fn from_code(c: u8) -> Option<Button> {
        Some(match c {
            0 => Button::Left,
            1 => Button::Middle,
            2 => Button::Right,
            _ => return None,
        })
    }
}

/// One file or folder offered through the clipboard. `path` is relative to the offered root, with `/` separators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipEntry {
    pub path: String,
    pub size: u64,
    pub dir: bool,
}

/// A changed part of the screen. `data` is deflate-compressed pixels in the form the announced version uses
/// ([`crate::codec::RectFormat`]): raw BGRA before 6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub data: Vec<u8>,
}

/// 커서 모양. `bgra`는 압축하지 않은 `w * h * 4` 바이트, 투명도는 알파로.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorImage {
    pub hot_x: u16,
    pub hot_y: u16,
    pub w: u16,
    pub h: u16,
    pub bgra: Vec<u8>,
}

/// 바탕화면에 붙은 모니터 하나(6). 좌표는 Windows 바탕화면 기준이고, 주 모니터의 왼쪽 위가 0,0이다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Monitor {
    /// 장치 이름(예: `\\.\DISPLAY2`). 모니터를 가리키는 값으로 쓴다.
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
    pub primary: bool,
}

/// 한 번에 알리는 모니터 수의 상한.
pub const MAX_MONITORS: usize = 16;

/// 커서 이미지 한 변의 상한.
pub const MAX_CURSOR: u16 = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Viewer to agent too, since 5: the viewer's version, with `width` and `height` 0.
    /// Agent to viewer, first and again whenever the screen size changes. A viewer starts from a blank screen.
    Hello { version: u16, width: u32, height: u32 },
    /// Agent to viewer: the parts of the screen that changed since the previous frame.
    Frame { rects: Vec<Rect> },
    /// Viewer to agent. Coordinates are screen pixels in the size last announced by `Hello`.
    MouseMove { x: i32, y: i32 },
    MouseButton { button: Button, down: bool },
    /// One wheel notch is 120, as Windows counts; positive is away from the user / to the right.
    Wheel { dx: i32, dy: i32 },
    /// A physical key by scancode, so layouts and modifiers behave as on the remote machine.
    Key { scancode: u16, extended: bool, down: bool },
    /// Characters to type as-is, for input a scancode cannot express.
    Text(String),
    /// Either side is done; the other should close.
    Bye,
    /// Viewer to agent: the most pixels the viewer can show. The agent may then announce a smaller screen with a new
    /// `Hello` and send that, so the picture is shrunk where it is sharp rather than squeezed by the viewer.
    View { width: u32, height: u32 },
    /// Viewer to agent: one frame has been drawn. The agent keeps only a few frames in flight, so a slow link
    /// delays the picture by a few frames instead of by everything queued behind it. A viewer also sends one after
    /// each `Hello`, which tells the agent it paces.
    Ack,
    /// Either direction: the sender's clipboard now holds this text.
    ClipText(String),
    /// Either direction: the sender's clipboard now holds these files. `entries[i]` is sent as `FileChunk`s with
    /// `index == i`; the receiver puts them on its clipboard once every byte has arrived.
    ClipFiles { id: u32, entries: Vec<ClipEntry> },
    /// Either direction: bytes of one offered file, in order.
    FileChunk { id: u32, index: u32, offset: u64, data: Vec<u8> },
    /// Viewer to agent: press Ctrl+Alt+Del, which no ordinary key event can do.
    Sas,
    /// Viewer to agent: switch the shared monitor to the supported mode that fits this many pixels best, so the
    /// picture is sent at the size the viewer shows it. `0 x 0` puts the original mode back. The mode is also put
    /// back when the viewer leaves.
    Resolution { width: u32, height: u32 },
    /// Agent to viewer: something the viewer asked for could not be done, in words for the user.
    Notice(String),
    /// Either direction: the sender's Sumunjang version, such as `0.3.0`. The viewer sends its own first; the agent answers with its.
    Version(String),
    /// Viewer to agent: a newer agent program follows as `UpdateChunk`s, signed with the Sumunjang release key.
    UpdateOffer {
        version: String,
        size: u64,
        sha256: [u8; 32],
        signature: [u8; 64],
    },
    /// Viewer to agent: the next bytes of the offered program, in order.
    UpdateChunk {
        offset: u64,
        data: Vec<u8>,
    },
    /// Viewer to agent: every byte of the offered program has been sent.
    UpdateEnd,
    /// Agent to viewer: where an update stands. After `Installed` the agent ends the session and restarts.
    UpdateStatus {
        stage: UpdateStage,
        text: String,
    },
    /// Agent to viewer (5): 커서 모양 `id`. 보는 쪽은 기억해 두고 `CursorPos`가 가리키면 그린다. 화면 그림에는 커서가 없다.
    CursorShape { id: u32, image: CursorImage },
    /// Agent to viewer (5): 커서가 지금 있는 곳(보낸 그림의 좌표)과 모양. 프레임이 밀려도 따로 바로 간다.
    CursorPos { x: i32, y: i32, visible: bool, id: u32 },
    /// Agent to viewer (5): 보는 쪽 화면의 `(sx, sy)` `w x h`를 `(x, y)`로 옮긴다(스크롤). 바로 뒤 `Frame`이 나머지를 채운다.
    CopyRect { sx: u32, sy: u32, x: u32, y: u32, w: u32, h: u32 },
    /// Agent to viewer (6): 바탕화면의 모니터들과 지금 보내는 모니터의 이름. 처음 화면 앞에, 그리고 바뀔 때마다 보낸다.
    Monitors { list: Vec<Monitor>, current: String },
    /// Viewer to agent (6): 이 이름의 모니터를 보낸다. 없는 이름이면 주 모니터.
    SelectMonitor(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateStage {
    /// The offer was refused; `text` says why (not newer, not signed, no room).
    Refused,
    /// The offer is accepted and the program may be sent.
    Ready,
    /// The program is in place and the agent is about to restart.
    Installed,
    /// Something failed after the offer was accepted.
    Failed,
}

impl UpdateStage {
    fn code(self) -> u8 {
        match self {
            UpdateStage::Refused => 0,
            UpdateStage::Ready => 1,
            UpdateStage::Installed => 2,
            UpdateStage::Failed => 3,
        }
    }

    fn from_code(c: u8) -> Option<UpdateStage> {
        Some(match c {
            0 => UpdateStage::Refused,
            1 => UpdateStage::Ready,
            2 => UpdateStage::Installed,
            3 => UpdateStage::Failed,
            _ => return None,
        })
    }
}

const T_HELLO: u8 = 1;
const T_FRAME: u8 = 2;
const T_MOUSE_MOVE: u8 = 3;
const T_MOUSE_BUTTON: u8 = 4;
const T_WHEEL: u8 = 5;
const T_KEY: u8 = 6;
const T_TEXT: u8 = 7;
const T_BYE: u8 = 8;
const T_VIEW: u8 = 9;
const T_ACK: u8 = 10;
const T_CLIP_TEXT: u8 = 11;
const T_CLIP_FILES: u8 = 12;
const T_FILE_CHUNK: u8 = 13;
const T_SAS: u8 = 14;
const T_RESOLUTION: u8 = 15;
const T_NOTICE: u8 = 16;
const T_VERSION: u8 = 17;
const T_UPDATE_OFFER: u8 = 18;
const T_UPDATE_CHUNK: u8 = 19;
const T_UPDATE_END: u8 = 20;
const T_UPDATE_STATUS: u8 = 21;
const T_CURSOR_SHAPE: u8 = 22;
const T_CURSOR_POS: u8 = 23;
const T_COPY_RECT: u8 = 24;
const T_MONITORS: u8 = 25;
const T_SELECT_MONITOR: u8 = 26;

/// A version text is short; a long one is not a version.
const MAX_VERSION: usize = 64;

/// Longest path or text field a message may carry, well under `MAX_MESSAGE`.
const MAX_PATH: usize = 4096;

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        let kind = match self {
            Message::Hello { version, width, height } => {
                body.extend(version.to_be_bytes());
                body.extend(width.to_be_bytes());
                body.extend(height.to_be_bytes());
                T_HELLO
            }
            Message::Frame { rects } => {
                body.extend((rects.len() as u32).to_be_bytes());
                for r in rects {
                    for v in [r.x, r.y, r.w, r.h, r.data.len() as u32] {
                        body.extend(v.to_be_bytes());
                    }
                    body.extend(&r.data);
                }
                T_FRAME
            }
            Message::MouseMove { x, y } => {
                body.extend(x.to_be_bytes());
                body.extend(y.to_be_bytes());
                T_MOUSE_MOVE
            }
            Message::MouseButton { button, down } => {
                body.push(button.code());
                body.push(*down as u8);
                T_MOUSE_BUTTON
            }
            Message::Wheel { dx, dy } => {
                body.extend(dx.to_be_bytes());
                body.extend(dy.to_be_bytes());
                T_WHEEL
            }
            Message::Key { scancode, extended, down } => {
                body.extend(scancode.to_be_bytes());
                body.push(*extended as u8);
                body.push(*down as u8);
                T_KEY
            }
            Message::Text(s) => {
                body.extend(s.as_bytes());
                T_TEXT
            }
            Message::Bye => T_BYE,
            Message::View { width, height } => {
                body.extend(width.to_be_bytes());
                body.extend(height.to_be_bytes());
                T_VIEW
            }
            Message::Ack => T_ACK,
            Message::Sas => T_SAS,
            Message::Notice(s) => {
                body.extend(s.as_bytes());
                T_NOTICE
            }
            Message::Resolution { width, height } => {
                body.extend(width.to_be_bytes());
                body.extend(height.to_be_bytes());
                T_RESOLUTION
            }
            Message::ClipText(s) => {
                body.extend(s.as_bytes());
                T_CLIP_TEXT
            }
            Message::ClipFiles { id, entries } => {
                body.extend(id.to_be_bytes());
                body.extend((entries.len() as u32).to_be_bytes());
                for e in entries {
                    body.push(e.dir as u8);
                    body.extend(e.size.to_be_bytes());
                    body.extend((e.path.len() as u16).to_be_bytes());
                    body.extend(e.path.as_bytes());
                }
                T_CLIP_FILES
            }
            Message::FileChunk { id, index, offset, data } => {
                body.extend(id.to_be_bytes());
                body.extend(index.to_be_bytes());
                body.extend(offset.to_be_bytes());
                body.extend(data);
                T_FILE_CHUNK
            }
            Message::Version(v) => {
                body.extend(v.as_bytes());
                T_VERSION
            }
            Message::UpdateOffer {
                version,
                size,
                sha256,
                signature,
            } => {
                body.push(version.len() as u8);
                body.extend(version.as_bytes());
                body.extend(size.to_be_bytes());
                body.extend(sha256);
                body.extend(signature);
                T_UPDATE_OFFER
            }
            Message::UpdateChunk { offset, data } => {
                body.extend(offset.to_be_bytes());
                body.extend(data);
                T_UPDATE_CHUNK
            }
            Message::UpdateEnd => T_UPDATE_END,
            Message::UpdateStatus { stage, text } => {
                body.push(stage.code());
                body.extend(text.as_bytes());
                T_UPDATE_STATUS
            }
            Message::CursorShape { id, image } => {
                body.extend(id.to_be_bytes());
                for v in [image.hot_x, image.hot_y, image.w, image.h] {
                    body.extend(v.to_be_bytes());
                }
                body.extend(&image.bgra);
                T_CURSOR_SHAPE
            }
            Message::CursorPos { x, y, visible, id } => {
                body.extend(x.to_be_bytes());
                body.extend(y.to_be_bytes());
                body.push(*visible as u8);
                body.extend(id.to_be_bytes());
                T_CURSOR_POS
            }
            Message::CopyRect { sx, sy, x, y, w, h } => {
                for v in [sx, sy, x, y, w, h] {
                    body.extend(v.to_be_bytes());
                }
                T_COPY_RECT
            }
            Message::Monitors { list, current } => {
                body.extend((list.len() as u32).to_be_bytes());
                for m in list {
                    body.extend(m.x.to_be_bytes());
                    body.extend(m.y.to_be_bytes());
                    body.extend(m.w.to_be_bytes());
                    body.extend(m.h.to_be_bytes());
                    body.push(m.primary as u8);
                    body.extend((m.name.len() as u16).to_be_bytes());
                    body.extend(m.name.as_bytes());
                }
                body.extend(current.as_bytes());
                T_MONITORS
            }
            Message::SelectMonitor(name) => {
                body.extend(name.as_bytes());
                T_SELECT_MONITOR
            }
        };
        let mut out = Vec::with_capacity(body.len() + 5);
        out.extend(((body.len() + 1) as u32).to_be_bytes());
        out.push(kind);
        out.extend(body);
        out
    }

    fn decode(kind: u8, body: &[u8]) -> Result<Message, WireError> {
        let bad = || WireError::Malformed(kind);
        let mut r = Reader { buf: body, kind };
        let msg = match kind {
            T_HELLO => Message::Hello {
                version: r.u16()?,
                width: r.u32()?,
                height: r.u32()?,
            },
            T_FRAME => {
                let n = r.u32()? as usize;
                // A rect needs at least its 20 byte header, which bounds how many a short body can claim.
                if n > body.len() / 20 {
                    return Err(bad());
                }
                let mut rects = Vec::with_capacity(n);
                for _ in 0..n {
                    let (x, y, w, h, len) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?, r.u32()? as usize);
                    rects.push(Rect { x, y, w, h, data: r.take(len)?.to_vec() });
                }
                Message::Frame { rects }
            }
            T_VIEW => Message::View { width: r.u32()?, height: r.u32()? },
            T_MOUSE_MOVE => Message::MouseMove { x: r.i32()?, y: r.i32()? },
            T_MOUSE_BUTTON => Message::MouseButton {
                button: Button::from_code(r.u8()?).ok_or_else(bad)?,
                down: r.u8()? != 0,
            },
            T_WHEEL => Message::Wheel { dx: r.i32()?, dy: r.i32()? },
            T_KEY => Message::Key {
                scancode: r.u16()?,
                extended: r.u8()? != 0,
                down: r.u8()? != 0,
            },
            T_TEXT => Message::Text(r.text()?),
            T_CLIP_TEXT => Message::ClipText(r.text()?),
            T_BYE => Message::Bye,
            T_ACK => Message::Ack,
            T_NOTICE => Message::Notice(r.text()?),
            T_RESOLUTION => Message::Resolution { width: r.u32()?, height: r.u32()? },
            T_SAS => Message::Sas,
            T_CLIP_FILES => {
                let id = r.u32()?;
                let n = r.u32()? as usize;
                // An entry needs at least 11 bytes, which bounds how many a short body can claim.
                if n > body.len() / 11 {
                    return Err(bad());
                }
                let mut entries = Vec::with_capacity(n);
                for _ in 0..n {
                    let dir = r.u8()? != 0;
                    let size = r.u64()?;
                    let len = r.u16()? as usize;
                    if len > MAX_PATH {
                        return Err(bad());
                    }
                    let path = String::from_utf8(r.take(len)?.to_vec()).map_err(|_| bad())?;
                    entries.push(ClipEntry { path, size, dir });
                }
                Message::ClipFiles { id, entries }
            }
            T_FILE_CHUNK => {
                let (id, index, offset) = (r.u32()?, r.u32()?, r.u64()?);
                Message::FileChunk { id, index, offset, data: r.take_all().to_vec() }
            }
            T_VERSION => {
                let v = r.text()?;
                if v.len() > MAX_VERSION {
                    return Err(bad());
                }
                Message::Version(v)
            }
            T_UPDATE_OFFER => {
                let len = r.u8()? as usize;
                if len > MAX_VERSION {
                    return Err(bad());
                }
                let version = String::from_utf8(r.take(len)?.to_vec()).map_err(|_| bad())?;
                let size = r.u64()?;
                let sha256: [u8; 32] = r.take(32)?.try_into().expect("32 bytes");
                let signature: [u8; 64] = r.take(64)?.try_into().expect("64 bytes");
                Message::UpdateOffer {
                    version,
                    size,
                    sha256,
                    signature,
                }
            }
            T_UPDATE_CHUNK => Message::UpdateChunk {
                offset: r.u64()?,
                data: r.take_all().to_vec(),
            },
            T_UPDATE_END => Message::UpdateEnd,
            T_UPDATE_STATUS => Message::UpdateStatus {
                stage: UpdateStage::from_code(r.u8()?).ok_or_else(bad)?,
                text: r.text()?,
            },
            T_CURSOR_SHAPE => {
                let id = r.u32()?;
                let (hot_x, hot_y, w, h) = (r.u16()?, r.u16()?, r.u16()?, r.u16()?);
                if w > MAX_CURSOR || h > MAX_CURSOR || hot_x >= w.max(1) || hot_y >= h.max(1) {
                    return Err(bad());
                }
                let bgra = r.take(w as usize * h as usize * 4)?.to_vec();
                Message::CursorShape { id, image: CursorImage { hot_x, hot_y, w, h, bgra } }
            }
            T_CURSOR_POS => Message::CursorPos { x: r.i32()?, y: r.i32()?, visible: r.u8()? != 0, id: r.u32()? },
            T_COPY_RECT => Message::CopyRect { sx: r.u32()?, sy: r.u32()?, x: r.u32()?, y: r.u32()?, w: r.u32()?, h: r.u32()? },
            T_MONITORS => {
                let n = r.u32()? as usize;
                if n > MAX_MONITORS {
                    return Err(bad());
                }
                let mut list = Vec::with_capacity(n);
                for _ in 0..n {
                    let (x, y, w, h, primary) = (r.i32()?, r.i32()?, r.u32()?, r.u32()?, r.u8()? != 0);
                    let len = r.u16()? as usize;
                    if len > MAX_PATH {
                        return Err(bad());
                    }
                    let name = String::from_utf8(r.take(len)?.to_vec()).map_err(|_| bad())?;
                    list.push(Monitor { name, x, y, w, h, primary });
                }
                let current = r.text()?;
                if current.len() > MAX_PATH {
                    return Err(bad());
                }
                Message::Monitors { list, current }
            }
            T_SELECT_MONITOR => {
                let name = r.text()?;
                if name.len() > MAX_PATH {
                    return Err(bad());
                }
                Message::SelectMonitor(name)
            }
            other => return Err(WireError::UnknownType(other)),
        };
        if !r.rest().is_empty() {
            return Err(bad());
        }
        Ok(msg)
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    kind: u8,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.buf.len() < n {
            return Err(WireError::Malformed(self.kind));
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    fn rest(&self) -> &'a [u8] {
        self.buf
    }

    fn take_all(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.buf)
    }

    fn text(&mut self) -> Result<String, WireError> {
        String::from_utf8(self.take_all().to_vec()).map_err(|_| WireError::Malformed(self.kind))
    }

    fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("eight bytes")))
    }

    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("two bytes")))
    }

    fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("four bytes")))
    }

    fn i32(&mut self) -> Result<i32, WireError> {
        Ok(i32::from_be_bytes(self.take(4)?.try_into().expect("four bytes")))
    }
}

/// Turns arbitrarily chunked bytes back into messages.
#[derive(Default)]
pub struct Decoder {
    buf: Vec<u8>,
}

impl Decoder {
    /// Adds bytes and returns every message now complete. After an error the stream is unusable.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Message>, WireError> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        let mut at = 0;
        while self.buf.len() - at >= 4 {
            let len = u32::from_be_bytes(self.buf[at..at + 4].try_into().expect("four bytes")) as usize;
            if len == 0 || len > MAX_MESSAGE {
                return Err(WireError::TooLarge(len));
            }
            if self.buf.len() - at - 4 < len {
                break;
            }
            let body = &self.buf[at + 4..at + 4 + len];
            out.push(Message::decode(body[0], &body[1..])?);
            at += 4 + len;
        }
        self.buf.drain(..at);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn samples() -> Vec<Message> {
        vec![
            Message::Hello { version: VERSION, width: 1920, height: 1080 },
            Message::Frame { rects: vec![] },
            Message::Monitors {
                list: vec![
                    Monitor { name: r"\\.\DISPLAY1".into(), x: 0, y: 0, w: 1920, h: 1080, primary: true },
                    Monitor { name: "왼쪽".into(), x: -2560, y: -200, w: 2560, h: 1440, primary: false },
                ],
                current: "왼쪽".into(),
            },
            Message::Monitors { list: vec![], current: String::new() },
            Message::SelectMonitor(r"\\.\DISPLAY2".into()),
            Message::Frame {
                rects: vec![
                    Rect { x: 0, y: 0, w: 64, h: 64, data: vec![1, 2, 3] },
                    Rect { x: 64, y: 128, w: 3, h: 2, data: vec![] },
                ],
            },
            Message::MouseMove { x: -5, y: 700 },
            Message::MouseButton { button: Button::Right, down: true },
            Message::Wheel { dx: 0, dy: -120 },
            Message::Key { scancode: 0x1c, extended: true, down: false },
            Message::Text("한글 ✓".into()),
            Message::View { width: 1440, height: 900 },
            Message::Ack,
            Message::Sas,
            Message::Resolution { width: 1280, height: 800 },
            Message::Notice("디스플레이가 거부했습니다".into()),
            Message::ClipText("복사한 글 ✓".into()),
            Message::ClipFiles {
                id: 7,
                entries: vec![
                    ClipEntry { path: "문서".into(), size: 0, dir: true },
                    ClipEntry { path: "문서/a.txt".into(), size: 5_000_000_000, dir: false },
                ],
            },
            Message::FileChunk { id: 7, index: 1, offset: 4_294_967_296, data: vec![9; 100] },
            Message::Version("0.3.0".into()),
            Message::UpdateOffer { version: "0.3.0".into(), size: 12_345_678_901, sha256: [7; 32], signature: [9; 64] },
            Message::UpdateChunk { offset: 4_294_967_296, data: vec![1, 2, 3] },
            Message::UpdateEnd,
            Message::UpdateStatus { stage: UpdateStage::Installed, text: "재시작합니다".into() },
            Message::CursorShape { id: 3, image: CursorImage { hot_x: 1, hot_y: 0, w: 2, h: 1, bgra: vec![1, 2, 3, 4, 5, 6, 7, 8] } },
            Message::CursorPos { x: -1, y: 20, visible: true, id: 3 },
            Message::CopyRect { sx: 1, sy: 40, x: 1, y: 0, w: 100, h: 300 },
            Message::Bye,
        ]
    }

    #[test]
    fn cursor_shapes_that_do_not_fit_are_refused() {
        let big = Message::CursorShape { id: 1, image: CursorImage { hot_x: 0, hot_y: 0, w: MAX_CURSOR + 1, h: 1, bgra: vec![0; (MAX_CURSOR as usize + 1) * 4] } };
        assert_eq!(Decoder::default().push(&big.encode()), Err(WireError::Malformed(T_CURSOR_SHAPE)));
        let hot = Message::CursorShape { id: 1, image: CursorImage { hot_x: 2, hot_y: 0, w: 2, h: 1, bgra: vec![0; 8] } };
        assert_eq!(Decoder::default().push(&hot.encode()), Err(WireError::Malformed(T_CURSOR_SHAPE)));
        let short = Message::CursorShape { id: 1, image: CursorImage { hot_x: 0, hot_y: 0, w: 2, h: 2, bgra: vec![0; 8] } };
        assert_eq!(Decoder::default().push(&short.encode()), Err(WireError::Malformed(T_CURSOR_SHAPE)));
    }

    #[test]
    fn every_message_round_trips() {
        for m in samples() {
            let mut d = Decoder::default();
            assert_eq!(d.push(&m.encode()).unwrap(), vec![m]);
        }
    }

    #[test]
    fn decoding_survives_any_chunking() {
        let all: Vec<u8> = samples().iter().flat_map(Message::encode).collect();
        for chunk in [1, 2, 3, 7, 64, all.len()] {
            let mut d = Decoder::default();
            let mut got = Vec::new();
            for piece in all.chunks(chunk) {
                got.extend(d.push(piece).unwrap());
            }
            assert_eq!(got, samples(), "chunk size {chunk}");
        }
    }

    #[test]
    fn corrupt_input_is_an_error_not_a_panic_or_a_huge_allocation() {
        let mut d = Decoder::default();
        assert_eq!(d.push(&[0xff, 0xff, 0xff, 0xff]), Err(WireError::TooLarge(u32::MAX as usize)));
        assert_eq!(Decoder::default().push(&[0, 0, 0, 1, 99]), Err(WireError::UnknownType(99)));
        // A frame that claims a million rects in a 5 byte body.
        let mut frame = vec![0, 0, 0, 5, T_FRAME];
        frame.extend(1_000_000u32.to_be_bytes());
        assert_eq!(Decoder::default().push(&frame), Err(WireError::Malformed(T_FRAME)));
        // Trailing bytes after a fixed-size message.
        assert_eq!(Decoder::default().push(&[0, 0, 0, 2, T_BYE, 0]), Err(WireError::Malformed(T_BYE)));
    }

    #[test]
    fn version_and_update_messages_have_fixed_bytes_and_refuse_nonsense() {
        // The same bytes are pinned in the viewer's tests.
        assert_eq!(
            hex(&Message::Version("0.3.0".into()).encode()),
            "0000000611302e332e30"
        );
        assert_eq!(hex(&Message::UpdateEnd.encode()), "0000000114");
        assert_eq!(
            hex(&Message::UpdateChunk {
                offset: 1,
                data: vec![0xab]
            }
            .encode()),
            "0000000a130000000000000001ab"
        );
        assert_eq!(
            hex(&Message::UpdateStatus {
                stage: UpdateStage::Ready,
                text: "ok".into()
            }
            .encode()),
            "0000000415016f6b"
        );

        let long = "9".repeat(MAX_VERSION + 1);
        assert_eq!(
            Decoder::default().push(&Message::Version(long.clone()).encode()),
            Err(WireError::Malformed(T_VERSION))
        );
        let mut offer = vec![0, 0, 0, 0, T_UPDATE_OFFER, (MAX_VERSION + 1) as u8];
        offer.extend(long.as_bytes());
        offer.extend([0u8; 8 + 32 + 64]);
        let len = (offer.len() - 4) as u32;
        offer[..4].copy_from_slice(&len.to_be_bytes());
        assert_eq!(
            Decoder::default().push(&offer),
            Err(WireError::Malformed(T_UPDATE_OFFER))
        );
        assert_eq!(
            Decoder::default().push(&[0, 0, 0, 2, T_UPDATE_STATUS, 9]),
            Err(WireError::Malformed(T_UPDATE_STATUS))
        );
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
