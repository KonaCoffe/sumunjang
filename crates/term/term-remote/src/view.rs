//! 보는 쪽의 상태: 에이전트가 보낸 메시지를 화면과 커서로 바꾸고, 돌려보낼 메시지(`Ack`, 버전)를 정한다.
//! 그리는 일은 쓰는 쪽(데스크톱 앱)이 한다. 커서는 화면 그림과 따로 와서, 프레임이 밀려도 바로 그릴 수 있다.

use std::collections::HashMap;

use crate::codec::{CodecError, Framebuffer, RectFormat};
use crate::wire::{CursorImage, Message, Monitor, VERSION};

/// 메시지 하나를 처리한 결과.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// 에이전트에 보낼 메시지.
    pub reply: Vec<Message>,
    /// 화면 그림이 바뀌었다.
    pub picture: bool,
    /// 커서가 움직였거나 모양이 바뀌었다.
    pub cursor: bool,
    /// 모니터 목록이나 보내는 모니터가 바뀌었다([`View::monitors`]).
    pub monitors: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub x: i32,
    pub y: i32,
    pub visible: bool,
    pub id: u32,
}

pub struct View {
    pub fb: Framebuffer,
    /// 에이전트가 알린 버전. 0이면 아직 `Hello`가 오지 않았다.
    pub agent_version: u16,
    cursor: Option<Cursor>,
    shapes: HashMap<u32, CursorImage>,
    /// 에이전트가 알린 모니터들과 지금 보내는 모니터(6).
    monitors: Vec<Monitor>,
    current_monitor: String,
}

impl Default for View {
    fn default() -> Self {
        View { fb: Framebuffer::new(0, 0), agent_version: 0, cursor: None, shapes: HashMap::new(), monitors: Vec::new(), current_monitor: String::new() }
    }
}

impl View {
    /// 연결하자마자 보내는 메시지: 이 보는 쪽의 버전. 버전 4 에이전트는 이것을 무시한다.
    pub fn greeting() -> Message {
        Message::Hello { version: VERSION, width: 0, height: 0 }
    }

    pub fn handle(&mut self, m: Message) -> Result<Outcome, CodecError> {
        let mut out = Outcome::default();
        match m {
            Message::Hello { version, width, height } => {
                self.agent_version = version;
                self.fb = Framebuffer::new(width, height);
                self.cursor = None;
                self.shapes.clear();
                out.picture = true;
                out.cursor = true;
                if version >= 3 {
                    out.reply.push(Message::Ack);
                }
            }
            Message::Frame { rects } => {
                let format = RectFormat::for_version(self.agent_version);
                for r in &rects {
                    self.fb.apply_as(r, format)?;
                }
                out.picture = true;
                if self.agent_version >= 3 {
                    out.reply.push(Message::Ack);
                }
            }
            Message::CopyRect { sx, sy, x, y, w, h } => {
                self.fb.copy(&crate::moves::Copy { sx, sy, x, y, w, h })?;
                out.picture = true;
            }
            Message::CursorShape { id, image } => {
                // 에이전트는 모양을 64개까지만 기억하고 번호를 다시 쓴다.
                if self.shapes.len() >= 256 {
                    self.shapes.clear();
                }
                self.shapes.insert(id, image);
                out.cursor = true;
            }
            Message::CursorPos { x, y, visible, id } => {
                self.cursor = Some(Cursor { x, y, visible, id });
                out.cursor = true;
            }
            Message::Monitors { list, current } => {
                self.monitors = list;
                self.current_monitor = current;
                out.monitors = true;
            }
            _ => {}
        }
        Ok(out)
    }

    /// 그릴 커서와 그 모양. 에이전트가 커서를 따로 보내지 않으면(버전 4) `None`이고, 보는 쪽은 자기 커서를 보인다.
    pub fn cursor(&self) -> Option<(Cursor, &CursorImage)> {
        let c = self.cursor.filter(|c| c.visible)?;
        Some((c, self.shapes.get(&c.id)?))
    }

    /// 에이전트가 알린 모니터들과 지금 보내는 모니터의 이름. 버전 6 전의 에이전트는 비어 있다(주 모니터만 보낸다).
    pub fn monitors(&self) -> (&[Monitor], &str) {
        (&self.monitors, &self.current_monitor)
    }

    /// 모니터를 고를 수 있는가. 아니면 `SelectMonitor`를 보내지 않는다(버전 6 전의 에이전트는 모르는 메시지에 끊는다).
    pub fn can_select_monitor(&self) -> bool {
        self.agent_version >= 6
    }

    /// 에이전트가 커서를 따로 보내는가. 그러면 보는 쪽은 자기 커서를 숨긴다.
    pub fn remote_cursor(&self) -> bool {
        self.agent_version >= 5
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Encoder;

    #[test]
    fn frames_are_acknowledged_and_the_cursor_is_kept_apart() {
        let mut v = View::default();
        let o = v.handle(Message::Hello { version: VERSION, width: 4, height: 2 }).unwrap();
        assert_eq!(o.reply, vec![Message::Ack]);
        let rects = Encoder::with_format(4, 2, crate::codec::RectFormat::for_version(VERSION)).encode(&[7, 7, 7, 255].repeat(4 * 2));
        assert_eq!(v.handle(Message::Frame { rects }).unwrap().reply, vec![Message::Ack]);
        assert!(v.cursor().is_none());
        let image = CursorImage { hot_x: 0, hot_y: 0, w: 1, h: 1, bgra: vec![1, 2, 3, 255] };
        v.handle(Message::CursorShape { id: 9, image: image.clone() }).unwrap();
        let o = v.handle(Message::CursorPos { x: 3, y: 1, visible: true, id: 9 }).unwrap();
        assert!(o.cursor && !o.picture && o.reply.is_empty(), "a cursor move is not acknowledged and does not redraw the picture");
        assert_eq!(v.cursor(), Some((Cursor { x: 3, y: 1, visible: true, id: 9 }, &image)));
        assert!(v.fb.pixels.chunks_exact(4).all(|p| p == [7, 7, 7, 255]), "the cursor is never drawn into the picture");
        v.handle(Message::CursorPos { x: 3, y: 1, visible: false, id: 9 }).unwrap();
        assert!(v.cursor().is_none());
    }

    #[test]
    fn an_old_agent_gets_no_acks_before_version_3_and_draws_no_cursor() {
        let mut v = View::default();
        assert!(v.handle(Message::Hello { version: 2, width: 1, height: 1 }).unwrap().reply.is_empty());
        assert!(!v.remote_cursor());
    }
}
