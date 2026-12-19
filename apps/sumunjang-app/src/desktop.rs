//! 원격 화면(RDP, Sumunjang Remote)이 함께 쓰는 것: 화면으로 보내는 프레임 형식, 화면이 보내는 입력, 키 스캔 코드.
//!
//! 프레임: `[x, y, w, h, 전체 폭, 전체 높이]`(u16 LE 6개) + 사각형의 RGBA. 화면(`RdpView.svelte`)은 canvas
//! `putImageData`로 그린다.

use serde::Deserialize;

/// 화면이 보내는 입력. 좌표는 원격 화면 픽셀.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum InputEvent {
    Move { x: u16, y: u16 },
    /// `button`: DOM `MouseEvent.button`(0 왼쪽, 1 가운데, 2 오른쪽, 3 뒤로, 4 앞으로).
    Button { button: u8, down: bool },
    Wheel { vertical: bool, units: i16 },
    /// `code`: DOM `KeyboardEvent.code`(예: `KeyA`, `Enter`).
    Key { code: String, down: bool },
    /// 포커스를 잃었을 때 눌린 키를 모두 뗀다.
    ReleaseAll,
    /// Ctrl+Alt+Del.
    Cad,
}

/// 프레임과 종료를 받는 곳(Tauri channel 또는 시험).
pub trait FrameSink: Send + Sync + 'static {
    fn frame(&self, bytes: Vec<u8>);
    fn closed(&self, reason: Option<String>);
    /// 사용자에게 보일 짧은 알림(파일 보냄·받음 등).
    fn notice(&self, _text: String) {}
    /// 원격의 모니터들과 지금 보내는 모니터(Sumunjang Remote 버전 6). 바뀔 때마다.
    fn monitors(&self, _list: Vec<crate::commands::MonitorInfo>, _current: String) {}
}

pub struct ChannelFrames {
    pub frames: tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>,
    pub events: tauri::ipc::Channel<crate::commands::SessionEvent>,
}

impl FrameSink for ChannelFrames {
    fn frame(&self, bytes: Vec<u8>) {
        let _ = self.frames.send(tauri::ipc::InvokeResponseBody::Raw(bytes));
    }
    fn closed(&self, reason: Option<String>) {
        let _ = self.events.send(crate::commands::SessionEvent::Closed { reason });
    }
    fn notice(&self, text: String) {
        let _ = self.events.send(crate::commands::SessionEvent::Notice { text });
    }
    fn monitors(&self, list: Vec<crate::commands::MonitorInfo>, current: String) {
        let _ = self.events.send(crate::commands::SessionEvent::Monitors { list, current });
    }
}

/// DOM `KeyboardEvent.code` → PC/AT 스캔 코드(set 1). 확장 키면 `(true, 코드)`.
pub fn scancode(code: &str) -> Option<(bool, u8)> {
    const TABLE: &[(&str, bool, u8)] = &[
        ("Escape", false, 0x01), ("Digit1", false, 0x02), ("Digit2", false, 0x03), ("Digit3", false, 0x04),
        ("Digit4", false, 0x05), ("Digit5", false, 0x06), ("Digit6", false, 0x07), ("Digit7", false, 0x08),
        ("Digit8", false, 0x09), ("Digit9", false, 0x0A), ("Digit0", false, 0x0B), ("Minus", false, 0x0C),
        ("Equal", false, 0x0D), ("Backspace", false, 0x0E), ("Tab", false, 0x0F), ("KeyQ", false, 0x10),
        ("KeyW", false, 0x11), ("KeyE", false, 0x12), ("KeyR", false, 0x13), ("KeyT", false, 0x14),
        ("KeyY", false, 0x15), ("KeyU", false, 0x16), ("KeyI", false, 0x17), ("KeyO", false, 0x18),
        ("KeyP", false, 0x19), ("BracketLeft", false, 0x1A), ("BracketRight", false, 0x1B), ("Enter", false, 0x1C),
        ("ControlLeft", false, 0x1D), ("KeyA", false, 0x1E), ("KeyS", false, 0x1F), ("KeyD", false, 0x20),
        ("KeyF", false, 0x21), ("KeyG", false, 0x22), ("KeyH", false, 0x23), ("KeyJ", false, 0x24),
        ("KeyK", false, 0x25), ("KeyL", false, 0x26), ("Semicolon", false, 0x27), ("Quote", false, 0x28),
        ("Backquote", false, 0x29), ("ShiftLeft", false, 0x2A), ("Backslash", false, 0x2B), ("KeyZ", false, 0x2C),
        ("KeyX", false, 0x2D), ("KeyC", false, 0x2E), ("KeyV", false, 0x2F), ("KeyB", false, 0x30),
        ("KeyN", false, 0x31), ("KeyM", false, 0x32), ("Comma", false, 0x33), ("Period", false, 0x34),
        ("Slash", false, 0x35), ("ShiftRight", false, 0x36), ("NumpadMultiply", false, 0x37), ("AltLeft", false, 0x38),
        ("Space", false, 0x39), ("CapsLock", false, 0x3A), ("F1", false, 0x3B), ("F2", false, 0x3C),
        ("F3", false, 0x3D), ("F4", false, 0x3E), ("F5", false, 0x3F), ("F6", false, 0x40),
        ("F7", false, 0x41), ("F8", false, 0x42), ("F9", false, 0x43), ("F10", false, 0x44),
        ("NumLock", false, 0x45), ("ScrollLock", false, 0x46), ("Numpad7", false, 0x47), ("Numpad8", false, 0x48),
        ("Numpad9", false, 0x49), ("NumpadSubtract", false, 0x4A), ("Numpad4", false, 0x4B), ("Numpad5", false, 0x4C),
        ("Numpad6", false, 0x4D), ("NumpadAdd", false, 0x4E), ("Numpad1", false, 0x4F), ("Numpad2", false, 0x50),
        ("Numpad3", false, 0x51), ("Numpad0", false, 0x52), ("NumpadDecimal", false, 0x53), ("IntlBackslash", false, 0x56),
        ("F11", false, 0x57), ("F12", false, 0x58), ("Lang2", false, 0x71), ("Lang1", false, 0x72),
        ("IntlRo", false, 0x73), ("IntlYen", false, 0x7D),
        ("NumpadEnter", true, 0x1C), ("ControlRight", true, 0x1D), ("NumpadDivide", true, 0x35), ("PrintScreen", true, 0x37),
        ("AltRight", true, 0x38), ("Home", true, 0x47), ("ArrowUp", true, 0x48), ("PageUp", true, 0x49),
        ("ArrowLeft", true, 0x4B), ("ArrowRight", true, 0x4D), ("End", true, 0x4F), ("ArrowDown", true, 0x50),
        ("PageDown", true, 0x51), ("Insert", true, 0x52), ("Delete", true, 0x53),
        // macOS ⌘은 Windows 키로 보낸다.
        ("MetaLeft", true, 0x5B), ("MetaRight", true, 0x5C), ("ContextMenu", true, 0x5D),
    ];
    TABLE.iter().find(|(c, _, _)| *c == code).map(|(_, ext, sc)| (*ext, *sc))
}

/// BGRA 화면의 사각형을 프레임으로 만든다(RGBA로 바꾸고 알파는 불투명). 화면 밖은 잘라 내고, 남는 것이 없으면 `None`.
pub fn frame_from_bgra(bgra: &[u8], width: u32, height: u32, x: u32, y: u32, w: u32, h: u32) -> Option<Vec<u8>> {
    let (fw, fh) = (width as usize, height as usize);
    if fw == 0 || fh == 0 || fw > usize::from(u16::MAX) || fh > usize::from(u16::MAX) || bgra.len() < fw * fh * 4 {
        return None;
    }
    let (x0, y0) = (x as usize, y as usize);
    let (x1, y1) = ((x as usize + w as usize).min(fw), (y as usize + h as usize).min(fh));
    if x0 >= x1 || y0 >= y1 {
        return None;
    }
    let (w, h) = (x1 - x0, y1 - y0);
    let mut out = Vec::with_capacity(12 + w * h * 4);
    for v in [x0, y0, w, h, fw, fh] {
        out.extend_from_slice(&(v as u16).to_le_bytes());
    }
    for row in y0..y1 {
        let s = (row * fw + x0) * 4;
        for px in bgra[s..s + w * 4].chunks_exact(4) {
            out.extend_from_slice(&[px[2], px[1], px[0], 255]);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bgra_rect_becomes_rgba_frame() {
        // 2x2 화면, 오른쪽 아래 한 칸만 파랑(BGRA 255,0,0).
        let mut bgra = vec![0u8; 16];
        bgra[12..16].copy_from_slice(&[255, 0, 0, 0]);
        let f = frame_from_bgra(&bgra, 2, 2, 1, 1, 5, 5).unwrap();
        let head: Vec<u16> = f[..12].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        assert_eq!(head, [1, 1, 1, 1, 2, 2], "화면 밖은 잘라 낸다");
        assert_eq!(&f[12..], &[0, 0, 255, 255]);
        assert!(frame_from_bgra(&bgra, 2, 2, 2, 0, 1, 1).is_none());
    }

    #[test]
    fn keys() {
        assert_eq!(scancode("KeyA"), Some((false, 0x1E)));
        assert_eq!(scancode("ArrowUp"), Some((true, 0x48)));
        assert_eq!(scancode("Fn"), None);
    }
}
