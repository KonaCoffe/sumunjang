//! The Windows screen and input, through GDI and `SendInput`. 한 번에 모니터 하나를 보내고, 보는 쪽이 고를 수 있다
//! (처음은 주 모니터). 마우스는 바탕화면 전체 좌표로 보낸다.

use std::io;
use std::time::{Duration, Instant};
use std::mem::{size_of, zeroed};
use std::ptr::null_mut;

use windows_sys::Win32::Graphics::Gdi::{
    BITMAPINFO, BITMAPINFOHEADER, BI_RGB, BitBlt, CAPTUREBLT, CDS_NORESET, CDS_SET_PRIMARY, CDS_UPDATEREGISTRY, ChangeDisplaySettingsExW,
    CreateCompatibleBitmap, CreateCompatibleDC, DEVMODEW, DIB_RGB_COLORS, DISP_CHANGE_SUCCESSFUL, DM_PELSHEIGHT, DM_PELSWIDTH, DM_POSITION, DeleteDC, DeleteObject,
    ENUM_CURRENT_SETTINGS, EnumDisplaySettingsW, GetDC, GetDIBits, ReleaseDC, SRCCOPY, SelectObject,
    BITMAP, GetObjectW, HBITMAP, HDC,
};
use windows_sys::Win32::Foundation::{GENERIC_ALL, GlobalFree, POINTL};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetUserObjectInformationW, HDESK, OpenInputDesktop, SetThreadDesktop, UOI_NAME,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE,
    KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
    MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEINPUT, SendInput,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::WindowsProgramming::GetUserNameW;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock};
use windows_sys::Win32::System::Com::{FORMATETC, STGMEDIUM};
use windows_sys::Win32::System::Ole::{CF_HDROP, CF_UNICODETEXT};
use windows_sys::Win32::UI::Shell::{DragQueryFileW, HDROP};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CURSOR_SHOWING, CURSORINFO, GetCursorInfo, GetIconInfo, GetSystemMetrics, HICON, ICONINFO, SM_CXSCREEN, SM_CXVIRTUALSCREEN,
    SM_CYSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SetProcessDPIAware,
};
use windows_sys::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext};

use crate::agent::{Capture, Clipboard, CursorState, Input, Screen};
use crate::clip::Content;
use crate::vdisplay::VirtualScreen;
use crate::watchdog::Watchdog;
use crate::wire::{Button, CursorImage, MAX_CURSOR, Message, Monitor};

fn screen_size() -> (i32, i32) {
    // SAFETY: GetSystemMetrics has no preconditions.
    unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) }
}

/// 바탕화면 전체(모든 모니터를 덮는 사각형): 왼쪽 위와 크기.
fn virtual_desktop() -> (i32, i32, i32, i32) {
    // SAFETY: GetSystemMetrics has no preconditions.
    unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
        )
    }
}

/// 모니터 목록을 다시 읽는 간격. 잡을 때마다 읽기에는 느리다.
const DISPLAYS_INTERVAL: Duration = Duration::from_secs(1);

/// Grabs one monitor: the one the viewer chose, else the primary.
#[derive(Default)]
pub struct GdiScreen {
    /// 보는 쪽이 고른 모니터의 이름.
    chosen: Option<String>,
    displays: Vec<Display>,
    listed_at: Option<Instant>,
    /// 마지막으로 잡은 모니터가 바탕화면에서 놓인 곳.
    origin: (i32, i32),
}

impl GdiScreen {
    pub fn new() -> GdiScreen {
        // Without this Windows reports a scaled-down size on high-DPI displays and the capture is blurry and cropped.
        // 모니터마다 배율이 다르면 시스템 하나의 배율로는 다른 모니터의 좌표가 틀어지므로 모니터별로 안다. 그것을 못 하는
        // Windows(10 1703 이전)는 예전처럼 시스템 배율로.
        // SAFETY: no preconditions; it fails harmlessly if awareness was already set.
        unsafe {
            if SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) == 0 {
                SetProcessDPIAware();
            }
        }
        GdiScreen::default()
    }

    /// 지금 잡을 모니터. 목록은 [`DISPLAYS_INTERVAL`]마다 다시 읽는다. 고른 모니터가 빠졌으면 주 모니터로 돌아간다.
    fn target(&mut self) -> Display {
        if self.displays.is_empty() || self.listed_at.is_none_or(|at| at.elapsed() >= DISPLAYS_INTERVAL) {
            self.displays = displays();
            self.listed_at = Some(Instant::now());
        }
        let chosen = self.chosen.as_deref().and_then(|name| self.displays.iter().find(|d| d.name == name));
        let primary = || self.displays.iter().find(|d| (d.x, d.y) == (0, 0));
        match chosen.or_else(primary) {
            Some(d) => d.clone(),
            None => {
                let (w, h) = screen_size();
                Display { name: String::new(), x: 0, y: 0, w: w.max(0) as u32, h: h.max(0) as u32 }
            }
        }
    }
}

impl Screen for GdiScreen {
    fn cursor(&mut self) -> Option<CursorState> {
        // SAFETY: `info.cbSize` is set as GetCursorInfo requires.
        unsafe {
            let mut info: CURSORINFO = zeroed();
            info.cbSize = size_of::<CURSORINFO>() as u32;
            if GetCursorInfo(&mut info) == 0 {
                return None;
            }
            Some(CursorState {
                x: info.ptScreenPos.x,
                y: info.ptScreenPos.y,
                visible: info.flags & CURSOR_SHOWING != 0 && !info.hCursor.is_null(),
                shape: info.hCursor as usize as u64,
            })
        }
    }

    fn cursor_image(&mut self, shape: u64) -> Option<CursorImage> {
        // SAFETY: `shape` came from GetCursorInfo; GetIconInfo copies its bitmaps, which are deleted here on every path.
        unsafe {
            let mut icon: ICONINFO = zeroed();
            if shape == 0 || GetIconInfo(shape as usize as HICON, &mut icon) == 0 {
                return None;
            }
            let image = cursor_bitmaps(&icon);
            if !icon.hbmMask.is_null() {
                DeleteObject(icon.hbmMask);
            }
            if !icon.hbmColor.is_null() {
                DeleteObject(icon.hbmColor);
            }
            image
        }
    }

    fn monitors(&mut self) -> (Vec<Monitor>, String) {
        self.listed_at = None;
        let current = self.target().name;
        let list = self
            .displays
            .iter()
            .map(|d| Monitor { name: d.name.clone(), x: d.x, y: d.y, w: d.w, h: d.h, primary: (d.x, d.y) == (0, 0) })
            .collect();
        (list, current)
    }

    fn select_monitor(&mut self, name: &str) {
        self.chosen = Some(name.to_owned());
    }

    fn origin(&self) -> (i32, i32) {
        self.origin
    }

    fn grab(&mut self) -> io::Result<Capture> {
        let target = self.target();
        let (x, y) = (target.x, target.y);
        let (w, h) = (target.w.min(i32::MAX as u32) as i32, target.h.min(i32::MAX as u32) as i32);
        if w <= 0 || h <= 0 {
            return Err(io::Error::other("no screen to capture"));
        }
        let mut bgra = vec![0u8; w as usize * h as usize * 4];
        // SAFETY: every handle is checked before use and released on every path; `bgra` holds exactly the
        // w*h*4 bytes GetDIBits writes for a 32 bit top-down bitmap of this size.
        unsafe {
            let screen = GetDC(null_mut());
            if screen.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mem = CreateCompatibleDC(screen);
            let bitmap = CreateCompatibleBitmap(screen, w, h);
            let result = if mem.is_null() || bitmap.is_null() {
                Err(io::Error::last_os_error())
            } else {
                let old = SelectObject(mem, bitmap);
                let mut info: BITMAPINFO = zeroed();
                info.bmiHeader = BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w,
                    biHeight: -h, // negative: rows run top to bottom
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    ..zeroed()
                };
                // 화면 DC의 좌표는 바탕화면 좌표다. 주 모니터의 왼쪽·위에 있는 모니터는 음수에서 시작한다.
                let ok = BitBlt(mem, 0, 0, w, h, screen, x, y, SRCCOPY | CAPTUREBLT) != 0
                    && GetDIBits(mem, bitmap, 0, h as u32, bgra.as_mut_ptr().cast(), &mut info, DIB_RGB_COLORS) == h;
                SelectObject(mem, old);
                if ok { Ok(()) } else { Err(io::Error::last_os_error()) }
            };
            if !bitmap.is_null() {
                DeleteObject(bitmap);
            }
            if !mem.is_null() {
                DeleteDC(mem);
            }
            ReleaseDC(null_mut(), screen);
            result?;
        }
        // GDI leaves the alpha byte undefined; a viewer that draws it as-is would show a transparent screen.
        for px in bgra.chunks_exact_mut(4) {
            px[3] = 0xff;
        }
        self.origin = (x, y);
        Ok(Capture { width: w as u32, height: h as u32, bgra })
    }
}

/// 32비트 위아래 바른 DIB로 비트맵을 읽는다.
unsafe fn bitmap_bgra(dc: HDC, bitmap: HBITMAP, w: i32, h: i32) -> Option<Vec<u8>> {
    let mut out = vec![0u8; w as usize * h as usize * 4];
    // SAFETY: `out` holds exactly w*h*4 bytes, what GetDIBits writes for this header.
    unsafe {
        let mut info: BITMAPINFO = zeroed();
        info.bmiHeader = BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: w,
            biHeight: -h,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..zeroed()
        };
        (GetDIBits(dc, bitmap, 0, h as u32, out.as_mut_ptr().cast(), &mut info, DIB_RGB_COLORS) == h).then_some(out)
    }
}

/// 커서의 비트맵을 BGRA로. 컬러 커서는 알파를, 알파가 없으면 AND 마스크를 쓴다. 흑백 커서는 마스크 위아래 절반이
/// AND와 XOR이고, 화면을 뒤집는 점은 검게 그린다.
unsafe fn cursor_bitmaps(icon: &ICONINFO) -> Option<CursorImage> {
    // SAFETY: the handles are valid bitmaps from GetIconInfo; the screen DC is released before returning.
    unsafe {
        let mut mask: BITMAP = zeroed();
        if GetObjectW(icon.hbmMask, size_of::<BITMAP>() as i32, (&mut mask as *mut BITMAP).cast()) == 0 {
            return None;
        }
        let w = mask.bmWidth;
        let mono = icon.hbmColor.is_null();
        let h = if mono { mask.bmHeight / 2 } else { mask.bmHeight };
        if w <= 0 || h <= 0 || w > i32::from(MAX_CURSOR) || h > i32::from(MAX_CURSOR) {
            return None;
        }
        let dc = GetDC(null_mut());
        if dc.is_null() {
            return None;
        }
        let and = bitmap_bgra(dc, icon.hbmMask, w, mask.bmHeight);
        let color = if mono { None } else { bitmap_bgra(dc, icon.hbmColor, w, h) };
        ReleaseDC(null_mut(), dc);
        let and = and?;
        let n = (w * h) as usize;
        let mut bgra = vec![0u8; n * 4];
        match color {
            Some(color) => {
                let has_alpha = color.chunks_exact(4).any(|p| p[3] != 0);
                for i in 0..n {
                    let px = &color[i * 4..i * 4 + 4];
                    let alpha = if has_alpha { px[3] } else if and[i * 4] == 0 { 0xff } else { 0 };
                    bgra[i * 4..i * 4 + 4].copy_from_slice(&[px[0], px[1], px[2], alpha]);
                }
            }
            None => {
                for i in 0..n {
                    let a = and[i * 4] != 0;
                    let x = and[(n + i) * 4] != 0;
                    let px = match (a, x) {
                        (false, false) => [0, 0, 0, 0xff],
                        (false, true) => [0xff, 0xff, 0xff, 0xff],
                        (true, false) => [0, 0, 0, 0],
                        (true, true) => [0, 0, 0, 0xff],
                    };
                    bgra[i * 4..i * 4 + 4].copy_from_slice(&px);
                }
            }
        }
        let clamp = |v: u32, limit: i32| v.min(limit.max(1) as u32 - 1) as u16;
        Some(CursorImage { hot_x: clamp(icon.xHotspot, w), hot_y: clamp(icon.yHotspot, h), w: w as u16, h: h as u16, bgra })
    }
}

/// Carries out the viewer's mouse and keyboard with `SendInput`, and its request for a screen of its own size: a
/// virtual monitor that stays until the viewer asks for the real screen again or its session ends.
#[derive(Default)]
pub struct SendInputs {
    virtual_screen: Option<VirtualScreen>,
}

/// One display attached to the desktop: its device name, such as `\\.\DISPLAY2`, where its top left corner is on the
/// desktop, and its size. The primary display is the one at 0,0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Display {
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
}

fn mode_of(name: &[u16]) -> Option<DEVMODEW> {
    // SAFETY: an all-zero DEVMODEW with its size set is what EnumDisplaySettingsW expects to fill in; `name` is NUL terminated.
    unsafe {
        let mut dm: DEVMODEW = zeroed();
        dm.dmSize = size_of::<DEVMODEW>() as u16;
        (EnumDisplaySettingsW(name.as_ptr(), ENUM_CURRENT_SETTINGS, &mut dm) != 0).then_some(dm)
    }
}

/// Every display attached to the desktop.
pub fn displays() -> Vec<Display> {
    use windows_sys::Win32::Graphics::Gdi::{DISPLAY_DEVICEW, EnumDisplayDevicesW};
    const ATTACHED: u32 = 1;
    let mut found = Vec::new();
    // SAFETY: the struct is zeroed with its size set, as the API requires; the name is NUL terminated by Windows.
    unsafe {
        for i in 0.. {
            let mut dev: DISPLAY_DEVICEW = zeroed();
            dev.cb = size_of::<DISPLAY_DEVICEW>() as u32;
            if EnumDisplayDevicesW(std::ptr::null(), i, &mut dev, 0) == 0 {
                break;
            }
            if dev.StateFlags & ATTACHED == 0 {
                continue;
            }
            if let Some(dm) = mode_of(&dev.DeviceName) {
                let len = dev.DeviceName.iter().position(|&c| c == 0).unwrap_or(dev.DeviceName.len());
                let at = dm.Anonymous1.Anonymous2.dmPosition;
                found.push(Display { name: String::from_utf16_lossy(&dev.DeviceName[..len]), x: at.x, y: at.y, w: dm.dmPelsWidth, h: dm.dmPelsHeight });
            }
        }
    }
    found
}

/// Every display adapter output Windows knows, attached to the desktop or not, as `name (description) flags`. For the log:
/// a monitor that exists but is not part of the desktop shows up here and not in [`displays`].
pub fn all_outputs() -> Vec<String> {
    use windows_sys::Win32::Graphics::Gdi::{DISPLAY_DEVICEW, EnumDisplayDevicesW};
    let text = |s: &[u16]| String::from_utf16_lossy(&s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]);
    let mut found = Vec::new();
    // SAFETY: the struct is zeroed with its size set, as the API requires; the strings are NUL terminated by Windows.
    unsafe {
        for i in 0.. {
            let mut dev: DISPLAY_DEVICEW = zeroed();
            dev.cb = size_of::<DISPLAY_DEVICEW>() as u32;
            if EnumDisplayDevicesW(std::ptr::null(), i, &mut dev, 0) == 0 {
                break;
            }
            found.push(format!("{} ({}) flags {:#x}", text(&dev.DeviceName), text(&dev.DeviceString), dev.StateFlags));
        }
    }
    found
}

/// Puts every connected monitor on the desktop as an extra screen, like Win+P "Extend". A new monitor stays off the
/// desktop when the PC was last set to show one screen only.
pub fn extend_desktop() -> io::Result<()> {
    use windows_sys::Win32::Devices::Display::{SDC_APPLY, SDC_TOPOLOGY_EXTEND, SetDisplayConfig};
    // SAFETY: with SDC_TOPOLOGY_* the path and mode arrays must be empty, which is what is passed.
    let result = unsafe { SetDisplayConfig(0, std::ptr::null(), 0, std::ptr::null(), SDC_APPLY | SDC_TOPOLOGY_EXTEND) };
    if result == 0 { Ok(()) } else { Err(io::Error::other(format!("SetDisplayConfig extend failed with {result}"))) }
}

/// Takes every display except `keep` off the desktop, so windows cannot open on a screen nobody is looking at. They stay
/// connected: [`extend_desktop`] puts them back.
pub fn detach_others(keep: &str) -> io::Result<()> {
    for d in displays().iter().filter(|d| d.name != keep) {
        let wide: Vec<u16> = d.name.encode_utf16().chain(Some(0)).collect();
        let Some(mut dm) = mode_of(&wide) else { continue };
        dm.dmFields = DM_POSITION | DM_PELSWIDTH | DM_PELSHEIGHT;
        dm.Anonymous1.Anonymous2.dmPosition = POINTL { x: 0, y: 0 };
        (dm.dmPelsWidth, dm.dmPelsHeight) = (0, 0);
        // SAFETY: `dm` is a complete DEVMODEW and `wide` names the display; a 0x0 mode removes it from the desktop, and
        // NORESET only stages the change.
        let result = unsafe { ChangeDisplaySettingsExW(wide.as_ptr(), &dm, null_mut(), CDS_UPDATEREGISTRY | CDS_NORESET, std::ptr::null()) };
        if result != DISP_CHANGE_SUCCESSFUL {
            return Err(io::Error::other(format!("Windows refused to detach {} (code {result})", d.name)));
        }
    }
    // SAFETY: a null name and mode apply the staged changes.
    let result = unsafe { ChangeDisplaySettingsExW(std::ptr::null(), std::ptr::null(), null_mut(), 0, std::ptr::null()) };
    if result == DISP_CHANGE_SUCCESSFUL { Ok(()) } else { Err(io::Error::other(format!("Windows could not apply the new layout (code {result})"))) }
}

/// The size of the primary display, which is what the agent captures.
pub fn primary_size() -> (u32, u32) {
    let (w, h) = screen_size();
    (w.max(0) as u32, h.max(0) as u32)
}

/// Makes display `name` the primary one. Windows wants positions, so every display moves by the same amount: the one
/// that becomes primary lands on 0,0 and the others keep their places relative to it.
pub fn make_primary(name: &str) -> io::Result<()> {
    let all = displays();
    let Some(chosen) = all.iter().find(|d| d.name == name) else {
        return Err(io::Error::other(format!("display {name} is not attached")));
    };
    if (chosen.x, chosen.y) == (0, 0) {
        return Ok(());
    }
    let (dx, dy) = (chosen.x, chosen.y);
    // The new primary goes first: Windows checks each staged step, and the others only fit once it sits at 0,0.
    for d in all.iter().filter(|d| d.name == name).chain(all.iter().filter(|d| d.name != name)) {
        let wide: Vec<u16> = d.name.encode_utf16().chain(Some(0)).collect();
        let Some(mut dm) = mode_of(&wide) else { continue };
        dm.dmFields |= DM_POSITION;
        dm.Anonymous1.Anonymous2.dmPosition = POINTL { x: d.x - dx, y: d.y - dy };
        let flags = CDS_UPDATEREGISTRY | CDS_NORESET | if d.name == name { CDS_SET_PRIMARY } else { 0 };
        // SAFETY: `dm` is a complete DEVMODEW and `wide` names the display; NORESET only stages the change.
        let result = unsafe { ChangeDisplaySettingsExW(wide.as_ptr(), &dm, null_mut(), flags, std::ptr::null()) };
        if result != DISP_CHANGE_SUCCESSFUL {
            return Err(io::Error::other(format!("Windows refused to move {} (code {result})", d.name)));
        }
    }
    // SAFETY: a null name and mode apply the staged changes.
    let result = unsafe { ChangeDisplaySettingsExW(std::ptr::null(), std::ptr::null(), null_mut(), 0, std::ptr::null()) };
    if result == DISP_CHANGE_SUCCESSFUL { Ok(()) } else { Err(io::Error::other(format!("Windows could not apply the new layout (code {result})"))) }
}

impl SendInputs {
    /// `0 x 0` gives back the real screen. Anything else gives the viewer a monitor of that size.
    fn set_resolution(&mut self, width: u32, height: u32) -> io::Result<()> {
        if width == 0 || height == 0 {
            self.virtual_screen = None;
            return Ok(());
        }
        if self.virtual_screen.is_none() {
            let screen = VirtualScreen::open().map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => io::Error::other("the virtual display driver is not installed on this PC"),
                io::ErrorKind::PermissionDenied => io::Error::other("the virtual display needs the Sumunjang Windows service on the remote PC (Settings, remote connection)"),
                _ => e,
            })?;
            self.virtual_screen = Some(screen);
        }
        let screen = self.virtual_screen.as_mut().expect("set above");
        term_session::log::line("remote", format!("virtual display {width}x{height}"));
        screen.show(width, height)
    }
}

fn mouse(flags: u32, x: i32, y: i32, data: i32) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 { mi: MOUSEINPUT { dx: x, dy: y, mouseData: data as u32, dwFlags: flags, time: 0, dwExtraInfo: 0 } },
    }
}

fn key(scan: u16, flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 { ki: KEYBDINPUT { wVk: 0, wScan: scan, dwFlags: flags, time: 0, dwExtraInfo: 0 } },
    }
}

fn send(inputs: &[INPUT]) -> io::Result<()> {
    if inputs.is_empty() {
        return Ok(());
    }
    // SAFETY: the pointer and count describe the slice, and the size is that of INPUT.
    let sent = unsafe { SendInput(inputs.len() as u32, inputs.as_ptr(), size_of::<INPUT>() as i32) };
    if sent as usize == inputs.len() { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Screen pixels to the 0..=65535 range absolute mouse input uses.
fn absolute(v: i32, extent: i32) -> i32 {
    let max = (extent - 1).max(1) as i64;
    (v.clamp(0, extent - 1).max(0) as i64 * 65535 / max) as i32
}

impl Input for SendInputs {
    fn apply(&mut self, msg: &Message) -> io::Result<()> {
        match msg {
            Message::MouseMove { x, y } => {
                // 바탕화면 좌표를 바탕화면 전체에 대한 0..=65535로. 주 모니터만 있을 때는 예전과 같다.
                let (vx, vy, vw, vh) = virtual_desktop();
                let flags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
                send(&[mouse(flags, absolute(x.saturating_sub(vx), vw), absolute(y.saturating_sub(vy), vh), 0)])
            }
            Message::MouseButton { button, down } => {
                let flag = match (button, down) {
                    (Button::Left, true) => MOUSEEVENTF_LEFTDOWN,
                    (Button::Left, false) => MOUSEEVENTF_LEFTUP,
                    (Button::Middle, true) => MOUSEEVENTF_MIDDLEDOWN,
                    (Button::Middle, false) => MOUSEEVENTF_MIDDLEUP,
                    (Button::Right, true) => MOUSEEVENTF_RIGHTDOWN,
                    (Button::Right, false) => MOUSEEVENTF_RIGHTUP,
                };
                send(&[mouse(flag, 0, 0, 0)])
            }
            Message::Wheel { dx, dy } => {
                let mut events = Vec::new();
                if *dy != 0 {
                    events.push(mouse(MOUSEEVENTF_WHEEL, 0, 0, *dy));
                }
                if *dx != 0 {
                    events.push(mouse(MOUSEEVENTF_HWHEEL, 0, 0, *dx));
                }
                send(&events)
            }
            Message::Key { scancode, extended, down } => {
                let mut flags = KEYEVENTF_SCANCODE;
                if *extended {
                    flags |= KEYEVENTF_EXTENDEDKEY;
                }
                if !*down {
                    flags |= KEYEVENTF_KEYUP;
                }
                send(&[key(*scancode, flags)])
            }
            Message::Text(text) => {
                let mut events = Vec::new();
                for unit in text.encode_utf16() {
                    events.push(key(unit, KEYEVENTF_UNICODE));
                    events.push(key(unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
                }
                send(&events)
            }
            Message::Sas => send_sas(),
            Message::Resolution { width, height } => self.set_resolution(*width, *height),
            _ => Ok(()),
        }
    }
}

/// Ctrl+Alt+Del. Windows lets only a service raise it, so this does nothing from an ordinary user session.
fn send_sas() -> io::Result<()> {
    if !running_as_system() {
        term_session::log::line("remote", "ctrl+alt+del refused: the agent does not run as SYSTEM");
        return Err(io::Error::other("Ctrl+Alt+Del needs the Sumunjang Windows service on the remote PC (Settings, remote connection)"));
    }
    match allow_service_sas() {
        Ok(true) => term_session::log::line("remote", "set SoftwareSASGeneration=1 so Windows accepts Ctrl+Alt+Del from the service"),
        Ok(false) => {}
        Err(e) => term_session::log::line("remote", format!("could not read or set SoftwareSASGeneration: {e}")),
    }
    // Windows honours SendSAS only from a service, and the agent here is a helper in the user's session. The service itself
    // (session 0) waits on a named event; setting it is the request.
    if ask_service_for_sas() {
        term_session::log::line("remote", "asked the service to send ctrl+alt+del");
        return Ok(());
    }
    term_session::log::line("remote", "sending ctrl+alt+del (the service did not answer; trying from here)");
    raise_sas()
}

const SAS_EVENT: &str = r"Global\SumunjangTermSas";

fn ask_service_for_sas() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent};
    let name: Vec<u16> = SAS_EVENT.encode_utf16().chain([0]).collect();
    // SAFETY: the name is NUL terminated; the handle is closed on every path. 0x0002 is EVENT_MODIFY_STATE.
    unsafe {
        let event = OpenEventW(0x0002, 0, name.as_ptr());
        if event.is_null() {
            return false;
        }
        let ok = SetEvent(event) != 0;
        CloseHandle(event);
        ok
    }
}

/// Run on a thread of the Windows service: raises Ctrl+Alt+Del each time a helper asks for it. Never returns.
pub fn serve_sas() {
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
    let name: Vec<u16> = SAS_EVENT.encode_utf16().chain([0]).collect();
    // SAFETY: the name is NUL terminated; the event lives as long as the service.
    let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, name.as_ptr()) };
    if event.is_null() {
        term_session::log::line("service", format!("cannot create the ctrl+alt+del event: {}", io::Error::last_os_error()));
        return;
    }
    loop {
        // SAFETY: valid event handle.
        if unsafe { WaitForSingleObject(event, 0xFFFF_FFFF) } != 0 {
            return;
        }
        match allow_service_sas() {
            Ok(true) => term_session::log::line("service", "set SoftwareSASGeneration=1"),
            Ok(false) => {}
            Err(e) => term_session::log::line("service", format!("could not set SoftwareSASGeneration: {e}")),
        }
        let result = raise_sas();
        term_session::log::line("service", format!("ctrl+alt+del raised: {result:?}"));
    }
}

fn raise_sas() -> io::Result<()> {
    type SendSas = unsafe extern "system" fn(i32);
    let dll: Vec<u16> = "sas.dll\0".encode_utf16().collect();
    // SAFETY: the name is NUL terminated; the module stays loaded for the process, and SendSAS takes one BOOL.
    unsafe {
        let module = LoadLibraryW(dll.as_ptr());
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let Some(proc) = GetProcAddress(module, c"SendSAS".as_ptr().cast()) else {
            return Err(io::Error::last_os_error());
        };
        let send_sas: SendSas = std::mem::transmute(proc);
        send_sas(0);
    }
    Ok(())
}

/// Windows ignores `SendSAS` from a service unless the policy `SoftwareSASGeneration` is 1 (services) or 3 (services and
/// applications). Returns whether this call had to set it to 1; a value that already allows services is left as it is.
fn allow_service_sas() -> io::Result<bool> {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_OPTION_NON_VOLATILE, RegCloseKey, RegCreateKeyExW,
        RegQueryValueExW, RegSetValueExW,
    };
    let key: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\0".encode_utf16().collect();
    let name: Vec<u16> = "SoftwareSASGeneration\0".encode_utf16().collect();
    // SAFETY: the names are NUL terminated; the key handle is closed on every path; each buffer is the 4 bytes of a DWORD.
    unsafe {
        let mut handle: HKEY = std::ptr::null_mut();
        let created = RegCreateKeyExW(HKEY_LOCAL_MACHINE, key.as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, KEY_QUERY_VALUE | KEY_SET_VALUE, std::ptr::null(), &mut handle, null_mut());
        if created != 0 {
            return Err(io::Error::from_raw_os_error(created as i32));
        }
        let (mut value, mut size, mut kind) = (0u32, 4u32, 0u32);
        let read = RegQueryValueExW(handle, name.as_ptr(), std::ptr::null(), &mut kind, (&mut value as *mut u32).cast(), &mut size);
        let allowed = read == 0 && kind == REG_DWORD && (value == 1 || value == 3);
        let result = if allowed {
            Ok(false)
        } else {
            let one = 1u32;
            let set = RegSetValueExW(handle, name.as_ptr(), 0, REG_DWORD, (&one as *const u32).cast(), 4);
            if set == 0 { Ok(true) } else { Err(io::Error::from_raw_os_error(set as i32)) }
        };
        RegCloseKey(handle);
        result
    }
}

fn running_as_system() -> bool {
    let mut buf = [0u16; 257];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` UTF-16 units.
    let ok = unsafe { GetUserNameW(buf.as_mut_ptr(), &mut len) };
    ok != 0 && String::from_utf16_lossy(&buf[..(len as usize).saturating_sub(1)]).eq_ignore_ascii_case("SYSTEM")
}

/// The name of the desktop that currently receives input, and a handle to it, or the error that stopped us.
fn open_input_desktop() -> io::Result<(HDESK, String)> {
    // SAFETY: no preconditions; a null result is checked.
    let desk = unsafe { OpenInputDesktop(0, 0, GENERIC_ALL) };
    if desk.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut buf = [0u16; 256];
    let mut needed = 0u32;
    // SAFETY: `buf` holds `size_of_val` bytes, and `desk` is the handle opened above.
    let ok = unsafe { GetUserObjectInformationW(desk, UOI_NAME, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut needed) };
    if ok == 0 {
        let e = io::Error::last_os_error();
        // SAFETY: `desk` is ours and not used again.
        unsafe { CloseDesktop(desk) };
        return Err(e);
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Ok((desk, String::from_utf16_lossy(&buf[..len])))
}

/// Puts the calling thread on whichever desktop shows right now: the normal one, the lock screen or the UAC prompt.
/// Cheap when nothing changed: the handle is opened, its name compared and it is closed again.
#[derive(Default)]
struct Follow {
    current: Option<(HDESK, String)>,
}

impl Follow {
    fn here(&mut self) -> io::Result<()> {
        let (desk, name) = open_input_desktop()?;
        if self.current.as_ref().is_some_and(|(_, n)| *n == name) {
            // SAFETY: the duplicate handle is ours.
            unsafe { CloseDesktop(desk) };
            return Ok(());
        }
        // SAFETY: `desk` is a live desktop handle; it must stay open while the thread uses it.
        if unsafe { SetThreadDesktop(desk) } == 0 {
            let e = io::Error::last_os_error();
            // SAFETY: not adopted, so ours to close.
            unsafe { CloseDesktop(desk) };
            return Err(e);
        }
        if let Some((old, _)) = self.current.replace((desk, name)) {
            // SAFETY: the thread has left `old`.
            unsafe { CloseDesktop(old) };
        }
        Ok(())
    }
}

// SAFETY: a desktop handle is only used by the thread that owns the `Follow`.
unsafe impl Send for Follow {}

/// The Windows clipboard: text and files. Opening it can fail while another program holds it, so it is retried briefly.
pub struct WinClipboard {
    seen: u32,
    said_unreadable: bool,
    /// When a change that could not be read may be tried again, and how many tries it has had.
    retry: Option<(Instant, u32)>,
}

/// A copy that cannot be read is tried again this often, this many times, before it is let go.
const RETRY_EVERY: Duration = Duration::from_millis(300);
const RETRIES: u32 = 10;

/// The clipboard's format names, read with the clipboard opened just for this.
fn formats_now() -> String {
    match Open::new() {
        Ok(_open) => clipboard_formats(),
        Err(e) => format!("unreadable: {e}"),
    }
}

fn describe(content: &Content) -> String {
    match content {
        Content::Text(t) => format!("{} characters of text", t.chars().count()),
        Content::Files(f) => format!("{} file(s)", f.len()),
    }
}

impl WinClipboard {
    pub fn new() -> WinClipboard {
        // SAFETY: no preconditions.
        WinClipboard { seen: unsafe { GetClipboardSequenceNumber() }, said_unreadable: false, retry: None }
    }
}

impl Default for WinClipboard {
    fn default() -> Self {
        Self::new()
    }
}

struct Open;

impl Open {
    fn new() -> io::Result<Open> {
        for _ in 0..10 {
            // SAFETY: a null owner associates the clipboard with the current task, which is all this needs.
            if unsafe { OpenClipboard(null_mut()) } != 0 {
                return Ok(Open);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Err(io::Error::last_os_error())
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        // SAFETY: this guard opened the clipboard.
        unsafe { CloseClipboard() };
    }
}

/// The files of "Shell IDList Array" (a folder and the items in it), as file system paths. The clipboard must be open.
///
/// # Safety
/// The clipboard must be open on the calling thread.
unsafe fn shell_item_paths() -> Option<Vec<std::path::PathBuf>> {
    let name: Vec<u16> = "Shell IDList Array\0".encode_utf16().collect();
    // SAFETY: the name is NUL terminated; the clipboard is open per this function's contract; every read stays inside the block
    // GlobalSize reports, and every item list the shell hands back is freed.
    unsafe {
        let format = RegisterClipboardFormatW(name.as_ptr());
        if format == 0 || IsClipboardFormatAvailable(format) == 0 {
            return None;
        }
        let handle = GetClipboardData(format);
        if handle.is_null() {
            return None;
        }
        let size = GlobalSize(handle);
        let base = GlobalLock(handle) as *const u8;
        if base.is_null() {
            return None;
        }
        let paths = paths_of_item_list(base, size);
        GlobalUnlock(handle);
        (!paths.is_empty()).then_some(paths)
    }
}

/// The file system paths in a `CIDA` block of `size` bytes at `base`: a folder, and the items in it.
///
/// # Safety
/// `base` must point to `size` readable bytes.
unsafe fn paths_of_item_list(base: *const u8, size: usize) -> Vec<std::path::PathBuf> {
    use windows_sys::Win32::UI::Shell::Common::ITEMIDLIST;
    use windows_sys::Win32::UI::Shell::{ILCombine, ILFree, SHGetPathFromIDListW};
    // SAFETY: every read is bounds checked against `size` first; the shell's results are freed.
    unsafe {
        let word = |at: usize| -> Option<u32> { (at + 4 <= size).then(|| std::ptr::read_unaligned(base.add(at).cast::<u32>())) };
        let mut paths = Vec::new();
        if let Some(count) = word(0) {
            // The first offset is the folder, the rest are the items inside it.
            let pidl = |i: usize| -> Option<*const ITEMIDLIST> { word(4 + 4 * i).filter(|&o| (o as usize) < size).map(|o| base.add(o as usize).cast()) };
            if let Some(folder) = pidl(0) {
                for i in 1..=(count as usize).min(20_000) {
                    let Some(item) = pidl(i) else { break };
                    let full = ILCombine(folder, item);
                    if full.is_null() {
                        continue;
                    }
                    let mut buf = [0u16; 32768];
                    if SHGetPathFromIDListW(full, buf.as_mut_ptr()) != 0 {
                        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                        paths.push(std::path::PathBuf::from(String::from_utf16_lossy(&buf[..len])));
                    }
                    ILFree(full);
                }
            }
        }
        paths
    }
}

/// What is on the clipboard, by name, for the log when nothing in it could be shared.
fn clipboard_formats() -> String {
    use windows_sys::Win32::System::DataExchange::{EnumClipboardFormats, GetClipboardFormatNameW};
    let mut names = Vec::new();
    let mut format = 0;
    // SAFETY: the clipboard is open at the call site; the buffer is sized as passed.
    unsafe {
        loop {
            format = EnumClipboardFormats(format);
            if format == 0 || names.len() >= 24 {
                break;
            }
            let mut buf = [0u16; 128];
            let n = GetClipboardFormatNameW(format, buf.as_mut_ptr(), buf.len() as i32);
            names.push(if n > 0 { String::from_utf16_lossy(&buf[..n as usize]) } else { format!("#{format}") });
        }
    }
    names.join(", ")
}

/// The first entries of `IDataObject`'s method table, which is all this needs: `GetData` and `Release`.
#[repr(C)]
struct DataObjectVtbl {
    query_interface: usize,
    add_ref: usize,
    release: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
    get_data: unsafe extern "system" fn(*mut std::ffi::c_void, *const FORMATETC, *mut STGMEDIUM) -> i32,
}

/// The files copied in Explorer, asked of the OLE clipboard. Explorer puts only a marker (`DataObject`) on the plain
/// clipboard and keeps the files behind an object that answers `GetData`, so reading the plain formats finds nothing.
/// Returns `None` when what was copied is not a list of files. The plain clipboard must NOT be open: OLE opens it.
fn ole_file_list() -> Result<Option<Vec<std::path::PathBuf>>, String> {
    if running_as_system() { files_by_user_helper() } else { ole_file_list_now() }
}

/// Where files and answers wait between this process and the user's. The service runs as SYSTEM, and a file SYSTEM writes under
/// `C:\Windows\Temp` is usually unreadable to the signed-in user; the Public folder is readable by all.
fn scratch_dir() -> std::path::PathBuf {
    match std::env::var_os("PUBLIC") {
        Some(public) if running_as_system() => std::path::PathBuf::from(public).join("SumunjangTerm").join("clip"),
        _ => std::env::temp_dir().join("sumunjang-clip"),
    }
}

/// What the `clip-files` helper, run as the user at the console, found: the paths one per line, or `error: ...`.
/// Explorer's copied files are an object only that user may open; the SYSTEM service asking the OLE clipboard gets
/// "format not supported", even when impersonating, so the question is put by a process that is the user.
fn files_by_user_helper() -> Result<Option<Vec<std::path::PathBuf>>, String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
    use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, CreateProcessAsUserW, PROCESS_INFORMATION, STARTUPINFOW, WaitForSingleObject};
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let out = scratch_dir().join(format!("files-{}.txt", std::process::id()));
    let _ = std::fs::create_dir_all(out.parent().unwrap_or(std::path::Path::new(".")));
    let _ = std::fs::remove_file(&out);
    let mut command: Vec<u16> = format!("\"{}\" clip-files \"{}\"", exe.display(), out.display()).encode_utf16().chain([0]).collect();
    let mut desktop: Vec<u16> = r"winsta0\default".encode_utf16().chain([0]).collect();
    // SAFETY: the token and process handles are closed on every path; the command line and desktop name are private mutable copies.
    unsafe {
        let mut token = null_mut();
        if WTSQueryUserToken(WTSGetActiveConsoleSessionId(), &mut token) == 0 {
            return Err(format!("WTSQueryUserToken {}", io::Error::last_os_error()));
        }
        let mut si: STARTUPINFOW = zeroed();
        si.cb = size_of::<STARTUPINFOW>() as u32;
        si.lpDesktop = desktop.as_mut_ptr();
        let mut pi: PROCESS_INFORMATION = zeroed();
        let started = CreateProcessAsUserW(token, std::ptr::null(), command.as_mut_ptr(), std::ptr::null(), std::ptr::null(), 0, CREATE_NO_WINDOW, std::ptr::null(), std::ptr::null(), &si, &mut pi);
        CloseHandle(token);
        if started == 0 {
            return Err(format!("starting the clipboard helper as the user: {}", io::Error::last_os_error()));
        }
        let waited = WaitForSingleObject(pi.hProcess, 8000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if waited != 0 {
            return Err("the clipboard helper did not finish".into());
        }
    }
    let text = std::fs::read_to_string(&out).map_err(|e| format!("reading the helper's answer: {e}"))?;
    let _ = std::fs::remove_file(&out);
    if let Some(why) = text.strip_prefix("error: ") {
        return Err(why.trim().to_string());
    }
    let paths: Vec<_> = text.lines().filter(|l| !l.is_empty()).map(std::path::PathBuf::from).collect();
    Ok((!paths.is_empty()).then_some(paths))
}

/// `term-cli clip-files OUTFILE`, run as the console user: writes the copied files' paths to OUTFILE.
pub fn write_clipboard_files(out: &std::path::Path) -> io::Result<()> {
    let text = match ole_file_list_now() {
        Ok(Some(paths)) => paths.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>().join("
"),
        Ok(None) => String::new(),
        Err(why) => format!("error: {why}"),
    };
    std::fs::write(out, text)
}

/// Starts COM on this thread, once, and says how that went.
fn ole_ready() -> i32 {
    use windows_sys::Win32::System::Ole::OleInitialize;
    thread_local! {
        // COM is set up once for the thread that reads the clipboard, and stays so.
        static COM: i32 = {
            // SAFETY: no preconditions; a thread that already chose another apartment model reports so, and is not used.
            unsafe { OleInitialize(std::ptr::null()) }
        };
    }
    COM.with(|hr| *hr)
}

fn ole_file_list_now() -> Result<Option<Vec<std::path::PathBuf>>, String> {
    use windows_sys::Win32::System::Com::{DVASPECT_CONTENT, TYMED_HGLOBAL};
    use windows_sys::Win32::System::Ole::{OleGetClipboard, ReleaseStgMedium};
    let com = ole_ready();
    if com < 0 {
        return Err(format!("OleInitialize {com:#x}"));
    }
    // SAFETY: `object` is a COM object this function owns one reference to and releases; the vtable layout is the documented
    // start of IDataObject; the medium is released with its owner's function; the HDROP is read only while the medium lives.
    unsafe {
        let mut object: *mut std::ffi::c_void = null_mut();
        let got = OleGetClipboard(&mut object);
        if got < 0 || object.is_null() {
            return Err(format!("OleGetClipboard {got:#x}"));
        }
        let vtbl = *(object as *const *const DataObjectVtbl);
        let name: Vec<u16> = "Shell IDList Array\0".encode_utf16().collect();
        let item_list = RegisterClipboardFormatW(name.as_ptr());
        let ask = |cf: u16| FORMATETC { cfFormat: cf, ptd: null_mut(), dwAspect: DVASPECT_CONTENT, lindex: -1, tymed: TYMED_HGLOBAL as u32 };
        let mut paths = Vec::new();
        let mut why = String::new();
        // Explorer offers its item list; other programs offer a plain drop list. Whichever answers first.
        for (what, cf) in [("item list", item_list as u16), ("drop list", CF_HDROP)] {
            let (format, mut medium) = (ask(cf), zeroed::<STGMEDIUM>());
            let fetched = ((*vtbl).get_data)(object, &format, &mut medium);
            if fetched < 0 {
                why = format!("{why}{what} {fetched:#x}; ");
                continue;
            }
            let block = medium.u.hGlobal;
            if !block.is_null() {
                if cf == CF_HDROP {
                    let drop = block as HDROP;
                    let count = DragQueryFileW(drop, u32::MAX, null_mut(), 0);
                    for i in 0..count {
                        let len = DragQueryFileW(drop, i, null_mut(), 0) as usize;
                        let mut buf = vec![0u16; len + 1];
                        DragQueryFileW(drop, i, buf.as_mut_ptr(), buf.len() as u32);
                        paths.push(std::path::PathBuf::from(String::from_utf16_lossy(&buf[..len])));
                    }
                } else {
                    let (size, base) = (GlobalSize(block), GlobalLock(block) as *const u8);
                    if !base.is_null() {
                        paths = paths_of_item_list(base, size);
                        GlobalUnlock(block);
                    }
                }
            }
            ReleaseStgMedium(&mut medium);
            if !paths.is_empty() {
                break;
            }
        }
        ((*vtbl).release)(object);
        if paths.is_empty() { if why.is_empty() { Ok(None) } else { Err(format!("GetData(files) {why}")) } } else { Ok(Some(paths)) }
    }
}

fn read_clipboard() -> io::Result<Option<Content>> {
    // Files first, through OLE, with the plain clipboard closed. Anything else is read from the plain clipboard below.
    let ole = ole_file_list();
    if let Ok(Some(paths)) = ole {
        return Ok(Some(Content::Files(paths)));
    }
    let _open = Open::new()?;
    // SAFETY: the clipboard is open for every call below, and each locked block is read within its own size.
    unsafe {
        if IsClipboardFormatAvailable(u32::from(CF_HDROP)) != 0 {
            let drop = GetClipboardData(u32::from(CF_HDROP)) as HDROP;
            // Offered but not handed over (Explorer renders it on request): that is not "no files", and is tried again.
            if drop.is_null() {
                return Err(io::Error::last_os_error());
            }
            {
                let count = DragQueryFileW(drop, u32::MAX, null_mut(), 0);
                let mut paths = Vec::new();
                for i in 0..count {
                    let len = DragQueryFileW(drop, i, null_mut(), 0) as usize;
                    let mut buf = vec![0u16; len + 1];
                    DragQueryFileW(drop, i, buf.as_mut_ptr(), buf.len() as u32);
                    paths.push(std::path::PathBuf::from(String::from_utf16_lossy(&buf[..len])));
                }
                return Ok((!paths.is_empty()).then_some(Content::Files(paths)));
            }
        }
        // Explorer may offer a copy only as its own item list, from which the program that reads it builds the paths.
        if let Some(paths) = shell_item_paths() {
            return Ok(Some(Content::Files(paths)));
        }
        if IsClipboardFormatAvailable(u32::from(CF_UNICODETEXT)) != 0 {
            let handle = GetClipboardData(u32::from(CF_UNICODETEXT));
            if !handle.is_null() {
                let ptr = GlobalLock(handle) as *const u16;
                if !ptr.is_null() {
                    let mut len = 0;
                    while *ptr.add(len) != 0 {
                        len += 1;
                    }
                    let text = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
                    GlobalUnlock(handle);
                    return Ok(Some(Content::Text(text)));
                }
            }
        }
    }
    // Nothing on the plain clipboard either. If it holds only Explorer's marker and the files could not be fetched through
    // OLE, that is a copy to try again (Explorer may still be setting it up), with the codes to tell what went wrong.
    if let Err(why) = ole {
        let formats = clipboard_formats();
        if formats == "DataObject" || formats.is_empty() {
            return Err(io::Error::other(format!("{why}; formats: {formats}")));
        }
    }
    Ok(None)
}

/// Hands `bytes` to the open clipboard as `format`. The system owns the memory once it accepts it.
fn put(format: u32, bytes: &[u8]) -> io::Result<()> {
    // SAFETY: the block is sized for `bytes`, filled while locked, and either owned by the clipboard or freed here.
    unsafe {
        let mem = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
        if mem.is_null() {
            return Err(io::Error::last_os_error());
        }
        let ptr = GlobalLock(mem) as *mut u8;
        if ptr.is_null() {
            GlobalFree(mem);
            return Err(io::Error::last_os_error());
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        GlobalUnlock(mem);
        if SetClipboardData(format, mem).is_null() {
            let e = io::Error::last_os_error();
            GlobalFree(mem);
            return Err(e);
        }
    }
    Ok(())
}

fn utf16_bytes(units: impl IntoIterator<Item = u16>) -> Vec<u8> {
    units.into_iter().flat_map(u16::to_le_bytes).collect()
}

impl Clipboard for WinClipboard {
    /// Where received files wait to be pasted. The service runs as SYSTEM, and a file SYSTEM writes under `C:\Windows\Temp`
    /// is usually unreadable to the signed-in user, so pasting it in Explorer fails. The Public folder is readable by all.
    fn scratch(&self) -> std::path::PathBuf {
        scratch_dir()
    }

    fn poll(&mut self) -> Option<Content> {
        // SAFETY: no preconditions.
        let now = unsafe { GetClipboardSequenceNumber() };
        if now == self.seen {
            return None;
        }
        // A change is only marked as seen once it was read: Explorer keeps the clipboard open for a moment after a copy,
        // and a copy that could not be read yet is tried again a little later, not forgotten and not retried at once.
        if self.retry.is_some_and(|(at, _)| Instant::now() < at) {
            return None;
        }
        match read_clipboard() {
            Ok(content) => {
                self.seen = now;
                self.said_unreadable = false;
                self.retry = None;
                let what = content.as_ref().map_or_else(|| format!("nothing shareable (formats: {})", formats_now()), describe);
                term_session::log::line("clip", format!("this PC's clipboard changed: {what}"));
                content
            }
            Err(e) => {
                let tries = self.retry.map_or(1, |(_, n)| n + 1);
                if !self.said_unreadable {
                    term_session::log::line("clip", format!("the clipboard could not be read yet: {e}"));
                }
                self.said_unreadable = true;
                if tries >= RETRIES {
                    term_session::log::line("clip", format!("giving up on this copy after {tries} tries: {e}"));
                    self.seen = now;
                    self.retry = None;
                } else {
                    self.retry = Some((Instant::now() + RETRY_EVERY, tries));
                }
                None
            }
        }
    }

    fn set(&mut self, content: &Content) -> io::Result<()> {
        let result = {
            let _open = Open::new()?;
            // SAFETY: the clipboard is open.
            unsafe { EmptyClipboard() };
            match content {
                Content::Text(text) => put(u32::from(CF_UNICODETEXT), &utf16_bytes(text.encode_utf16().chain([0]))),
                Content::Files(paths) => {
                    // DROPFILES: offset of the names, a point, a flag, and "names are wide". Each name ends in NUL and
                    // the list in one more.
                    let mut data = Vec::new();
                    data.extend(20u32.to_le_bytes());
                    data.extend([0u8; 8]);
                    data.extend(0u32.to_le_bytes());
                    data.extend(1u32.to_le_bytes());
                    for p in paths {
                        data.extend(utf16_bytes(p.to_string_lossy().encode_utf16().chain([0])));
                    }
                    data.extend([0u8, 0]);
                    let name: Vec<u16> = "Preferred DropEffect\0".encode_utf16().collect();
                    // SAFETY: the name is NUL terminated.
                    let effect = unsafe { RegisterClipboardFormatW(name.as_ptr()) };
                    put(u32::from(CF_HDROP), &data).and_then(|()| if effect != 0 { put(effect, &1u32.to_le_bytes()) } else { Ok(()) })
                }
            }
        };
        // What was just stored is not the user's copy and must not be sent back.
        // SAFETY: no preconditions.
        self.seen = unsafe { GetClipboardSequenceNumber() };
        result
    }
}

/// A screen that follows the input desktop, and gives up loudly instead of freezing on the last frame.
pub struct DesktopScreen<S> {
    inner: S,
    follow: Follow,
    watchdog: Watchdog,
}

impl<S: Screen> DesktopScreen<S> {
    pub fn new(inner: S) -> Self {
        DesktopScreen { inner, follow: Follow::default(), watchdog: Watchdog::new(Instant::now()) }
    }
}

impl<S: Screen> Screen for DesktopScreen<S> {
    fn cursor(&mut self) -> Option<CursorState> {
        self.inner.cursor()
    }

    fn cursor_image(&mut self, shape: u64) -> Option<CursorImage> {
        self.inner.cursor_image(shape)
    }

    fn monitors(&mut self) -> (Vec<Monitor>, String) {
        self.inner.monitors()
    }

    fn select_monitor(&mut self, name: &str) {
        self.inner.select_monitor(name)
    }

    fn origin(&self) -> (i32, i32) {
        self.inner.origin()
    }

    fn grab(&mut self) -> io::Result<Capture> {
        loop {
            let result = self.follow.here().and_then(|()| self.inner.grab());
            let now = Instant::now();
            match result {
                Ok(c) => {
                    self.watchdog.ok(now);
                    return Ok(c);
                }
                Err(e) if self.watchdog.failed(now) => {
                    return Err(io::Error::other(format!("screen capture keeps failing: {e}")));
                }
                // A desktop switch is not instant; try again shortly.
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    }
}

/// Input that follows the input desktop too, so keys reach the lock screen and the UAC prompt.
pub struct DesktopInput<I> {
    inner: I,
    follow: Follow,
}

impl<I: Input> DesktopInput<I> {
    pub fn new(inner: I) -> Self {
        DesktopInput { inner, follow: Follow::default() }
    }
}

impl<I: Input> Input for DesktopInput<I> {
    fn apply(&mut self, msg: &Message) -> io::Result<()> {
        self.follow.here()?;
        self.inner.apply(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mouse_positions_map_onto_the_absolute_range() {
        assert_eq!(absolute(0, 1920), 0);
        assert_eq!(absolute(1919, 1920), 65535);
        assert_eq!(absolute(-50, 1920), 0, "off-screen clamps to the edge");
        assert_eq!(absolute(5000, 1920), 65535);
        assert_eq!(absolute(10, 1), 0, "a one pixel screen does not divide by zero");
    }

    /// Needs a real desktop session, so it only runs with `cargo test -- --ignored` on a logged-in machine.
    #[test]
    #[ignore = "captures the interactive desktop"]
    fn the_real_screen_can_be_grabbed() {
        let cap = GdiScreen::new().grab().unwrap();
        assert!(cap.width > 0 && cap.height > 0);
        assert_eq!(cap.bgra.len(), (cap.width * cap.height * 4) as usize);
        assert!(cap.bgra.chunks_exact(4).all(|p| p[3] == 0xff));
        assert!(cap.bgra.iter().any(|&b| b != 0), "an all-black capture means the grab failed silently");
    }

    fn powershell(script: &str) {
        let status = std::process::Command::new("powershell").args(["-NoProfile", "-Command", script]).status().unwrap();
        assert!(status.success(), "{script}");
    }

    /// Overwrites the machine's clipboard, so it only runs on request.
    #[test]
    #[ignore = "overwrites the clipboard"]
    fn the_real_clipboard_round_trips_text_and_files_without_echoing_its_own_writes() {
        let mut clip = WinClipboard::new();
        clip.set(&Content::Text("받은 글 ✓".into())).unwrap();
        assert_eq!(clip.poll(), None, "a write of ours is not a copy by the user");

        powershell("Set-Clipboard -Value 'copied by the user'");
        assert_eq!(clip.poll(), Some(Content::Text("copied by the user".into())));
        assert_eq!(clip.poll(), None, "one change is reported once");

        let file = std::env::temp_dir().join(format!("sumunjang-clip-real-{}.txt", std::process::id()));
        std::fs::write(&file, "x").unwrap();
        clip.set(&Content::Files(vec![file.clone()])).unwrap();
        assert_eq!(clip.poll(), None);
        powershell(&format!("if ((Get-Clipboard -Format FileDropList).FullName -ne '{}') {{ exit 1 }}", file.display()));

        powershell(&format!("Set-Clipboard -Path '{}'", file.display()));
        assert_eq!(clip.poll(), Some(Content::Files(vec![file.clone()])));
        let _ = std::fs::remove_file(file);
    }
}
