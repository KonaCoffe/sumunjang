//! A virtual monitor of any size, made by an Indirect Display Driver (the MS-PL `RustDeskIddDriver`, which is the
//! Microsoft sample driver with a control interface). Without the driver installed nothing here works, and
//! [`VirtualDisplay::open`] says so; the rest of the agent then keeps the real monitor.

use std::io;
use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, SP_DEVICE_INTERFACE_DATA, SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList,
    SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
};
use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::core::GUID;

/// The device interface the driver registers: {781EF630-72B2-11d2-B852-00C04EAF5272}.
const INTERFACE: GUID = GUID { data1: 0x781E_F630, data2: 0x72B2, data3: 0x11d2, data4: [0xB8, 0x52, 0x00, 0xC0, 0x4E, 0xAF, 0x52, 0x72] };

/// `CTL_CODE(FILE_DEVICE_CHANGER, function, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)`.
const fn ctl(function: u32) -> u32 {
    (0x30 << 16) | (3 << 14) | (function << 2)
}
const PLUG_IN: u32 = ctl(0x1001);
const PLUG_OUT: u32 = ctl(0x1002);
const UPDATE_MODES: u32 = ctl(0x1003);

/// The driver's EDID choices are a Dell and a Lenovo model; the first is as good as any.
const EDID_DELL: u32 = 0;

/// The monitor numbers the driver accepts are 0 to 4.
pub const MAX_MONITORS: u32 = 5;

/// The one monitor the agent uses, and the refresh rate it offers.
const MONITOR: u32 = 0;
const REFRESH: u32 = 60;

/// An open control handle to the driver.
pub struct VirtualDisplay {
    handle: HANDLE,
}

impl VirtualDisplay {
    /// Opens the driver, or fails with `NotFound` when it is not installed.
    pub fn open() -> io::Result<Self> {
        // SAFETY: the calls follow the SetupDi enumeration contract; the info set is destroyed on every path.
        unsafe {
            let set = SetupDiGetClassDevsW(&INTERFACE, null(), null_mut(), DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
            if set == INVALID_HANDLE_VALUE as isize {
                return Err(io::Error::last_os_error());
            }
            let path = interface_path(set);
            SetupDiDestroyDeviceInfoList(set);
            let path = path?;
            let handle = CreateFileW(path.as_ptr(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, null(), OPEN_EXISTING, 0, null_mut());
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { handle })
        }
    }

    /// Plugs in monitor `index` that offers exactly one mode, `width`x`height` at `hz`.
    pub fn plug_in(&self, index: u32, width: u32, height: u32, hz: u32) -> io::Result<()> {
        check_index(index)?;
        // CtlPlugIn: connector, EDID model, container GUID (any value that is the same for one monitor).
        let mut body = Vec::with_capacity(24);
        body.extend(index.to_le_bytes());
        body.extend(EDID_DELL.to_le_bytes());
        body.extend(container(index));
        self.control(PLUG_IN, &body)?;
        self.set_mode(index, width, height, hz)
    }

    /// Replaces the modes monitor `index` offers with this one.
    pub fn set_mode(&self, index: u32, width: u32, height: u32, hz: u32) -> io::Result<()> {
        check_index(index)?;
        // CtlMonitorModes: connector, count, then count of (width, height, sync).
        let mut body = Vec::with_capacity(20);
        body.extend(index.to_le_bytes());
        body.extend(1u32.to_le_bytes());
        for v in [width, height, hz] {
            body.extend(v.to_le_bytes());
        }
        self.control(UPDATE_MODES, &body)
    }

    pub fn plug_out(&self, index: u32) -> io::Result<()> {
        check_index(index)?;
        self.control(PLUG_OUT, &index.to_le_bytes())
    }

    fn control(&self, code: u32, body: &[u8]) -> io::Result<()> {
        let mut returned = 0u32;
        // SAFETY: `body` is valid for its length and the driver writes no output.
        let ok = unsafe { DeviceIoControl(self.handle, code, body.as_ptr().cast(), body.len() as u32, null_mut(), 0, &mut returned, null_mut()) };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}

impl Drop for VirtualDisplay {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateFileW and is closed once.
        unsafe { CloseHandle(self.handle) };
    }
}

// SAFETY: a device handle may be used from any thread; the driver serializes its control requests.
unsafe impl Send for VirtualDisplay {}

/// The monitor the driver gives the agent, which becomes the primary one while a viewer is connected. That moves the
/// taskbar and new windows onto it, and the agent's capture and input, which follow the primary monitor, with them.
/// Dropping it removes the monitor and puts the physical monitor back as primary.
pub struct VirtualScreen {
    device: VirtualDisplay,
    /// The displays that existed before the monitor was plugged in, and which of them was primary.
    before: Vec<String>,
    primary: Option<String>,
    plugged: bool,
}

/// The driver is slow to show a monitor or to apply new modes; this is how long to wait for it.
const SETTLE: Duration = Duration::from_secs(6);

impl VirtualScreen {
    pub fn open() -> io::Result<Self> {
        let device = VirtualDisplay::open()?;
        let shown = crate::win::displays();
        let primary = shown.iter().find(|d| d.x == 0 && d.y == 0).map(|d| d.name.clone());
        Ok(Self { device, before: shown.into_iter().map(|d| d.name).collect(), primary, plugged: false })
    }

    /// Makes the monitor `width`x`height` and the primary one, and returns once Windows shows it at that size.
    pub fn show(&mut self, width: u32, height: u32) -> io::Result<()> {
        if self.plugged {
            self.device.set_mode(MONITOR, width, height, REFRESH)?;
        } else {
            self.device.plug_in(MONITOR, width, height, REFRESH)?;
            self.plugged = true;
        }
        let shown = self.wait_for(width, height)?;
        term_session::log::line("remote", format!("virtual monitor {} is {}x{}, asked for {width}x{height}", shown.name, shown.w, shown.h));
        crate::win::make_primary(&shown.name)?;
        // The viewer sees only this monitor. A window that opened on a physical one would be out of its sight. A refusal
        // is not fatal: the session works, with the physical monitors still on the desktop.
        let detached = crate::win::detach_others(&shown.name);
        term_session::log::line("remote", format!("virtual monitor {} is the only display: {detached:?}", shown.name));
        Ok(())
    }

    /// The new monitor once Windows shows it at the size asked for. If it shows up at another size (the driver or the
    /// graphics adapter did not take the mode) that monitor is used as it is; the viewer works with whatever size the
    /// screen has. Only a monitor that never appears is an error.
    fn wait_for(&self, width: u32, height: u32) -> io::Result<crate::win::Display> {
        let start = Instant::now();
        let mut extended = false;
        loop {
            let all = crate::win::displays();
            let found = all.iter().find(|d| !self.before.contains(&d.name));
            if let Some(d) = found.filter(|d| (d.w, d.h) == (width, height)) {
                return Ok(d.clone());
            }
            // A monitor that is connected but not on the desktop (the PC was last set to "show only on 1") has to be
            // extended onto it; give Windows a moment to do that by itself first.
            if found.is_none() && !extended && start.elapsed() > Duration::from_millis(1500) {
                extended = true;
                let result = crate::win::extend_desktop();
                term_session::log::line("remote", format!("virtual monitor is not on the desktop; extending: {result:?}"));
            }
            if start.elapsed() >= SETTLE {
                let seen: Vec<String> = all.iter().map(|d| format!("{} {}x{} at {},{}", d.name, d.w, d.h, d.x, d.y)).collect();
                term_session::log::line("remote", format!("virtual monitor {width}x{height}: on the desktop: {}", seen.join("; ")));
                term_session::log::line("remote", format!("virtual monitor {width}x{height}: all outputs: {}", crate::win::all_outputs().join("; ")));
                return found.cloned().ok_or_else(|| io::Error::other("Windows did not show the virtual monitor at the requested size"));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for VirtualScreen {
    fn drop(&mut self) {
        if !self.plugged {
            return;
        }
        let _ = self.device.plug_out(MONITOR);
        // Windows chooses the primary monitor again on its own; this puts back the one the user had, and where
        // the others sit relative to it.
        let until = Instant::now() + SETTLE;
        while Instant::now() < until && crate::win::displays().iter().any(|d| !self.before.contains(&d.name)) {
            std::thread::sleep(Duration::from_millis(100));
        }
        // The physical monitors were taken off the desktop while the viewer was here; bring them back.
        let back = crate::win::extend_desktop();
        let until = Instant::now() + SETTLE;
        while Instant::now() < until && !self.before.iter().all(|n| crate::win::displays().iter().any(|d| &d.name == n)) {
            std::thread::sleep(Duration::from_millis(100));
        }
        term_session::log::line("remote", format!("virtual monitor removed; physical displays back: {back:?}; now {:?}", crate::win::displays()));
        if let Some(name) = &self.primary {
            let _ = crate::win::make_primary(name);
        }
    }
}

fn check_index(index: u32) -> io::Result<()> {
    if index < MAX_MONITORS { Ok(()) } else { Err(io::Error::new(io::ErrorKind::InvalidInput, "the driver has monitors 0 to 4")) }
}

fn container(index: u32) -> [u8; 16] {
    let mut g = [0x4b; 16];
    g[..4].copy_from_slice(&index.to_le_bytes());
    g
}

/// The first interface of the set as a NUL-terminated UTF-16 path.
///
/// # Safety
/// `set` must be a valid device info set for [`INTERFACE`].
unsafe fn interface_path(set: isize) -> io::Result<Vec<u16>> {
    // SAFETY: per the function contract; the sizes passed are the ones the API documents.
    unsafe {
        let mut data: SP_DEVICE_INTERFACE_DATA = std::mem::zeroed();
        data.cbSize = size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
        if SetupDiEnumDeviceInterfaces(set, null(), &INTERFACE, 0, &mut data) == 0 {
            return Err(io::Error::new(io::ErrorKind::NotFound, "the virtual display driver is not installed"));
        }
        let mut needed = 0u32;
        SetupDiGetDeviceInterfaceDetailW(set, &data, null_mut(), 0, &mut needed, null_mut());
        let mut buf = vec![0u8; needed as usize];
        let detail = buf.as_mut_ptr().cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
        // The documented fixed size of the header, not of the struct with its one-element array.
        (*detail).cbSize = if cfg!(target_pointer_width = "64") { 8 } else { 6 };
        if SetupDiGetDeviceInterfaceDetailW(set, &data, detail, needed, null_mut(), null_mut()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let name = std::ptr::addr_of!((*detail).DevicePath).cast::<u16>();
        let mut len = 0;
        while *name.add(len) != 0 {
            len += 1;
        }
        let mut path = std::slice::from_raw_parts(name, len).to_vec();
        path.push(0);
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_codes_match_the_drivers_header() {
        // CTL_CODE(0x30, 0x1001..0x1003, METHOD_BUFFERED, 3). The driver's function numbers spill into the access bits
        // and the macro ORs them, so these are what the driver compiled, not a tidy 0x31....
        assert_eq!(PLUG_IN, 0x0030_C004);
        assert_eq!(PLUG_OUT, 0x0030_C008);
        assert_eq!(UPDATE_MODES, 0x0030_C00C);
    }

    #[test]
    fn a_monitor_number_the_driver_does_not_have_is_refused_before_any_call() {
        assert!(check_index(MAX_MONITORS).is_err());
        assert!(check_index(MAX_MONITORS - 1).is_ok());
    }

    /// Needs the driver installed (a test signed one on a development PC): plugs a monitor in, lists the displays
    /// Windows now sees, and plugs it out.
    #[test]
    #[ignore = "needs the virtual display driver"]
    fn the_driver_makes_a_monitor_of_the_requested_size() {
        let vd = VirtualDisplay::open().expect("driver installed");
        vd.plug_in(1, 1873, 1241, 60).expect("plug in");
        std::thread::sleep(std::time::Duration::from_secs(2));
        for d in crate::win::displays() {
            println!("{}: {}x{} at {},{}", d.name, d.w, d.h, d.x, d.y);
        }
        vd.plug_out(1).expect("plug out");
    }

    /// Needs the driver and an administrator: the whole agent path, from plugging in to giving the desktop back.
    #[test]
    #[ignore = "needs the virtual display driver, and turns every physical monitor off for a few seconds: not for a PC someone is using"]
    fn the_virtual_screen_takes_the_primary_role_and_gives_it_back() {
        let layout = || crate::win::displays().into_iter().map(|d| (d.name, d.x, d.y, d.w, d.h)).collect::<Vec<_>>();
        let original = layout();
        println!("before: {original:?}");
        {
            let mut screen = VirtualScreen::open().expect("driver installed");
            screen.show(1280, 800).expect("show");
            let now = layout();
            println!("while shown: {now:?}");
            assert!(now.iter().any(|(_, x, y, w, h)| (*x, *y, *w, *h) == (0, 0, 1280, 800)), "the virtual monitor is the primary one");
            let (w, h) = crate::win::primary_size();
            assert_eq!((w, h), (1280, 800), "capture follows the primary monitor");
            screen.show(1000, 700).expect("resize");
            assert_eq!(crate::win::primary_size(), (1000, 700));
        }
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!(layout(), original, "the desktop is as it was");
    }
}
