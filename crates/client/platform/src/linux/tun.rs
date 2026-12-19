//! Linux TUN: `/dev/net/tun`에 `TUNSETIFF`(IFF_TUN | IFF_NO_PI). root(또는 CAP_NET_ADMIN)가 필요하다.
//!
//! `IFF_NO_PI`라 패킷 앞에 머리말이 없다. fd를 닫으면 커널이 장치와 그 경로를 지운다.

use crate::Tun;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// `_IOW('T', 202, int)`. x86_64와 aarch64에서 같다.
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;

/// `struct ifreq`에서 쓰는 부분(이름 16바이트 + flags). 전체 크기는 40바이트다.
#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: libc::c_short,
    _pad: [u8; 22],
}

pub struct LinuxTun {
    fd: OwnedFd,
    name: String,
    closed: AtomicBool,
}

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

impl LinuxTun {
    /// 이름이 `name`인 TUN을 만든다(이미 있으면 붙는다). 이름 검사는 호출자가 한다.
    pub fn open(name: &str) -> io::Result<LinuxTun> {
        let path = CString::new("/dev/net/tun").expect("상수");
        // SAFETY: 아래는 모두 libc 호출이며 ifreq는 0으로 초기화한 뒤 이름과 flags만 채운다.
        unsafe {
            let raw = cvt(libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK))?;
            let fd = OwnedFd::from_raw_fd(raw);
            let mut req: IfReq = std::mem::zeroed();
            let n = name.len().min(15);
            req.name[..n].copy_from_slice(&name.as_bytes()[..n]);
            req.flags = IFF_TUN | IFF_NO_PI;
            // libc의 ioctl 요청 인자 형은 libc 구현(glibc/musl)마다 달라 `as _`로 맞춘다.
            cvt(libc::ioctl(raw, TUNSETIFF as _, &mut req as *mut IfReq))?;
            let end = req.name.iter().position(|&b| b == 0).unwrap_or(16);
            let name = String::from_utf8_lossy(&req.name[..end]).into_owned();
            Ok(LinuxTun { fd, name, closed: AtomicBool::new(false) })
        }
    }

    fn check_open(&self) -> io::Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "TUN이 닫혔습니다"))
        } else {
            Ok(())
        }
    }
}

impl Tun for LinuxTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn read(&self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<usize>> {
        self.check_open()?;
        let fd = self.fd.as_raw_fd();
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
        // SAFETY: pfd는 이 스택에 살아 있는 구조체 하나다.
        let n = unsafe { libc::poll(&mut pfd, 1, ms) };
        if n < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::Interrupted { Ok(None) } else { Err(e) };
        }
        if n == 0 {
            return Ok(None);
        }
        // SAFETY: buf는 살아 있는 쓰기 가능 버퍼다.
        let r = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if r < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::WouldBlock { Ok(None) } else { Err(e) };
        }
        Ok(Some(r as usize))
    }

    fn write(&self, packet: &[u8]) -> io::Result<()> {
        self.check_open()?;
        // SAFETY: 커널은 packet을 읽기만 한다.
        let r = unsafe { libc::write(self.fd.as_raw_fd(), packet.as_ptr() as *const libc::c_void, packet.len()) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn close(&self) {
        // fd는 Drop에서 닫는다(다른 스레드가 읽는 중에 번호가 재사용되지 않게).
        self.closed.store(true, Ordering::Relaxed);
    }
}
