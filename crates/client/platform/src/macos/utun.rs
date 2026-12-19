//! utun: `PF_SYSTEM` 제어 소켓으로 커널 utun 장치를 만든다. root가 필요하다.
//!
//! 패킷 앞에는 4바이트 주소족 머리말(네트워크 바이트 순서 `AF_INET`/`AF_INET6`)이 붙는다.
//! 소켓을 닫으면 커널이 장치를 지운다.

use crate::Tun;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";
const HEADER: usize = 4;

pub struct Utun {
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

impl Utun {
    /// 새 utun을 만든다(번호는 커널이 고른다).
    pub fn open() -> io::Result<Utun> {
        // SAFETY: 아래는 모두 libc 호출이며 인자 구조체는 0으로 초기화한 뒤 크기를 함께 넘긴다.
        unsafe {
            let raw = cvt(libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL))?;
            let fd = OwnedFd::from_raw_fd(raw);

            let mut info: libc::ctl_info = std::mem::zeroed();
            for (i, b) in UTUN_CONTROL_NAME.iter().enumerate() {
                info.ctl_name[i] = *b as libc::c_char;
            }
            cvt(libc::ioctl(raw, libc::CTLIOCGINFO, &mut info as *mut libc::ctl_info))?;

            let addr = libc::sockaddr_ctl {
                sc_len: std::mem::size_of::<libc::sockaddr_ctl>() as u8,
                sc_family: libc::AF_SYSTEM as u8,
                ss_sysaddr: libc::AF_SYS_CONTROL as u16,
                sc_id: info.ctl_id,
                sc_unit: 0, // 0 = 커널이 빈 번호를 고른다
                sc_reserved: [0; 5],
            };
            cvt(libc::connect(
                raw,
                &addr as *const libc::sockaddr_ctl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
            ))?;

            let mut name = [0u8; 32];
            let mut len = name.len() as libc::socklen_t;
            cvt(libc::getsockopt(
                raw,
                libc::SYSPROTO_CONTROL,
                libc::UTUN_OPT_IFNAME,
                name.as_mut_ptr() as *mut libc::c_void,
                &mut len,
            ))?;
            let end = name.iter().position(|&b| b == 0).unwrap_or(len as usize);
            let name = String::from_utf8_lossy(&name[..end]).into_owned();

            let flags = cvt(libc::fcntl(raw, libc::F_GETFL))?;
            cvt(libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK))?;
            cvt(libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC))?;

            Ok(Utun { fd, name, closed: AtomicBool::new(false) })
        }
    }

    fn check_open(&self) -> io::Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "utun이 닫혔습니다"))
        } else {
            Ok(())
        }
    }
}

/// IP 판에 맞는 utun 머리말.
pub(crate) fn af_header(packet: &[u8]) -> Option<[u8; 4]> {
    let af = match packet.first()? >> 4 {
        4 => libc::AF_INET,
        6 => libc::AF_INET6,
        _ => return None,
    };
    Some((af as u32).to_be_bytes())
}

impl Tun for Utun {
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
        let mut hdr = [0u8; HEADER];
        let mut iov = [
            libc::iovec { iov_base: hdr.as_mut_ptr() as *mut libc::c_void, iov_len: HEADER },
            libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: buf.len() },
        ];
        // SAFETY: iovec 둘은 모두 살아 있는 버퍼를 가리킨다.
        let r = unsafe { libc::readv(fd, iov.as_mut_ptr(), 2) };
        if r < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::WouldBlock { Ok(None) } else { Err(e) };
        }
        Ok(Some((r as usize).saturating_sub(HEADER)))
    }

    fn write(&self, packet: &[u8]) -> io::Result<()> {
        self.check_open()?;
        let hdr = af_header(packet).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "IP 패킷이 아닙니다"))?;
        let iov = [
            libc::iovec { iov_base: hdr.as_ptr() as *mut libc::c_void, iov_len: HEADER },
            libc::iovec { iov_base: packet.as_ptr() as *mut libc::c_void, iov_len: packet.len() },
        ];
        // SAFETY: 커널은 iovec이 가리키는 버퍼를 읽기만 한다.
        let r = unsafe { libc::writev(self.fd.as_raw_fd(), iov.as_ptr(), 2) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn close(&self) {
        // fd는 Drop에서 닫는다. 여기서 닫으면 다른 스레드가 읽는 중에 번호가 재사용될 수 있다.
        self.closed.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_by_version() {
        assert_eq!(af_header(&[0x45]), Some([0, 0, 0, 2]));
        assert_eq!(af_header(&[0x60]), Some([0, 0, 0, 30]));
        assert_eq!(af_header(&[0x00]), None);
        assert_eq!(af_header(&[]), None);
    }
}
