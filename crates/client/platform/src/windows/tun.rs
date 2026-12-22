//! Wintun 어댑터. 패킷 앞에 머리말이 없다.

use crate::{PlatformError, Result, Tun};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use windows_sys::Win32::Foundation::{WAIT_FAILED, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

/// 어댑터 GUID를 고정해 재시작해도 같은 어댑터(같은 네트워크 프로필)를 쓰게 한다.
/// 이 제품만의 값이어야 한다: 다른 프로그램(예: 예전 KonnaMesh)이 같은 GUID로 어댑터를 열고 있으면 만들지 못한다.
const ADAPTER_GUID: u128 = 0xb604_5595_b2aa_4da3_b5e4_8127_45c5_1d04;

pub struct WintunTun {
    _adapter: Arc<wintun::Adapter>,
    session: Arc<wintun::Session>,
    name: String,
    luid: u64,
    closed: AtomicBool,
}

impl WintunTun {
    pub fn create(lib: &wintun::Wintun, name: &str) -> Result<Self> {
        let adapter = match wintun::Adapter::open(lib, name) {
            Ok(a) => a,
            Err(_) => wintun::Adapter::create(lib, name, "Sumunjang", Some(ADAPTER_GUID))
                .map_err(|e| PlatformError::Os(format!("Wintun 어댑터를 만들지 못했습니다: {e}")))?,
        };
        let session = adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|e| PlatformError::Os(format!("Wintun 세션을 시작하지 못했습니다: {e}")))?;
        // SAFETY: NET_LUID_LH는 u64 하나를 감싼 공용체다.
        let luid = unsafe { adapter.get_luid().Value };
        Ok(Self { _adapter: adapter, session: Arc::new(session), name: name.into(), luid, closed: AtomicBool::new(false) })
    }

    pub fn luid(&self) -> u64 {
        self.luid
    }

    fn check_open(&self) -> io::Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "Wintun이 닫혔습니다"))
        } else {
            Ok(())
        }
    }
}

fn os_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

impl Tun for WintunTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn read(&self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<usize>> {
        self.check_open()?;
        if let Some(p) = self.session.try_receive().map_err(os_err)? {
            let b = p.bytes();
            let n = b.len().min(buf.len());
            buf[..n].copy_from_slice(&b[..n]);
            return Ok(Some(n));
        }
        let ev = self.session.get_read_wait_event().map_err(os_err)?;
        let ms = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
        // SAFETY: ev는 세션이 살아 있는 동안 유효한 이벤트 핸들이다.
        let r = unsafe { WaitForSingleObject(ev as _, ms) };
        if r == WAIT_FAILED {
            return Err(io::Error::last_os_error());
        }
        if r != WAIT_OBJECT_0 {
            return Ok(None);
        }
        match self.session.try_receive().map_err(os_err)? {
            Some(p) => {
                let b = p.bytes();
                let n = b.len().min(buf.len());
                buf[..n].copy_from_slice(&b[..n]);
                Ok(Some(n))
            }
            None => Ok(None),
        }
    }

    fn write(&self, packet: &[u8]) -> io::Result<()> {
        self.check_open()?;
        let len = u16::try_from(packet.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "패킷이 너무 큽니다"))?;
        let mut p = self.session.allocate_send_packet(len).map_err(os_err)?;
        p.bytes_mut().copy_from_slice(packet);
        self.session.send_packet(p);
        Ok(())
    }

    fn close(&self) {
        if !self.closed.swap(true, Ordering::Relaxed) {
            let _ = self.session.shutdown();
        }
    }
}
