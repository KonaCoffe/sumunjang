//! A password handed to mstsc through the Windows credential store.
//!
//! mstsc reads `TERMSRV/<host>` there when it connects, which is the only way to pass it a password
//! without typing it: the .rdp file cannot carry one in the clear and a command line is readable by
//! other processes.

use std::io;

/// A stored credential, removed again when this is dropped.
pub struct Stored {
    #[cfg(windows)]
    target: Vec<u16>,
}

/// The user name as mstsc wants it: a bare name gets the domain in front.
pub fn qualified_user(user: &str, domain: &str) -> String {
    if domain.is_empty() || user.contains(['\\', '@']) {
        user.to_owned()
    } else {
        format!("{domain}\\{user}")
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_SESSION, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredWriteW,
    };

    pub fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn target(host: &str) -> Vec<u16> {
        wide(&format!("TERMSRV/{host}"))
    }

    pub fn store(host: &str, user: &str, password: &str) -> io::Result<Stored> {
        let mut target = target(host);
        let mut user = wide(user);
        let mut blob: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let size = u32::try_from(blob.len()).map_err(|_| io::Error::other("password too long"))?;
        // SAFETY: every pointer is to a live buffer owned here for the duration of the call.
        let ok = unsafe {
            let mut cred: CREDENTIALW = std::mem::zeroed();
            cred.Type = CRED_TYPE_GENERIC;
            cred.TargetName = target.as_mut_ptr();
            cred.UserName = user.as_mut_ptr();
            cred.CredentialBlobSize = size;
            cred.CredentialBlob = blob.as_mut_ptr();
            // Gone when the user signs out, and never copied to other machines.
            cred.Persist = CRED_PERSIST_SESSION;
            CredWriteW(&cred, 0)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Stored { target })
    }

    pub fn remove(target: &[u16]) {
        // SAFETY: `target` is a NUL terminated wide string.
        unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
    }
}

#[cfg(windows)]
impl Stored {
    pub fn new(host: &str, user: &str, password: &str) -> io::Result<Stored> {
        imp::store(host, user, password)
    }
}

#[cfg(windows)]
impl Drop for Stored {
    fn drop(&mut self) {
        imp::remove(&self.target);
    }
}

#[cfg(not(windows))]
impl Stored {
    pub fn new(_: &str, _: &str, _: &str) -> io::Result<Stored> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

/// Reads back what the store holds, for tests.
#[cfg(all(test, windows))]
pub(crate) mod probe {
    use super::imp;
    use windows_sys::Win32::Security::Credentials::{
        CRED_TYPE_GENERIC, CREDENTIALW, CredFree, CredReadW,
    };

    /// (user, password) as the store holds them, or None.
    pub fn read(host: &str) -> Option<(String, String)> {
        let target = imp::target(host);
        let mut out: *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: `out` receives a buffer that is freed below.
        unsafe {
            if CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut out) == 0 {
                return None;
            }
            let c = &*out;
            let user = wide_to_string(c.UserName);
            let blob = std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize);
            let units: Vec<u16> = blob.chunks(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
            CredFree(out as *const _);
            Some((user, String::from_utf16_lossy(&units)))
        }
    }

    unsafe fn wide_to_string(p: *const u16) -> String {
        let mut n = 0;
        // SAFETY: the store returns NUL terminated strings.
        unsafe {
            while *p.add(n) != 0 {
                n += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::probe::read;
    use super::*;

    #[test]
    fn the_password_is_there_until_dropped() {
        let host = "sumunjang-test-host.invalid";
        let stored = Stored::new(host, r"CORP\bob", "p@ss wörd한").unwrap();
        assert_eq!(read(host), Some((r"CORP\bob".into(), "p@ss wörd한".into())));
        drop(stored);
        assert_eq!(read(host), None);
    }

    #[test]
    fn a_second_store_replaces_the_first() {
        let host = "sumunjang-test-twice.invalid";
        let a = Stored::new(host, "u", "one").unwrap();
        let b = Stored::new(host, "u", "two").unwrap();
        assert_eq!(read(host).unwrap().1, "two");
        drop(a);
        drop(b);
        assert_eq!(read(host), None);
    }
}

#[cfg(test)]
mod name_tests {
    use super::qualified_user;

    #[test]
    fn the_domain_joins_only_a_bare_name() {
        assert_eq!(qualified_user("bob", ""), "bob");
        assert_eq!(qualified_user("bob", "CORP"), r"CORP\bob");
        assert_eq!(qualified_user(r"X\bob", "CORP"), r"X\bob");
        assert_eq!(qualified_user("bob@corp.com", "CORP"), "bob@corp.com");
    }
}
