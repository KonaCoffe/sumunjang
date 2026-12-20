//! 사용자 금고: SSO 세션(refresh token 등)처럼 사용자 권한으로 지키는 비밀.
//!
//! - macOS: 사용자 로그인 Keychain(일반 암호 항목, 서비스 이름별).
//! - Windows: DPAPI(CurrentUser 범위 + 고정 엔트로피)로 암호화한 덩어리를
//!   `%LOCALAPPDATA%\Sumunjang\vault\<서비스>\<키>.dpapi`에 둔다.
//! - 그 밖의 OS: [`native`]가 [`VaultError::Unsupported`]를 돌려준다. **평문으로 떨어지지 않는다.**
//!
//! 특권 서비스(`mesh-agent`)의 기기 키는 이 crate가 아니라 `mesh_agent::secrets`가 맡는다(System 범위).

use serde::{de::DeserializeOwned, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("금고 오류: {0}")]
    Store(String),
    #[error("금고 키가 올바르지 않습니다: {0:?}")]
    BadKey(String),
    #[error("이 OS에는 금고가 없습니다(평문 저장은 하지 않습니다)")]
    Unsupported,
    #[error("금고 내용을 읽지 못했습니다: {0}")]
    Decode(String),
}

pub type Result<T> = std::result::Result<T, VaultError>;

/// 키 하나에 바이트열 하나. 구현은 키를 서비스 이름으로 나눠 둔다.
pub trait Vault: Send + Sync {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    fn set(&self, key: &str, value: &[u8]) -> Result<()>;
    /// 없으면 아무 일도 하지 않는다.
    fn delete(&self, key: &str) -> Result<()>;
}

/// 키는 파일 이름과 Keychain 계정 이름으로 쓰이므로 `[A-Za-z0-9._-]`, 1..=64자만 받는다.
pub fn check_key(key: &str) -> Result<()> {
    let ok = !key.is_empty()
        && key.len() <= 64
        && !key.starts_with('.')
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(VaultError::BadKey(key.into()))
    }
}

/// JSON으로 읽는다.
pub fn load_json<T: DeserializeOwned>(v: &dyn Vault, key: &str) -> Result<Option<T>> {
    match v.get(key)? {
        None => Ok(None),
        Some(b) => serde_json::from_slice(&b).map(Some).map_err(|e| VaultError::Decode(e.to_string())),
    }
}

/// JSON으로 쓴다.
pub fn save_json<T: Serialize>(v: &dyn Vault, key: &str, value: &T) -> Result<()> {
    let b = serde_json::to_vec(value).map_err(|e| VaultError::Decode(e.to_string()))?;
    v.set(key, &b)
}

/// 메모리 금고(시험 전용). 프로세스가 끝나면 사라진다.
#[derive(Default)]
pub struct MemoryVault(Mutex<HashMap<String, Vec<u8>>>);

impl Vault for MemoryVault {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        check_key(key)?;
        Ok(self.0.lock().unwrap().get(key).cloned())
    }
    fn set(&self, key: &str, value: &[u8]) -> Result<()> {
        check_key(key)?;
        self.0.lock().unwrap().insert(key.into(), value.to_vec());
        Ok(())
    }
    fn delete(&self, key: &str) -> Result<()> {
        check_key(key)?;
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
}

/// 덩어리를 봉하고 여는 방법. Windows는 DPAPI, 시험은 가짜.
pub trait Sealer: Send + Sync {
    fn seal(&self, plain: &[u8]) -> Result<Vec<u8>>;
    fn unseal(&self, sealed: &[u8]) -> Result<Vec<u8>>;
}

/// 봉한 덩어리를 폴더의 파일로 둔다(임시 파일에 쓰고 이름을 바꾼다).
pub struct SealedFileVault<S: Sealer> {
    dir: PathBuf,
    sealer: S,
}

impl<S: Sealer> SealedFileVault<S> {
    pub fn new(dir: impl Into<PathBuf>, sealer: S) -> Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir).map_err(|e| VaultError::Store(format!("{}: {e}", dir.display())))?;
        Ok(Self { dir, sealer })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}.dpapi"))
    }
}

impl<S: Sealer> Vault for SealedFileVault<S> {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        check_key(key)?;
        match std::fs::read(self.path(key)) {
            Ok(d) => self.sealer.unseal(&d).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(VaultError::Store(e.to_string())),
        }
    }

    fn set(&self, key: &str, value: &[u8]) -> Result<()> {
        check_key(key)?;
        let sealed = self.sealer.seal(value)?;
        let tmp = self.dir.join(format!("{key}.tmp"));
        std::fs::write(&tmp, sealed).map_err(|e| VaultError::Store(e.to_string()))?;
        std::fs::rename(&tmp, self.path(key)).map_err(|e| VaultError::Store(e.to_string()))
    }

    fn delete(&self, key: &str) -> Result<()> {
        check_key(key)?;
        match std::fs::remove_file(self.path(key)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(VaultError::Store(e.to_string())),
            _ => Ok(()),
        }
    }
}

/// 이 OS의 사용자 금고. `service`는 앱마다 다르게 준다(예: `com.konnacoffe.sumunjang`).
pub fn native(service: &str) -> Result<Box<dyn Vault>> {
    check_key(service)?;
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(keychain::KeychainVault::new(service)))
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| VaultError::Store("LOCALAPPDATA가 없습니다".into()))?;
        Ok(Box::new(SealedFileVault::new(base.join("Sumunjang").join("vault").join(service), dpapi::Dpapi)?))
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        Err(VaultError::Unsupported)
    }
}

#[cfg(target_os = "macos")]
pub mod keychain {
    use super::{check_key, Result, Vault, VaultError};
    use security_framework::passwords::{delete_generic_password, get_generic_password, set_generic_password};

    const ERR_NOT_FOUND: i32 = -25300; // errSecItemNotFound

    /// 사용자 로그인 Keychain의 일반 암호 항목. 서비스 = `service`, 계정 = 키.
    pub struct KeychainVault {
        service: String,
    }

    impl KeychainVault {
        pub fn new(service: &str) -> Self {
            Self { service: service.into() }
        }
    }

    fn err(e: security_framework::base::Error) -> VaultError {
        VaultError::Store(format!("Keychain: {e}"))
    }

    impl Vault for KeychainVault {
        fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
            check_key(key)?;
            match get_generic_password(&self.service, key) {
                Ok(v) => Ok(Some(v)),
                Err(e) if e.code() == ERR_NOT_FOUND => Ok(None),
                Err(e) => Err(err(e)),
            }
        }
        fn set(&self, key: &str, value: &[u8]) -> Result<()> {
            check_key(key)?;
            set_generic_password(&self.service, key, value).map_err(err)
        }
        fn delete(&self, key: &str) -> Result<()> {
            check_key(key)?;
            match delete_generic_password(&self.service, key) {
                Err(e) if e.code() != ERR_NOT_FOUND => Err(err(e)),
                _ => Ok(()),
            }
        }
    }
}

#[cfg(windows)]
pub mod dpapi {
    use super::{Result, Sealer, VaultError};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    /// 같은 사용자의 다른 프로그램이 DPAPI만으로 풀지 못하게 섞는 값.
    const ENTROPY: &[u8] = b"mesh-vault/v1";

    /// CurrentUser 범위 DPAPI.
    pub struct Dpapi;

    fn blob(b: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB { cbData: b.len() as u32, pbData: b.as_ptr() as *mut u8 }
    }

    fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        // SAFETY: DPAPI가 LocalAlloc으로 준 버퍼를 복사한 뒤 돌려준다.
        unsafe {
            let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            LocalFree(out.pbData as _);
            v
        }
    }

    impl Sealer for Dpapi {
        fn seal(&self, plain: &[u8]) -> Result<Vec<u8>> {
            let input = blob(plain);
            let entropy = blob(ENTROPY);
            let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
            // SAFETY: 입력 버퍼는 이 호출 동안 살아 있다. 플래그 0 = CurrentUser 범위.
            let ok = unsafe {
                CryptProtectData(&input, std::ptr::null(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            };
            if ok == 0 || out.pbData.is_null() {
                return Err(VaultError::Store(format!("DPAPI 암호화 실패: {}", std::io::Error::last_os_error())));
            }
            Ok(take(out))
        }

        fn unseal(&self, sealed: &[u8]) -> Result<Vec<u8>> {
            let input = blob(sealed);
            let entropy = blob(ENTROPY);
            let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
            // SAFETY: 위와 같다.
            let ok = unsafe {
                CryptUnprotectData(&input, std::ptr::null_mut(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            };
            if ok == 0 || out.pbData.is_null() {
                return Err(VaultError::Store(format!("DPAPI 복호화 실패: {}", std::io::Error::last_os_error())));
            }
            Ok(take(out))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 바이트를 뒤집고 표식을 붙이는 가짜 봉인. 평문이 파일에 그대로 남지 않는지만 본다.
    struct Fake;
    impl Sealer for Fake {
        fn seal(&self, plain: &[u8]) -> Result<Vec<u8>> {
            let mut v: Vec<u8> = plain.iter().map(|b| b ^ 0x5a).collect();
            v.insert(0, 0xff);
            Ok(v)
        }
        fn unseal(&self, sealed: &[u8]) -> Result<Vec<u8>> {
            match sealed.split_first() {
                Some((0xff, rest)) => Ok(rest.iter().map(|b| b ^ 0x5a).collect()),
                _ => Err(VaultError::Decode("표식 없음".into())),
            }
        }
    }

    fn exercise(v: &dyn Vault) {
        assert_eq!(v.get("sso_session").unwrap(), None);
        v.set("sso_session", b"secret-1").unwrap();
        assert_eq!(v.get("sso_session").unwrap().as_deref(), Some(&b"secret-1"[..]));
        v.set("sso_session", b"secret-2").unwrap();
        assert_eq!(v.get("sso_session").unwrap().as_deref(), Some(&b"secret-2"[..]));
        v.delete("sso_session").unwrap();
        v.delete("sso_session").unwrap();
        assert_eq!(v.get("sso_session").unwrap(), None);
    }

    #[test]
    fn keys_are_checked() {
        for good in ["a", "sso_session", "com.konnacoffe.sumunjang", "x-1"] {
            check_key(good).unwrap();
        }
        for bad in ["", ".hidden", "../x", "a/b", "a\\b", "공백 키", &"k".repeat(65)] {
            assert!(check_key(bad).is_err(), "{bad:?}");
        }
        assert!(MemoryVault::default().set("../evil", b"x").is_err());
    }

    #[test]
    fn memory_vault() {
        exercise(&MemoryVault::default());
    }

    #[test]
    fn sealed_file_vault_never_writes_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let v = SealedFileVault::new(dir.path().join("svc"), Fake).unwrap();
        exercise(&v);
        v.set("tok", b"plain-refresh-token").unwrap();
        let raw = std::fs::read(v.dir().join("tok.dpapi")).unwrap();
        assert!(!raw.windows(5).any(|w| w == b"plain"), "평문이 파일에 남으면 안 된다");
        assert!(std::fs::read_dir(v.dir()).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")));
        assert!(v.set("../escape", b"x").is_err());
        std::fs::write(v.dir().join("bad.dpapi"), b"garbage").unwrap();
        assert!(v.get("bad").is_err(), "봉인되지 않은 파일은 오류");
    }

    #[test]
    fn json_helpers() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct S {
            refresh_token: String,
        }
        let v = MemoryVault::default();
        assert_eq!(load_json::<S>(&v, "s").unwrap(), None);
        save_json(&v, "s", &S { refresh_token: "r".into() }).unwrap();
        assert_eq!(load_json::<S>(&v, "s").unwrap(), Some(S { refresh_token: "r".into() }));
        v.set("s", b"{not json").unwrap();
        assert!(matches!(load_json::<S>(&v, "s"), Err(VaultError::Decode(_))));
    }

    #[test]
    fn native_rejects_bad_service() {
        assert!(native("../x").is_err());
    }

    /// 실제 로그인 Keychain을 쓴다. 키체인 잠금 해제가 필요할 수 있어 기본으로는 돌리지 않는다.
    /// `cargo test -p mesh-vault -- --ignored`
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore]
    fn macos_keychain_roundtrip() {
        let v = native("com.konnacoffe.sumunjang.vault.test").unwrap();
        exercise(v.as_ref());
    }
}
