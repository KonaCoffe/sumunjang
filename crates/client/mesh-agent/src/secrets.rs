//! 비밀 저장소: 기기 토큰과 노드 개인키. **평문 파일로 저장하지 않는다.**
//!
//! - macOS: Keychain. root(launchd 데몬)면 System 키체인, 아니면 사용자 기본 키체인(개발용).
//! - Windows: DPAPI(서비스 계정 범위)로 암호화한 덩어리를 `%ProgramData%\Sumunjang\secrets\`에 둔다.
//! - Linux(출구 노드 호스트): `systemd-creds encrypt`로 봉인한 파일을 `/var/lib/sumunjang/secrets/`에 둔다
//!   (호스트 키 `/var/lib/systemd/credential.secret`, TPM2가 있으면 함께). `systemd-creds`가 없으면 시작하지 않는다.
//! - 그 밖의 OS: 지원하지 않는다. 시험은 [`MemorySecretStore`]를 쓴다.

use std::collections::HashMap;
use std::sync::Mutex;

pub const DEVICE_TOKEN: &str = "device_token";
pub const NODE_PRIVATE_KEY: &str = "node_private_key";

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("비밀 저장소 오류: {0}")]
    Store(String),
    #[error("이 OS에는 비밀 저장소가 없습니다")]
    Unsupported,
}

pub trait SecretStore: Send + Sync {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, SecretError>;
    fn set(&self, name: &str, value: &[u8]) -> Result<(), SecretError>;
    fn delete(&self, name: &str) -> Result<(), SecretError>;
}

/// 메모리 저장소. 프로세스가 끝나면 사라진다(시험 전용).
#[derive(Default)]
pub struct MemorySecretStore(Mutex<HashMap<String, Vec<u8>>>);

impl SecretStore for MemorySecretStore {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, SecretError> {
        Ok(self.0.lock().unwrap().get(name).cloned())
    }
    fn set(&self, name: &str, value: &[u8]) -> Result<(), SecretError> {
        self.0.lock().unwrap().insert(name.into(), value.to_vec());
        Ok(())
    }
    fn delete(&self, name: &str) -> Result<(), SecretError> {
        self.0.lock().unwrap().remove(name);
        Ok(())
    }
}

/// 이 OS의 저장소.
pub fn native() -> Result<Box<dyn SecretStore>, SecretError> {
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(keychain::KeychainStore::new()?))
    }
    #[cfg(windows)]
    {
        Ok(Box::new(dpapi::DpapiStore::new()?))
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(creds::CredsStore::new(std::path::PathBuf::from(creds::DIR), Box::new(creds::SystemdCreds))?))
    }
    #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
    {
        Err(SecretError::Unsupported)
    }
}

/// Linux: systemd-creds로 봉인한 파일. 파일 쓰기·이름 규칙은 OS와 무관해 모든 OS에서 시험한다.
pub mod creds {
    use super::{SecretError, SecretStore};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    pub const DIR: &str = "/var/lib/sumunjang/secrets";

    /// 봉인 도구. 실제는 [`SystemdCreds`], 시험은 가짜.
    pub trait Sealer: Send + Sync {
        fn seal(&self, name: &str, plain: &[u8], out: &Path) -> Result<(), SecretError>;
        fn open(&self, name: &str, path: &Path) -> Result<Vec<u8>, SecretError>;
    }

    /// 이름은 파일 이름과 `--name=`(봉인에 묶이는 이름)에 쓰이므로 `[A-Za-z0-9._-]`, 1..=64자만 받는다.
    pub fn check_name(name: &str) -> Result<(), SecretError> {
        let ok = !name.is_empty()
            && name.len() <= 64
            && !name.starts_with('.')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if ok {
            Ok(())
        } else {
            Err(SecretError::Store(format!("비밀 이름이 올바르지 않습니다: {name:?}")))
        }
    }

    /// `systemd-creds encrypt` 인자. 평문은 표준 입력으로만 넘긴다(명령줄에 남지 않게).
    pub fn encrypt_args(name: &str, out: &Path) -> Vec<String> {
        vec!["encrypt".into(), format!("--name={name}"), "-".into(), out.display().to_string()]
    }

    /// `systemd-creds decrypt` 인자. 평문은 표준 출력으로 받는다.
    pub fn decrypt_args(name: &str, path: &Path) -> Vec<String> {
        vec!["decrypt".into(), format!("--name={name}"), path.display().to_string(), "-".into()]
    }

    pub struct SystemdCreds;

    fn run(args: &[String], stdin: Option<&[u8]>) -> Result<Vec<u8>, SecretError> {
        let mut child = Command::new("systemd-creds")
            .args(args)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| SecretError::Store(format!("systemd-creds를 실행하지 못했습니다: {e}")))?;
        if let (Some(b), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(b).map_err(|e| SecretError::Store(e.to_string()))?;
        }
        let out = child.wait_with_output().map_err(|e| SecretError::Store(e.to_string()))?;
        if !out.status.success() {
            return Err(SecretError::Store(format!("systemd-creds {}: {}", args[0], String::from_utf8_lossy(&out.stderr).trim())));
        }
        Ok(out.stdout)
    }

    impl Sealer for SystemdCreds {
        fn seal(&self, name: &str, plain: &[u8], out: &Path) -> Result<(), SecretError> {
            run(&encrypt_args(name, out), Some(plain)).map(|_| ())
        }
        fn open(&self, name: &str, path: &Path) -> Result<Vec<u8>, SecretError> {
            run(&decrypt_args(name, path), None)
        }
    }

    pub struct CredsStore {
        dir: PathBuf,
        sealer: Box<dyn Sealer>,
    }

    fn io(e: std::io::Error) -> SecretError {
        SecretError::Store(e.to_string())
    }

    impl CredsStore {
        pub fn new(dir: PathBuf, sealer: Box<dyn Sealer>) -> Result<Self, SecretError> {
            std::fs::create_dir_all(&dir).map_err(io)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).map_err(io)?;
            }
            Ok(Self { dir, sealer })
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.join(format!("{name}.cred"))
        }
    }

    impl SecretStore for CredsStore {
        fn get(&self, name: &str) -> Result<Option<Vec<u8>>, SecretError> {
            check_name(name)?;
            let p = self.path(name);
            if !p.exists() {
                return Ok(None);
            }
            self.sealer.open(name, &p).map(Some)
        }

        fn set(&self, name: &str, value: &[u8]) -> Result<(), SecretError> {
            check_name(name)?;
            let tmp = self.dir.join(format!("{name}.cred.tmp"));
            let _ = std::fs::remove_file(&tmp);
            self.sealer.seal(name, value, &tmp)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).map_err(io)?;
            }
            std::fs::rename(&tmp, self.path(name)).map_err(io)
        }

        fn delete(&self, name: &str) -> Result<(), SecretError> {
            check_name(name)?;
            match std::fs::remove_file(self.path(name)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io(e)),
                _ => Ok(()),
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod keychain {
    use super::{SecretError, SecretStore};
    use security_framework::item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult};
    use security_framework::os::macos::keychain::SecKeychain;
    use security_framework::os::macos::keychain_item::SecKeychainItem;

    const SERVICE: &str = "com.konnacoffe.sumunjang.agent";
    const ERR_NOT_FOUND: i32 = -25300; // errSecItemNotFound
    /// 항목의 접근 목록이 이 실행 파일을 믿지 않을 때(다른 서명의 판이 만든 항목). 데몬이라 확인 창을 띄울 수 없다.
    const ERR_INTERACTION_NOT_ALLOWED: i32 = -25308; // errSecInteractionNotAllowed
    /// 같은 경우에 확인 창을 띄우지 못하면 이 코드가 오기도 한다(임시 키체인에서 확인).
    const ERR_AUTH_FAILED: i32 = -25293; // errSecAuthFailed

    pub struct KeychainStore {
        keychain: SecKeychain,
        /// 이 프로세스에서 접근 목록을 이미 넓힌 항목.
        opened: std::sync::Mutex<std::collections::HashSet<String>>,
    }

    fn err(e: security_framework::base::Error) -> SecretError {
        SecretError::Store(format!("Keychain: {e}"))
    }

    impl KeychainStore {
        pub fn new() -> Result<Self, SecretError> {
            // SAFETY: geteuid는 실패하지 않는다.
            let root = unsafe { libc::geteuid() } == 0;
            let keychain = if root { SecKeychain::open("/Library/Keychains/System.keychain") } else { SecKeychain::default() }.map_err(err)?;
            Ok(Self { keychain, opened: Default::default() })
        }

        #[cfg(test)]
        pub fn at(keychain: SecKeychain) -> Self {
            Self { keychain, opened: Default::default() }
        }

        pub(super) fn find_refs(&self, name: &str) -> Result<Vec<SecKeychainItem>, SecretError> {
            let found = ItemSearchOptions::new()
                .class(ItemClass::generic_password())
                .keychains(std::slice::from_ref(&self.keychain))
                .service(SERVICE)
                .account(name)
                .load_refs(true)
                .limit(Limit::All)
                .search();
            match found {
                Ok(v) => Ok(v
                    .into_iter()
                    .filter_map(|r| match r {
                        SearchResult::Ref(Reference::KeychainItem(i)) => Some(i),
                        _ => None,
                    })
                    .collect()),
                Err(e) if e.code() == ERR_NOT_FOUND => Ok(Vec::new()),
                Err(e) => Err(err(e)),
            }
        }
    }

    impl SecretStore for KeychainStore {
        fn get(&self, name: &str) -> Result<Option<Vec<u8>>, SecretError> {
            match self.keychain.find_generic_password(SERVICE, name) {
                Ok((pw, _)) => {
                    let value = pw.as_ref().to_vec();
                    // 예전 판이 만든 항목(접근 목록이 그 실행 파일만 믿음)을 서명과 상관없이 읽히는 항목으로 바꿔 둔다.
                    if self.opened.lock().unwrap().insert(name.to_string()) {
                        if let Err(e) = self.replace_open(name, &value) {
                            tracing::warn!(name, error = %e, "키체인 항목을 열린 접근 목록으로 바꾸지 못했습니다");
                        }
                    }
                    Ok(Some(value))
                }
                Err(e) if e.code() == ERR_NOT_FOUND => Ok(None),
                // 이 실행 파일을 믿지 않는 항목이다. 없는 것으로 보되 지우지 않는다(만든 판으로 돌아가면 다시 읽힌다).
                // 새 값을 저장하면 set이 갈아 끼운다.
                Err(e) if e.code() == ERR_INTERACTION_NOT_ALLOWED || e.code() == ERR_AUTH_FAILED => {
                    tracing::warn!(name, code = e.code(), "다른 판이 만든 키체인 항목이라 읽지 못했습니다(지우지 않음). 다시 입력하면 바꿔 저장합니다");
                    Ok(None)
                }
                Err(e) => Err(err(e)),
            }
        }
        fn set(&self, name: &str, value: &[u8]) -> Result<(), SecretError> {
            self.replace_open(name, value)?;
            self.opened.lock().unwrap().insert(name.to_string());
            Ok(())
        }
        /// 항목 내용은 읽지 않고(참조만 찾아) 지운다. 내용을 읽으려 하면 이 실행 파일을 믿지 않는 항목에서
        /// 실패해 지우지도 못한다.
        fn delete(&self, name: &str) -> Result<(), SecretError> {
            for item in self.find_refs(name)? {
                item.delete();
            }
            if self.find_refs(name)?.is_empty() {
                Ok(())
            } else {
                Err(SecretError::Store(format!("키체인 항목 {name}을 지우지 못했습니다")))
            }
        }
    }

    impl KeychainStore {
        /// 항목을 지우고 "모든 응용 프로그램이 읽을 수 있는" 접근 목록으로 새로 만든다.
        /// System 키체인은 root만 열 수 있으므로 보호 범위는 그대로이고, 판이 바뀌어 서명이 달라져도 읽힌다.
        /// 있는 항목의 접근 목록을 고치면(SecKeychainItemSetAccess) 확인 창이 뜨므로 새로 만든다.
        fn replace_open(&self, name: &str, value: &[u8]) -> Result<(), SecretError> {
            self.delete(name)?;
            match acl::add_open(&self.keychain, SERVICE, name, value) {
                Ok(()) => Ok(()),
                Err(e) => {
                    // 값을 잃지 않게 기본 접근 목록으로라도 저장한다.
                    tracing::warn!(name, error = %e, "열린 접근 목록으로 만들지 못해 기본 접근 목록으로 저장합니다");
                    self.keychain.set_generic_password(SERVICE, name, value).map_err(err)
                }
            }
        }
    }

    /// 예전 Keychain ACL API(SecAccess/SecACL). security-framework에 감싼 것이 없어 직접 부른다.
    mod acl {
        use super::{err, SecretError};
        use core_foundation::array::CFArrayRef;
        use core_foundation::base::{CFTypeRef, OSStatus, TCFType};
        use core_foundation::string::{CFString, CFStringRef};
        use security_framework::base::Error;
        use security_framework::os::macos::access::SecAccess;
        use core_foundation::base::CFType;
        use core_foundation::data::CFData;
        use core_foundation::dictionary::CFDictionary;
        use security_framework::os::macos::keychain::SecKeychain;
        use security_framework_sys::base::SecAccessRef;
        use security_framework_sys::item::{kSecAttrAccount, kSecAttrService, kSecClass, kSecClassGenericPassword, kSecUseKeychain, kSecValueData};
        use security_framework_sys::keychain_item::SecItemAdd;
        use std::ffi::c_void;
        use std::ptr;

        type SecACLRef = *const c_void;

        #[link(name = "Security", kind = "framework")]
        extern "C" {
            static kSecACLAuthorizationDecrypt: CFStringRef;
            fn SecAccessCreate(descriptor: CFStringRef, trusted: CFArrayRef, access: *mut SecAccessRef) -> OSStatus;
            fn SecAccessCopyMatchingACLList(access: SecAccessRef, tag: CFTypeRef) -> CFArrayRef;
            fn SecACLCopyContents(acl: SecACLRef, apps: *mut CFArrayRef, desc: *mut CFStringRef, prompt: *mut u16) -> OSStatus;
            fn SecACLSetContents(acl: SecACLRef, apps: CFArrayRef, desc: CFStringRef, prompt: u16) -> OSStatus;
            static kSecAttrAccess: CFStringRef;
            fn CFArrayGetCount(a: CFArrayRef) -> isize;
            fn CFArrayGetValueAtIndex(a: CFArrayRef, i: isize) -> *const c_void;
            fn CFRelease(cf: *const c_void);
        }

        fn cvt(code: OSStatus) -> Result<(), SecretError> {
            if code == 0 { Ok(()) } else { Err(err(Error::from_code(code))) }
        }

        /// 복호화(읽기)를 어떤 응용 프로그램에도 허락하는 접근 설정.
        pub fn open_access() -> Result<SecAccess, SecretError> {
            let desc = CFString::new("Sumunjang");
            // SAFETY: 만든 참조는 SecAccess(생성 규칙)와 CFRelease로 정리한다. ACL 목록의 원소는 목록이 빌려준다.
            unsafe {
                let mut raw: SecAccessRef = ptr::null_mut();
                cvt(SecAccessCreate(desc.as_concrete_TypeRef(), ptr::null(), &mut raw))?;
                let access = SecAccess::wrap_under_create_rule(raw);
                let list = SecAccessCopyMatchingACLList(raw, kSecACLAuthorizationDecrypt as CFTypeRef);
                if list.is_null() {
                    return Err(SecretError::Store("Keychain: 복호화 ACL이 없습니다".into()));
                }
                let mut res = Ok(());
                for i in 0..CFArrayGetCount(list) {
                    let acl = CFArrayGetValueAtIndex(list, i);
                    let (mut apps, mut d, mut prompt): (CFArrayRef, CFStringRef, u16) = (ptr::null(), ptr::null(), 0);
                    res = cvt(SecACLCopyContents(acl, &mut apps, &mut d, &mut prompt));
                    if res.is_err() {
                        break;
                    }
                    // 응용 프로그램 목록 NULL = 모든 응용 프로그램, 확인 창 없음.
                    res = cvt(SecACLSetContents(acl, ptr::null(), if d.is_null() { desc.as_concrete_TypeRef() } else { d }, 0));
                    if !apps.is_null() {
                        CFRelease(apps as _);
                    }
                    if !d.is_null() {
                        CFRelease(d as _);
                    }
                    if res.is_err() {
                        break;
                    }
                }
                CFRelease(list as _);
                res.map(|()| access)
            }
        }

        /// 접근 목록을 연 일반 암호 항목을 만든다.
        pub fn add_open(keychain: &SecKeychain, service: &str, account: &str, value: &[u8]) -> Result<(), SecretError> {
            let access = open_access()?;
            // SAFETY: 상수는 Security 프레임워크가 정의한 CFString이다.
            let (k_class, k_generic, k_service, k_account, k_data, k_keychain, k_access) = unsafe {
                (kSecClass, kSecClassGenericPassword, kSecAttrService, kSecAttrAccount, kSecValueData, kSecUseKeychain, kSecAttrAccess)
            };
            let key = |k: CFStringRef| unsafe { CFString::wrap_under_get_rule(k) };
            let attrs = CFDictionary::<CFString, CFType>::from_CFType_pairs(&[
                (key(k_class), unsafe { CFString::wrap_under_get_rule(k_generic) }.into_CFType()),
                (key(k_service), CFString::new(service).into_CFType()),
                (key(k_account), CFString::new(account).into_CFType()),
                (key(k_data), CFData::from_buffer(value).into_CFType()),
                (key(k_keychain), keychain.as_CFType()),
                (key(k_access), access.as_CFType()),
            ]);
            // SAFETY: 결과를 받지 않는다(NULL).
            cvt(unsafe { SecItemAdd(attrs.as_concrete_TypeRef(), ptr::null_mut()) })
        }
    }
}

#[cfg(windows)]
mod dpapi {
    use super::{SecretError, SecretStore};
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    /// 같은 기계의 다른 프로그램이 같은 DPAPI 범위로 풀지 못하게 섞는 값.
    const ENTROPY: &[u8] = b"sumunjang-agent/v1";

    pub struct DpapiStore {
        dir: PathBuf,
    }

    impl DpapiStore {
        pub fn new() -> Result<Self, SecretError> {
            let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
            let dir = base.join("Sumunjang").join("secrets");
            std::fs::create_dir_all(&dir).map_err(|e| SecretError::Store(e.to_string()))?;
            Ok(Self { dir })
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.join(format!("{name}.dpapi"))
        }
    }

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

    impl SecretStore for DpapiStore {
        fn get(&self, name: &str) -> Result<Option<Vec<u8>>, SecretError> {
            let data = match std::fs::read(self.path(name)) {
                Ok(d) => d,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(SecretError::Store(e.to_string())),
            };
            let input = blob(&data);
            let entropy = blob(ENTROPY);
            let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
            // SAFETY: 입력 버퍼는 이 호출 동안 살아 있다.
            let ok = unsafe {
                CryptUnprotectData(&input, std::ptr::null_mut(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            };
            if ok == 0 {
                return Err(SecretError::Store(format!("DPAPI 복호화 실패: {}", std::io::Error::last_os_error())));
            }
            Ok(Some(take(out)))
        }

        fn set(&self, name: &str, value: &[u8]) -> Result<(), SecretError> {
            let input = blob(value);
            let entropy = blob(ENTROPY);
            let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
            // SAFETY: 위와 같다.
            let ok = unsafe {
                CryptProtectData(&input, std::ptr::null(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            };
            if ok == 0 {
                return Err(SecretError::Store(format!("DPAPI 암호화 실패: {}", std::io::Error::last_os_error())));
            }
            let enc = take(out);
            let tmp = self.path(&format!("{name}.tmp"));
            std::fs::write(&tmp, enc).map_err(|e| SecretError::Store(e.to_string()))?;
            std::fs::rename(&tmp, self.path(name)).map_err(|e| SecretError::Store(e.to_string()))
        }

        fn delete(&self, name: &str) -> Result<(), SecretError> {
            match std::fs::remove_file(self.path(name)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(SecretError::Store(e.to_string())),
                _ => Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 봉인 흉내(뒤집기 + 이름 머리말). 파일에 평문이 그대로 남지 않는지, 이름이 묶이는지 본다.
    struct FakeSealer;
    impl creds::Sealer for FakeSealer {
        fn seal(&self, name: &str, plain: &[u8], out: &std::path::Path) -> Result<(), SecretError> {
            let mut b = format!("{name}\n").into_bytes();
            b.extend(plain.iter().rev().map(|x| x ^ 0x5a));
            std::fs::write(out, b).map_err(|e| SecretError::Store(e.to_string()))
        }
        fn open(&self, name: &str, path: &std::path::Path) -> Result<Vec<u8>, SecretError> {
            let b = std::fs::read(path).map_err(|e| SecretError::Store(e.to_string()))?;
            let head = format!("{name}\n");
            let body = b.strip_prefix(head.as_bytes()).ok_or_else(|| SecretError::Store("이름이 다릅니다".into()))?;
            Ok(body.iter().rev().map(|x| x ^ 0x5a).collect())
        }
    }

    #[test]
    fn systemd_creds_store() {
        let dir = tempfile::tempdir().unwrap();
        let s = creds::CredsStore::new(dir.path().join("secrets"), Box::new(FakeSealer)).unwrap();
        assert_eq!(s.get("wg.office.private_key").unwrap(), None);
        s.set("wg.office.private_key", b"top-secret").unwrap();
        let raw = std::fs::read(dir.path().join("secrets/wg.office.private_key.cred")).unwrap();
        assert!(!raw.windows(10).any(|w| w == b"top-secret"), "파일에 평문이 없다");
        assert_eq!(s.get("wg.office.private_key").unwrap(), Some(b"top-secret".to_vec()));
        assert!(!dir.path().join("secrets/wg.office.private_key.cred.tmp").exists());
        s.delete("wg.office.private_key").unwrap();
        s.delete("wg.office.private_key").unwrap();
        assert_eq!(s.get("wg.office.private_key").unwrap(), None);
        for bad in ["", "../x", "a/b", ".hidden", "a b"] {
            assert!(s.set(bad, b"x").is_err(), "{bad:?}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.path().join("secrets")).unwrap().permissions().mode() & 0o777, 0o700);
        }
        let p = std::path::Path::new("/var/lib/sumunjang/secrets/device_token.cred");
        assert_eq!(creds::encrypt_args("device_token", p).join(" "), "encrypt --name=device_token - /var/lib/sumunjang/secrets/device_token.cred");
        assert_eq!(creds::decrypt_args("device_token", p).join(" "), "decrypt --name=device_token /var/lib/sumunjang/secrets/device_token.cred -");
    }

    #[test]
    fn memory_store() {
        let s = MemorySecretStore::default();
        assert_eq!(s.get(DEVICE_TOKEN).unwrap(), None);
        s.set(DEVICE_TOKEN, b"t").unwrap();
        assert_eq!(s.get(DEVICE_TOKEN).unwrap(), Some(b"t".to_vec()));
        s.delete(DEVICE_TOKEN).unwrap();
        s.delete(DEVICE_TOKEN).unwrap();
        assert_eq!(s.get(DEVICE_TOKEN).unwrap(), None);
    }
}

/// 서명이 다른 두 실행 파일 사이에서 항목이 읽히는지 손으로 확인한다(임시 키체인, 확인 창 없음).
///   SUMUNJANG_KC_PATH=<키체인> SUMUNJANG_KC_STEP=set|get cargo test -p mesh-agent kc_cross_binary -- --ignored
/// set은 한 실행 파일로, get은 다른 인증서로 다시 서명한 사본으로 돌린다.
#[cfg(all(test, target_os = "macos"))]
mod kc_cross_binary {
    use super::SecretStore;
    use security_framework::os::macos::keychain::{CreateOptions, SecKeychain};

    #[test]
    #[ignore]
    fn kc_cross_binary() {
        let path = std::env::var("SUMUNJANG_KC_PATH").expect("SUMUNJANG_KC_PATH");
        let step = std::env::var("SUMUNJANG_KC_STEP").expect("SUMUNJANG_KC_STEP");
        SecKeychain::disable_user_interaction().map(std::mem::forget).unwrap();
        let mut kc = if step == "set" || step == "old" {
            CreateOptions::new().password("sumunjang-test").create(&path).unwrap()
        } else {
            SecKeychain::open(&path).unwrap()
        };
        kc.unlock(Some("sumunjang-test")).unwrap();
        let store = super::keychain::KeychainStore::at(kc.clone());
        if step == "set" {
            store.set("acl-test", b"secret-1").unwrap();
        } else if step == "old" {
            // 예전 판처럼 기본 접근 목록(만든 실행 파일만 믿음)으로 만든다.
            kc.set_generic_password("com.konnacoffe.sumunjang.agent", "acl-test", b"secret-1").unwrap();
        } else if step == "unreadable" {
            // 읽지 못해도 지우지 않는다.
            assert_eq!(store.get("acl-test").unwrap(), None);
            assert_eq!(store.find_refs("acl-test").unwrap().len(), 1);
        } else {
            assert_eq!(store.get("acl-test").unwrap().as_deref(), Some(&b"secret-1"[..]));
        }
    }
}
