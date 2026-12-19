//! 앱(사용자 권한) 쪽 OS 차이: 기본 브라우저 열기, 호스트 이름. 특권 작업은 여기 두지 않는다.

/// 기본 브라우저로 연다. 셸을 거치지 않고 인자로 넘긴다. http/https만 받는다.
pub fn open_in_browser(url: &str) -> std::io::Result<()> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(std::io::Error::other("http(s) 주소만 열 수 있습니다"));
    }
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("/usr/bin/open");
        c.arg(url);
        c
    };
    #[cfg(windows)]
    let mut cmd = {
        let mut c = std::process::Command::new("rundll32.exe");
        c.arg("url.dll,FileProtocolHandler").arg(url);
        c
    };
    #[cfg(not(any(target_os = "macos", windows)))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    cmd.spawn().map(|_| ())
}

/// OS 호스트 이름(agent와 같은 방법).
pub fn hostname() -> String {
    mesh_agent::agent::hostname()
}

/// 화면에 보일 OS 이름.
pub fn os_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(windows) {
        "windows"
    } else {
        "other"
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn refuses_non_http() {
        assert!(super::open_in_browser("file:///etc/passwd").is_err());
        assert!(super::open_in_browser("javascript:alert(1)").is_err());
    }
}
