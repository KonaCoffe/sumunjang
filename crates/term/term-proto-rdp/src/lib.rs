//! Launches the Windows Remote Desktop client against a generated .rdp file.
//!
//! Every schema option for rdp is honored in [`file`]; [`HONORED`] lists them and a test fails
//! when `schema/protocols.json` gains one that is not listed. The key names come from the
//! Microsoft RDP file settings documentation as remembered, mstsc was never launched here.

mod credential;

use std::io;
use std::path::Path;

use term_model::{Conn, ModelError};
use term_session::{BoxFuture, Creds, Launched, Launcher, OpenError, Process, supervise};
use tempfile::TempPath;

use credential::{Stored, qualified_user};

#[derive(Debug, thiserror::Error)]
pub enum RdpError {
    #[error(transparent)]
    Model(#[from] ModelError),
    #[error("{0} must not contain line breaks")]
    LineBreak(&'static str),
}

/// Starts a process. Injected so tests never run mstsc.
pub trait Starter: Send + Sync {
    fn start(&self, program: &str, file: &Path) -> io::Result<Box<dyn Process>>;
}

pub struct ProcessStarter;

impl Starter for ProcessStarter {
    fn start(&self, program: &str, file: &Path) -> io::Result<Box<dyn Process>> {
        Ok(Box::new(std::process::Command::new(program).arg(file).spawn()?))
    }
}

pub struct Rdp<S = ProcessStarter> {
    starter: S,
}

impl Rdp {
    pub fn new() -> Rdp {
        Rdp::with_starter(ProcessStarter)
    }
}

impl Default for Rdp {
    fn default() -> Rdp {
        Rdp::new()
    }
}

impl<S: Starter> Rdp<S> {
    pub fn with_starter(starter: S) -> Rdp<S> {
        Rdp { starter }
    }

    fn launch_now(&self, c: &Conn, creds: &Creds) -> Result<Launched, OpenError> {
        // Without a user name a password has nothing to go with, so mstsc asks for both.
        let with_password = !creds.password.is_empty() && !c.user.is_empty();
        let body = file_with(c, with_password).map_err(OpenError::failed)?;
        let path = write_temp(&body).map_err(OpenError::failed)?;
        // A failed store only means mstsc asks for the password itself.
        let stored = with_password
            .then(|| {
                let user = qualified_user(&c.user, c.str("domain"));
                Stored::new(&c.host, &user, &creds.password).ok()
            })
            .flatten();
        // On failure `path` and `stored` drop here and are removed.
        let process = self
            .starter
            .start("mstsc.exe", &path)
            .map_err(|e| OpenError::Failed(format!("start mstsc: {e}")))?;
        // mstsc reads the file and the credential after it has started, so both go when it exits.
        Ok(supervise(process, move || {
            drop(path);
            drop(stored);
        }))
    }
}

fn write_temp(body: &str) -> io::Result<TempPath> {
    use io::Write;
    let mut f = tempfile::Builder::new()
        .prefix("sumunjang-")
        .suffix(".rdp")
        .tempfile()?;
    f.write_all(body.as_bytes())?;
    // Closes the handle so mstsc can open the file; the path still deletes it on drop.
    Ok(f.into_temp_path())
}

impl<S: Starter + 'static> Launcher for Rdp<S> {
    fn launch<'a>(
        &'a self,
        c: &'a Conn,
        creds: &'a Creds,
    ) -> BoxFuture<'a, Result<Launched, OpenError>> {
        Box::pin(async move { self.launch_now(c, creds) })
    }
}

/// Schema options that [`file`] writes. Keep in step with `schema/protocols.json`.
pub const HONORED: &[&str] = &[
    "domain",
    "screen",
    "width",
    "height",
    "colorDepth",
    "smartSizing",
    "multimon",
    "clipboard",
    "drives",
    "printers",
    "audio",
    "nla",
    "admin",
    "gateway",
];

/// Schema options only the UI uses. `embedded` picks the in-tab client, which the app runs itself.
pub const UI_ONLY: &[&str] = &["embedded"];

fn flag(b: bool) -> u8 {
    u8::from(b)
}

/// Renders the .rdp contents for `c`, which make mstsc prompt for the credentials.
pub fn file(c: &Conn) -> Result<String, RdpError> {
    file_with(c, false)
}

/// Renders the .rdp contents for `c`. The password is never written. With `saved_password` it is
/// in the credential store under `TERMSRV/<host>` and mstsc is told not to ask; otherwise it asks.
///
/// Options are written even at their schema default, so the file alone decides the session and
/// nothing depends on what mstsc would assume for an absent key.
pub fn file_with(c: &Conn, saved_password: bool) -> Result<String, RdpError> {
    c.validate()?;
    let free_text = [
        ("host", c.host.as_str()),
        ("user", c.user.as_str()),
        ("domain", c.str("domain")),
        ("gateway", c.str("gateway")),
    ];
    if let Some((field, _)) = free_text.iter().find(|(_, v)| v.contains(['\r', '\n'])) {
        return Err(RdpError::LineBreak(field));
    }
    let mut lines = vec![format!("full address:s:{}:{}", c.host, c.effective_port())];
    if !c.user.is_empty() {
        lines.push(format!("username:s:{}", c.user));
    }
    if !c.str("domain").is_empty() {
        lines.push(format!("domain:s:{}", c.str("domain")));
    }
    if c.str("screen") == "custom" {
        lines.push("screen mode id:i:1".into());
        lines.push(format!("desktopwidth:i:{}", c.int("width")));
        lines.push(format!("desktopheight:i:{}", c.int("height")));
    } else {
        lines.push("screen mode id:i:2".into());
    }
    lines.push(format!("session bpp:i:{}", c.str("colorDepth")));
    lines.push(format!("smart sizing:i:{}", flag(c.bool("smartSizing"))));
    lines.push(format!("use multimon:i:{}", flag(c.bool("multimon"))));
    lines.push(format!("redirectclipboard:i:{}", flag(c.bool("clipboard"))));
    lines.push(format!("redirectdrives:i:{}", flag(c.bool("drives"))));
    if c.bool("drives") {
        // redirectdrives alone does not name any drive.
        lines.push("drivestoredirect:s:*".into());
    }
    lines.push(format!("redirectprinters:i:{}", flag(c.bool("printers"))));
    let audio = match c.str("audio") {
        "remote" => 1,
        "off" => 2,
        _ => 0,
    };
    lines.push(format!("audiomode:i:{audio}"));
    lines.push(format!("prompt for credentials:i:{}", flag(!saved_password)));
    lines.push("authentication level:i:2".into());
    lines.push(format!("enablecredsspsupport:i:{}", flag(c.bool("nla"))));
    if c.bool("admin") {
        lines.push("administrative session:i:1".into());
    }
    if !c.str("gateway").is_empty() {
        lines.push(format!("gatewayhostname:s:{}", c.str("gateway")));
        // 1 is "always use the gateway". The profile key is what makes mstsc read the file's own
        // gateway settings instead of the machine profile.
        lines.push("gatewayusagemethod:i:1".into());
        lines.push("gatewayprofileusagemethod:i:1".into());
        // 0 is "ask for password (NTLM)": the password is never in the file.
        lines.push("gatewaycredentialssource:i:0".into());
    }
    Ok(lines.join("\r\n") + "\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use term_model::Protocol;
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    fn rdp(host: &str, port: i64, user: &str) -> Conn {
        Conn {
            protocol: Protocol::Rdp,
            host: host.into(),
            port,
            user: user.into(),
            key_file: String::new(),
            options: Default::default(),
        }
    }

    fn with(opts: serde_json::Value) -> Conn {
        let mut c = rdp("srv", 0, "");
        c.options = serde_json::from_value(opts).unwrap();
        c
    }

    const DEFAULTS: &str = "full address:s:srv:3389\r\nscreen mode id:i:2\r\nsession bpp:i:32\r\nsmart sizing:i:1\r\nuse multimon:i:0\r\nredirectclipboard:i:1\r\nredirectdrives:i:0\r\nredirectprinters:i:0\r\naudiomode:i:0\r\nprompt for credentials:i:1\r\nauthentication level:i:2\r\nenablecredsspsupport:i:1\r\n";

    #[test]
    fn file_table() {
        let with_user = DEFAULTS
            .replace("srv:3389", "srv:3390")
            .replace("screen mode", "username:s:corp\\bob\r\nscreen mode");
        let cases: [(&str, Conn, Option<&str>); 4] = [
            ("default port", rdp("srv", 0, ""), Some(DEFAULTS)),
            (
                "user and port",
                rdp("srv", 3390, r"corp\bob"),
                Some(&with_user),
            ),
            ("newline injection", rdp("srv", 0, "a\r\nb:i:1"), None),
            ("no host", rdp("", 0, ""), None),
        ];
        for (name, conn, want) in cases {
            assert_eq!(file(&conn).ok().as_deref(), want, "{name}");
        }
        assert!(matches!(
            file(&rdp("srv\n", 0, "")),
            Err(RdpError::LineBreak("host"))
        ));
    }

    /// Each case changes one option; `from` in the default file becomes `to`.
    #[test]
    fn option_table() {
        let cases = [
            (
                "domain",
                json!({"domain": "CORP"}),
                "screen mode",
                "domain:s:CORP\r\nscreen mode",
            ),
            (
                "custom screen",
                json!({"screen": "custom", "width": 1280, "height": 720}),
                "screen mode id:i:2",
                "screen mode id:i:1\r\ndesktopwidth:i:1280\r\ndesktopheight:i:720",
            ),
            (
                "fullscreen ignores size",
                json!({"screen": "fullscreen", "width": 1280, "height": 720}),
                "screen mode id:i:2",
                "screen mode id:i:2",
            ),
            (
                "depth 16",
                json!({"colorDepth": "16"}),
                "bpp:i:32",
                "bpp:i:16",
            ),
            (
                "depth 24",
                json!({"colorDepth": "24"}),
                "bpp:i:32",
                "bpp:i:24",
            ),
            (
                "smart sizing off",
                json!({"smartSizing": false}),
                "sizing:i:1",
                "sizing:i:0",
            ),
            (
                "multimon",
                json!({"multimon": true}),
                "multimon:i:0",
                "multimon:i:1",
            ),
            (
                "clipboard off",
                json!({"clipboard": false}),
                "clipboard:i:1",
                "clipboard:i:0",
            ),
            (
                "drives",
                json!({"drives": true}),
                "redirectdrives:i:0",
                "redirectdrives:i:1\r\ndrivestoredirect:s:*",
            ),
            (
                "printers",
                json!({"printers": true}),
                "printers:i:0",
                "printers:i:1",
            ),
            (
                "audio remote",
                json!({"audio": "remote"}),
                "audiomode:i:0",
                "audiomode:i:1",
            ),
            (
                "audio off",
                json!({"audio": "off"}),
                "audiomode:i:0",
                "audiomode:i:2",
            ),
            (
                "nla off",
                json!({"nla": false}),
                "support:i:1",
                "support:i:0",
            ),
            (
                "admin",
                json!({"admin": true}),
                "support:i:1",
                "support:i:1\r\nadministrative session:i:1",
            ),
            (
                "gateway",
                json!({"gateway": "gw.example.com"}),
                "support:i:1",
                "support:i:1\r\ngatewayhostname:s:gw.example.com\r\ngatewayusagemethod:i:1\r\ngatewayprofileusagemethod:i:1\r\ngatewaycredentialssource:i:0",
            ),
        ];
        for (name, opts, from, to) in cases {
            let want = DEFAULTS.replacen(from, to, 1);
            assert_eq!(file(&with(opts)).unwrap(), want, "{name}");
        }
    }

    #[test]
    fn empty_domain_and_gateway_write_nothing() {
        let c = with(json!({"domain": "", "gateway": ""}));
        assert_eq!(file(&c).unwrap(), DEFAULTS);
    }

    #[test]
    fn newline_in_any_free_text_option_is_rejected() {
        for key in ["domain", "gateway"] {
            for bad in ["a\nb:i:1", "a\rb", "a\r\nb"] {
                let got = file(&with(json!({ key: bad })));
                assert!(
                    matches!(got, Err(RdpError::LineBreak(k)) if k == key),
                    "{key} {bad:?}"
                );
            }
        }
        assert!(matches!(
            file(&rdp("srv", 0, "a\nb")),
            Err(RdpError::LineBreak("user"))
        ));
    }

    #[test]
    fn out_of_range_options_are_rejected() {
        assert!(file(&with(json!({"width": 100}))).is_err());
        assert!(file(&with(json!({"colorDepth": "8"}))).is_err());
        assert!(file(&with(json!({"audio": "loud"}))).is_err());
    }

    #[test]
    fn never_writes_a_password() {
        let body = file(&with(json!({"gateway": "gw", "admin": true}))).unwrap();
        assert!(!body.to_lowercase().contains("password"), "{body}");
    }

    #[test]
    fn every_schema_option_is_classified() {
        let keys: Vec<&str> = term_model::info(Protocol::Rdp)
            .options
            .iter()
            .map(|o| o.key.as_str())
            .collect();
        for k in &keys {
            assert!(
                HONORED.contains(k) || UI_ONLY.contains(k),
                "rdp option {k} is in no list: decide whether it is honored"
            );
        }
        for k in HONORED.iter().chain(UI_ONLY) {
            assert!(keys.contains(k), "{k} is listed but not in the schema");
        }
    }

    type Seen = Option<(String, PathBuf, String)>;

    #[derive(Clone)]
    struct Fake {
        seen: Arc<Mutex<Seen>>,
        exit: Arc<Mutex<Option<mpsc::Receiver<()>>>>,
        fail: bool,
    }

    /// Ends when told through the channel, or when killed.
    struct Window {
        exit: mpsc::Receiver<()>,
        killed: bool,
    }

    impl Process for Window {
        fn exited(&mut self) -> bool {
            self.killed || !matches!(self.exit.try_recv(), Err(mpsc::TryRecvError::Empty))
        }
        fn kill(&mut self) {
            self.killed = true;
        }
    }

    impl Starter for Fake {
        fn start(&self, program: &str, file: &Path) -> io::Result<Box<dyn Process>> {
            let body = std::fs::read_to_string(file).expect("rdp file exists at start");
            *self.seen.lock().unwrap() = Some((program.into(), file.into(), body));
            if self.fail {
                return Err(io::Error::from(io::ErrorKind::NotFound));
            }
            let exit = self.exit.lock().unwrap().take().unwrap();
            Ok(Box::new(Window { exit, killed: false }))
        }
    }

    fn fake(fail: bool) -> (Fake, mpsc::Sender<()>) {
        let (tx, rx) = mpsc::channel();
        let f = Fake {
            seen: Default::default(),
            exit: Arc::new(Mutex::new(Some(rx))),
            fail,
        };
        (f, tx)
    }

    #[test]
    fn temp_file_lives_until_the_process_exits() {
        let (f, exit) = fake(false);
        let _viewer = Rdp::with_starter(f.clone())
            .launch_now(&rdp("srv", 0, "bob"), &Creds::default())
            .unwrap();
        let (program, path, body) = f.seen.lock().unwrap().clone().unwrap();
        assert_eq!(program, "mstsc.exe");
        assert!(body.contains("full address:s:srv:3389"));
        assert!(path.exists(), "file removed before the process exited");
        exit.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while path.exists() {
            assert!(Instant::now() < deadline, "file left after exit");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn creds(password: &str) -> Creds {
        Creds {
            password: password.into(),
            passphrase: String::new(),
        }
    }

    async fn gone(rx: tokio::sync::oneshot::Receiver<()>) {
        tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .expect("viewer reported as exited")
            .unwrap();
    }

    #[test]
    fn without_a_password_mstsc_is_told_to_ask() {
        let (f, _exit) = fake(false);
        let _viewer = Rdp::with_starter(f.clone())
            .launch_now(&rdp("srv", 0, "bob"), &Creds::default())
            .unwrap();
        let (_, _, body) = f.seen.lock().unwrap().clone().unwrap();
        assert!(body.contains("prompt for credentials:i:1"), "{body}");
    }

    #[test]
    fn a_password_without_a_user_name_is_not_used() {
        let (f, _exit) = fake(false);
        let _viewer = Rdp::with_starter(f.clone())
            .launch_now(&rdp("sumunjang-nouser.invalid", 0, ""), &creds("secret"))
            .unwrap();
        let (_, _, body) = f.seen.lock().unwrap().clone().unwrap();
        assert!(body.contains("prompt for credentials:i:1"), "{body}");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn the_password_is_stored_for_mstsc_and_removed_when_it_exits() {
        use crate::credential::probe::read;
        let host = "sumunjang-launch.invalid";
        let (f, exit) = fake(false);
        let mut conn = rdp(host, 0, "bob");
        conn.options = serde_json::from_value(json!({"domain": "CORP"})).unwrap();
        let viewer = Rdp::with_starter(f.clone())
            .launch_now(&conn, &creds("secret"))
            .unwrap();
        let (_, _, body) = f.seen.lock().unwrap().clone().unwrap();
        assert!(body.contains("prompt for credentials:i:0"), "{body}");
        assert!(!body.contains("secret"), "{body}");
        assert_eq!(read(host), Some((r"CORP\bob".into(), "secret".into())));
        exit.send(()).unwrap();
        gone(viewer.exited).await;
        assert_eq!(read(host), None);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_failed_start_leaves_no_password_behind() {
        use crate::credential::probe::read;
        let host = "sumunjang-failed.invalid";
        let (f, _exit) = fake(true);
        let err = Rdp::with_starter(f)
            .launch_now(&rdp(host, 0, "bob"), &creds("secret"))
            .err()
            .expect("start fails");
        assert!(err.to_string().starts_with("start mstsc: "), "{err}");
        assert_eq!(read(host), None);
    }

    #[tokio::test]
    async fn stopping_the_viewer_ends_it_and_reports_the_exit() {
        let (f, _exit) = fake(false);
        let viewer = Rdp::with_starter(f.clone())
            .launch_now(&rdp("srv", 0, "bob"), &Creds::default())
            .unwrap();
        let (_, path, _) = f.seen.lock().unwrap().clone().unwrap();
        (viewer.stop)();
        (viewer.stop)();
        gone(viewer.exited).await;
        assert!(!path.exists(), "file left after stop");
    }

    #[test]
    fn start_failure_removes_the_file() {
        let (f, _exit) = fake(true);
        let err = Rdp::with_starter(f.clone())
            .launch_now(&rdp("srv", 0, ""), &Creds::default())
            .unwrap_err();
        assert!(err.to_string().starts_with("start mstsc: "), "{err}");
        let (_, path, _) = f.seen.lock().unwrap().clone().unwrap();
        assert!(!path.exists(), "file left after failed start");
    }

    #[test]
    fn invalid_conn_starts_nothing() {
        let (f, _exit) = fake(false);
        assert!(
            Rdp::with_starter(f.clone())
                .launch_now(&rdp("", 0, ""), &Creds::default())
                .is_err()
        );
        assert!(f.seen.lock().unwrap().is_none());
    }
}
