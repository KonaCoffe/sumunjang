//! 바깥에서 열린 Sumunjang Remote 세션을 다루는 명령: `sumunjang-app remote <명령> ...`.
//!
//! 앱이 이미 떠 있으면 single-instance가 인자를 그 앱에 넘기고 새로 뜬 쪽은 끝난다. 마지막으로 쓴 Sumunjang Remote
//! 세션에 보낸다. 스크립트·자동화 도구(화면 키 입력이 원격까지 가지 않는 경우)가 원격을 조작할 때 쓴다.
//!
//! | 명령 | 하는 일 |
//! |---|---|
//! | `remote type <글자>` | 원격에서 글자를 그대로 친다(줄바꿈은 Enter) |
//! | `remote key <조합> ...` | 키 조합을 차례로 누른다. 예: `ctrl+v`, `win+r`, `enter`, `alt+f4`, `ctrl+shift+esc` |
//! | `remote clip <글자>` | 원격 클립보드에 글자를 넣는다 |
//! | `remote files <경로> ...` | 파일·폴더를 원격 클립보드로 보낸다(원격에서 붙여넣으면 나온다) |

use crate::desktop::InputEvent;
use crate::sumunjang::SumunjangService;
use std::path::{Path, PathBuf};

/// 알아들은 명령.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Type(String),
    Keys(Vec<Vec<String>>),
    Clip(String),
    Files(Vec<PathBuf>),
}

/// 인자(실행 파일 이름 포함)에서 `remote ...`를 찾는다. 해당이 없으면 `None`, 틀렸으면 `Some(Err)`.
pub fn parse(args: &[String], cwd: &Path) -> Option<Result<Command, String>> {
    let i = args.iter().position(|a| a == "remote")?;
    let rest = &args[i + 1..];
    let Some((cmd, values)) = rest.split_first() else { return Some(Err(USAGE.into())) };
    let joined = values.join(" ");
    Some(match cmd.as_str() {
        "type" if !values.is_empty() => Ok(Command::Type(joined)),
        "clip" if !values.is_empty() => Ok(Command::Clip(joined)),
        "key" | "keys" if !values.is_empty() => values.iter().map(|v| combo(v)).collect::<Result<_, _>>().map(Command::Keys),
        "files" if !values.is_empty() => Ok(Command::Files(values.iter().map(|v| cwd.join(v)).collect())),
        _ => Err(USAGE.into()),
    })
}

pub const USAGE: &str = "사용법: sumunjang-app remote type <글자> | key <조합>... | clip <글자> | files <경로>...";

/// `ctrl+shift+esc` → DOM 키 코드 목록(누르는 차례).
fn combo(s: &str) -> Result<Vec<String>, String> {
    s.split('+').filter(|p| !p.is_empty()).map(|p| code(p).ok_or_else(|| format!("모르는 키: {p}"))).collect::<Result<Vec<_>, _>>().and_then(|v| {
        if v.is_empty() {
            Err(format!("빈 키 조합: {s:?}"))
        } else {
            Ok(v)
        }
    })
}

fn code(name: &str) -> Option<String> {
    let n = name.to_ascii_lowercase();
    let fixed = match n.as_str() {
        "ctrl" | "control" => "ControlLeft",
        "shift" => "ShiftLeft",
        "alt" => "AltLeft",
        "win" | "meta" | "cmd" | "super" => "MetaLeft",
        "enter" | "return" => "Enter",
        "esc" | "escape" => "Escape",
        "tab" => "Tab",
        "space" => "Space",
        "backspace" | "bs" => "Backspace",
        "delete" | "del" => "Delete",
        "insert" | "ins" => "Insert",
        "home" => "Home",
        "end" => "End",
        "pageup" | "pgup" => "PageUp",
        "pagedown" | "pgdn" => "PageDown",
        "up" => "ArrowUp",
        "down" => "ArrowDown",
        "left" => "ArrowLeft",
        "right" => "ArrowRight",
        "menu" => "ContextMenu",
        "hangul" | "hanguel" => "Lang1",
        "hanja" => "Lang2",
        _ => "",
    };
    if !fixed.is_empty() {
        return Some(fixed.into());
    }
    let b = n.as_bytes();
    if b.len() == 1 && b[0].is_ascii_lowercase() {
        return Some(format!("Key{}", n.to_ascii_uppercase()));
    }
    if b.len() == 1 && b[0].is_ascii_digit() {
        return Some(format!("Digit{n}"));
    }
    if let Some(num) = n.strip_prefix('f').and_then(|d| d.parse::<u8>().ok()).filter(|d| (1..=12).contains(d)) {
        return Some(format!("F{num}"));
    }
    None
}

/// 앱 식별자(`tauri.conf.json`의 `identifier`). 떠 있는 앱의 single-instance 소켓 이름이 여기서 나온다.
pub const APP_IDENTIFIER: &str = "com.konnacoffe.sumunjang";

/// `tauri-plugin-single-instance`(macOS·Linux)가 기다리는 소켓.
#[cfg(unix)]
fn socket_path() -> PathBuf {
    PathBuf::from(format!("/tmp/{}_si.sock", APP_IDENTIFIER.replace(['.', '-'], "_")))
}

/// `remote ...`로 실행됐으면 Tauri·창을 띄우지 않고 인자를 떠 있는 앱에 넘긴 뒤 종료 코드를 돌려준다.
/// GUI 앱으로 떴다가 끝나면 macOS Dock의 최근 앱 칸에 아이콘이 하나씩 쌓이므로, 소켓에 직접 쓴다.
/// 받는 쪽은 single-instance 콜백이고, 결과("ok"/"error: ...")는 [`crate::remote_result_path`]에 남긴다.
#[cfg(unix)]
pub fn forward_to_running_app(args: &[String]) -> Option<i32> {
    use std::io::Write;
    use std::time::{Duration, Instant, SystemTime};

    let cwd = std::env::current_dir().unwrap_or_default();
    if let Err(e) = parse(args, &cwd)? {
        eprintln!("{e}");
        return Some(2);
    }
    let result = crate::remote_result_path();
    let before = std::fs::metadata(&result).and_then(|m| m.modified()).unwrap_or(SystemTime::UNIX_EPOCH);
    // 플러그인과 같은 형식: 작업 폴더, NUL 두 개, NUL로 이은 인자.
    let message = format!("{}\0\0{}", cwd.to_string_lossy(), args.join("\0"));
    let sent = std::os::unix::net::UnixStream::connect(socket_path()).and_then(|mut s| s.write_all(message.as_bytes()));
    if sent.is_err() {
        eprintln!("sumunjang-app이 떠 있지 않습니다. 앱에서 Sumunjang Remote에 접속한 뒤 다시 실행하세요");
        return Some(2);
    }
    // 앱이 처리하고 결과를 적을 때까지 잠깐 기다린다.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let changed = std::fs::metadata(&result).and_then(|m| m.modified()).is_ok_and(|t| t > before);
        if changed {
            let line = std::fs::read_to_string(&result).unwrap_or_default();
            let line = line.trim();
            return Some(if line == "ok" {
                0
            } else {
                eprintln!("{line}");
                1
            });
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    eprintln!("앱이 5초 안에 답하지 않았습니다");
    Some(1)
}

/// 키 조합 하나 → 누르고(차례대로) 떼는(거꾸로) 입력.
fn press(codes: &[String]) -> Vec<InputEvent> {
    let down = codes.iter().map(|c| InputEvent::Key { code: c.clone(), down: true });
    let up = codes.iter().rev().map(|c| InputEvent::Key { code: c.clone(), down: false });
    down.chain(up).collect()
}

/// 명령을 세션에 보낸다.
pub fn run(sumunjang: &SumunjangService, cmd: Command) -> Result<(), String> {
    let r = match cmd {
        Command::Type(text) => sumunjang.active_text(text.replace("\r\n", "\n").replace('\n', "\r")),
        Command::Clip(text) => sumunjang.active_clip(text),
        Command::Files(paths) => sumunjang.active_files(paths),
        Command::Keys(combos) => sumunjang.active_input(combos.iter().flat_map(|c| press(c)).collect()),
    };
    r.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn parses_commands() {
        let cwd = Path::new("/w");
        assert_eq!(parse(&args(&["app"]), cwd), None);
        assert_eq!(parse(&args(&["app", "remote", "type", "dir", "C:\\"]), cwd), Some(Ok(Command::Type("dir C:\\".into()))));
        assert_eq!(
            parse(&args(&["app", "remote", "key", "ctrl+shift+esc", "enter"]), cwd),
            Some(Ok(Command::Keys(vec![vec!["ControlLeft".into(), "ShiftLeft".into(), "Escape".into()], vec!["Enter".into()]])))
        );
        assert_eq!(parse(&args(&["app", "remote", "files", "a.txt", "/abs/b"]), cwd), Some(Ok(Command::Files(vec![PathBuf::from("/w/a.txt"), PathBuf::from("/abs/b")]))));
        assert!(matches!(parse(&args(&["app", "remote", "key", "ctrl+nope"]), cwd), Some(Err(_))));
        assert!(matches!(parse(&args(&["app", "remote"]), cwd), Some(Err(_))));
        assert!(matches!(parse(&args(&["app", "remote", "type"]), cwd), Some(Err(_))));
    }

    #[test]
    fn key_names() {
        assert_eq!(code("Win").as_deref(), Some("MetaLeft"));
        assert_eq!(code("r").as_deref(), Some("KeyR"));
        assert_eq!(code("7").as_deref(), Some("Digit7"));
        assert_eq!(code("F12").as_deref(), Some("F12"));
        assert_eq!(code("f13"), None);
        for c in ["ControlLeft", "MetaLeft", "Lang1", "KeyR", "F4", "ArrowDown"] {
            assert!(crate::desktop::scancode(c).is_some(), "{c}");
        }
    }

    #[test]
    fn identifier_matches_tauri_conf() {
        let conf: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(conf["identifier"], APP_IDENTIFIER);
    }

    #[test]
    fn press_releases_in_reverse() {
        let ev = press(&["ControlLeft".into(), "KeyV".into()]);
        let order: Vec<(String, bool)> = ev.into_iter().map(|e| match e {
            InputEvent::Key { code, down } => (code, down),
            _ => unreachable!(),
        }).collect();
        assert_eq!(order, vec![("ControlLeft".into(), true), ("KeyV".into(), true), ("KeyV".into(), false), ("ControlLeft".into(), false)]);
    }
}
