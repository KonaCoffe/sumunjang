//! 외부 명령 실행기. macOS·Linux 구현이 함께 쓴다.
//!
//! 명령 인자는 순수 함수로 만들어 시험하고, 실제 실행은 이 trait 뒤에 둔다.
//! 자동 시험에서는 기록만 하는 구현으로 바꿔 끼운다(root가 필요 없다).

use crate::{PlatformError, Result};
use std::io::Write;
use std::process::{Command, Stdio};

pub trait Runner: Send + Sync {
    /// 성공하면 표준 출력+표준 오류를 돌려준다.
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> Result<String>;
}

pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> Result<String> {
        let mut cmd = Command::new(program);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
        let mut child = cmd.spawn()?;
        if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(text.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        if out.status.success() {
            Ok(text)
        } else {
            Err(PlatformError::Command {
                cmd: format!("{program} {}", args.join(" ")),
                status: out.status.to_string(),
                stderr: text.trim().to_string(),
            })
        }
    }
}
