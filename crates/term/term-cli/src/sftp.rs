//! `term-cli sftp`: an interactive prompt over a file browser, without its own
//! line editor: the terminal's cooked mode edits the line.

use std::io::{self, BufRead, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Result, anyhow, bail};
use term_fsops::Report;
use term_model::Protocol;
use term_session::{Fs, OpenError};
use tokio::runtime::Runtime;

use crate::Env;
use crate::connect::{connection_args, prompt_secret};

const PROMPT: &str = "sftp> ";

const HELP: &str =
    "ls [dir]  cd dir  pwd  get remote [local]  put local [remote]  mkdir dir  rm path  exit";

pub fn sftp(env: &mut Env, args: &[String]) -> Result<()> {
    let (conn, mut creds) = connection_args(env, args, Protocol::Sftp)?;
    let registry = env.registry();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let fs = runtime.block_on(async {
        match registry.open_fs(&conn, &creds).await {
            Err(OpenError::NeedsPassphrase { .. }) => {
                creds.passphrase = prompt_secret("key passphrase: ")?;
                registry.open_fs(&conn, &creds).await
            }
            other => other,
        }
        .map_err(anyhow::Error::from)
    })?;
    let cwd = runtime
        .block_on(fs.home())
        .unwrap_or_else(|_| "/".to_owned());
    let mut p = Prompt {
        fs,
        cwd,
        runtime: &runtime,
        out: env.stdout,
    };
    let looped = p.run();
    runtime.block_on(p.fs.close());
    looped
}

struct Prompt<'a> {
    fs: Box<dyn Fs>,
    cwd: String,
    runtime: &'a Runtime,
    out: &'a mut dyn Write,
}

impl Prompt<'_> {
    fn run(&mut self) -> Result<()> {
        writeln!(self.out, "Connected. Type help for commands.")?;
        let mut stdin = io::stdin().lock();
        loop {
            write!(self.out, "{PROMPT}")?;
            self.out.flush()?;
            let mut line = String::new();
            if stdin.read_line(&mut line)? == 0 {
                writeln!(self.out)?;
                return Ok(());
            }
            let line = line.trim_end_matches(['\r', '\n']);
            match self.exec(line) {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(e) => writeln!(self.out, "error: {e}")?,
            }
            self.out.flush()?;
        }
    }

    /// Returns false when the user asked to leave.
    fn exec(&mut self, line: &str) -> Result<bool> {
        let args = split_args(line)?;
        let Some((name, rest)) = args.split_first() else {
            return Ok(true);
        };
        match name.as_str() {
            "exit" | "quit" | "bye" => return Ok(false),
            "help" => writeln!(self.out, "{HELP}")?,
            "pwd" => writeln!(self.out, "{}", self.cwd)?,
            "cd" => self.cd(rest)?,
            "ls" => self.ls(rest)?,
            "mkdir" => self.mkdir(rest)?,
            "rm" => self.rm(rest)?,
            "get" => self.get(rest)?,
            "put" => self.put(rest)?,
            _ => writeln!(self.out, "unknown command {name:?}, try help")?,
        }
        Ok(true)
    }

    fn remote(&self, arg: &str) -> String {
        if arg.starts_with('/') {
            clean(arg)
        } else {
            clean(&format!("{}/{arg}", self.cwd))
        }
    }

    fn cd(&mut self, args: &[String]) -> Result<()> {
        let [dir] = args else {
            bail!("usage: cd dir");
        };
        let target = self.remote(dir);
        if !self.runtime.block_on(self.fs.stat(&target))?.is_dir {
            bail!("{target} is not a directory");
        }
        self.cwd = target;
        Ok(())
    }

    fn ls(&mut self, args: &[String]) -> Result<()> {
        let dir = match args.first() {
            Some(d) => self.remote(d),
            None => self.cwd.clone(),
        };
        let mut entries = self.runtime.block_on(self.fs.list(&dir))?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for e in entries {
            let slash = if e.is_dir && !e.is_link { "/" } else { "" };
            writeln!(self.out, "{} {:>10} {}{slash}", e.mode, e.size, e.name)?;
        }
        Ok(())
    }

    fn mkdir(&mut self, args: &[String]) -> Result<()> {
        let [dir] = args else {
            bail!("usage: mkdir dir");
        };
        Ok(self.runtime.block_on(self.fs.mkdir(&self.remote(dir)))?)
    }

    /// Removes one file or one empty folder.
    fn rm(&mut self, args: &[String]) -> Result<()> {
        let [path] = args else {
            bail!("usage: rm path");
        };
        let path = self.remote(path);
        let e = self.runtime.block_on(self.fs.stat(&path))?;
        Ok(self
            .runtime
            .block_on(self.fs.remove(&path, e.is_dir && !e.is_link))?)
    }

    fn get(&mut self, args: &[String]) -> Result<()> {
        if args.is_empty() || args.len() > 2 {
            bail!("usage: get remote [local]");
        }
        let remote = self.remote(&args[0]);
        let local = match args.get(1) {
            Some(l) => l.clone(),
            None => remote.rsplit('/').next().unwrap_or(&remote).to_owned(),
        };
        let (report, moved) = counter();
        self.runtime.block_on(term_fsops::download(
            &*self.fs,
            &remote,
            Path::new(&local),
            Some(report),
        ))?;
        writeln!(
            self.out,
            "{} bytes received to {local}",
            moved.load(Ordering::SeqCst)
        )?;
        Ok(())
    }

    fn put(&mut self, args: &[String]) -> Result<()> {
        if args.is_empty() || args.len() > 2 {
            bail!("usage: put local [remote]");
        }
        let local = &args[0];
        let remote = match args.get(1) {
            Some(r) => self.remote(r),
            None => {
                let name = Path::new(local)
                    .file_name()
                    .ok_or_else(|| anyhow!("{local} has no file name"))?;
                self.remote(&name.to_string_lossy())
            }
        };
        let (report, moved) = counter();
        self.runtime.block_on(term_fsops::upload(
            &*self.fs,
            Path::new(local),
            &remote,
            Some(report),
        ))?;
        writeln!(
            self.out,
            "{} bytes sent to {remote}",
            moved.load(Ordering::SeqCst)
        )?;
        Ok(())
    }
}

/// A progress report that only remembers how many bytes moved.
fn counter() -> (Report, Arc<AtomicU64>) {
    let moved = Arc::new(AtomicU64::new(0));
    let sink = moved.clone();
    (
        Arc::new(move |_, done, _| sink.store(done, Ordering::SeqCst)),
        moved,
    )
}

/// Splits on spaces and tabs and honours double quotes, so paths may contain spaces.
fn split_args(line: &str) -> Result<Vec<String>> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let (mut in_quote, mut have) = (false, false);
    for c in line.chars() {
        match c {
            '"' => {
                in_quote = !in_quote;
                have = true;
            }
            ' ' | '\t' if !in_quote => {
                if have {
                    args.push(std::mem::take(&mut cur));
                    have = false;
                }
            }
            c => {
                cur.push(c);
                have = true;
            }
        }
    }
    if in_quote {
        bail!("unterminated quote");
    }
    if have {
        args.push(cur);
    }
    Ok(args)
}

/// Cleans an absolute slash path: no empty, `.` or `..` parts.
fn clean(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_keep_spaces_and_empty_quotes_make_an_argument() {
        assert_eq!(
            split_args(r#"get "my file.txt"  out"#).unwrap(),
            ["get", "my file.txt", "out"]
        );
        assert_eq!(split_args(r#"put "" x"#).unwrap(), ["put", "", "x"]);
        assert!(split_args("   ").unwrap().is_empty());
        assert_eq!(
            split_args(r#"ls "a"#).unwrap_err().to_string(),
            "unterminated quote"
        );
    }

    #[test]
    fn clean_resolves_dots_and_never_climbs_above_the_root() {
        assert_eq!(clean("/a/b/../c/./d//"), "/a/c/d");
        assert_eq!(clean("/../.."), "/");
        assert_eq!(clean("/"), "/");
        assert_eq!(clean("/home/u/"), "/home/u");
    }
}
