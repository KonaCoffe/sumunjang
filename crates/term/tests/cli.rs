//! The tree commands of the CLI (`list add rm export import`) and the connections file they write.
//!
//! `tests/golden/cli-scenario.json` holds the exit code and stdout of every step of `scenario()` and
//! the files it leaves behind. Ids are normalized to `ID<n>` and the work folder to `{dir}`.
//! `SUMUNJANG_GOLDEN_FROM=<exe> cargo test --test cli` re-records it from that executable.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use term_store::Store;
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_term-cli");

fn here(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests")
        .join(rel)
}

fn fixture() -> PathBuf {
    here("fixtures/escaped-tree.json")
}

struct Run {
    stdout: String,
    code: i32,
}

fn run(bin: &Path, cfg: &Path, args: &[String]) -> Run {
    let out = Command::new(bin)
        .env("SUMUNJANG_TERM_CONFIG", cfg)
        .args(args)
        .output()
        .expect("spawn");
    Run {
        stdout: String::from_utf8(out.stdout).expect("utf-8 stdout"),
        code: out.status.code().expect("exit code"),
    }
}

/// Replaces each distinct 16-hex-digit id with `ID<n>` in order of first appearance.
fn normalize_ids(text: &str) -> String {
    let b = text.as_bytes();
    let is_hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
    let mut seen: Vec<&str> = Vec::new();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if !is_hex(b[i]) {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let start = i;
        while i < b.len() && is_hex(b[i]) {
            i += 1;
        }
        let run = &text[start..i];
        if run.len() == 16 {
            let n = seen.iter().position(|s| *s == run).unwrap_or_else(|| {
                seen.push(run);
                seen.len() - 1
            });
            out.push_str(&format!("ID{}", n + 1));
        } else {
            out.push_str(run);
        }
    }
    out
}

fn json_of(p: &Path) -> Value {
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}

#[test]
fn normalize_ids_keeps_other_hex() {
    let s = "0123456789abcdef x 0123456789abcdef 0123456789abcdeff deadbeef fedcba9876543210";
    assert_eq!(normalize_ids(s), "ID1 x ID1 0123456789abcdeff deadbeef ID2");
}

#[test]
fn escaped_file_reloads_and_resaves_equal_json() {
    let want = fs::read(fixture()).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("connections.json");
    fs::write(&path, &want).unwrap();
    let store = Store::open(&path).unwrap();
    let out = dir.path().join("resaved.json");
    let mut copy = Store::open(&out).unwrap();
    copy.root = store.root.clone();
    copy.save().unwrap();
    let want_json = serde_json::from_slice::<Value>(&want).unwrap();
    assert_eq!(json_of(&out), want_json, "parsed JSON differs");

    // The same through the CLI: any mutation re-saves the whole file.
    let add = ["add", "-folder", "tmp"].map(String::from);
    let id = run(Path::new(BIN), dir.path(), &add)
        .stdout
        .trim()
        .to_owned();
    assert_ne!(json_of(&path), want_json);
    let rm = ["rm".to_owned(), id];
    assert_eq!(run(Path::new(BIN), dir.path(), &rm).code, 0);
    assert_eq!(json_of(&path), want_json, "JSON differs after add+rm");
}

/// One CLI call. `$N` is the id printed by the Nth successful `add`; `{dir}` and `{fixture}` are paths.
fn scenario() -> Vec<Vec<&'static str>> {
    let steps: &[&[&str]] = &[
        &["list"],
        &["add", "-folder", "prod"],
        &["add", "-folder", "-parent", "$1", "eu"],
        &["add", "-parent", "$2", "web", "ops@10.0.0.5"],
        &[
            "add",
            "-parent",
            "$2",
            "-protocol",
            "sftp",
            "-user",
            "dev",
            "files",
            "files.example.com:2222",
        ],
        &[
            "add",
            "-protocol",
            "rdp",
            "-port",
            "3390",
            "desk",
            "win.lab",
        ],
        &[
            "add",
            "-protocol",
            "vnc",
            "-user",
            "nobody",
            "vnc",
            "10.0.0.9",
        ],
        &["add", "-protocol", "ftp", "ftpbox", "anon@ftp.lab:21"],
        &["add", "-user", "a", "b", "ops@host"],
        &["add", "-port", "1234", "p", "host:99"],
        &["add", "v6", "[::1]:2200"],
        &["add", "v6bare", "[::1]"],
        &["add", "-folder", "zeta"],
        &["add", "-folder", "alpha"],
        &[
            "add",
            "-parent",
            "root",
            "-protocol=sftp",
            "--user=dd",
            "dashes",
            "h",
        ],
        &["add", "name with <angle> & amp \u{e9}", "h"],
        &["list"],
        &["add", "-protocol", "telnet", "x", "h"],
        &["add", "x"],
        &["add", "-folder", "a", "b"],
        &["add", "x", "host:abc"],
        &["add", "x", "host:"],
        &["add", "-parent", "nope", "x", "h"],
        &["add", "-parent", "$3", "x", "h"],
        &["add", "x", "ops@"],
        &["add", "-port", "70000", "x", "h"],
        &["add", "-port", "-1", "x", "h"],
        &["add", "-folder", ""],
        &["add", "-nosuchflag", "x", "h"],
        &["add"],
        &["rm", "root"],
        &["rm", "nope"],
        &["rm"],
        &["rm", "a", "b"],
        &["export", "{dir}/ex.json"],
        &["export"],
        &["import", "{dir}/ex.json"],
        &["import", "{dir}/ex.json", "copy"],
        &["import", "{fixture}", "from file"],
        &["import", "{dir}/missing.json"],
        &["import"],
        &["list", "ignored", "args"],
        &["rm", "$2"],
        &["list"],
        &["bogus"],
        &[],
    ];
    steps.iter().map(|s| s.to_vec()).collect()
}

/// Plays the scenario with `bin` and returns the golden document it produces.
fn play(bin: &Path) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let dir_str = dir.path().to_str().unwrap();
    let mut ids: Vec<String> = Vec::new();
    let mut steps = Vec::new();
    for step in scenario() {
        let args: Vec<String> = step
            .iter()
            .map(|a| match a.strip_prefix('$') {
                Some(n) => ids[n.parse::<usize>().unwrap() - 1].clone(),
                None => a
                    .replace("{dir}", dir_str)
                    .replace("{fixture}", fixture().to_str().unwrap()),
            })
            .collect();
        let r = run(bin, dir.path(), &args);
        if step.first() == Some(&"add") && r.code == 0 {
            ids.push(r.stdout.trim().to_owned());
        }
        let stdout = normalize_ids(&r.stdout).replace(dir_str, "{dir}");
        steps.push(json!({"args": step, "code": r.code, "stdout": stdout}));
    }
    let file = |name: &str| -> Value {
        serde_json::from_str(&normalize_ids(
            &fs::read_to_string(dir.path().join(name)).unwrap(),
        ))
        .unwrap()
    };
    json!({"steps": steps, "files": {"connections.json": file("connections.json"), "ex.json": file("ex.json")}})
}

#[test]
fn cli_scenario_matches_golden() {
    let golden = here("golden/cli-scenario.json");
    if let Some(from) = std::env::var_os("SUMUNJANG_GOLDEN_FROM") {
        let doc = play(Path::new(&from));
        fs::write(&golden, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
        return;
    }
    let want: Value = json_of(&golden);
    let got = play(Path::new(BIN));
    for (w, g) in want["steps"]
        .as_array()
        .unwrap()
        .iter()
        .zip(got["steps"].as_array().unwrap())
    {
        assert_eq!(g, w, "step {}", w["args"]);
    }
    assert_eq!(got["steps"].as_array().unwrap().len(), scenario().len());
    assert_eq!(got["files"], want["files"], "files left by the scenario");
    let failing = want["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["code"] != 0)
        .count();
    assert!(failing >= 15, "the error cases must actually fail");
}
