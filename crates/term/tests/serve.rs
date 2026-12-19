//! `term-cli serve` driven as the UI drives it: a child process speaking JSON lines.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{Value, json};

struct Serve {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next: u64,
}

impl Serve {
    fn start(config: &Path) -> Serve {
        let mut child = Command::new(env!("CARGO_BIN_EXE_term-cli"))
            .arg("serve")
            .env("SUMUNJANG_TERM_CONFIG", config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn");
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Serve {
            child,
            stdin,
            stdout,
            next: 0,
        }
    }

    fn send_raw(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }

    fn read(&mut self) -> Value {
        let mut line = String::new();
        assert!(
            self.stdout.read_line(&mut line).unwrap() > 0,
            "serve exited"
        );
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("bad line {line:?}: {e}"))
    }

    /// Sends a request and returns its response, setting aside any events before it.
    fn call(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let id = self.next;
        self.send_raw(&json!({"id": id, "method": method, "params": params}).to_string());
        let reply = self.read();
        assert_eq!(reply["id"], id, "{reply}");
        reply
    }

    fn ok(&mut self, method: &str, params: Value) -> Value {
        let reply = self.call(method, params);
        assert!(reply.get("error").is_none(), "{method}: {reply}");
        reply["result"].clone()
    }

    fn err(&mut self, method: &str, params: Value) -> String {
        let reply = self.call(method, params);
        reply["error"]
            .as_str()
            .unwrap_or_else(|| panic!("{reply}"))
            .into()
    }

    fn finish(mut self) {
        drop(self.stdin.take());
        let status = self.child.wait().unwrap();
        assert!(status.success(), "serve exited with {status}");
    }
}

fn folder(name: &str) -> Value {
    json!({"kind": "folder", "name": name})
}

fn ssh(name: &str, host: &str) -> Value {
    json!({"kind": "session", "name": name, "conn": {"protocol": "ssh", "host": host}})
}

#[test]
fn tree_changes_survive_a_restart() {
    let cfg = tempfile::tempdir().unwrap();
    let mut s = Serve::start(cfg.path());
    assert_eq!(s.ok("tree.get", Value::Null)["name"], "Connections");
    let ops = s.ok(
        "tree.add",
        json!({"parentId": "root", "node": folder("Ops")}),
    );
    let ops_id = ops["id"].as_str().unwrap().to_string();
    assert_eq!(ops_id.len(), 16);
    let web = s.ok(
        "tree.add",
        json!({"parentId": ops_id, "node": ssh("web", "h1")}),
    );
    let web_id = web["id"].as_str().unwrap().to_string();
    s.ok(
        "tree.add",
        json!({"parentId": "root", "node": ssh("gone", "h2")}),
    );
    let gone_id = s.ok("tree.get", Value::Null)["children"][1]["id"].clone();
    s.ok("tree.remove", json!({"id": gone_id}));
    s.finish();

    let mut s = Serve::start(cfg.path());
    let root = s.ok("tree.get", Value::Null);
    assert_eq!(root["children"].as_array().unwrap().len(), 1);
    assert_eq!(root["children"][0]["children"][0]["id"], web_id);
    s.finish();
}

#[test]
fn tree_update_replaces_editable_fields_and_persists() {
    let cfg = tempfile::tempdir().unwrap();
    let mut s = Serve::start(cfg.path());
    let ops = s.ok(
        "tree.add",
        json!({"parentId": "root", "node": folder("Ops")}),
    );
    let ops_id = ops["id"].as_str().unwrap().to_string();
    let web = s.ok(
        "tree.add",
        json!({"parentId": ops_id, "node": ssh("web", "h1")}),
    );
    let web_id = web["id"].clone();

    let mut edit = ssh("web2", "h2");
    edit["id"] = web_id.clone();
    edit["note"] = json!("n");
    edit["color"] = json!("#112233");
    edit["conn"]["port"] = json!(2222);
    edit["conn"]["options"] = json!({"compression": true});
    edit["kind"] = json!("folder");
    let got = s.ok("tree.update", json!({"node": edit}));
    assert_eq!(got["kind"], "session");
    assert_eq!(got["name"], "web2");
    assert_eq!(got["conn"]["port"], 2222);

    let before = s.ok("tree.get", Value::Null);
    let mut rename = folder("Ops2");
    rename["id"] = ops["id"].clone();
    rename["children"] = json!([]);
    let renamed = s.ok("tree.update", json!({"node": rename}));
    assert_eq!(renamed["name"], "Ops2");
    assert_eq!(
        renamed["children"].as_array().unwrap().len(),
        1,
        "children are kept"
    );
    assert_ne!(before, s.ok("tree.get", Value::Null));
    let live = s.ok("tree.get", Value::Null);
    s.finish();

    let mut s = Serve::start(cfg.path());
    assert_eq!(s.ok("tree.get", Value::Null), live);
    s.finish();
}

#[test]
fn tree_move_persists_and_reports_refusals() {
    let cfg = tempfile::tempdir().unwrap();
    let mut s = Serve::start(cfg.path());
    let ops = s.ok("tree.add", json!({"parentId": "root", "node": folder("Ops")}));
    let ops_id = ops["id"].as_str().unwrap().to_string();
    let web = s.ok("tree.add", json!({"parentId": "root", "node": ssh("web", "h1")}));
    let web_id = web["id"].as_str().unwrap().to_string();

    s.ok("tree.move", json!({"id": web_id, "parentId": ops_id}));
    let tree = s.ok("tree.get", Value::Null);
    assert_eq!(tree["children"].as_array().unwrap().len(), 1);
    assert_eq!(tree["children"][0]["children"][0]["id"], web_id);

    assert!(s.err("tree.move", json!({"id": ops_id, "parentId": ops_id})).contains("into itself"));
    assert!(s.err("tree.move", json!({"id": "root", "parentId": ops_id})).contains("root"));
    assert!(s.err("tree.move", json!({"id": web_id, "parentId": "nope"})).contains("nope"));
    assert_eq!(s.ok("tree.get", Value::Null), tree, "refusals leave the tree alone");
    s.finish();

    let mut s = Serve::start(cfg.path());
    assert_eq!(s.ok("tree.get", Value::Null), tree, "the move was saved");
    s.finish();
}
#[test]
fn tree_update_errors_leave_the_tree_alone() {
    let cfg = tempfile::tempdir().unwrap();
    let mut s = Serve::start(cfg.path());
    let web = s.ok(
        "tree.add",
        json!({"parentId": "root", "node": ssh("web", "h1")}),
    );
    let before = s.ok("tree.get", Value::Null);

    assert_eq!(s.err("tree.update", json!({})), "node is required");
    let mut missing = ssh("x", "h");
    missing["id"] = json!("nope");
    assert!(
        s.err("tree.update", json!({"node": missing}))
            .contains("nope")
    );
    let mut no_conn = json!({"kind": "session", "name": "web"});
    no_conn["id"] = web["id"].clone();
    assert!(
        s.err("tree.update", json!({"node": no_conn}))
            .contains("no connection")
    );
    let mut bad_port = ssh("web", "h");
    bad_port["id"] = web["id"].clone();
    bad_port["conn"]["port"] = json!(70000);
    assert!(
        s.err("tree.update", json!({"node": bad_port}))
            .contains("out of range")
    );

    assert_eq!(s.ok("tree.get", Value::Null), before);
    s.finish();
}

#[test]
fn export_then_import_adds_a_named_folder_with_fresh_ids() {
    let cfg = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("x.json");
    let mut s = Serve::start(cfg.path());
    s.ok(
        "tree.add",
        json!({"parentId": "root", "node": ssh("web", "h1")}),
    );
    s.ok("tree.export", json!({"path": file}));
    s.ok("tree.import", json!({"path": file, "folder": "Imp"}));
    s.ok("tree.import", json!({"path": file}));
    let root = s.ok("tree.get", Value::Null);
    let names: Vec<_> = root["children"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].clone())
        .collect();
    assert_eq!(names, ["web", "Imp", "Imported"]);
    assert_ne!(
        root["children"][0]["id"],
        root["children"][1]["children"][0]["id"]
    );
    s.finish();
}

#[test]
fn protocol_schema_is_the_checked_in_json() {
    let cfg = tempfile::tempdir().unwrap();
    let mut s = Serve::start(cfg.path());
    let got = s.ok("protocol.schema", Value::Null);
    let want: Value = serde_json::from_str(include_str!("../schema/protocols.json")).unwrap();
    assert_eq!(got, want);
    s.finish();
}

#[test]
fn local_methods_work_on_a_real_folder() {
    let cfg = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_str().unwrap().to_string();
    let sep = std::path::MAIN_SEPARATOR;
    let mut s = Serve::start(cfg.path());

    s.ok("local.mkdir", json!({"path": format!("{d}{sep}sub")}));
    std::fs::write(dir.path().join("B.txt"), "hello").unwrap();
    std::fs::write(dir.path().join("a.txt"), "").unwrap();
    let listing = s.ok("local.list", json!({"path": d}));
    let names: Vec<_> = listing["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["sub", "a.txt", "B.txt"]);
    assert_eq!(listing["entries"][0]["isDir"], true);
    assert_eq!(listing["entries"][2]["size"], 5);

    s.ok(
        "local.rename",
        json!({"from": format!("{d}{sep}sub"), "to": format!("{d}{sep}moved")}),
    );
    s.ok("local.remove", json!({"path": format!("{d}{sep}moved")}));
    let after = s.ok("local.list", json!({"path": d}));
    assert_eq!(after["entries"].as_array().unwrap().len(), 2);

    assert!(
        s.err("local.list", json!({"path": format!("{d}{sep}nope")}))
            .starts_with("open ")
    );
    let roots = s.ok("local.list", json!({"path": ""}));
    assert!(!roots["entries"].as_array().unwrap().is_empty());
    s.finish();
}

#[test]
fn fs_methods_reject_unknown_handles_and_unknown_methods_are_unknown() {
    let cfg = tempfile::tempdir().unwrap();
    let mut s = Serve::start(cfg.path());
    for m in [
        "fs.list",
        "fs.mkdir",
        "fs.remove",
        "fs.rename",
        "fs.chmod",
        "fs.transfer",
        "fs.close",
    ] {
        assert_eq!(
            s.err(m, json!({"fsid": "gone"})),
            "no open file system \"gone\"",
            "{m}"
        );
    }
    assert!(
        s.err("fs.open", json!({"nodeId": "gone"}))
            .starts_with("no session with id ")
    );
    s.ok("fs.cancel", json!({"tid": "gone"}));
    assert_eq!(s.err("no.such", Value::Null), "unknown method \"no.such\"");
    s.finish();
}

#[test]
fn bad_lines_get_a_null_id_and_the_server_keeps_going() {
    let cfg = tempfile::tempdir().unwrap();
    let mut s = Serve::start(cfg.path());
    s.send_raw("{nope");
    let bad = s.read();
    assert_eq!(bad["id"], Value::Null);
    assert!(bad["error"].as_str().unwrap().starts_with("bad request"));
    s.send_raw(r#"{"id":"abc","method":"nope"}"#);
    let unknown = s.read();
    assert_eq!(unknown["id"], "abc");
    assert!(unknown["error"].is_string());
    s.finish();
}

#[test]
fn serve_exits_cleanly_when_stdin_closes_and_handles_a_pipelined_burst() {
    let cfg = tempfile::tempdir().unwrap();
    let mut s = Serve::start(cfg.path());
    let burst = 50;
    for i in 0..burst {
        s.send_raw(&json!({"id": i, "method": "tree.add", "params": {"parentId": "root", "node": folder(&format!("f{i}"))}}).to_string());
    }
    s.send_raw(&json!({"id": "last", "method": "tree.get"}).to_string());
    for i in 0..burst {
        assert_eq!(s.read()["id"], i, "responses keep request order");
    }
    let last = s.read();
    let names: Vec<_> = last["result"]["children"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        names,
        (0..burst).map(|i| format!("f{i}")).collect::<Vec<_>>()
    );
    s.finish();
}
