//! Replays the serve transcripts in `tests/golden/serve/*.jsonl` against `term-cli serve`.
//!
//! A transcript is a sequence of request lines, each followed by the recorded response line.
//! Responses are compared by shape, never by value: a core passes when it answers with the same
//! keys and JSON types, and the response `id` equals the recorded one.
//!
//! Placeholders, expanded in request strings and collapsed back when recording:
//!
//! - `{{TMP}}` is a fresh temp directory per replay (forward slashes).
//! - `{{ID:n}}` is `result.id` of the `tree.add` response to the nth request (1-based) in the file.
//!
//! `SUMUNJANG_GOLDEN_UPDATE=1 cargo test --test replay` re-records every response from this core.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Map, Value, json};

#[derive(Debug)]
struct Step {
    request: Value,
    response: Option<Value>,
}

/// A line with a `method` key is a request; the next line, if it has none, is its response.
fn load(text: &str) -> Result<Vec<Step>, String> {
    let mut steps: Vec<Step> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line).map_err(|e| format!("line {}: {e}", i + 1))?;
        if v.get("method").is_some() {
            steps.push(Step {
                request: v,
                response: None,
            });
            continue;
        }
        match steps.last_mut() {
            Some(s) if s.response.is_none() => s.response = Some(v),
            _ => return Err(format!("line {}: response without a request", i + 1)),
        }
    }
    Ok(steps)
}

/// One JSON object per line. `serde_json` maps are sorted, so re-recorded files diff cleanly.
fn format(steps: &[Step]) -> String {
    let mut out = String::new();
    for s in steps {
        for v in std::iter::once(&s.request).chain(&s.response) {
            out.push_str(&v.to_string());
            out.push('\n');
        }
    }
    out
}

fn map_strings(v: &Value, f: &dyn Fn(&str) -> String) -> Value {
    match v {
        Value::String(s) => Value::String(f(s)),
        Value::Array(a) => Value::Array(a.iter().map(|e| map_strings(e, f)).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, e)| (k.clone(), map_strings(e, f)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn expand(v: &Value, tmp: &str, ids: &BTreeMap<usize, String>) -> Value {
    map_strings(v, &|s| {
        let mut s = s.replace("{{TMP}}", tmp);
        for (n, id) in ids {
            s = s.replace(&format!("{{{{ID:{n}}}}}"), id);
        }
        s
    })
}

/// The inverse of `expand` for recorded responses: hides the temp dir (either slash style) and
/// node ids. A string under an `id` key becomes `{{ID:n}}` when request n created it and `{{ID}}`
/// otherwise; the root id stays literal.
fn collapse(v: &Value, tmp: &str, ids: &BTreeMap<usize, String>) -> Value {
    match v {
        Value::String(s) => Value::String(
            s.replace(tmp, "{{TMP}}")
                .replace(&tmp.replace('/', "\\"), "{{TMP}}"),
        ),
        Value::Array(a) => Value::Array(a.iter().map(|e| collapse(e, tmp, ids)).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, e)| match e.as_str() {
                    Some(id) if k == "id" && id != "root" => {
                        let known = ids.iter().find(|(_, known)| *known == id);
                        let name =
                            known.map_or("{{ID}}".to_owned(), |(n, _)| format!("{{{{ID:{n}}}}}"));
                        (k.clone(), Value::String(name))
                    }
                    _ => (k.clone(), collapse(e, tmp, ids)),
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Reduces a JSON value to its types.
///
/// - A scalar becomes `"string"`, `"number"`, `"bool"` or `"null"`.
/// - An object maps each key to its shape.
/// - An array holds one element, the merge of all element shapes, or none when empty.
///
/// The top-level `id` is dropped: the client chooses it and the replay checks it exactly.
/// Merging unions object keys, so `[folder, session]` nodes become one object shape. Two scalar
/// types that disagree merge to `"a|b"` in sorted order.
fn shape(v: &Value) -> Value {
    let mut s = shape_of(v);
    if let Value::Object(o) = &mut s {
        o.remove("id");
    }
    s
}

fn shape_of(v: &Value) -> Value {
    match v {
        Value::Null => json!("null"),
        Value::Bool(_) => json!("bool"),
        Value::Number(_) => json!("number"),
        Value::String(_) => json!("string"),
        Value::Array(a) => match a.split_first() {
            None => json!([]),
            Some((first, rest)) => {
                let merged = rest
                    .iter()
                    .fold(shape_of(first), |acc, e| merge(&acc, &shape_of(e)));
                json!([merged])
            }
        },
        Value::Object(o) => {
            Value::Object(o.iter().map(|(k, e)| (k.clone(), shape_of(e))).collect())
        }
    }
}

fn merge(a: &Value, b: &Value) -> Value {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let mut out: Map<String, Value> = x.clone();
            for (k, v) in y {
                let merged = match out.get(k) {
                    Some(old) => merge(old, v),
                    None => v.clone(),
                };
                out.insert(k.clone(), merged);
            }
            Value::Object(out)
        }
        (Value::Array(x), Value::Array(y)) => match (x.first(), y.first()) {
            (None, _) => b.clone(),
            (_, None) => a.clone(),
            (Some(x), Some(y)) => json!([merge(x, y)]),
        },
        (Value::String(x), Value::String(y)) => {
            let mut parts: Vec<&str> = x.split('|').chain(y.split('|')).collect();
            parts.sort_unstable();
            parts.dedup();
            json!(parts.join("|"))
        }
        _ => json!(format!("conflict({}, {})", describe(a), describe(b))),
    }
}

fn describe(v: &Value) -> String {
    match v {
        Value::Object(_) => "object".into(),
        Value::Array(_) => "array".into(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// The first difference between two shapes. An empty array matches any array, because an empty
/// list says nothing about its elements.
fn compare(want: &Value, got: &Value) -> Result<(), String> {
    compare_at("$", want, got)
}

fn compare_at(path: &str, want: &Value, got: &Value) -> Result<(), String> {
    match want {
        Value::Object(w) => {
            let Value::Object(g) = got else {
                return Err(format!("{path}: want an object, got {}", describe(got)));
            };
            for (k, wv) in w {
                let gv = g
                    .get(k)
                    .ok_or_else(|| format!("{path}: missing key {k:?}"))?;
                compare_at(&format!("{path}.{k}"), wv, gv)?;
            }
            match g.keys().find(|k| !w.contains_key(*k)) {
                Some(k) => Err(format!("{path}: unexpected key {k:?}")),
                None => Ok(()),
            }
        }
        Value::Array(w) => {
            let Value::Array(g) = got else {
                return Err(format!("{path}: want an array, got {}", describe(got)));
            };
            match (w.first(), g.first()) {
                (Some(w), Some(g)) => compare_at(&format!("{path}[]"), w, g),
                _ => Ok(()),
            }
        }
        _ if want == got => Ok(()),
        _ => Err(format!(
            "{path}: want {}, got {}",
            describe(want),
            describe(got)
        )),
    }
}

/// Plays a transcript against a fresh `serve` and returns one line per mismatch. With `update`,
/// the recorded responses are replaced by what the core answered.
fn replay(steps: &mut [Step], update: bool) -> Vec<String> {
    let config = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let tmp = work.path().to_str().unwrap().replace('\\', "/");
    let mut child = Command::new(env!("CARGO_BIN_EXE_term-cli"))
        .arg("serve")
        .env("SUMUNJANG_TERM_CONFIG", config.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn term-cli serve");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut ids = BTreeMap::new();
    let mut failures = Vec::new();
    for (i, step) in steps.iter_mut().enumerate() {
        let n = i + 1;
        let req = expand(&step.request, &tmp, &ids);
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let got = loop {
            let mut line = String::new();
            assert!(stdout.read_line(&mut line).unwrap() > 0, "serve exited");
            let v: Value = serde_json::from_str(&line).unwrap();
            if v.get("event").is_none() {
                break v;
            }
        };
        if req["method"] == "tree.add"
            && let Some(id) = got["result"]["id"].as_str()
        {
            ids.insert(n, id.to_owned());
        }
        if update {
            step.response = Some(collapse(&got, &tmp, &ids));
            continue;
        }
        let method = &req["method"];
        let Some(want) = &step.response else {
            failures.push(format!("request {n} ({method}) has no recorded response"));
            continue;
        };
        if want["id"] != got["id"] {
            failures.push(format!(
                "request {n} ({method}): response id {}, want {}",
                got["id"], want["id"]
            ));
        }
        if let Err(e) = compare(&shape(want), &shape(&got)) {
            failures.push(format!(
                "request {n} ({method}): {e}\n  got: {got}\n want: {want}"
            ));
        }
    }
    drop(stdin);
    assert!(
        child.wait().unwrap().success(),
        "serve exited with an error"
    );
    failures
}

fn transcripts() -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/golden/serve");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no transcripts in {}", dir.display());
    files
}

#[test]
fn serve_transcripts_match_their_recorded_shapes() {
    let update = std::env::var("SUMUNJANG_GOLDEN_UPDATE").as_deref() == Ok("1");
    let mut failures = Vec::new();
    for file in transcripts() {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(&file).unwrap();
        let mut steps = load(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
        let found = replay(&mut steps, update);
        if update {
            std::fs::write(&file, format(&steps)).unwrap();
        }
        println!(
            "{name}: {} requests, {} mismatches",
            steps.len(),
            found.len()
        );
        failures.extend(found.into_iter().map(|f| format!("{name}: {f}")));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn shape_str(doc: &str) -> Value {
    shape(&serde_json::from_str(doc).unwrap())
}

#[test]
fn compare_ignores_values_ids_and_key_order() {
    let a = shape_str(r#"{"id":1,"result":{"name":"a","size":3,"isDir":false}}"#);
    let b = shape_str(r#"{"result":{"isDir":true,"size":99,"name":"zzz"},"id":"other"}"#);
    compare(&a, &b).unwrap();
}

#[test]
fn compare_catches_type_and_key_differences() {
    let base = shape_str(r#"{"id":1,"result":{"size":3}}"#);
    for (name, doc) in [
        ("type changed", r#"{"id":1,"result":{"size":"3"}}"#),
        ("key missing", r#"{"id":1,"result":{}}"#),
        ("key extra", r#"{"id":1,"result":{"size":3,"more":1}}"#),
        ("null result", r#"{"id":1,"result":null}"#),
        ("error shape", r#"{"id":1,"error":"x"}"#),
    ] {
        assert!(
            compare(&base, &shape_str(doc)).is_err(),
            "{name}: shapes matched"
        );
    }
}

#[test]
fn arrays_merge_elements_and_empty_matches_any() {
    let mixed =
        shape_str(r#"{"result":[{"kind":"folder"},{"kind":"session","conn":{"host":"h"}}]}"#);
    let reordered =
        shape_str(r#"{"result":[{"kind":"session","conn":{"host":"h"}},{"kind":"folder"}]}"#);
    compare(&mixed, &reordered).expect("element order must not matter");
    let only_folder = shape_str(r#"{"result":[{"kind":"folder"}]}"#);
    assert!(
        compare(&mixed, &only_folder).is_err(),
        "an array lacking the conn variant matched"
    );
    compare(&mixed, &shape_str(r#"{"result":[]}"#)).expect("empty array is a wildcard");
}

#[test]
fn disagreeing_scalars_merge_to_a_sorted_union() {
    assert_eq!(
        shape_str(r#"{"result":["a",1,null,"b"]}"#),
        json!({"result": ["null|number|string"]})
    );
}

#[test]
fn placeholders_round_trip() {
    let ids = BTreeMap::from([(2, "abc123".to_owned())]);
    let req = json!({"params": {"path": "{{TMP}}/x", "id": "{{ID:2}}"}});
    let got = expand(&req, "C:/t/dir", &ids);
    assert_eq!(got["params"], json!({"path": "C:/t/dir/x", "id": "abc123"}));

    let resp = json!({"result": {"path": "C:\\t\\dir\\x", "id": "abc123"}});
    let back = collapse(&resp, "C:/t/dir", &ids);
    assert_eq!(
        back["result"],
        json!({"path": "{{TMP}}\\x", "id": "{{ID:2}}"})
    );

    let other = collapse(
        &json!({"id": "ff", "children": [{"id": "root"}]}),
        "C:/t",
        &BTreeMap::new(),
    );
    assert_eq!(other, json!({"id": "{{ID}}", "children": [{"id": "root"}]}));
}

#[test]
fn load_format_round_trip() {
    let doc = "{\"id\":1,\"method\":\"tree.get\"}\n{\"id\":1,\"result\":{\"a\":1}}\n{\"id\":2,\"method\":\"x\"}\n";
    let steps = load(doc).unwrap();
    assert_eq!(steps.len(), 2);
    assert!(steps[0].response.is_some() && steps[1].response.is_none());
    assert_eq!(format(&steps), doc);
    assert!(load("{\"id\":1,\"result\":{}}").is_err());
}
