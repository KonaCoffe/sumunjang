//! Every ssh, sftp and ftp option in `schema/protocols.json` is either honored by the core or
//! declared UI-only. A new schema option fails here until someone decides which.

use std::collections::BTreeSet;

use term_proto_ftp::{FTP_HONORED, FTP_UI_ONLY};
use term_proto_remote::SUMUNJANG_HONORED;
use term_proto_sftp::{SFTP_HONORED, SFTP_UI_ONLY};
use term_proto_ssh::options::{SSH_HONORED, SSH_UI_ONLY};
use serde_json::Value;

const SCHEMA: &str = include_str!("../schema/protocols.json");

fn schema_keys(id: &str) -> BTreeSet<String> {
    let all: Vec<Value> = serde_json::from_str(SCHEMA).unwrap();
    let p = all
        .iter()
        .find(|p| p["id"] == id)
        .unwrap_or_else(|| panic!("no protocol {id} in the schema"));
    p["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["key"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn every_ssh_sftp_ftp_and_sumunjang_option_is_honored_or_ui_only() {
    let table: [(&str, &[&str], &[&str]); 4] = [
        ("ssh", SSH_HONORED, SSH_UI_ONLY),
        ("sftp", SFTP_HONORED, SFTP_UI_ONLY),
        ("ftp", FTP_HONORED, FTP_UI_ONLY),
        ("sumunjang", SUMUNJANG_HONORED, &[]),
    ];
    for (id, honored, ui_only) in table {
        let schema = schema_keys(id);
        let honored: BTreeSet<String> = honored.iter().map(|k| k.to_string()).collect();
        let ui_only: BTreeSet<String> = ui_only.iter().map(|k| k.to_string()).collect();
        let both: Vec<_> = honored.intersection(&ui_only).collect();
        assert!(both.is_empty(), "{id}: both honored and UI-only: {both:?}");
        let decided: BTreeSet<String> = honored.union(&ui_only).cloned().collect();
        let undecided: Vec<_> = schema.difference(&decided).collect();
        assert!(
            undecided.is_empty(),
            "{id}: schema options neither honored nor UI-only: {undecided:?}"
        );
        let stale: Vec<_> = decided.difference(&schema).collect();
        assert!(
            stale.is_empty(),
            "{id}: listed but not in the schema: {stale:?}"
        );
    }
}
