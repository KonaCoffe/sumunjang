use std::collections::HashSet;

use term_model::{Protocol, describe, info};

#[test]
fn every_protocol_is_described() {
    let mut seen = HashSet::new();
    for p in describe() {
        seen.insert(p.id);
        assert_eq!(p.default_port, p.id.default_port(), "{} default port", p.id);
        let mut keys = HashSet::new();
        for o in &p.options {
            assert!(keys.insert(&o.key), "{} repeats option {}", p.id, o.key);
            o.check(&o.default)
                .unwrap_or_else(|e| panic!("{} default for {} invalid: {e}", p.id, o.key));
        }
    }
    for p in Protocol::ALL {
        assert!(seen.contains(&p), "protocol {p} has no description");
        assert_eq!(info(p).id, p);
    }
    assert_eq!(seen.len(), describe().len());
}

/// The structs must lose nothing the file says: writing them back reproduces the file byte for byte.
#[test]
fn schema_file_round_trips_through_the_types() {
    let want = include_str!("../../schema/protocols.json").replace("\r\n", "\n");
    let got = serde_json::to_string_pretty(&describe()).unwrap() + "\n";
    assert_eq!(got, want);
}
