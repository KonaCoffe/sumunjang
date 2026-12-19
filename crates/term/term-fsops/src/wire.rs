//! How an [`Entry`] looks in `fs.list` and `local.list` responses.

use term_session::Entry;
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The `modTime` of entries without a modification time.
const ZERO_TIME: &str = "0001-01-01T00:00:00Z";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WireEntry {
    name: String,
    size: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    mode: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    octal: String,
    mod_time: String,
    is_dir: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    is_link: bool,
}

impl From<&Entry> for WireEntry {
    fn from(e: &Entry) -> WireEntry {
        let mod_time = if e.mod_time == 0 {
            None
        } else {
            OffsetDateTime::from_unix_timestamp(e.mod_time)
                .ok()
                .and_then(|t| t.format(&Rfc3339).ok())
        };
        WireEntry {
            name: e.name.clone(),
            size: e.size,
            mode: e.mode.clone(),
            octal: e.octal.clone(),
            mod_time: mod_time.unwrap_or_else(|| ZERO_TIME.to_owned()),
            is_dir: e.is_dir,
            is_link: e.is_link,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn omits_empty_fields_and_formats_the_time() {
        let e = Entry {
            name: "a".into(),
            size: 3,
            mod_time: 1_700_000_000,
            ..Entry::default()
        };
        assert_eq!(
            serde_json::to_value(WireEntry::from(&e)).unwrap(),
            json!({"name": "a", "size": 3, "modTime": "2023-11-14T22:13:20Z", "isDir": false})
        );
        let full = Entry {
            name: "d".into(),
            mode: "drwxr-xr-x".into(),
            octal: "755".into(),
            is_dir: true,
            is_link: true,
            ..Entry::default()
        };
        let v = serde_json::to_value(WireEntry::from(&full)).unwrap();
        assert_eq!(v["modTime"], ZERO_TIME);
        assert_eq!(
            (&v["mode"], &v["octal"], &v["isLink"]),
            (&json!("drwxr-xr-x"), &json!("755"), &json!(true))
        );
    }
}
