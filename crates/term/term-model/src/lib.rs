//! The connection tree shared by the CLI, the store and the UI.

mod schema;

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

pub use schema::{OptionSpec, OptionType, ProtocolInfo, describe, info};

#[derive(Debug, PartialEq, thiserror::Error)]
pub enum ModelError {
    #[error("unknown protocol {0:?}")]
    UnknownProtocol(String),
    #[error("unknown kind {0:?}")]
    UnknownKind(String),
    #[error("host is required")]
    HostRequired,
    #[error("port {0} out of range")]
    PortRange(i64),
    #[error("node needs id and name")]
    NodeNeedsIdAndName,
    #[error("folder {0:?} has a connection")]
    FolderHasConn(String),
    #[error("session {0:?} has no connection")]
    SessionNoConn(String),
    #[error("session {0:?} has children")]
    SessionHasChildren(String),
    #[error("{protocol} has no option {key:?}")]
    UnknownOption { protocol: Protocol, key: String },
    #[error("{0} must be true or false")]
    OptionNotBool(String),
    #[error("{0} must be a whole number")]
    OptionNotWhole(String),
    #[error("{key} must be between {min} and {max}")]
    OptionRange { key: String, min: i64, max: i64 },
    #[error("{0} must be text")]
    OptionNotText(String),
    #[error("{key} must be one of [{choices}]")]
    OptionNotChoice { key: String, choices: String },
}

impl ModelError {
    /// A stable name for the failure. Clients pick their own wording by it; the `Display` text is English only.
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownProtocol(_) => "unknown_protocol",
            Self::UnknownKind(_) => "unknown_kind",
            Self::HostRequired => "host_required",
            Self::PortRange(_) => "port_range",
            Self::NodeNeedsIdAndName => "node_needs_id_and_name",
            Self::FolderHasConn(_) => "folder_has_conn",
            Self::SessionNoConn(_) => "session_no_conn",
            Self::SessionHasChildren(_) => "session_has_children",
            Self::UnknownOption { .. } => "unknown_option",
            Self::OptionNotBool(_) => "option_not_bool",
            Self::OptionNotWhole(_) => "option_not_whole",
            Self::OptionRange { .. } => "option_range",
            Self::OptionNotText(_) => "option_not_text",
            Self::OptionNotChoice { .. } => "option_not_choice",
        }
    }

    /// The values the message is built from, in the order of its placeholders, without quoting.
    pub fn args(&self) -> Vec<String> {
        match self {
            Self::UnknownProtocol(a)
            | Self::UnknownKind(a)
            | Self::FolderHasConn(a)
            | Self::SessionNoConn(a)
            | Self::SessionHasChildren(a)
            | Self::OptionNotBool(a)
            | Self::OptionNotWhole(a)
            | Self::OptionNotText(a) => vec![a.clone()],
            Self::HostRequired | Self::NodeNeedsIdAndName => vec![],
            Self::PortRange(n) => vec![n.to_string()],
            Self::UnknownOption { protocol, key } => vec![protocol.to_string(), key.clone()],
            Self::OptionRange { key, min, max } => {
                vec![key.clone(), min.to_string(), max.to_string()]
            }
            Self::OptionNotChoice { key, choices } => vec![key.clone(), choices.clone()],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "&'static str")]
pub enum Protocol {
    Ssh,
    Sftp,
    Rdp,
    Vnc,
    Ftp,
    Sumunjang,
}

impl Protocol {
    pub const ALL: [Protocol; 6] = [
        Protocol::Ssh,
        Protocol::Sftp,
        Protocol::Rdp,
        Protocol::Vnc,
        Protocol::Ftp,
        Protocol::Sumunjang,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Ssh => "ssh",
            Protocol::Sftp => "sftp",
            Protocol::Rdp => "rdp",
            Protocol::Vnc => "vnc",
            Protocol::Ftp => "ftp",
            Protocol::Sumunjang => "sumunjang",
        }
    }

    pub fn default_port(self) -> i64 {
        match self {
            Protocol::Ssh | Protocol::Sftp | Protocol::Sumunjang => 22,
            Protocol::Rdp => 3389,
            Protocol::Vnc => 5900,
            Protocol::Ftp => 21,
        }
    }
}

impl From<Protocol> for &'static str {
    fn from(p: Protocol) -> Self {
        p.as_str()
    }
}

impl FromStr for Protocol {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, ModelError> {
        Protocol::ALL
            .into_iter()
            .find(|p| p.as_str() == s)
            .ok_or_else(|| ModelError::UnknownProtocol(s.to_owned()))
    }
}

impl TryFrom<String> for Protocol {
    type Error = ModelError;

    fn try_from(s: String) -> Result<Self, ModelError> {
        s.parse()
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "&'static str")]
pub enum Kind {
    Folder,
    Session,
}

impl From<Kind> for &'static str {
    fn from(k: Kind) -> Self {
        match k {
            Kind::Folder => "folder",
            Kind::Session => "session",
        }
    }
}

impl TryFrom<String> for Kind {
    type Error = ModelError;

    fn try_from(s: String) -> Result<Self, ModelError> {
        match s.as_str() {
            "folder" => Ok(Kind::Folder),
            "session" => Ok(Kind::Session),
            _ => Err(ModelError::UnknownKind(s)),
        }
    }
}

/// JSON null reads as the default; files from other tools may carry it.
fn null_as_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

/// One entry of the tree. Folders carry `children`, sessions carry `conn`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Node {
    #[serde(default, deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    pub kind: Kind,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub note: String,
    /// Tab accent, `#RRGGBB`.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub color: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conn: Option<Conn>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub children: Vec<Node>,
}

/// How to reach a host. Secrets are never stored here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Conn {
    pub protocol: Protocol,
    #[serde(default, deserialize_with = "null_as_default")]
    pub host: String,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "is_zero"
    )]
    pub port: i64,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub user: String,
    #[serde(
        default,
        rename = "keyFile",
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub key_file: String,
    /// Protocol settings by key, sorted so saved files diff cleanly. See [`describe`].
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub options: BTreeMap<String, Value>,
}

impl Conn {
    pub fn effective_port(&self) -> i64 {
        if self.port != 0 {
            self.port
        } else {
            self.protocol.default_port()
        }
    }

    pub fn validate(&self) -> Result<(), ModelError> {
        if self.host.is_empty() {
            return Err(ModelError::HostRequired);
        }
        let port = self.effective_port();
        if !(1..=65535).contains(&port) {
            return Err(ModelError::PortRange(port));
        }
        self.validate_options()
    }

    fn validate_options(&self) -> Result<(), ModelError> {
        for (key, value) in &self.options {
            let spec = schema::option_spec(self.protocol, key).ok_or_else(|| {
                ModelError::UnknownOption {
                    protocol: self.protocol,
                    key: key.clone(),
                }
            })?;
            spec.check(value)?;
        }
        Ok(())
    }

    /// The stored value for `key`, or the protocol's default.
    pub fn opt(&self, key: &str) -> Option<&Value> {
        self.options
            .get(key)
            .or_else(|| schema::option_spec(self.protocol, key).map(|s| &s.default))
    }

    pub fn bool(&self, key: &str) -> bool {
        self.opt(key).and_then(Value::as_bool).unwrap_or(false)
    }

    pub fn str(&self, key: &str) -> &str {
        self.opt(key).and_then(Value::as_str).unwrap_or("")
    }

    pub fn int(&self, key: &str) -> i64 {
        self.opt(key)
            .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
            .unwrap_or(0)
    }
}

impl Node {
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.id.is_empty() || self.name.is_empty() {
            return Err(ModelError::NodeNeedsIdAndName);
        }
        match self.kind {
            Kind::Folder => {
                if self.conn.is_some() {
                    return Err(ModelError::FolderHasConn(self.name.clone()));
                }
                self.children.iter().try_for_each(Node::validate)
            }
            Kind::Session => {
                let conn = self
                    .conn
                    .as_ref()
                    .ok_or_else(|| ModelError::SessionNoConn(self.name.clone()))?;
                if !self.children.is_empty() {
                    return Err(ModelError::SessionHasChildren(self.name.clone()));
                }
                conn.validate()
            }
        }
    }

    /// Visits `self` and its descendants depth first, with the names of the folders above each.
    pub fn walk<'a>(&'a self, f: &mut impl FnMut(&[&'a str], &'a Node)) {
        self.walk_from(&mut Vec::new(), f);
    }

    fn walk_from<'a>(&'a self, path: &mut Vec<&'a str>, f: &mut impl FnMut(&[&'a str], &'a Node)) {
        f(path, self);
        path.push(&self.name);
        for c in &self.children {
            c.walk_from(path, f);
        }
        path.pop();
    }

    pub fn for_each_mut(&mut self, f: &mut impl FnMut(&mut Node)) {
        f(self);
        for c in &mut self.children {
            c.for_each_mut(f);
        }
    }

    pub fn find(&self, id: &str) -> Option<&Node> {
        if self.id == id {
            return Some(self);
        }
        self.children.iter().find_map(|c| c.find(id))
    }

    pub fn find_mut(&mut self, id: &str) -> Option<&mut Node> {
        if self.id == id {
            return Some(self);
        }
        self.children.iter_mut().find_map(|c| c.find_mut(id))
    }

    /// Orders folders before sessions, then by name, recursively.
    pub fn sort_children(&mut self) {
        self.children.sort_by(|a, b| {
            (a.kind == Kind::Session)
                .cmp(&(b.kind == Kind::Session))
                .then_with(|| a.name.cmp(&b.name))
        });
        self.children.iter_mut().for_each(Node::sort_children);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ssh(options: Value) -> Conn {
        let mut c = Conn {
            protocol: Protocol::Ssh,
            host: "h".into(),
            port: 0,
            user: String::new(),
            key_file: String::new(),
            options: BTreeMap::new(),
        };
        if let Value::Object(m) = options {
            c.options = m.into_iter().collect();
        }
        c
    }

    fn session(name: &str, conn: Conn) -> Node {
        Node {
            id: name.into(),
            name: name.into(),
            kind: Kind::Session,
            note: String::new(),
            color: String::new(),
            conn: Some(conn),
            children: vec![],
        }
    }

    fn folder(name: &str, children: Vec<Node>) -> Node {
        Node {
            id: name.into(),
            name: name.into(),
            kind: Kind::Folder,
            note: String::new(),
            color: String::new(),
            conn: None,
            children,
        }
    }

    #[test]
    fn option_defaults_and_stored_values() {
        let c = ssh(json!({}));
        assert_eq!(c.int("keepAlive"), 30);
        assert_eq!(c.str("termType"), "xterm-256color");
        assert!(!c.bool("compression"));

        let round: Conn = serde_json::from_str(
            r#"{"protocol":"ssh","host":"h","options":{"keepAlive":5,"compression":true,"termType":"vt100"}}"#,
        )
        .unwrap();
        round.validate().unwrap();
        assert_eq!(round.int("keepAlive"), 5);
        assert!(round.bool("compression"));
        assert_eq!(round.str("termType"), "vt100");
    }

    #[test]
    fn option_validation() {
        let bad = [
            ("unknown key", json!({"nope": true})),
            ("wrong type", json!({"compression": "yes"})),
            ("fraction", json!({"keepAlive": 1.5})),
            ("out of range", json!({"keepAlive": 99999})),
            ("not a choice", json!({"termType": "ansi"})),
            ("enum as number", json!({"termType": 3})),
            ("text not a string", json!({"forwards": true})),
        ];
        for (name, opts) in bad {
            assert!(
                ssh(opts.clone()).validate().is_err(),
                "{name}: accepted {opts}"
            );
        }
        let mut rdp = ssh(json!({"keepAlive": 1}));
        rdp.protocol = Protocol::Rdp;
        assert!(rdp.validate().is_err(), "an ssh option leaked into rdp");
    }

    #[test]
    fn option_error_messages_match_go() {
        let err = |opts| ssh(opts).validate().unwrap_err().to_string();
        assert_eq!(err(json!({"nope": 1})), r#"ssh has no option "nope""#);
        assert_eq!(
            err(json!({"compression": 1})),
            "compression must be true or false"
        );
        assert_eq!(
            err(json!({"keepAlive": 1.5})),
            "keepAlive must be a whole number"
        );
        assert_eq!(
            err(json!({"keepAlive": 4000})),
            "keepAlive must be between 0 and 3600"
        );
        assert_eq!(err(json!({"termType": 3})), "termType must be text");
        assert_eq!(
            err(json!({"bell": "loud"})),
            "bell must be one of [none visual]"
        );
    }

    #[test]
    fn integral_floats_are_whole_numbers() {
        let c: Conn =
            serde_json::from_str(r#"{"protocol":"ssh","host":"h","options":{"keepAlive":5.0}}"#)
                .unwrap();
        c.validate().unwrap();
        assert_eq!(c.int("keepAlive"), 5);
    }

    #[test]
    fn conn_rules() {
        let mut c = ssh(json!({}));
        assert_eq!(c.effective_port(), 22);
        c.port = 70000;
        assert_eq!(c.validate(), Err(ModelError::PortRange(70000)));
        c.port = -1;
        assert_eq!(c.validate(), Err(ModelError::PortRange(-1)));
        c.port = 0;
        c.host.clear();
        assert_eq!(c.validate(), Err(ModelError::HostRequired));
        assert!("telnet".parse::<Protocol>().is_err());
        assert_eq!(
            serde_json::from_str::<Conn>(r#"{"protocol":"telnet","host":"h"}"#)
                .unwrap_err()
                .to_string()
                .split(" at line")
                .next(),
            Some(r#"unknown protocol "telnet""#)
        );
    }

    #[test]
    fn node_kind_rules() {
        let ok = session("a", ssh(json!({})));
        ok.validate().unwrap();

        let mut f = folder("f", vec![]);
        f.conn = Some(ssh(json!({})));
        assert_eq!(f.validate(), Err(ModelError::FolderHasConn("f".into())));

        let mut s = session("s", ssh(json!({})));
        s.children.push(ok.clone());
        assert_eq!(
            s.validate(),
            Err(ModelError::SessionHasChildren("s".into()))
        );

        let mut s = session("s", ssh(json!({})));
        s.conn = None;
        assert_eq!(s.validate(), Err(ModelError::SessionNoConn("s".into())));

        let mut n = ok.clone();
        n.name.clear();
        assert_eq!(n.validate(), Err(ModelError::NodeNeedsIdAndName));

        let nested = folder(
            "f",
            vec![folder("g", vec![session("bad", ssh(json!({"x": 1})))])],
        );
        assert!(nested.validate().is_err());
        assert!(serde_json::from_str::<Node>(r#"{"id":"a","name":"a","kind":"leaf"}"#).is_err());
    }

    #[test]
    fn walk_find_sort() {
        let mut root = folder(
            "root",
            vec![
                session("z", ssh(json!({}))),
                folder("b", vec![session("y", ssh(json!({}))), folder("a", vec![])]),
                folder("a", vec![]),
            ],
        );
        root.sort_children();
        let mut seen = vec![];
        root.walk(&mut |path, n| seen.push(format!("{}|{}", path.join("/"), n.name)));
        assert_eq!(
            seen,
            [
                "|root", "root|a", "root|b", "root/b|a", "root/b|y", "root|z"
            ]
        );
        assert_eq!(root.find("y").map(|n| n.name.as_str()), Some("y"));
        assert!(root.find("nope").is_none());
        root.find_mut("y").unwrap().note = "n".into();
        assert_eq!(root.find("y").unwrap().note, "n");
    }

    #[test]
    fn serialization_omits_empty_fields_in_go_order() {
        let mut n = session("a", ssh(json!({"keepAlive": 5})));
        n.conn.as_mut().unwrap().user = "u".into();
        let text = serde_json::to_string(&n).unwrap();
        assert_eq!(
            text,
            r#"{"id":"a","name":"a","kind":"session","conn":{"protocol":"ssh","host":"h","user":"u","options":{"keepAlive":5}}}"#
        );
        let f = serde_json::to_string(&folder("f", vec![])).unwrap();
        assert_eq!(f, r#"{"id":"f","name":"f","kind":"folder"}"#);
    }
}
