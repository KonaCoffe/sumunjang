//! The `Conn.options` an ssh connection honors, parsed once before dialing. [`Options`] covers what
//! the shell, sftp and `fs.open` share; [`ShellOptions`] is ssh only.

use std::fmt;
use std::time::Duration;

use term_model::Conn;
use term_session::OpenError;

use crate::known_hosts::HostKeyCheck;

/// Options of the `ssh` schema this code reads. Every other key is in [`SSH_UI_ONLY`].
pub const SSH_HONORED: &[&str] = &[
    "keepAlive",
    "compression",
    "connectTimeout",
    "hostKeyCheck",
    "jumpHost",
    "termType",
    "agentForwarding",
    "startupCommand",
    "forwards",
];

/// Options of the `ssh` schema that only the UI reads.
pub const SSH_UI_ONLY: &[&str] = &[
    "fontFamily",
    "fontSize",
    "scrollback",
    "colorScheme",
    "cursorStyle",
    "cursorBlink",
    "bell",
];

/// `host[:port]` with an optional `user@`, as a jump host is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub user: Option<String>,
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    pub fn parse(s: &str) -> Result<Endpoint, String> {
        let bad = || format!("jumpHost {s:?} is not [user@]host[:port]");
        let (user, rest) = match s.rsplit_once('@') {
            Some((u, r)) if !u.is_empty() => (Some(u.to_owned()), r),
            Some(_) => return Err(bad()),
            None => (None, s),
        };
        let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
            let (host, after) = v6.split_once(']').ok_or_else(bad)?;
            match after {
                "" => (host, None),
                p => (host, Some(p.strip_prefix(':').ok_or_else(bad)?)),
            }
        } else if rest.matches(':').count() > 1 {
            (rest, None)
        } else {
            match rest.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (rest, None),
            }
        };
        let port = match port {
            None => 22,
            Some(p) => p.parse::<u16>().ok().filter(|&p| p != 0).ok_or_else(bad)?,
        };
        if host.is_empty() || host.contains(char::is_whitespace) {
            return Err(bad());
        }
        Ok(Endpoint {
            user,
            host: host.to_owned(),
            port,
        })
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(u) = &self.user {
            write!(f, "{u}@")?;
        }
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

pub struct Options {
    pub connect_timeout: Duration,
    /// `None` is off.
    pub keep_alive: Option<Duration>,
    pub compression: bool,
    pub host_key_check: HostKeyCheck,
    pub jump: Option<Endpoint>,
}

impl Options {
    pub fn of(c: &Conn) -> Result<Options, OpenError> {
        let keep_alive = c.int("keepAlive").clamp(0, 3600) as u64;
        let host_key_check = match c.str("hostKeyCheck") {
            "" | "tofu" => HostKeyCheck::Tofu,
            "strict" => HostKeyCheck::Strict,
            "off" => HostKeyCheck::Off,
            other => {
                return Err(OpenError::Failed(format!(
                    "hostKeyCheck {other:?} is not tofu, strict or off"
                )));
            }
        };
        let jump = match c.str("jumpHost").trim() {
            "" => None,
            s => Some(Endpoint::parse(s).map_err(OpenError::Failed)?),
        };
        Ok(Options {
            connect_timeout: Duration::from_secs(c.int("connectTimeout").clamp(1, 600) as u64),
            keep_alive: (keep_alive > 0).then(|| Duration::from_secs(keep_alive)),
            compression: c.bool("compression"),
            host_key_check,
            jump,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardKind {
    /// Listen on 127.0.0.1 here, connect from the server.
    Local { bind: u16, host: String, port: u16 },
    /// Listen on the server's loopback, connect from here.
    Remote { bind: u16, host: String, port: u16 },
    /// SOCKS5 on 127.0.0.1 here, each request connected from the server.
    Dynamic { bind: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward {
    /// 1-based line in the `forwards` text, for messages.
    pub line: usize,
    pub spec: String,
    pub kind: ForwardKind,
}

impl fmt::Display for Forward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "forward line {} ({})", self.line, self.spec)
    }
}

/// One `forwards` line per forward; blank lines are skipped.
pub fn parse_forwards(text: &str) -> Result<Vec<Forward>, String> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| {
            let spec = l.trim();
            parse_forward(spec)
                .map(|kind| Forward {
                    line: i + 1,
                    spec: spec.to_owned(),
                    kind,
                })
                .ok_or_else(|| {
                    format!(
                        "forwards line {}: {spec:?} is not L:port:host:port, R:port:host:port or D:port",
                        i + 1
                    )
                })
        })
        .collect()
}

fn parse_forward(spec: &str) -> Option<ForwardKind> {
    let port = |p: &str| p.parse::<u16>().ok().filter(|&p| p != 0);
    let (kind, rest) = spec.split_once(':')?;
    match kind.to_ascii_uppercase().as_str() {
        "D" => Some(ForwardKind::Dynamic { bind: port(rest)? }),
        k @ ("L" | "R") => {
            let (bind, rest) = rest.split_once(':')?;
            let (host, target) = rest.rsplit_once(':')?;
            let host = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host);
            if host.is_empty() || host.contains(char::is_whitespace) {
                return None;
            }
            let (bind, host, port) = (port(bind)?, host.to_owned(), port(target)?);
            Some(if k == "L" {
                ForwardKind::Local { bind, host, port }
            } else {
                ForwardKind::Remote { bind, host, port }
            })
        }
        _ => None,
    }
}

pub struct ShellOptions {
    pub term_type: String,
    pub startup_command: String,
    pub agent_forwarding: bool,
    pub forwards: Vec<Forward>,
}

impl ShellOptions {
    pub fn of(c: &Conn) -> Result<ShellOptions, OpenError> {
        let term = c.str("termType");
        Ok(ShellOptions {
            term_type: if term.is_empty() {
                "xterm-256color"
            } else {
                term
            }
            .to_owned(),
            startup_command: c.str("startupCommand").trim_end().to_owned(),
            agent_forwarding: c.bool("agentForwarding"),
            forwards: parse_forwards(c.str("forwards")).map_err(OpenError::Failed)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn conn(options: serde_json::Value) -> Conn {
        serde_json::from_value(json!({
            "protocol": "ssh", "host": "h", "user": "u", "options": options
        }))
        .unwrap()
    }

    #[test]
    fn options_default_from_the_schema() {
        let o = Options::of(&conn(json!({}))).unwrap();
        assert_eq!(o.connect_timeout, Duration::from_secs(15));
        assert_eq!(o.keep_alive, Some(Duration::from_secs(30)));
        assert!(!o.compression);
        assert_eq!(o.host_key_check, HostKeyCheck::Tofu);
        assert_eq!(o.jump, None);
        let s = ShellOptions::of(&conn(json!({}))).unwrap();
        assert_eq!(s.term_type, "xterm-256color");
        assert_eq!(
            (
                s.startup_command.as_str(),
                s.agent_forwarding,
                s.forwards.len()
            ),
            ("", false, 0)
        );
    }

    #[test]
    fn options_read_stored_values() {
        let c = conn(json!({
            "termType": "vt100", "connectTimeout": 3, "keepAlive": 0, "compression": true,
            "hostKeyCheck": "strict", "jumpHost": "bastion:2200", "startupCommand": "  ls  ",
            "agentForwarding": true, "forwards": "L:8080:web:80\n\nD:1080\n"
        }));
        let o = Options::of(&c).unwrap();
        assert_eq!(o.connect_timeout, Duration::from_secs(3));
        assert_eq!(o.keep_alive, None);
        assert!(o.compression);
        assert_eq!(o.host_key_check, HostKeyCheck::Strict);
        assert_eq!(o.jump.unwrap().to_string(), "bastion:2200");
        let s = ShellOptions::of(&c).unwrap();
        assert_eq!(s.term_type, "vt100");
        assert_eq!(s.startup_command, "  ls");
        assert!(s.agent_forwarding);
        assert_eq!(s.forwards[1].line, 3);
        assert_eq!(s.forwards[1].kind, ForwardKind::Dynamic { bind: 1080 });
    }

    #[test]
    fn jump_hosts_parse_user_host_and_port() {
        let e = |s: &str| Endpoint::parse(s).map(|e| (e.user, e.host, e.port));
        assert_eq!(e("h"), Ok((None, "h".into(), 22)));
        assert_eq!(e("me@h:2222"), Ok((Some("me".into()), "h".into(), 2222)));
        assert_eq!(e("a@b@h"), Ok((Some("a@b".into()), "h".into(), 22)));
        assert_eq!(e("[::1]:2200"), Ok((None, "::1".into(), 2200)));
        assert_eq!(e("::1"), Ok((None, "::1".into(), 22)));
        for bad in [
            "", "@h", "h:", "h:0", "h:99999", "h:x", "[::1", "[::1]x", "a b",
        ] {
            assert_eq!(
                Endpoint::parse(bad),
                Err(format!("jumpHost {bad:?} is not [user@]host[:port]")),
                "{bad:?}"
            );
        }
        assert_eq!(
            Endpoint::parse("me@[::1]:2200").unwrap().to_string(),
            "me@[::1]:2200"
        );
    }

    #[test]
    fn forwards_parse_each_kind() {
        let f =
            parse_forwards("L:8080:web:80\nr:9000:127.0.0.1:7000\nD:1080\nL:1:[::1]:2").unwrap();
        let kinds: Vec<_> = f.iter().map(|f| f.kind.clone()).collect();
        assert_eq!(
            kinds,
            vec![
                ForwardKind::Local {
                    bind: 8080,
                    host: "web".into(),
                    port: 80
                },
                ForwardKind::Remote {
                    bind: 9000,
                    host: "127.0.0.1".into(),
                    port: 7000
                },
                ForwardKind::Dynamic { bind: 1080 },
                ForwardKind::Local {
                    bind: 1,
                    host: "::1".into(),
                    port: 2
                },
            ]
        );
        assert_eq!(f[0].to_string(), "forward line 1 (L:8080:web:80)");
    }

    #[test]
    fn a_malformed_forward_names_its_line() {
        for bad in [
            "X:1",
            "L:8080",
            "L:8080:web",
            "L:0:web:80",
            "L:8080::80",
            "D:",
            "D:70000",
            "R:1:h:x",
        ] {
            let err = parse_forwards(&format!("D:1080\n\n{bad}\n")).unwrap_err();
            assert_eq!(
                err,
                format!(
                    "forwards line 3: {bad:?} is not L:port:host:port, R:port:host:port or D:port"
                )
            );
        }
        let err = ShellOptions::of(&conn(json!({"forwards": "nonsense"})))
            .err()
            .unwrap();
        assert!(err.to_string().starts_with("forwards line 1: "), "{err}");
    }
}
