//! Launches an installed VNC viewer (TightVNC, RealVNC or UltraVNC).
//!
//! [`command`] is the only place that builds the viewer's arguments. The flags come from each
//! viewer's documentation as remembered and no viewer was ever launched here. An option at its
//! schema default adds no flag, so the viewer's own setting stays in force. Pairs a viewer has no
//! flag for are listed in [`UNSUPPORTED_BY_VIEWER`] and produce no argument.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

use term_model::{Conn, ModelError};
use term_session::{BoxFuture, Creds, Launched, Launcher, OpenError, supervise};

#[derive(Debug, thiserror::Error)]
pub enum VncError {
    #[error(transparent)]
    Model(#[from] ModelError),
    #[error("no VNC viewer found (install TightVNC, RealVNC or UltraVNC)")]
    NoViewer,
    #[error("viewer program not found: {}", .0.display())]
    ViewerMissing(PathBuf),
    #[error(
        "cannot tell which VNC viewer {} is: the file name must be tvnviewer or vncviewer",
        .0.display()
    )]
    UnknownViewer(PathBuf),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Tight,
    Real,
    Ultra,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Viewer {
    pub name: &'static str,
    pub exe: &'static str,
    /// Directory components below a Program Files root.
    dirs: &'static [&'static [&'static str]],
    kind: Kind,
}

impl Viewer {
    fn args(&self, c: &Conn) -> Vec<String> {
        let (host, port) = (&c.host, c.effective_port());
        let mut args = vec![match self.kind {
            Kind::Tight | Kind::Real => format!("{host}::{port}"),
            // UltraVNC reads a single-colon value of 100 or more as a port, not a display number.
            Kind::Ultra => format!("{host}:{port}"),
        }];
        let mut add = |flag: Option<String>| args.extend(flag);

        if c.bool("viewOnly") {
            add(Some(
                match self.kind {
                    Kind::Tight => "-viewonly=yes",
                    Kind::Real => "-ViewOnly",
                    Kind::Ultra => "/viewonly",
                }
                .into(),
            ));
        }
        add(match (self.kind, c.str("colorDepth")) {
            (_, "full") => None,
            (Kind::Tight, "256") => Some("-8bit=yes".into()),
            (Kind::Real, "256") => Some("-ColorLevel=medium".into()),
            (Kind::Real, "64") => Some("-ColorLevel=low".into()),
            (Kind::Real, "8") => Some("-ColorLevel=verylow".into()),
            (Kind::Ultra, "256") => Some("/256colors".into()),
            (Kind::Ultra, "64") => Some("/64colors".into()),
            (Kind::Ultra, "8") => Some("/8colors".into()),
            _ => None,
        });
        add(match (self.kind, c.str("quality")) {
            (_, "high") => None,
            (Kind::Tight, "low") => Some("-jpegimagequality=2".into()),
            (Kind::Tight, "medium") => Some("-jpegimagequality=5".into()),
            (Kind::Tight, "best") => Some("-jpegimagequality=9".into()),
            (Kind::Real, "low") => Some("-PictureQuality=low".into()),
            (Kind::Real, "medium") => Some("-PictureQuality=medium".into()),
            (Kind::Real, "best") => Some("-PictureQuality=high".into()),
            _ => None,
        });
        let scale = c.int("scale");
        if scale != 100 {
            add(match self.kind {
                Kind::Tight => Some(format!("-scale={scale}")),
                Kind::Real => Some(format!("-Scaling={scale}%")),
                Kind::Ultra => None,
            });
        }
        args
    }
}

/// In preference order.
pub const VIEWERS: [Viewer; 3] = [
    Viewer {
        name: "TightVNC",
        exe: "tvnviewer.exe",
        dirs: &[&["TightVNC"]],
        kind: Kind::Tight,
    },
    Viewer {
        name: "RealVNC",
        exe: "vncviewer.exe",
        dirs: &[&["RealVNC", "VNC Viewer"], &["RealVNC", "VNC4"]],
        kind: Kind::Real,
    },
    Viewer {
        name: "UltraVNC",
        exe: "vncviewer.exe",
        dirs: &[&["uvnc bvba", "UltraVNC"], &["UltraVNC"]],
        kind: Kind::Ultra,
    },
];

/// Schema options that [`command`] turns into an argument for at least one viewer, or, for
/// `viewerPath`, into the choice of program. Keep in step with `schema/protocols.json`.
pub const HONORED: &[&str] = &["viewOnly", "colorDepth", "quality", "scale", "viewerPath"];

/// Schema options only the UI uses.
pub const UI_ONLY: &[&str] = &[];

/// A viewer that has no flag for an option value, so the value is dropped from the arguments.
#[derive(Debug, PartialEq, Eq)]
pub struct Unsupported {
    pub viewer: &'static str,
    pub key: &'static str,
    /// The option value as text, or `*` for every value other than the schema default.
    pub value: &'static str,
}

pub const UNSUPPORTED_BY_VIEWER: &[Unsupported] = &[
    // No sharing flag is known for any of the three. All viewers share by default, which is the
    // schema default, so only "false" is lost.
    Unsupported {
        viewer: "TightVNC",
        key: "shared",
        value: "false",
    },
    Unsupported {
        viewer: "RealVNC",
        key: "shared",
        value: "false",
    },
    Unsupported {
        viewer: "UltraVNC",
        key: "shared",
        value: "false",
    },
    // TightVNC has an 8-bit switch (256 colours) and nothing for 64 or 8 colours.
    Unsupported {
        viewer: "TightVNC",
        key: "colorDepth",
        value: "64",
    },
    Unsupported {
        viewer: "TightVNC",
        key: "colorDepth",
        value: "8",
    },
    Unsupported {
        viewer: "UltraVNC",
        key: "scale",
        value: "*",
    },
    Unsupported {
        viewer: "UltraVNC",
        key: "quality",
        value: "*",
    },
];

/// Where to look for viewers. Injected so tests never touch the real file system.
pub struct Finder {
    pub roots: Vec<PathBuf>,
    pub file_ok: Box<dyn Fn(&Path) -> bool + Send + Sync>,
    pub look_path: LookPath,
}

type LookPath = Box<dyn Fn(&str) -> Option<PathBuf> + Send + Sync>;

impl Finder {
    pub fn system() -> Finder {
        let roots = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
            .into_iter()
            .filter_map(env::var_os)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .collect();
        Finder {
            roots,
            file_ok: Box::new(Path::is_file),
            look_path: Box::new(|exe| {
                let path = env::var_os("PATH")?;
                env::split_paths(&path)
                    .map(|d| d.join(exe))
                    .find(|p| p.is_file())
            }),
        }
    }

    /// Program Files is checked before PATH so that the product directory decides which
    /// vncviewer.exe is meant.
    fn find(&self) -> Result<(&'static Viewer, PathBuf), VncError> {
        for v in &VIEWERS {
            for root in &self.roots {
                for dir in v.dirs {
                    let p = dir.iter().fold(root.clone(), |p, c| p.join(c)).join(v.exe);
                    if (self.file_ok)(&p) {
                        return Ok((v, p));
                    }
                }
            }
        }
        // A bare vncviewer.exe on PATH cannot be told apart, so it gets the RealVNC style.
        VIEWERS
            .iter()
            .find_map(|v| (self.look_path)(v.exe).map(|p| (v, p)))
            .ok_or(VncError::NoViewer)
    }

    /// The viewer the user named, which replaces discovery.
    fn explicit(&self, path: &str) -> Result<(&'static Viewer, PathBuf), VncError> {
        let path = PathBuf::from(path);
        if !(self.file_ok)(&path) {
            return Err(VncError::ViewerMissing(path));
        }
        let stem = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .to_lowercase();
        let whole = path.to_string_lossy().to_lowercase();
        let kind = match stem.as_str() {
            "tvnviewer" => Kind::Tight,
            // Two products ship a vncviewer.exe, so the folder names decide. With neither, the
            // first vncviewer in discovery order wins, which is RealVNC.
            "vncviewer" if whole.contains("ultravnc") || whole.contains("uvnc") => Kind::Ultra,
            "vncviewer" => Kind::Real,
            _ => return Err(VncError::UnknownViewer(path)),
        };
        let v = VIEWERS
            .iter()
            .find(|v| v.kind == kind)
            .expect("every kind has a viewer");
        Ok((v, path))
    }
}

/// The executable path and arguments for `c`. No password goes on the command line, where other
/// users could read it, so the viewer prompts.
pub fn command(f: &Finder, c: &Conn) -> Result<(PathBuf, Vec<String>), VncError> {
    c.validate()?;
    let (v, path) = match c.str("viewerPath") {
        "" => f.find()?,
        explicit => f.explicit(explicit)?,
    };
    Ok((path, v.args(c)))
}

pub struct Vnc;

impl Launcher for Vnc {
    fn launch<'a>(&'a self, c: &'a Conn, _: &'a Creds) -> BoxFuture<'a, Result<Launched, OpenError>> {
        Box::pin(async move {
            let (path, args) = command(&Finder::system(), c).map_err(OpenError::failed)?;
            let child = Command::new(&path).args(args).spawn().map_err(|e| {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                OpenError::Failed(format!("start {name}: {e}"))
            })?;
            Ok(supervise(child, || {}))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use term_model::Protocol;
    use serde_json::{Value, json};
    use std::collections::{HashMap, HashSet};

    fn fake(present: &[&Path], on_path: &[(&str, &str)]) -> Finder {
        let present: HashSet<PathBuf> = present.iter().map(PathBuf::from).collect();
        let on_path: HashMap<String, PathBuf> = on_path
            .iter()
            .map(|(k, v)| (k.to_string(), PathBuf::from(v)))
            .collect();
        Finder {
            roots: vec![PathBuf::from("PF")],
            file_ok: Box::new(move |p| present.contains(p)),
            look_path: Box::new(move |exe| on_path.get(exe).cloned()),
        }
    }

    fn conn(host: &str, port: i64) -> Conn {
        Conn {
            protocol: Protocol::Vnc,
            host: host.into(),
            port,
            user: String::new(),
            key_file: String::new(),
            options: Default::default(),
        }
    }

    fn with(opts: Value) -> Conn {
        let mut c = conn("h", 0);
        c.options = serde_json::from_value(opts).unwrap();
        c
    }

    fn viewer(name: &str) -> &'static Viewer {
        VIEWERS.iter().find(|v| v.name == name).unwrap()
    }

    #[test]
    fn command_table() {
        let pf = PathBuf::from("PF");
        let tight = pf.join("TightVNC").join("tvnviewer.exe");
        let real = pf.join("RealVNC").join("VNC Viewer").join("vncviewer.exe");
        let ultra = pf.join("uvnc bvba").join("UltraVNC").join("vncviewer.exe");
        type Case<'a> = (&'a str, Finder, Conn, Option<(&'a Path, &'a str)>);
        let cases: Vec<Case> = vec![
            (
                "tight preferred",
                fake(&[&tight, &real], &[]),
                conn("10.0.0.5", 0),
                Some((&tight, "10.0.0.5::5900")),
            ),
            (
                "realvnc",
                fake(&[&real], &[]),
                conn("10.0.0.5", 0),
                Some((&real, "10.0.0.5::5900")),
            ),
            (
                "ultravnc single colon",
                fake(&[&ultra], &[]),
                conn("h", 5901),
                Some((&ultra, "h:5901")),
            ),
            (
                "path fallback",
                fake(&[], &[("tvnviewer.exe", "X")]),
                conn("10.0.0.5", 0),
                Some((Path::new("X"), "10.0.0.5::5900")),
            ),
            ("none", fake(&[], &[]), conn("10.0.0.5", 0), None),
        ];
        for (name, f, c, want) in cases {
            let got = command(&f, &c);
            match want {
                Some((p, arg)) => {
                    let (gp, ga) = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                    assert_eq!((gp.as_path(), ga), (p, vec![arg.to_string()]), "{name}");
                }
                None => assert!(matches!(got, Err(VncError::NoViewer)), "{name}"),
            }
        }
    }

    #[test]
    fn flags_per_viewer() {
        let cases = [
            (
                "view only",
                json!({"viewOnly": true}),
                ["-viewonly=yes", "-ViewOnly", "/viewonly"],
            ),
            (
                "256 colours",
                json!({"colorDepth": "256"}),
                ["-8bit=yes", "-ColorLevel=medium", "/256colors"],
            ),
            (
                "64 colours",
                json!({"colorDepth": "64"}),
                ["", "-ColorLevel=low", "/64colors"],
            ),
            (
                "8 colours",
                json!({"colorDepth": "8"}),
                ["", "-ColorLevel=verylow", "/8colors"],
            ),
            (
                "quality low",
                json!({"quality": "low"}),
                ["-jpegimagequality=2", "-PictureQuality=low", ""],
            ),
            (
                "quality medium",
                json!({"quality": "medium"}),
                ["-jpegimagequality=5", "-PictureQuality=medium", ""],
            ),
            (
                "quality best",
                json!({"quality": "best"}),
                ["-jpegimagequality=9", "-PictureQuality=high", ""],
            ),
            (
                "scale",
                json!({"scale": 150}),
                ["-scale=150", "-Scaling=150%", ""],
            ),
            (
                "defaults add nothing",
                json!({"viewOnly": false, "shared": true, "colorDepth": "full",
                       "quality": "high", "scale": 100}),
                ["", "", ""],
            ),
            (
                "shared off is dropped",
                json!({"shared": false}),
                ["", "", ""],
            ),
            (
                "combined",
                json!({"viewOnly": true, "scale": 50, "quality": "low", "colorDepth": "256"}),
                [
                    "-viewonly=yes -8bit=yes -jpegimagequality=2 -scale=50",
                    "-ViewOnly -ColorLevel=medium -PictureQuality=low -Scaling=50%",
                    "/viewonly /256colors",
                ],
            ),
        ];
        let targets = ["h::5900", "h::5900", "h:5900"];
        for (name, opts, want) in cases {
            let c = with(opts);
            for (i, v) in ["TightVNC", "RealVNC", "UltraVNC"].into_iter().enumerate() {
                let mut expect = vec![targets[i].to_string()];
                expect.extend(want[i].split_whitespace().map(String::from));
                assert_eq!(viewer(v).args(&c), expect, "{name} on {v}");
            }
        }
    }

    #[test]
    fn unsupported_pairs_add_no_argument() {
        let value_for = |key: &str, text: &str| match (key, text) {
            ("scale", "*") => json!(50),
            ("quality", "*") => json!("low"),
            (_, "false") => json!(false),
            (_, t) => json!(t),
        };
        for u in UNSUPPORTED_BY_VIEWER {
            let c = with(json!({ u.key: value_for(u.key, u.value) }));
            let v = viewer(u.viewer);
            assert_eq!(v.args(&c), v.args(&conn("h", 0)), "{u:?}");
        }
    }

    #[test]
    fn every_argument_option_changes_the_arguments_unless_listed_unsupported() {
        let probes = [
            ("viewOnly", json!(true)),
            ("colorDepth", json!("256")),
            ("quality", json!("low")),
            ("scale", json!(50)),
        ];
        for (key, value) in probes {
            let c = with(json!({ key: value }));
            for v in &VIEWERS {
                let dropped = UNSUPPORTED_BY_VIEWER
                    .iter()
                    .any(|u| u.viewer == v.name && u.key == key && u.value == "*");
                let changed = v.args(&c) != v.args(&conn("h", 0));
                assert_eq!(changed, !dropped, "{key} on {}", v.name);
            }
        }
    }

    #[test]
    fn explicit_viewer_path_overrides_discovery_and_picks_the_kind() {
        let pf = PathBuf::from("PF");
        let found = pf.join("TightVNC").join("tvnviewer.exe");
        let cases = [
            ("tight", r"D:/tools/tvnviewer.exe", "h::5900"),
            (
                "realvnc folder",
                r"D:/Program Files/RealVNC/VNC Viewer/vncviewer.exe",
                "h::5900",
            ),
            (
                "ultravnc folder",
                r"D:/Program Files/uvnc bvba/UltraVNC/vncviewer.exe",
                "h:5900",
            ),
            (
                "ultravnc by name",
                r"D:/apps/UltraVNC-1.4/vncviewer.exe",
                "h:5900",
            ),
            (
                "ambiguous defaults to realvnc",
                r"D:/apps/vnc/vncviewer.exe",
                "h::5900",
            ),
            ("upper case name", r"D:/apps/TVNViewer.EXE", "h::5900"),
        ];
        for (name, path, target) in cases {
            let f = fake(&[&found, Path::new(path)], &[]);
            let (got, args) = command(&f, &with(json!({"viewerPath": path}))).unwrap();
            assert_eq!(
                (got.as_path(), args),
                (Path::new(path), vec![target.to_string()]),
                "{name}"
            );
        }
    }

    #[test]
    fn explicit_viewer_path_errors_name_the_path() {
        let f = fake(&[Path::new("D:/x/viewer.exe")], &[("tvnviewer.exe", "X")]);
        let missing = command(&f, &with(json!({"viewerPath": "D:/x/gone.exe"}))).unwrap_err();
        assert!(matches!(missing, VncError::ViewerMissing(_)));
        assert!(missing.to_string().contains("D:/x/gone.exe"), "{missing}");
        let unknown = command(&f, &with(json!({"viewerPath": "D:/x/viewer.exe"}))).unwrap_err();
        assert!(matches!(unknown, VncError::UnknownViewer(_)));
        assert!(unknown.to_string().contains("D:/x/viewer.exe"), "{unknown}");
    }

    #[test]
    fn no_password_on_the_command_line() {
        let c = with(json!({"viewOnly": true, "scale": 50, "quality": "best", "colorDepth": "8"}));
        for v in &VIEWERS {
            let joined = v.args(&c).join(" ").to_lowercase();
            assert!(!joined.contains("pass"), "{joined}");
        }
    }

    #[test]
    fn every_schema_option_is_classified() {
        let keys: Vec<&str> = term_model::info(Protocol::Vnc)
            .options
            .iter()
            .map(|o| o.key.as_str())
            .collect();
        for k in &keys {
            let listed = HONORED.contains(k)
                || UI_ONLY.contains(k)
                || UNSUPPORTED_BY_VIEWER.iter().any(|u| u.key == *k);
            assert!(
                listed,
                "vnc option {k} is in no list: decide whether it is honored"
            );
        }
        for k in HONORED
            .iter()
            .chain(UI_ONLY)
            .chain(UNSUPPORTED_BY_VIEWER.iter().map(|u| &u.key))
        {
            assert!(keys.contains(k), "{k} is listed but not in the schema");
        }
    }

    #[test]
    fn no_viewer_message_matches_go() {
        assert_eq!(
            VncError::NoViewer.to_string(),
            "no VNC viewer found (install TightVNC, RealVNC or UltraVNC)"
        );
    }

    #[test]
    fn invalid_conn_is_rejected_before_searching() {
        let f = fake(&[], &[("tvnviewer.exe", "X")]);
        assert!(matches!(
            command(&f, &conn("", 0)),
            Err(VncError::Model(ModelError::HostRequired))
        ));
    }
}
