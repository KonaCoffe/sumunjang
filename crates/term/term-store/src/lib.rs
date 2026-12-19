//! Persists the per-user connection tree and handles export and import.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use term_model::{Kind, ModelError, Node};
use serde::{Deserialize, Serialize};

const FORMAT_VERSION: i64 = 1;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("{0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported format version {0}")]
    UnsupportedVersion(i64),
    #[error("missing root")]
    MissingRoot,
    #[error("root must be a folder")]
    RootNotFolder,
    #[error(transparent)]
    Model(#[from] ModelError),
    #[error("no folder with id {0:?}")]
    NoFolder(String),
    #[error("id {0:?} already exists")]
    DuplicateId(String),
    #[error("cannot remove the root")]
    RemoveRoot,
    #[error("no node with id {0:?}")]
    NoNode(String),
    #[error("cannot move the root")]
    MoveRoot,
    #[error("cannot move {0:?} into itself")]
    MoveIntoSelf(String),
    #[error("{}: {source}", path.display())]
    InFile {
        path: PathBuf,
        source: Box<StoreError>,
    },
}

impl StoreError {
    /// A stable name for the failure, or `None` for operating-system and file-format errors whose text is not ours.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Model(m) => Some(m.code()),
            Self::UnsupportedVersion(_) => Some("unsupported_version"),
            Self::MissingRoot => Some("missing_root"),
            Self::RootNotFolder => Some("root_not_folder"),
            Self::NoFolder(_) => Some("no_folder"),
            Self::DuplicateId(_) => Some("duplicate_id"),
            Self::RemoveRoot => Some("remove_root"),
            Self::NoNode(_) => Some("no_node"),
            Self::MoveRoot => Some("move_root"),
            Self::MoveIntoSelf(_) => Some("move_into_self"),
            Self::Io(_) | Self::Json(_) | Self::InFile { .. } => None,
        }
    }

    /// The values behind [`code`](Self::code), without quoting.
    pub fn args(&self) -> Vec<String> {
        match self {
            Self::Model(m) => m.args(),
            Self::UnsupportedVersion(v) => vec![v.to_string()],
            Self::NoFolder(a) | Self::DuplicateId(a) | Self::NoNode(a) | Self::MoveIntoSelf(a) => vec![a.clone()],
            _ => vec![],
        }
    }
}

#[derive(Deserialize)]
struct FileIn {
    #[serde(default)]
    version: i64,
    // Parsed after the version check so a future format reports its version, not a field error.
    root: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct FileOut<'a> {
    version: i64,
    root: &'a Node,
}

#[derive(Debug, Clone)]
pub struct Store {
    pub path: PathBuf,
    pub root: Node,
}

/// `SUMUNJANG_TERM_CONFIG`, else the user config dir joined with `term-cli` (`%APPDATA%` on Windows).
pub fn config_dir() -> PathBuf {
    match std::env::var_os("SUMUNJANG_TERM_CONFIG") {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("term-cli"),
    }
}

pub fn default_path() -> PathBuf {
    config_dir().join("connections.json")
}

pub fn new_id() -> String {
    format!("{:016x}", rand::random::<u64>())
}

fn new_root() -> Node {
    Node {
        id: "root".into(),
        name: "Connections".into(),
        kind: Kind::Folder,
        note: String::new(),
        color: String::new(),
        conn: None,
        children: vec![],
    }
}

fn decode(data: &[u8]) -> Result<Node, StoreError> {
    let f: FileIn = serde_json::from_slice(data)?;
    if f.version != FORMAT_VERSION {
        return Err(StoreError::UnsupportedVersion(f.version));
    }
    let root: Node = serde_json::from_value(f.root.ok_or(StoreError::MissingRoot)?)?;
    if root.kind != Kind::Folder {
        return Err(StoreError::RootNotFolder);
    }
    root.validate()?;
    Ok(root)
}

fn encode(root: &Node) -> Result<String, StoreError> {
    Ok(serde_json::to_string_pretty(&FileOut {
        version: FORMAT_VERSION,
        root,
    })?)
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)
}

impl Store {
    /// Loads the tree, or starts an empty one when the file does not exist yet.
    pub fn open(path: impl Into<PathBuf>) -> Result<Store, StoreError> {
        let path = path.into();
        let data = match fs::read(&path) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Store {
                    path,
                    root: new_root(),
                });
            }
            Err(e) => return Err(e.into()),
        };
        match decode(&data) {
            Ok(root) => Ok(Store { path, root }),
            Err(e) => Err(StoreError::InFile {
                path,
                source: Box::new(e),
            }),
        }
    }

    /// Writes atomically so a crash never leaves a half-written tree.
    pub fn save(&self) -> Result<(), StoreError> {
        let data = encode(&self.root)?;
        let dir = match self.path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        create_private_dir(dir)?;
        // Same directory as the target so the rename never crosses a volume. The temp file is
        // created 0600 on unix.
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(data.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(&self.path).map_err(|e| e.error)?;
        Ok(())
    }

    /// Attaches `node` under the folder `parent_id`, giving it an id when it has none. Returns the id.
    pub fn add(&mut self, parent_id: &str, mut node: Node) -> Result<String, StoreError> {
        match self.root.find(parent_id) {
            Some(p) if p.kind == Kind::Folder => {}
            _ => return Err(StoreError::NoFolder(parent_id.into())),
        }
        if node.id.is_empty() {
            node.id = new_id();
        }
        node.validate()?;
        if self.root.find(&node.id).is_some() {
            return Err(StoreError::DuplicateId(node.id));
        }
        let id = node.id.clone();
        let parent = self.root.find_mut(parent_id).expect("checked above");
        parent.children.push(node);
        Ok(id)
    }

    /// Deletes the node and its subtree. The root cannot be removed.
    pub fn remove(&mut self, id: &str) -> Result<(), StoreError> {
        fn rm(n: &mut Node, id: &str) -> bool {
            if let Some(i) = n.children.iter().position(|c| c.id == id) {
                n.children.remove(i);
                return true;
            }
            n.children.iter_mut().any(|c| rm(c, id))
        }
        if id == self.root.id {
            return Err(StoreError::RemoveRoot);
        }
        if rm(&mut self.root, id) {
            Ok(())
        } else {
            Err(StoreError::NoNode(id.into()))
        }
    }

    /// Moves the node and its subtree under the folder `parent_id`, to position `index` among that folder's children
    /// once the node has left its old place (the end when `None`). A folder cannot go into itself or below itself.
    pub fn move_node(&mut self, id: &str, parent_id: &str, index: Option<usize>) -> Result<(), StoreError> {
        fn detach(n: &mut Node, id: &str) -> Option<Node> {
            if let Some(i) = n.children.iter().position(|c| c.id == id) {
                return Some(n.children.remove(i));
            }
            n.children.iter_mut().find_map(|c| detach(c, id))
        }
        if id == self.root.id {
            return Err(StoreError::MoveRoot);
        }
        let node = self.root.find(id).ok_or_else(|| StoreError::NoNode(id.into()))?;
        if node.find(parent_id).is_some() {
            return Err(StoreError::MoveIntoSelf(id.into()));
        }
        match self.root.find(parent_id) {
            Some(p) if p.kind == Kind::Folder => {}
            _ => return Err(StoreError::NoFolder(parent_id.into())),
        }
        let node = detach(&mut self.root, id).expect("found above");
        let parent = self.root.find_mut(parent_id).expect("checked above");
        let at = index.map_or(parent.children.len(), |i| i.min(parent.children.len()));
        parent.children.insert(at, node);
        Ok(())
    }
    /// Replaces name, note, color and conn of the node with `node.id` and returns the result.
    /// Kind and children stay as they are, so an edit dialog cannot reshape the tree.
    pub fn update(&mut self, node: Node) -> Result<Node, StoreError> {
        let target = self
            .root
            .find_mut(&node.id)
            .ok_or_else(|| StoreError::NoNode(node.id.clone()))?;
        let mut next = target.clone();
        next.name = node.name;
        next.note = node.note;
        next.color = node.color;
        next.conn = node.conn;
        next.validate()?;
        *target = next.clone();
        Ok(next)
    }

    /// Writes the whole tree to `path`. The file holds no secrets.
    pub fn export(&self, path: impl AsRef<Path>) -> Result<(), StoreError> {
        let path = path.as_ref();
        fs::write(path, encode(&self.root)?).map_err(|e| in_file(path, e.into()))
    }

    /// Merges an exported file as a new folder under the root. Ids are regenerated so importing
    /// twice, or importing a teammate's file, never collides.
    pub fn import(&mut self, path: impl AsRef<Path>, folder_name: &str) -> Result<(), StoreError> {
        let path = path.as_ref();
        let mut root = fs::read(path)
            .map_err(StoreError::from)
            .and_then(|data| decode(&data))
            .map_err(|e| in_file(path, e))?;
        root.for_each_mut(&mut |n| n.id = new_id());
        root.name = folder_name.into();
        self.root.children.push(root);
        Ok(())
    }
}

fn in_file(path: &Path, e: StoreError) -> StoreError {
    StoreError::InFile {
        path: path.to_owned(),
        source: Box::new(e),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use term_model::{Conn, Protocol};

    use super::*;

    fn session(name: &str, protocol: Protocol, host: &str) -> Node {
        Node {
            id: String::new(),
            name: name.into(),
            kind: Kind::Session,
            note: String::new(),
            color: String::new(),
            conn: Some(Conn {
                protocol,
                host: host.into(),
                port: 0,
                user: "ops".into(),
                key_file: String::new(),
                options: Default::default(),
            }),
            children: vec![],
        }
    }

    fn sample(s: &mut Store) {
        let mut prod = new_root();
        prod.id = "f1".into();
        prod.name = "prod".into();
        s.add("root", prod).unwrap();
        s.add("f1", session("web", Protocol::Ssh, "10.0.0.5"))
            .unwrap();
    }

    fn child_ids(s: &Store, folder: &str) -> Vec<String> {
        s.root.find(folder).unwrap().children.iter().map(|c| c.name.clone()).collect()
    }

    #[test]
    fn move_node_changes_folder_and_position() {
        let mut s = Store::open("unused.json").unwrap();
        sample(&mut s); // root: prod(f1) { web }
        let a = s.add("root", session("a", Protocol::Ssh, "h")).unwrap();
        s.add("root", session("b", Protocol::Ssh, "h")).unwrap();
        assert_eq!(child_ids(&s, "root"), ["prod", "a", "b"]);

        // Into a folder: it leaves the old one, lands at the end.
        s.move_node(&a, "f1", None).unwrap();
        assert_eq!(child_ids(&s, "root"), ["prod", "b"]);
        assert_eq!(child_ids(&s, "f1"), ["web", "a"]);

        // To a position, counted once the node has left its old place.
        s.move_node(&a, "f1", Some(0)).unwrap();
        assert_eq!(child_ids(&s, "f1"), ["a", "web"]);
        s.move_node(&a, "f1", Some(99)).unwrap();
        assert_eq!(child_ids(&s, "f1"), ["web", "a"], "an index past the end means the end");

        // Back to the top level, in front of everything.
        s.move_node(&a, "root", Some(0)).unwrap();
        assert_eq!(child_ids(&s, "root"), ["a", "prod", "b"]);
    }

    #[test]
    fn move_node_keeps_a_folders_children_and_refuses_cycles_and_bad_targets() {
        let mut s = Store::open("unused.json").unwrap();
        sample(&mut s);
        let mut inner = new_root();
        inner.id = "f2".into();
        inner.name = "inner".into();
        s.add("f1", inner).unwrap();
        let web = s.root.find("f1").unwrap().children[0].id.clone();

        // A folder moves with what is in it.
        s.move_node("f1", "f2", None).unwrap_err(); // under itself
        s.move_node("f2", "root", None).unwrap();
        assert_eq!(child_ids(&s, "root"), ["prod", "inner"]);
        s.move_node("f1", "f2", None).unwrap();
        assert_eq!(child_ids(&s, "f2"), ["prod"]);
        assert!(s.root.find(&web).is_some(), "the subtree went along");

        let outside = s.add("root", session("x", Protocol::Ssh, "h")).unwrap();
        let before = s.root.clone();
        assert!(matches!(s.move_node("f2", "f2", None), Err(StoreError::MoveIntoSelf(_))));
        assert!(matches!(s.move_node("f2", "f1", None), Err(StoreError::MoveIntoSelf(_))), "f1 is inside f2");
        assert!(matches!(s.move_node("root", "f1", None), Err(StoreError::MoveRoot)));
        assert!(matches!(s.move_node("nope", "root", None), Err(StoreError::NoNode(_))));
        assert!(matches!(s.move_node("f2", "nope", None), Err(StoreError::NoFolder(_))));
        assert!(matches!(s.move_node("f2", &outside, None), Err(StoreError::NoFolder(_))), "a session is not a folder");
        assert!(matches!(s.move_node("f2", &web, None), Err(StoreError::MoveIntoSelf(_))), "web is inside f2");
        assert_eq!(s.root, before, "a refused move changes nothing");
    }
    #[test]
    fn update_replaces_only_the_editable_fields() {
        let mut s = Store::open("unused.json").unwrap();
        sample(&mut s);
        let web_id = s.root.children[0].children[0].id.clone();

        let mut edit = session("web2", Protocol::Ssh, "10.0.0.6");
        edit.id = web_id.clone();
        edit.note = "n".into();
        edit.color = "#112233".into();
        edit.kind = Kind::Folder; // ignored
        edit.children = vec![session("x", Protocol::Ssh, "h")]; // ignored
        edit.conn.as_mut().unwrap().options = Default::default();
        let got = s.update(edit).unwrap();

        assert_eq!(got.kind, Kind::Session);
        assert!(got.children.is_empty());
        assert_eq!((got.name.as_str(), got.note.as_str()), ("web2", "n"));
        assert_eq!(s.root.find(&web_id).unwrap(), &got);
    }

    #[test]
    fn update_refuses_bad_edits_and_keeps_the_node() {
        let mut s = Store::open("unused.json").unwrap();
        sample(&mut s);
        let web = s.root.children[0].children[0].clone();

        let mut no_conn = web.clone();
        no_conn.conn = None;
        assert!(matches!(
            s.update(no_conn),
            Err(StoreError::Model(ModelError::SessionNoConn(_)))
        ));
        let mut unnamed = web.clone();
        unnamed.name.clear();
        assert!(s.update(unnamed).is_err());
        let mut missing = web.clone();
        missing.id = "nope".into();
        assert!(matches!(s.update(missing), Err(StoreError::NoNode(_))));

        let mut folder = s.root.children[0].clone();
        folder.conn = web.conn.clone();
        assert!(matches!(
            s.update(folder),
            Err(StoreError::Model(ModelError::FolderHasConn(_)))
        ));
        assert_eq!(s.root.find(&web.id).unwrap(), &web);
    }

    #[test]
    fn save_reload() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub").join("c.json");
        let mut s = Store::open(&p).unwrap();
        sample(&mut s);
        s.save().unwrap();
        let r = Store::open(&p).unwrap();
        assert_eq!(
            r.root.children[0].children[0]
                .conn
                .as_ref()
                .unwrap()
                .effective_port(),
            22
        );
        assert_eq!(r.root, s.root);
        assert_eq!(
            fs::read_dir(p.parent().unwrap()).unwrap().count(),
            1,
            "no temp file left behind"
        );
    }

    #[test]
    fn save_replaces_an_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.json");
        fs::write(&p, "old").unwrap();
        let mut s = Store::open(dir.path().join("other.json")).unwrap();
        sample(&mut s);
        s.path = p.clone();
        s.save().unwrap();
        assert_eq!(Store::open(&p).unwrap().root, s.root);
    }

    #[test]
    fn import_regenerates_ids() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = Store::open(dir.path().join("a.json")).unwrap();
        sample(&mut a);
        let ex = dir.path().join("ex.json");
        a.export(&ex).unwrap();
        a.import(&ex, "copy").unwrap();
        a.import(&ex, "copy2").unwrap();
        let mut seen = HashSet::new();
        a.root
            .walk(&mut |_, n| assert!(seen.insert(n.id.clone()), "duplicate id {}", n.id));
        assert_eq!(a.root.children.len(), 3);
        assert_eq!(a.root.children[1].name, "copy");
        assert!(a.root.children[1].id.len() == 16);
    }

    #[test]
    fn import_and_export_errors_name_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path().join("a.json")).unwrap();
        let missing = dir.path().join("missing.json");
        let e = s.import(&missing, "x").unwrap_err().to_string();
        assert!(e.starts_with(&format!("{}: ", missing.display())), "{e}");
        fs::write(&missing, "{").unwrap();
        let e = s.import(&missing, "x").unwrap_err().to_string();
        assert!(e.starts_with(&format!("{}: ", missing.display())), "{e}");
        let nowhere = dir.path().join("no dir").join("ex.json");
        let e = s.export(&nowhere).unwrap_err().to_string();
        assert!(e.starts_with(&format!("{}: ", nowhere.display())), "{e}");
    }

    #[test]
    fn rejects_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path().join("c.json")).unwrap();
        let mut bad = session("x", Protocol::Ssh, "");
        assert!(matches!(
            s.add("root", bad.clone()),
            Err(StoreError::Model(ModelError::HostRequired))
        ));
        bad.conn.as_mut().unwrap().host = "h".into();
        assert!(matches!(
            s.add("nope", bad.clone()),
            Err(StoreError::NoFolder(_))
        ));
        s.add("root", bad.clone()).unwrap();
        let id = s.root.children[0].id.clone();
        bad.id = id.clone();
        assert!(matches!(
            s.add("root", bad),
            Err(StoreError::DuplicateId(_))
        ));
        assert_eq!(
            s.remove("root").unwrap_err().to_string(),
            "cannot remove the root"
        );
        assert_eq!(
            s.remove("zzz").unwrap_err().to_string(),
            r#"no node with id "zzz""#
        );
        s.remove(&id).unwrap();
        assert!(s.root.children.is_empty());
    }

    #[test]
    fn add_into_a_session_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path().join("c.json")).unwrap();
        s.add("root", session("a", Protocol::Ssh, "h")).unwrap();
        let sid = s.root.children[0].id.clone();
        assert!(matches!(
            s.add(&sid, session("b", Protocol::Ssh, "h")),
            Err(StoreError::NoFolder(_))
        ));
    }

    #[test]
    fn decode_rules() {
        let bad = |json: &str| decode(json.as_bytes()).unwrap_err().to_string();
        assert_eq!(
            bad(r#"{"root":{"id":"root","name":"c","kind":"folder"}}"#),
            "unsupported format version 0"
        );
        assert_eq!(
            bad(r#"{"version":2,"root":{}}"#),
            "unsupported format version 2"
        );
        assert_eq!(bad(r#"{"version":1}"#), "missing root");
        assert_eq!(bad(r#"{"version":1,"root":null}"#), "missing root");
        assert_eq!(
            bad(
                r#"{"version":1,"root":{"id":"r","name":"r","kind":"session","conn":{"protocol":"ssh","host":"h"}}}"#
            ),
            "root must be a folder"
        );
        assert_eq!(
            bad(
                r#"{"version":1,"root":{"id":"r","name":"r","kind":"folder","children":[{"id":"a","name":"a","kind":"session","conn":{"protocol":"ssh","host":"h","options":{"nope":1}}}]}}"#
            ),
            r#"ssh has no option "nope""#
        );
        assert!(decode(b"not json").is_err());
    }

    #[test]
    fn open_wraps_decode_errors_with_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.json");
        fs::write(&p, r#"{"version":9}"#).unwrap();
        let e = Store::open(&p).unwrap_err().to_string();
        assert_eq!(e, format!("{}: unsupported format version 9", p.display()));
    }

    #[test]
    fn config_dir_prefers_the_env_override() {
        // The only test that touches the process environment.
        unsafe { std::env::set_var("SUMUNJANG_TERM_CONFIG", "somewhere") };
        assert_eq!(config_dir(), PathBuf::from("somewhere"));
        assert_eq!(
            default_path(),
            Path::new("somewhere").join("connections.json")
        );
        unsafe { std::env::set_var("SUMUNJANG_TERM_CONFIG", "") };
        assert!(config_dir().ends_with("term-cli"));
        unsafe { std::env::remove_var("SUMUNJANG_TERM_CONFIG") };
        assert!(config_dir().ends_with("term-cli"));
    }
}
