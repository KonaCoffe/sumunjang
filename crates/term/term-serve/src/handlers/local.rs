//! `local.*`: the local half of the file browser. The disk work lives in `term-fsops`.

use term_fsops::{WireEntry, local};
use serde::{Deserialize, Serialize};

use crate::dispatch::{Ctx, Empty, Mode, ServeError, Table};

pub fn register(t: &mut Table) {
    t.add("local.list", Mode::Inline, list);
    t.add("local.mkdir", Mode::Inline, mkdir);
    t.add("local.remove", Mode::Inline, remove);
    t.add("local.rename", Mode::Inline, rename);
}

/// Runs blocking disk work off the runtime threads. The caller still awaits it, so requests
/// keep their order.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, term_session::FsError> + Send + 'static,
) -> Result<T, ServeError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string().into())
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct PathParams {
    path: String,
}

#[derive(Serialize)]
struct Listing {
    path: String,
    entries: Vec<WireEntry>,
}

async fn list(_: Ctx, p: PathParams) -> Result<Listing, ServeError> {
    blocking(move || {
        let l = local::list(&p.path)?;
        Ok(Listing {
            path: l.path,
            entries: l.entries.iter().map(WireEntry::from).collect(),
        })
    })
    .await
}

async fn mkdir(_: Ctx, p: PathParams) -> Result<Empty, ServeError> {
    blocking(move || local::mkdir(&p.path).map(|()| Empty {})).await
}

async fn remove(_: Ctx, p: PathParams) -> Result<Empty, ServeError> {
    blocking(move || local::remove(&p.path).map(|()| Empty {})).await
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RenameParams {
    from: String,
    to: String,
}

async fn rename(_: Ctx, p: RenameParams) -> Result<Empty, ServeError> {
    blocking(move || local::rename(&p.from, &p.to).map(|()| Empty {})).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_without_empty_optional_fields() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f"), "").unwrap();
        let l = local::list(dir.path().to_str().unwrap()).unwrap();
        let v = serde_json::to_value(WireEntry::from(&l.entries[0])).unwrap();
        let mut keys: Vec<_> = v.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["isDir", "modTime", "mode", "name", "octal", "size"]);
    }
}
