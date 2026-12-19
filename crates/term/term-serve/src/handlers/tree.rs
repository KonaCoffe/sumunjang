//! `tree.*`. Every mutation runs on a copy that is saved before it replaces the live tree, so
//! a failed write leaves memory and disk agreeing.

use std::sync::{Mutex, PoisonError};

use term_model::Node;
use term_store::{Store, StoreError};
use serde::Deserialize;

use crate::dispatch::{Ctx, Empty, Mode, NoParams, ServeError, Table};

pub fn register(t: &mut Table) {
    t.add("tree.get", Mode::Inline, get);
    t.add("tree.add", Mode::Inline, add);
    t.add("tree.update", Mode::Inline, update);
    t.add("tree.move", Mode::Inline, move_node);
    t.add("tree.remove", Mode::Inline, remove);
    t.add("tree.export", Mode::Inline, export);
    t.add("tree.import", Mode::Inline, import);
}

fn lock(store: &Mutex<Store>) -> std::sync::MutexGuard<'_, Store> {
    store.lock().unwrap_or_else(PoisonError::into_inner)
}

fn mutate<T>(
    store: &Mutex<Store>,
    f: impl FnOnce(&mut Store) -> Result<T, StoreError>,
) -> Result<T, ServeError> {
    let mut live = lock(store);
    let mut draft = live.clone();
    let out = f(&mut draft)?;
    draft.save()?;
    *live = draft;
    Ok(out)
}

async fn get(ctx: Ctx, _: NoParams) -> Result<Node, ServeError> {
    Ok(lock(&ctx.store).root.clone())
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct AddParams {
    parent_id: String,
    node: Option<Node>,
}

async fn add(ctx: Ctx, p: AddParams) -> Result<Node, ServeError> {
    let node = p.node.ok_or("node is required")?;
    mutate(&ctx.store, |s| {
        let id = s.add(&p.parent_id, node)?;
        Ok(s.root.find(&id).expect("just added").clone())
    })
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct UpdateParams {
    node: Option<Node>,
}

async fn update(ctx: Ctx, p: UpdateParams) -> Result<Node, ServeError> {
    let node = p.node.ok_or("node is required")?;
    mutate(&ctx.store, |s| s.update(node))
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct MoveParams {
    id: String,
    parent_id: String,
    /// Where among the folder's children; the end when absent.
    index: Option<usize>,
}

async fn move_node(ctx: Ctx, p: MoveParams) -> Result<Empty, ServeError> {
    mutate(&ctx.store, |s| s.move_node(&p.id, &p.parent_id, p.index))?;
    Ok(Empty {})
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct RemoveParams {
    id: String,
}

async fn remove(ctx: Ctx, p: RemoveParams) -> Result<Empty, ServeError> {
    mutate(&ctx.store, |s| s.remove(&p.id))?;
    Ok(Empty {})
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ExportParams {
    path: String,
}

async fn export(ctx: Ctx, p: ExportParams) -> Result<Empty, ServeError> {
    lock(&ctx.store)
        .export(&p.path)?;
    Ok(Empty {})
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ImportParams {
    path: String,
    folder: String,
}

async fn import(ctx: Ctx, p: ImportParams) -> Result<Empty, ServeError> {
    let folder = if p.folder.is_empty() {
        "Imported"
    } else {
        &p.folder
    };
    mutate(&ctx.store, |s| s.import(&p.path, folder))?;
    Ok(Empty {})
}
