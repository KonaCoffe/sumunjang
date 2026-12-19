//! `protocol.schema`.

use term_model::{ProtocolInfo, describe};

use crate::dispatch::{Ctx, Mode, NoParams, ServeError, Table};

pub fn register(t: &mut Table) {
    t.add("protocol.schema", Mode::Inline, schema);
}

async fn schema(_: Ctx, _: NoParams) -> Result<&'static [ProtocolInfo], ServeError> {
    Ok(describe())
}
