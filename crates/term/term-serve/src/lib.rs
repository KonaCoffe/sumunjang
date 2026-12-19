//! The `serve` loop: JSON lines on stdin and stdout between the UI and the core.

mod dispatch;
mod handlers;

pub use dispatch::{Ctx, Empty, Mode, NoParams, Reply, ServeError, Sink, Table, Then, run};
pub use handlers::fs::Files;
pub use handlers::session::Sessions;
pub use handlers::table;
