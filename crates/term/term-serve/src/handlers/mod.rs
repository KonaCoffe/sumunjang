//! The method table. Each submodule owns one family of methods and registers it here.

pub(crate) mod fs;
mod local;
mod protocol;
pub(crate) mod session;
mod tree;

use crate::dispatch::Table;

pub fn table() -> Table {
    let mut t = Table::new();
    tree::register(&mut t);
    protocol::register(&mut t);
    local::register(&mut t);
    session::register(&mut t);
    fs::register(&mut t);
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_builds_without_duplicates() {
        table();
    }
}
