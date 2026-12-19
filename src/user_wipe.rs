//! Cascading store cleanup for user deletion (issue #131).
//!
//! The operator config file is the user directory; everything else is keyed by
//! the owner name in SQLite. Instead of a hand-maintained list that silently
//! misses a future table, this walks `sqlite_master` and deletes rows from any
//! table carrying a `username` or `owner` column. `sessions` is deleted last so
//! foreign-key cascades still cover rows reached only through a session, and
//! the append-only `audit_log` is never touched (the audit trail must outlive
//! the account it describes).
//!
//! Runs inside one immediate transaction: either all of the user's rows are
//! gone or none are.

use crate::db::Store;
use rusqlite::params;

/// Tables that must survive a user wipe.
const KEEP: &[&str] = &["audit_log"];

pub fn wipe_store(store: &Store, username: &str) -> Result<(), String> {
    let mut conn = store.connection();
    let tables: Vec<String> = {
        let mut statement = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?
    };
    let transaction = conn.transaction().map_err(|error| error.to_string())?;
    for table in &tables {
        if KEEP.contains(&table.as_str()) || table == "sessions" {
            continue;
        }
        let columns: Vec<String> = {
            let mut statement = transaction
                .prepare("SELECT name FROM pragma_table_info(?1)")
                .map_err(|error| error.to_string())?;
            let rows = statement
                .query_map(params![table], |row| row.get::<_, String>(0))
                .map_err(|error| error.to_string())?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?
        };
        for column in ["username", "owner"] {
            if !columns.iter().any(|name| name == column) {
                continue;
            }
            let sql = format!("DELETE FROM \"{table}\" WHERE \"{column}\" = ?1");
            transaction
                .execute(&sql, params![username])
                .map_err(|error| error.to_string())?;
        }
    }
    if tables.iter().any(|table| table == "sessions") {
        transaction
            .execute(
                "DELETE FROM sessions WHERE username = ?1",
                params![username],
            )
            .map_err(|error| error.to_string())?;
    }
    transaction.commit().map_err(|error| error.to_string())
}
