//! Local SQLite state for idempotent device-label assignments.
use crate::contract::{Action, Assignment};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::{error::Error, time::Duration};

pub(super) fn apply(path: &str, assignment: &Assignment) -> Result<String, Box<dyn Error>> {
    if !assignment.action.validate() || assignment.id <= 0 {
        return Err("invalid assignment".into());
    }
    match &assignment.action {
        Action::DeviceLabel { label } => {
            let mut db = Connection::open(path)?;
            db.busy_timeout(Duration::from_secs(5))?;
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS device_label (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    task_id INTEGER NOT NULL,
                    label TEXT NOT NULL
                )",
            )?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let previous = tx
                .query_row("SELECT task_id, label FROM device_label", [], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
                })
                .optional()?;
            if let Some((id, previous_label)) = previous {
                if id > assignment.id || (id == assignment.id && previous_label != *label) {
                    return Err("assignment conflicts with local state".into());
                }
            }
            tx.execute(
                "INSERT INTO device_label (singleton, task_id, label) VALUES (1, ?1, ?2)
                 ON CONFLICT(singleton) DO UPDATE SET task_id = excluded.task_id, label = excluded.label
                 WHERE device_label.task_id < excluded.task_id",
                params![assignment.id, label],
            )?;
            let current: String =
                tx.query_row("SELECT label FROM device_label", [], |row| row.get(0))?;
            tx.commit()?;
            Ok(current)
        }
        _ => Err("expected a device label assignment".into()),
    }
}
