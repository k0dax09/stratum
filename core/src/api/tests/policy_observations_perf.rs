//! Policy receipt performance regression on the same bundled SQLite used by core.
use rusqlite::{params, types::Value, Connection, StatementStatus};

const BASELINE: &str =
    include_str!("../../../../tests/fixtures/policy-observations-baseline.sqlite.sql");
const CURRENT: &str = include_str!("../storage/sql/policy_observations.sqlite.sql");

fn fixture(history: i64) -> Connection {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(crate::db::SQLITE_SCHEMA).unwrap();
    let tx = db.transaction().unwrap();
    tx.execute("INSERT INTO groups VALUES ('lab')", []).unwrap();
    for device in 0..32 {
        tx.execute(
            "INSERT INTO devices VALUES (?1,'lab',1)",
            [format!("pc{device:03}")],
        )
        .unwrap();
    }
    tx.execute("INSERT INTO devices VALUES ('unobserved','lab',1)", [])
        .unwrap();
    for cycle in 0..history {
        let batch = cycle + 1;
        tx.execute(
            "INSERT INTO batches VALUES (?1,'fixture',?2,'lab',?3)",
            params![batch, batch.to_string(), r#"{"type":"inventory"}"#],
        )
        .unwrap();
        for device in 0..32 {
            let id = cycle * 32 + device + 1;
            let device_id = format!("pc{device:03}");
            tx.execute(
                "INSERT INTO tasks(id,batch_id,device_id,status,attempt,detail) VALUES (?1,?2,?3,'applied',1,'{}')",
                params![id, batch, device_id],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO events(group_id,actor,event,object,attempt,at) VALUES ('lab',?1,'task.applied',?2,1,5)",
                params![format!("agent/{device_id}"), id.to_string()],
            )
            .unwrap();
        }
    }
    tx.commit().unwrap();
    db
}

fn measure(db: &Connection, sql: &str) -> (Vec<Vec<Value>>, i32) {
    let mut stmt = db.prepare(sql).unwrap();
    let rows = stmt
        .query_map(["lab"], |row| {
            (0..4)
                .map(|i| row.get(i))
                .collect::<rusqlite::Result<Vec<Value>>>()
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    (rows, stmt.get_status(StatementStatus::VmStep))
}

#[test]
fn bundled_sqlite_policy_observation_history_scan_is_subquadratic() {
    let mut steps = Vec::new();
    for history in [10, 50] {
        let db = fixture(history);
        db.execute_batch("PRAGMA query_only=ON").unwrap();
        let before = db.total_changes();
        let (expected, baseline) = measure(&db, BASELINE);
        let (actual, current) = measure(&db, CURRENT);
        assert_eq!(actual, expected);
        assert_eq!(actual.len(), 33);
        assert_eq!(db.total_changes(), before);
        println!(
            "Bundled SQLite {} 32 devices x {history}: VM {baseline} -> {current}",
            rusqlite::version()
        );
        assert!(
            i64::from(current) <= 100 * 32 * history + 8000,
            "{history}: {current}"
        );
        assert!(
            i64::from(current) * 5 <= i64::from(baseline) * 6,
            "{history}: {baseline} -> {current}"
        );
        steps.push(current);
    }
    assert!(steps[1] <= steps[0] * 8, "{steps:?}");
}
