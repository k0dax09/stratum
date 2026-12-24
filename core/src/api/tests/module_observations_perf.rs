//! Read-only query-plan regression against the bundled SQLite engine.
use rusqlite::{params, types::Value, Connection, StatementStatus};

const BASELINE: &str =
    include_str!("../../../../tests/fixtures/module-observations-baseline.sqlite.sql");
const CURRENT: &str = include_str!("../storage/sql/module_observations.sqlite.sql");

fn fixture(history: i64) -> Connection {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(crate::db::SQLITE_SCHEMA).unwrap();
    let tx = db.transaction().unwrap();
    tx.execute("INSERT INTO groups VALUES ('lab')", []).unwrap();
    for device in 0..128 {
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
            "INSERT INTO batches(id,actor,request_key,group_id,action) VALUES (?1,'fixture',?2,'lab',?3)",
            params![batch,batch.to_string(),r#"{"type":"module_status","id":"probe"}"#],
        ).unwrap();
        for device in 0..128 {
            let id = cycle * 128 + device + 1;
            let device_id = format!("pc{device:03}");
            tx.execute(
                "INSERT INTO tasks(id,batch_id,device_id,status,attempt,detail) VALUES (?1,?2,?3,'applied',1,'fixture')",
                params![id,batch,device_id],
            ).unwrap();
            tx.execute(
                "INSERT INTO events(group_id,actor,event,object,attempt,at) VALUES ('lab',?1,'task.applied',?2,1,5)",
                params![format!("agent/{device_id}"),id.to_string()],
            ).unwrap();
        }
    }
    tx.commit().unwrap();
    db
}

fn query(db: &Connection, sql: &str, device: Option<&str>) -> (Vec<Vec<Value>>, i32) {
    let mut stmt = db.prepare(sql).unwrap();
    let data = stmt
        .query_map(params!["lab", "probe", device], |row| {
            (0..8)
                .map(|index| row.get(index))
                .collect::<rusqlite::Result<Vec<Value>>>()
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    (data, stmt.get_status(StatementStatus::VmStep))
}

#[test]
fn bundled_sqlite_module_observations_history_scan_is_subquadratic() {
    let mut current_steps = Vec::new();
    let mut group_steps = Vec::new();
    for history in [20, 200] {
        let db = fixture(history);
        let before = db.total_changes();
        for device in [Some("pc001"), Some("unobserved"), None] {
            // Measuring the old full 128-device×200-history query would add
            // hundreds of millions of instructions to ordinary CI runs.
            if device.is_none() && history == 200 {
                let (actual, current) = query(&db, CURRENT, device);
                assert_eq!(actual.len(), 129);
                for (index, row) in actual[..128].iter().enumerate() {
                    let task_id = (history - 1) * 128 + index as i64 + 1;
                    assert_eq!(row[2], Value::Integer(task_id));
                    assert_eq!(row[4], Value::Integer(task_id));
                }
                assert_eq!(actual[128][0], Value::Text("unobserved".into()));
                assert_eq!(actual[128][2], Value::Null);
                println!(
                    "SQLite {} {history} full group: VM {current}",
                    rusqlite::version()
                );
                group_steps.push(current);
                continue;
            }
            let (expected, baseline) = query(&db, BASELINE, device);
            let (actual, current) = query(&db, CURRENT, device);
            assert_eq!(actual, expected);
            println!(
                "SQLite {} {history} {device:?}: VM {baseline} -> {current}",
                rusqlite::version()
            );
            if device == Some("unobserved") {
                assert!(current <= 10_000.max(baseline * 8));
            } else {
                assert!(current > 0 && current * 4 < baseline);
                if device.is_some() {
                    current_steps.push(current);
                } else {
                    group_steps.push(current);
                }
            }
        }
        assert_eq!(db.total_changes(), before);
        if history == 200 {
            // Applied tasks without any matching audit receipt must not imply
            // observed state or rescan the entire group for every task.
            db.execute("DELETE FROM events WHERE actor='agent/pc001'", [])
                .unwrap();
            let before = db.total_changes();
            let (expected, baseline) = query(&db, BASELINE, Some("pc001"));
            let (actual, current) = query(&db, CURRENT, Some("pc001"));
            assert_eq!(actual, expected);
            assert_eq!(actual[0][4], Value::Null);
            println!(
                "SQLite {} {history} applied/no receipt: VM {baseline} -> {current}",
                rusqlite::version()
            );
            assert!(current > 0 && current * 4 < baseline);
            assert_eq!(db.total_changes(), before);
        }
    }
    assert!(current_steps[1] <= current_steps[0] * 15);
    assert!(group_steps[1] <= group_steps[0] * 15);
}
