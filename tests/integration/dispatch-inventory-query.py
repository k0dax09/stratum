#!/usr/bin/env python3
"""Exact latest-inventory parity and SQLite VM-step comparison for dispatch."""
from pathlib import Path
import sqlite3

REPO = Path(__file__).resolve().parents[2]
BASELINE = """SELECT detail FROM tasks JOIN batches ON batches.id = tasks.batch_id
 WHERE device_id = ? AND group_id = ? AND status = 'applied'
 AND json_extract(action, '$.type') = ? ORDER BY tasks.id DESC LIMIT 1"""


def old(db, group):
    rows = []
    for (device,) in db.execute("SELECT id FROM devices WHERE group_id=? ORDER BY id", (group,)):
        db.execute("SELECT last_seen_at FROM devices WHERE id=? AND group_id=?", (device, group)).fetchone()
        db.execute(BASELINE, (device, group, "os_release")).fetchone()
        result = db.execute(BASELINE, (device, group, "inventory")).fetchone()
        rows.append((device, result[0] if result else None))
    return rows


def measure(db, query):
    count = 0
    statements = []
    def progress():
        nonlocal count
        count += 1
        return 0
    db.set_progress_handler(progress, 1)
    db.set_trace_callback(statements.append)
    try:
        result = query()
    finally:
        db.set_progress_handler(None, 0)
        db.set_trace_callback(None)
    return result, count, len(statements)


def main():
    assert __debug__
    current = (REPO / "core/src/api/storage/sql/dispatch_inventory.sqlite.sql").read_text()
    db = sqlite3.connect(":memory:")
    db.executescript((REPO / "core/src/db/schema.sql").read_text())
    db.executescript((REPO / "core/src/db/device_group_index.sql").read_text())
    db.execute("INSERT INTO groups VALUES ('lab'),('other'),('empty')")
    devices = [(f"pc{i:02}",) for i in range(64)]
    db.executemany("INSERT INTO devices VALUES (?,'lab',1)", devices)
    db.execute("INSERT INTO devices VALUES ('foreign','other',1)")
    # Original inventory (some devices missing), later queued/failed/foreign
    # rows must never replace it. An applied NULL is distinct from no task
    # only in history, but exactly the same compatibility input as before.
    batch = 0
    def add(group, action, device, status, detail):
        nonlocal batch
        batch += 1
        db.execute("INSERT INTO batches VALUES (?,?,?,?,?)",
                   (batch, "admin", str(batch), group, '{"type":"'+action+'"}'))
        db.execute("INSERT INTO tasks(batch_id,device_id,status,attempt,detail) VALUES(?,?,?,1,?)",
                   (batch, device, status, detail))
    for i,(device,) in enumerate(devices):
        if i % 5 != 0:
            add("lab","inventory",device,"applied",f"first-{device}")
        if i % 7 == 0:
            add("lab","inventory",device,"applied",None)
        if i % 3 == 0:
            add("lab","inventory",device,"applied",f"newest-{device}")
        add("lab","inventory",device,"failed","failed")
        add("lab","inventory",device,"queued","queued")
        add("other","inventory",device,"applied","foreign-group")
        # Large unrelated applied history; the old OS lookup scans all.
        for j in range(400):
            add("lab","label",device,"applied",str(j))
    add("other","inventory","foreign","applied","other")
    db.execute("PRAGMA query_only=ON")
    for group in ("lab","other","empty","missing"):
        def new():
            roster = db.execute("SELECT id FROM devices WHERE group_id=? ORDER BY id", (group,)).fetchall()
            if not roster:
                return []
            results = db.execute(current, (group,)).fetchall()
            assert [(device,) for device, _ in results] == roster
            return results
        expected, a, old_queries = measure(db, lambda: old(db, group))
        actual, b, new_queries = measure(db, new)
        assert actual == expected, group
        print(f"SQLite {sqlite3.sqlite_version}: {group}, rows={len(actual)}, "
              f"statements {old_queries}->{new_queries}, VM steps {a:,}->{b:,}")
        if group=="lab":
            assert len(actual)==64 and actual[0]==("pc00","newest-pc00")
            assert actual[5]==("pc05",None) and actual[7]==("pc07",None)
            assert old_queries==193 and new_queries==2, (old_queries,new_queries)
            assert b*1.5<a, (a,b)


if __name__=="__main__":
    main()
