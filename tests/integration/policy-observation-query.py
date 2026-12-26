#!/usr/bin/env python3
"""Cross-version SQLite receipt semantics; report system planner costs for diagnostics.

The enforced VM-step budget lives in the Rust test using the bundled production
SQLite engine. Python SQLite versions can choose different execution plans.
"""
import json
from pathlib import Path
import re
import sqlite3

ROOT = Path(__file__).resolve().parents[2]
BASELINE = (ROOT / "tests/fixtures/policy-observations-baseline.sqlite.sql").read_text()


def current_query():
    source = ROOT / "core/src/api/storage.rs"
    body = source.read_text().split("fn policy_observations(", 1)[1]
    include = re.search(r'include_str!\("([^"]+)"\)', body.split("let mut rows", 1)[0])
    if include:
        return (source.parent / include.group(1)).read_text()
    # Support checking the pre-extraction implementation too.
    return re.search(r'let mut query = db.prepare\(\s*"(.*?)",\s*\)\?', body, re.S).group(1)


def fixture(history):
    db = sqlite3.connect(":memory:")
    db.executescript((ROOT / "core/src/db/schema.sql").read_text())
    db.execute("INSERT INTO groups VALUES ('lab'),('other'),('empty')")
    db.executemany("INSERT INTO devices VALUES (?,'lab',1)",
                   [(f"pc{i:03}",) for i in range(32)] + [("unobserved",)])
    db.execute("INSERT INTO devices VALUES ('foreign','other',2)")
    db.executemany("INSERT INTO batches VALUES (?,'fixture',?,'lab',?)",
                   [(i, str(i), json.dumps({"type": "inventory"})) for i in range(1, history+1)])
    tasks = [(i*32+j+1, i+1, f"pc{j:03}") for i in range(history) for j in range(32)]
    db.executemany("INSERT INTO tasks(id,batch_id,device_id,status,attempt,detail) "
                   "VALUES (?,?,?,'applied',1,'{}')", tasks)
    db.executemany("INSERT INTO events(group_id,actor,event,object,attempt,at) "
                   "VALUES ('lab',?,'task.applied',?,1,5)",
                   [(f"agent/{dev}", str(task)) for task, _, dev in tasks])
    db.commit()
    return db


def measure(db, query):
    operations = 0
    def tick():
        nonlocal operations
        operations += 100
        return 0
    db.set_progress_handler(tick, 100)
    try:
        return db.execute(query, ("lab",)).fetchall(), operations
    finally:
        db.set_progress_handler(None, 0)


def add_semantic_cases(db):
    db.executescript("""
        UPDATE tasks SET detail='late' WHERE id=1;
        INSERT INTO batches VALUES
          (101000,'fixture','failed','lab','{"type":"inventory"}'),
          (101001,'fixture','unrelated','lab','{"type":"os_release"}'),
          (101002,'fixture','foreign','other','{"type":"inventory"}');
        INSERT INTO tasks(id,batch_id,device_id,status,attempt,detail) VALUES
          (101000,101000,'pc000','failed',1,'failed'),
          (101001,101001,'pc000','applied',1,'unrelated'),
          (101002,101002,'pc000','applied',1,'foreign');
        INSERT INTO events(group_id,actor,event,object,attempt,at) VALUES
          ('lab','agent/pc000','task.applied','1',1,100),
          ('lab','agent/pc000','task.applied','01',1,101),
          ('lab','agent/pc000','task.applied','1',2,102),
          ('lab','agent/pc000','task.applied','invalid',1,102),
          ('lab','agent/pc000','task.applied','99999999999999999999999999999',1,102),
          ('lab','agent/pc000','task.applied','1',NULL,103),
          ('lab','agent/pc001','task.applied','1',1,104),
          ('other','agent/pc000','task.applied','1',1,105),
          ('lab','agent/pc000','task.failed','1',1,106),
          ('lab','agent/pc000','task.applied','101000',1,107),
          ('lab','agent/pc000','task.applied','101001',1,108),
          ('lab','agent/pc000','task.applied','101002',1,109);
        DELETE FROM events WHERE actor='agent/pc002';
    """)


def semantics(query):
    with fixture(2) as db:
        add_semantic_cases(db)
        db.execute("PRAGMA query_only=ON")
        before = list(db.iterdump())
        for group in ("lab", "other", "empty", "missing"):
            assert db.execute(query, (group,)).fetchall() == db.execute(BASELINE, (group,)).fetchall(), group
        rows = dict((row[0], row[1:]) for row in db.execute(query, ("lab",)))
        assert rows["pc000"] == (1, 100, "late")
        assert rows["pc002"] == (1, None, None)
        assert rows["unobserved"] == (1, None, None)
        assert list(db.iterdump()) == before


def main():
    query = current_query()
    semantics(query)
    for history in (10, 50):
        with fixture(history) as db:
            db.execute("PRAGMA query_only=ON")
            old_rows, old_steps = measure(db, BASELINE)
            new_rows, new_steps = measure(db, query)
            assert old_rows == new_rows
            print(f"SQLite {sqlite3.sqlite_version} 32 devices x {history}: VM ≈ {old_steps:,} -> {new_steps:,}")
    print("PASS: receipt semantics; system SQLite planner steps are diagnostic only")


if __name__ == "__main__":
    main()
