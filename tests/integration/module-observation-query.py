#!/usr/bin/env python3
"""Measure exact old/new SQL on generated history; no DB file or network."""
import json
from pathlib import Path
import sqlite3
import time

REPO = Path(__file__).resolve().parents[2]
# Frozen pre-change implementation: same contract, intentionally slow.
BASELINE = (REPO / "tests/fixtures/module-observations-baseline.sqlite.sql").read_text()


def current_query():
    path = REPO / "core/src/api/storage/sql/module_observations.sqlite.sql"
    return path.read_text()


def fixture(history):
    db = sqlite3.connect(":memory:")
    db.executescript((REPO / "core/src/db/schema.sql").read_text())
    db.execute("INSERT INTO groups VALUES ('lab'),('other'),('empty')")
    db.executemany("INSERT INTO devices VALUES (?,'lab',1)", [(f'pc{i:03}',) for i in range(128)] + [('unobserved',)])
    db.execute("INSERT INTO devices VALUES ('other-pc','other',1)")
    action=json.dumps({"type":"module_status","id":"probe"})
    db.executemany("INSERT INTO batches(id,actor,request_key,group_id,action) VALUES (?,'fixture',?,'lab',?)",
                   [(i,str(i),action) for i in range(1,history+1)])
    tasks=[(i*128+j+1,i+1,f'pc{j:03}') for i in range(history) for j in range(128)]
    db.executemany("INSERT INTO tasks(id,batch_id,device_id,status,attempt,detail) VALUES (?,?,?,'applied',1,'fixture')",tasks)
    db.executemany("INSERT INTO events(group_id,actor,event,object,attempt,at) VALUES ('lab',?,'task.applied',?,1,5)",
                   [(f'agent/{device}',str(task)) for task,_,device in tasks])
    db.commit()
    return db


def measure(db, query, args):
    count=[0]
    def progress():
        count[0]+=100
        return 0
    db.set_progress_handler(progress,100)
    start=time.monotonic()
    try:
        rows=db.execute(query,args).fetchall()
    finally:
        db.set_progress_handler(None,0)
    return rows,count[0],time.monotonic()-start


def validate_rows(db, query):
    # Deliberately late event for task 2 despite newer task IDs; invalid
    # text/numeric aliases, wrong actor/group/attempt and non-applied event
    # must never displace it. Include NULL attempt, a different module, and
    # a failed latest task. The old query is the executable oracle.
    db.executescript("""
        INSERT INTO events(group_id,actor,event,object,attempt,at) VALUES
          ('lab','agent/pc001','task.applied','2',1,117),
          ('lab','agent/pc001','task.applied','02',1,118),
          ('lab','agent/pc001','task.applied','nonnumeric',1,119),
          ('lab','agent/pc001','task.applied','2',NULL,120),
          ('lab','agent/pc001','task.applied','2',2,121),
          ('lab','agent/pc002','task.applied','2',1,122),
          ('other','agent/pc001','task.applied','2',1,123),
          ('lab','agent/pc001','task.failed','2',1,124);
        INSERT INTO batches(id,actor,request_key,group_id,action) VALUES
          (950001,'fixture','failed','lab','{"type":"module_remove","id":"probe"}'),
          (950002,'fixture','other','lab','{"type":"module_status","id":"not-probe"}'),
          (950003,'fixture','install','lab','{"type":"module_install","release":{"release":{"id":"probe"}}}'),
          (950004,'fixture','replace','lab','{"type":"module_replace","release":{"release":{"id":"probe"}}}'),
          (950005,'fixture','flat','lab','{"type":"module_install","release":{"id":"probe"}}'),
          (950006,'fixture','foreign','other','{"type":"module_status","id":"probe"}'),
          (950007,'fixture','other-pc','other','{"type":"module_status","id":"probe"}');
        INSERT INTO tasks(id,batch_id,device_id,status,attempt,detail) VALUES
          (950001,950001,'pc001','failed',1,'failure'),
          (950002,950002,'pc001','applied',1,'other'),
          (950003,950003,'pc002','applied',1,'install'),
          (950004,950004,'pc002','applied',1,'replace'),
          (950005,950005,'pc002','applied',1,'flat'),
          (950006,950006,'pc001','applied',1,'cross-group'),
          (950007,950007,'other-pc','applied',1,'other');
        INSERT INTO events(group_id,actor,event,object,attempt,at)
          VALUES ('lab','agent/pc001','task.applied','950002',1,125),
          ('lab','agent/pc002','task.applied','950004',1,126),
          ('lab','agent/pc002','task.applied','950003',1,127),
          ('lab','agent/pc002','task.applied','950005',1,128),
          ('other','agent/pc001','task.applied','950006',1,129),
          ('other','agent/other-pc','task.applied','950007',1,130);
    """)
    db.execute("PRAGMA query_only=ON")
    before=list(db.iterdump())
    for args in [('lab','probe','pc001'),('lab','probe',None),('lab','probe','unobserved'),
                 ('lab','probe','other-pc'),('lab','not-probe',None),('lab','missing',None),
                 ('other','probe',None),('empty','probe',None),('missing','probe',None)]:
        expected=db.execute(BASELINE,args).fetchall()
        assert db.execute(query,args).fetchall()==expected,args
    observed=db.execute(query,('lab','probe','pc001')).fetchone()
    assert observed[2:6]==(950001,'failed',2,117),observed
    nested=db.execute(query,('lab','probe','pc002')).fetchone()
    assert nested[2:6]==(950004,'applied',950003,127),nested
    assert list(db.iterdump())==before


def main():
    assert __debug__
    query=current_query()
    counts=[]
    group_counts=[]
    for history in (20,100,200):
        with fixture(history) as db:
            db.execute("PRAGMA query_only=ON")
            for device in ('pc001','unobserved',None) if history==20 else ('pc001','unobserved'):
                args=('lab','probe',device)
                old,a,old_time=measure(db,BASELINE,args)
                new,b,new_time=measure(db,query,args)
                assert old==new
                print(f'SQLite {sqlite3.sqlite_version} devices=128 history={history} device={device} rows={len(new)} VM≈{a:,}→{b:,} time={old_time:.4f}→{new_time:.4f}s')
                if device=='pc001':
                    counts.append(b)
                    assert b>0 and b*4<a,(history,a,b)
                elif device is None:
                    group_counts.append(b)
                    assert b>0 and b*4<a,(history,a,b)
                else:
                    assert b<=max(10000,a*8),(history,a,b)
            if history==200:
                rows,b,elapsed=measure(db,query,('lab','probe',None))
                assert len(rows)==129 and rows[-1][0]=='unobserved' and rows[-1][2] is None
                for index,row in enumerate(rows[:128]):
                    assert row[2]==row[4]==(history-1)*128+index+1
                group_counts.append(b)
                print(f'SQLite {sqlite3.sqlite_version} devices=128 history=200 full group current-only rows={len(rows)} VM≈{b:,} time={elapsed:.4f}s')
                print('Old plan:', *(row[3] for row in db.execute('EXPLAIN QUERY PLAN '+BASELINE,('lab','probe','pc001'))),sep='\n')
                print('New plan:', *(row[3] for row in db.execute('EXPLAIN QUERY PLAN '+query,('lab','probe','pc001'))),sep='\n')
                db.execute("PRAGMA query_only=OFF")
                db.execute("DELETE FROM events WHERE actor='agent/pc001'")
                db.execute("PRAGMA query_only=ON")
                old,a,old_time=measure(db,BASELINE,('lab','probe','pc001'))
                new,b,new_time=measure(db,query,('lab','probe','pc001'))
                assert old==new and new[0][4] is None
                assert b>0 and b*4<a,(a,b)
                print(f'SQLite {sqlite3.sqlite_version} 128x200 applied/no receipt VM≈{a:,}→{b:,} time={old_time:.4f}→{new_time:.4f}s')
    # A 10× history increase must not approach the old 100× work growth.
    assert counts[-1]<=counts[0]*15,counts
    assert group_counts[-1]<=group_counts[0]*15,group_counts
    with fixture(2) as db:
        validate_rows(db,query)
    print('PASS: exact row equivalence, receipt-order/actor/object/attempt/group guards, no writes, subquadratic same-fixture VM instructions')


if __name__=='__main__':
    main()
