#!/usr/bin/env python3
"""Offline staging boundary: no live database is ever replaced."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[2]
CORE = REPO / "core/target/debug/stratum-core"
TOOL = REPO / "tools/sqlite-restore-stage.py"
SCHEMA = (REPO / "core/src/db/schema.sql").read_text()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot(path, extra=""):
    with sqlite3.connect(path) as db:
        db.executescript(SCHEMA)
        db.execute("INSERT INTO groups VALUES ('lab')")
        db.execute("INSERT INTO devices(id,group_id) VALUES ('pc','lab')")
        db.execute("INSERT INTO identities VALUES (?,'pc','agent','lab')", (b"x"*32,))
        db.execute("INSERT INTO batches VALUES (1,'admin','old-request','lab','{\"type\":\"inventory\"}')")
        db.execute("INSERT INTO tasks(batch_id,device_id,status,attempt,detail) VALUES (1,'pc','applied',1,'historical')")
        # The historical receipt has an explicit timestamp; system SQLite
        # may predate unixepoch(), unlike the bundled core SQLite.
        db.execute("INSERT INTO events(group_id,actor,event,object,attempt,at) VALUES ('lab','agent/pc','task.applied','1',1,1)")
        db.executescript(extra)
        db.commit()
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.close()
    path.chmod(0o400)


def call(source, output, *, digest=None, want=None):
    before = sha(source.resolve())
    before_mode = source.resolve().stat().st_mode
    r = subprocess.run([sys.executable,TOOL,"--core",CORE,"--expected-sha256",digest or before,
                        source,output],capture_output=True,text=True,timeout=30)
    assert sha(source.resolve()) == before and source.resolve().stat().st_mode == before_mode
    if want:
        assert r.returncode != 0 and not r.stdout and want in r.stderr, (r.returncode,r.stderr)
        return
    assert r.returncode == 0, r.stderr
    receipt = json.loads(r.stdout)
    assert receipt["source_sha256"] == receipt["staged_sha256"] == before
    assert receipt["activated"] is False
    assert receipt["schema_version"] in (0,1) and receipt["pending_tasks"] == 0
    assert output.stat().st_mode & 0o777 == 0o700
    staged = output / "snapshot.sqlite"
    assert staged.stat().st_mode & 0o777 == 0o400
    assert staged.stat().st_ino != source.stat().st_ino
    assert sha(staged) == before
    assert not any(x in r.stdout for x in ("old-request","historical","lab","pc"))
    assert list(output.iterdir()) == [staged]


def scenario(work):
    src=work/"source.sqlite"
    snapshot(src)
    out=work/"stage"
    call(src,out)
    version_one=work/"version-one.sqlite"
    snapshot(version_one,"PRAGMA user_version=1;")
    call(version_one,work/"version-one-stage")
    optimized=work/"optimized.sqlite"
    snapshot(optimized,"CREATE INDEX devices_by_group ON devices(group_id COLLATE BINARY,id COLLATE BINARY);")
    call(optimized,work/"optimized-stage")
    bad_index=work/"bad-index.sqlite"
    snapshot(bad_index,"CREATE INDEX devices_by_group ON devices(id,group_id);")
    call(bad_index,work/"bad-index-stage",want="snapshot check refused")
    assert not (work/"bad-index-stage").exists()
    extra_index=work/"extra-index.sqlite"
    snapshot(extra_index,"CREATE INDEX other_device_idx ON devices(group_id);")
    call(extra_index,work/"extra-index-stage",want="canonical schema")
    assert not (work/"extra-index-stage").exists()
    missing_index=work/"missing-index.sqlite"
    snapshot(missing_index,"DROP INDEX tasks_by_device;")
    call(missing_index,work/"missing-index-stage",want="canonical schema")
    assert not (work/"missing-index-stage").exists()

    call(src,out,want="destination already exists")
    assert sha(out/"snapshot.sqlite")==sha(src)
    call(src,work/"bad-pin",digest="0"*64,want="SHA-256 pin mismatch")
    assert not (work/"bad-pin").exists()
    for name,extra,reason in [
        ("queued","UPDATE tasks SET status='queued',attempt=0","nonterminal task"),
        ("leased","UPDATE tasks SET status='leased',lease_until=1","nonterminal task"),
        ("unexpected","CREATE TABLE surprise(value TEXT)","canonical schema"),
        ("trigger","CREATE TRIGGER hidden AFTER UPDATE ON tasks BEGIN SELECT 1; END","canonical schema"),
        ("v2",(REPO/"deploy/rollout-schema-sqlite.sql").read_text(),"only v0/v1"),
    ]:
        path=work/f"{name}.sqlite";snapshot(path,extra)
        dest=work/f"{name}-stage";call(path,dest,want=reason)
        assert not dest.exists()
    migration_names=("rollout-schema-sqlite.sql","rollout-stage-schema-sqlite.sql",
                     "rollout-probe-schema-sqlite.sql","recovery-schema-sqlite.sql",
                     "recovery-health-schema-sqlite.sql","service-operations-schema-sqlite.sql")
    latest=work/"v7-active-epoch.sqlite"
    snapshot(latest,"\n".join((REPO/"deploy"/name).read_text() for name in migration_names)
             +"\nINSERT INTO service_operation_epochs(id,started_at) VALUES ('"+("1"*32)+"',1);")
    call(latest,work/"v7-stage",want="only v0/v1")
    assert not (work/"v7-stage").exists()
    bad=work/"not-db.sqlite";bad.write_bytes(b"junk");bad.chmod(0o400)
    call(bad,work/"junk-stage",want="snapshot check refused")
    link=work/"source-link";link.symlink_to(src)
    call(link,work/"link-stage",want="unsafe snapshot")
    hard=work/"source-hard";os.link(src,hard)
    call(src,work/"hard-stage",want="unsafe snapshot")
    hard.unlink()
    src.chmod(0o600)
    call(src,work/"writable-stage",want="unsafe snapshot")
    src.chmod(0o400)
    sidecar=Path(str(src)+"-wal");sidecar.symlink_to(work/"absent")
    call(src,work/"sidecar-stage",want="unsafe snapshot")
    sidecar.unlink()
    parent=work/"linked-parent";parent.symlink_to(work,target_is_directory=True)
    call(src,parent/"stage-2",want="unsafe destination parent")
    assert not (work/"stage-2").exists()
    existing=work/"destination-link";existing.symlink_to(work/"absent",target_is_directory=True)
    call(src,existing,want="destination already exists")
    assert existing.is_symlink()
    print("PASS: exact private nonactivating staging; pin/schema/pending/overwrite/link refusals")


if __name__=="__main__":
    assert os.getuid()!=0
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="restore-stage-",dir=REPO/"core/target") as d:
        scenario(Path(d))
