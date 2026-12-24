#!/usr/bin/env python3
"""Read-only detached SQLite backup check with real stock CLI and synthetic data."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
BINARY = REPO / "core/target/debug/stratum-core"
SCHEMA = (REPO / "core/src/db/schema.sql").read_text()
MIGRATIONS = ["rollout-schema-sqlite.sql", "rollout-stage-schema-sqlite.sql",
              "rollout-probe-schema-sqlite.sql", "recovery-schema-sqlite.sql", "recovery-health-schema-sqlite.sql"]
ENV = {key: value for key, value in os.environ.items() if not key.startswith("STRATUM_")}
TABLES = {"groups", "group_packages", "devices", "batches", "tasks", "events",
          "identities", "invitations", "revoked_agent_keys", "key_reissue_invitations"}
AUX = {2: {"rollout_plans"}, 3: {"rollout_stages"}, 4: {"rollout_probes"},
       5: {"recovery_provider_keys", "recovery_challenges", "recovery_proofs"},
       6: {"recovery_health_challenges", "recovery_health_proofs"}}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_snapshot(path, migrations=0, *, wrong_group=False, bad_fk=False, damage_version=None):
    with sqlite3.connect(path) as db:
        db.executescript(SCHEMA)
        db.execute("INSERT INTO groups VALUES ('lab'),('other')")
        db.execute("INSERT INTO devices(id,group_id) VALUES ('pc','lab')")
        db.execute("INSERT INTO identities(digest,id,role,group_id) VALUES (?,'pc','agent','lab')",
                   (b"\x01"*32,))
        db.execute("INSERT INTO batches(actor,request_key,group_id,action) VALUES ('admin','fixture',?,?)",
                   ("other" if wrong_group else "lab", '{"type":"inventory"}'))
        db.execute("INSERT INTO tasks(batch_id,device_id,status,attempt,lease_until) VALUES (1,'pc','leased',1,200)")
        db.commit()
        for filename in MIGRATIONS[:migrations]:
            db.executescript((REPO / "deploy" / filename).read_text())
        if damage_version is not None:
            db.execute(f"PRAGMA user_version={damage_version}")
        if bad_fk:
            db.execute("PRAGMA foreign_keys=OFF")
            db.execute("INSERT INTO devices(id,group_id) VALUES ('broken','not-a-group')")
        db.commit()
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.close()
    assert not any(Path(str(path)+ext).exists() for ext in ("-wal","-shm","-journal"))
    path.chmod(0o400)


def invoke(path, *, valid, version=None, error=None):
    before = sha(path.resolve())
    mode = path.resolve().stat().st_mode & 0o777
    result = subprocess.run([BINARY,"sqlite-snapshot-check",path], env=ENV,
                            capture_output=True, text=True, timeout=15)
    assert sha(path.resolve()) == before and path.resolve().stat().st_mode & 0o777 == mode
    if not valid:
        assert result.returncode != 0, "invalid snapshot accepted"
        assert not result.stdout, "failure printed a success receipt"
        if error is not None:
            assert error in result.stderr, result.stderr
        return
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert set(report) == {"schema_version","source_sha256","size_bytes","table_rows",
                           "outstanding_leases","quick_check","foreign_key_check","binding_check"}
    assert report["schema_version"] == version
    assert report["source_sha256"] == before and report["size_bytes"] == path.stat().st_size
    assert report["outstanding_leases"] == 1
    assert report["quick_check"] == report["foreign_key_check"] == report["binding_check"] == "ok"
    expected = TABLES.union(*(names for introduced,names in AUX.items() if version >= introduced))
    assert set(report["table_rows"]) == expected
    assert report["table_rows"]["devices"] == report["table_rows"]["tasks"] == 1
    assert report["table_rows"]["groups"] == 2
    assert str(path) not in result.stdout and "fixture" not in result.stdout
    assert not any(Path(str(path)+ext).exists() for ext in ("-wal","-shm","-journal"))


def scenario(work):
    original = work / "base.sqlite"
    advanced = work / "копия v5.sqlite"
    make_snapshot(original)
    make_snapshot(advanced, migrations=4)
    invoke(original, valid=True, version=0)
    invoke(advanced, valid=True, version=5)
    health = work / "v6-health.sqlite"
    make_snapshot(health, migrations=5)
    invoke(health, valid=True, version=6)
    legacy = work / "legacy-v1.sqlite"
    make_snapshot(legacy, damage_version=1)
    invoke(legacy, valid=True, version=1)
    for migration_count in (1,2,3):
        previous = work / f"v{migration_count+1}.sqlite"
        make_snapshot(previous, migrations=migration_count)
        invoke(previous,valid=True,version=migration_count+1)

    # The migrator still refuses an outstanding lease before contacting PG.
    result = subprocess.run([BINARY,"migrate-sqlite",original], env=ENV, capture_output=True,
                            text=True, timeout=15)
    assert result.returncode != 0 and "live leases not supported" in result.stderr
    print("PASS actual stock read-only v0–v6 snapshot reports, original bytes/mode unchanged; migration still refuses lease")

    original.chmod(0o600)
    invoke(original, valid=False,error="detached, read-only private SQLite backup")
    original.chmod(0o400)
    sidecar = Path(str(original)+"-wal")
    sidecar.symlink_to(work/"absent")
    invoke(original, valid=False,error="detached, read-only private SQLite backup")
    assert sidecar.is_symlink()
    sidecar.unlink()
    link = work / "link.sqlite"
    link.symlink_to(original)
    invoke(link, valid=False,error="detached, read-only private SQLite backup")
    hardlink = work / "hardlink.sqlite"
    os.link(original,hardlink)
    invoke(original,valid=False,error="detached, read-only private SQLite backup")
    hardlink.unlink()
    invoke(original, valid=True, version=0)
    print("PASS wrong mode, dangling WAL, symlink and hardlink rejected; original remains readable")

    wrong = work / "wrong-group.sqlite"
    make_snapshot(wrong,wrong_group=True)
    invoke(wrong,valid=False,error="inconsistent task binding")
    broken = work / "bad-fk.sqlite"
    make_snapshot(broken,bad_fk=True)
    invoke(broken,valid=False,error="SQLite integrity or foreign-key check failed")
    partial = work / "invalid-v3.sqlite"
    make_snapshot(partial,migrations=1,damage_version=3)
    invoke(partial,valid=False,error="SQLite snapshot version or server schema is inconsistent")
    generated = work / "generated-column.sqlite"
    make_snapshot(generated)
    generated.chmod(0o600)
    with sqlite3.connect(generated) as db:
        db.execute("ALTER TABLE groups ADD COLUMN generated TEXT GENERATED ALWAYS AS (id || 'x') VIRTUAL")
        db.commit()
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.close()
    generated.chmod(0o400)
    invoke(generated, valid=False, error="SQLite snapshot version or server schema is inconsistent")
    foreign_marker = work / "foreign-application-id.sqlite"
    make_snapshot(foreign_marker)
    foreign_marker.chmod(0o600)
    with sqlite3.connect(foreign_marker) as db:
        db.execute("PRAGMA application_id=305419896")
        db.commit()
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.close()
    foreign_marker.chmod(0o400)
    invoke(foreign_marker, valid=False, error="SQLite snapshot version or server schema is inconsistent")
    unrelated = work / "unrelated.sqlite"
    with sqlite3.connect(unrelated) as db:
        db.execute("CREATE TABLE todo(value TEXT)")
    db.close()
    unrelated.chmod(0o400)
    invoke(unrelated,valid=False,error="SQLite snapshot version or server schema is inconsistent")
    damaged = work / "damaged.sqlite"
    damaged.write_bytes(b"not a SQLite file")
    damaged.chmod(0o400)
    invoke(damaged,valid=False)
    print("PASS mismatched groups, FK violation, absent versioned tables, generated column, foreign application marker and unrelated DB rejected read-only")


if __name__ == "__main__":
    if os.getuid()==0 or not __debug__ or not BINARY.is_file():
        raise SystemExit("requires unprivileged assertions and a local postgres-feature debug build")
    with tempfile.TemporaryDirectory(prefix="sqlite-snapshot-",dir=REPO/"core/target") as directory:
        scenario(Path(directory))
