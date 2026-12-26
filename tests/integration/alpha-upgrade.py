#!/usr/bin/env python3
"""Opt-in previous release ↔ candidate upgrade/rollback evidence.

Uses a disposable HTTPS/SQLite stand, actual enrolled agents and signed
synthetic artifacts. It executes inventory only, never the external module.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile

from artifact_fixture import Stand
from signed_fixture import prepare_module_releases


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def scenario(stand, previous, candidate, candidate_agent, releases, artifact):
    admin, modules = stand.admin.request, stand.modules.request
    del stand.agent_env["STRATUM_CORE_AGENT_TOKEN"]
    stand.agent_env.update(STRATUM_CORE_MODULE_UPDATE_GRANT="module.update",
                           STRATUM_CORE_MODULE_UPDATE_ALLOWLIST="probe")
    server_db = stand.work / "server.sqlite"
    agent_db = stand.work / "agent.sqlite"
    completed_ids = []

    def schema(path):
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as db:
            assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            assert db.execute("PRAGMA foreign_key_check").fetchall() == []
            return (db.execute("PRAGMA application_id").fetchone(),
                    db.execute("PRAGMA user_version").fetchone(),
                    db.execute("SELECT type,name,sql FROM sqlite_schema ORDER BY type,name").fetchall())

    def enrollment():
        with sqlite3.connect(f"file:{agent_db}?mode=ro", uri=True) as db:
            server, token, confirmed = db.execute(
                "SELECT server,token,confirmed FROM enrollment WHERE singleton=1").fetchone()
        assert len(token) == 64 and confirmed == 1
        return server, hashlib.sha256(token.encode()).digest()

    def run_agent(binary):
        out = subprocess.run([binary, "agent-once"], env=stand.agent_env,
                             capture_output=True, timeout=20)
        assert out.returncode == 0, ("agent-once failed", binary.name, out.returncode)

    def inventory(key):
        return admin("POST", "/v1/tasks", 201, key=key,
                     body={"group": "lab", "action": {"type": "inventory"}})

    def task(batch):
        rows = admin("GET", "/v1/tasks", 200,
                     path=f"/v1/tasks?group=lab&batch_id={batch['batch_id']}")
        assert len(rows) == 1 and rows[0]["id"] == batch["task_ids"][0]
        return rows[0]

    def complete(batch, binary):
        run_agent(binary)
        row = task(batch)
        assert row["status"] == "applied" and row["attempt"] == 1, row["status"]
        completed_ids.append(row["id"])
        return row["id"]

    def pin(version):
        return {"version": version, "sha256": releases[version]["release"]["sha256"]}

    def installed(version):
        directory = stand.work / "installed/probe"
        assert (directory / "module").read_bytes() == artifact
        assert json.loads((directory / "release.json").read_text()) == releases[version]

    stand.binary = previous
    stand.start()
    admin("POST", "/v1/groups", 201, body={"id": "lab"})
    invitation = admin("POST", "/v1/invitations", 201, body={
        "device": "pc", "group": "lab", "ttl_seconds": 600})["token"]
    result = subprocess.run([previous, "agent-enroll"], env=stand.agent_env,
                            input=(invitation + "\n").encode(), capture_output=True, timeout=20)
    assert result.returncode == 0, ("previous enrollment failed", result.returncode)
    identity = enrollment()
    inode_pair = (server_db.stat().st_ino, agent_db.stat().st_ino)
    initial_schema = (schema(server_db), schema(agent_db))

    def assert_state():
        assert (server_db.stat().st_ino, agent_db.stat().st_ino) == inode_pair
        assert enrollment() == identity
        assert (schema(server_db), schema(agent_db)) == initial_schema
        assert agent_db.stat().st_mode & 0o777 == 0o600

    complete(inventory("alpha1-inventory"), previous)
    first = modules("POST", "/v1/modules/install", 201, key="alpha1-install",
                    body={"group": "lab", "id": "probe", "expected_devices": ["pc"], **pin("1.0.0")})
    complete(first, previous)
    installed("1.0.0")
    pending = inventory("queued-before-upgrade")
    assert task(pending)["status"] == "queued"
    assert_state()
    print("PASS previous release enrollment, real inventory, signed install and prepared queue", flush=True)

    stand.stop()
    stand.binary = candidate
    stand.start()
    assert_state()
    assert task(pending)["status"] == "queued"
    complete(pending, previous)  # old agent against upgraded server
    complete(inventory("alpha2-inventory"), candidate_agent)  # reuse saved enrollment
    second = modules("POST", "/v1/modules/replace", 201, key="alpha2-replace",
                     body={"group": "lab", "id": "probe", "expected_devices": ["pc"],
                           **pin("2.0.0"), "previous": pin("1.0.0"), "restore": False})
    complete(second, candidate_agent)
    installed("2.0.0")
    assert_state()
    print("PASS upgrade reused both DBs, credential, old queued assignment and updated signed module", flush=True)

    stand.stop()
    stand.binary = previous
    stand.start()
    assert_state()
    complete(inventory("new-agent-old-server"), candidate_agent)
    complete(inventory("old-agent-old-server"), previous)
    installed("2.0.0")
    assert_state()
    print("PASS previous server and previous agent can reopen candidate-written data", flush=True)

    stand.stop()
    stand.binary = candidate
    stand.start()
    complete(inventory("candidate-reupgrade"), candidate_agent)
    assert_state()
    installed("2.0.0")
    tasks = admin("GET", "/v1/tasks", 200, path="/v1/tasks?group=lab")
    assert sorted(row["id"] for row in tasks) == sorted(completed_ids)
    assert all(row["status"] == "applied" and row["attempt"] == 1 for row in tasks)
    events = admin("GET", "/v1/events", 200, path="/v1/events?group=lab")
    applied = [ev for ev in events if ev["event"] == "task.applied"]
    assert sorted(int(ev["object"]) for ev in applied) == sorted(completed_ids)
    assert all(ev["attempt"] == 1 and ev["actor"] == "agent/pc" for ev in applied)
    print(f"PASS reupgrade: {len(tasks)} exact tasks and audit receipts, same schemas and enrollment", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous-binary", required=True, type=Path)
    parser.add_argument("--candidate-binary", required=True, type=Path)
    parser.add_argument("--candidate-agent-binary", type=Path,
                        help="optional separate candidate agent; server still uses --candidate-binary")
    args = parser.parse_args()
    previous, candidate = (args.previous_binary.resolve(strict=True), args.candidate_binary.resolve(strict=True))
    candidate_agent = args.candidate_agent_binary.resolve(strict=True) if args.candidate_agent_binary else candidate
    hashes = [digest(binary) for binary in (previous, candidate, candidate_agent)]
    if os.getuid() == 0 or not __debug__ or hashes[0] == hashes[1] or not all(os.access(b, os.X_OK) for b in (previous, candidate, candidate_agent)):
        parser.error("requires unprivileged user, assertions enabled, and distinct executable binaries")
    print(json.dumps({"previous_sha256": hashes[0], "candidate_sha256": hashes[1],
                      "candidate_agent_sha256": hashes[2],
                      "scope": "same-host HTTPS/SQLite, no module invocation or native package upgrade"}), flush=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="stratum-alpha-upgrade-") as directory:
        work = Path(directory)
        publisher, releases, artifact = prepare_module_releases(work, ("1.0.0", "2.0.0"))
        stand = Stand(work, publisher, previous)
        try:
            scenario(stand, previous, candidate, candidate_agent, releases, artifact)
        finally:
            stand.stop()


if __name__ == "__main__":
    main()
