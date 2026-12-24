#!/usr/bin/env python3
"""Opt-in local real old/new agent upgrade evidence, no module invocation.
Explicit binary paths; signed disposable artifacts and HTTPS SQLite only.
"""
import argparse
import hashlib
import json
import os
import sqlite3
from pathlib import Path
import subprocess
import tempfile

from artifact_fixture import Stand, REPO
from signed_fixture import prepare_module_releases


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def scenario(stand, legacy, current, releases, artifact):
    admin, modules = stand.admin.request, stand.modules.request
    del stand.agent_env["STRATUM_CORE_AGENT_TOKEN"]
    stand.agent_env.update(STRATUM_CORE_MODULE_UPDATE_GRANT="module.update",
                           STRATUM_CORE_MODULE_UPDATE_ALLOWLIST="probe")
    inventory = {"group": "lab", "action": {"type": "inventory"}}
    successful = []

    def run_agent(binary):
        result = subprocess.run([binary, "agent-once"], env=stand.agent_env,
                                capture_output=True, timeout=20)
        assert result.returncode == 0, ("agent-once failed", binary.name, result.returncode)

    def completed(batch):
        task = batch["task_ids"][0]
        rows = admin("GET", "/v1/tasks", 200,
                     path=f"/v1/tasks?group=lab&batch_id={batch['batch_id']}")
        assert len(rows) == 1 and rows[0]["id"] == task
        assert rows[0]["status"] == "applied" and rows[0]["attempt"] == 1, (
            task, rows[0]["status"], rows[0]["attempt"])
        successful.append(task)
        return task

    def refresh(binary, key, modern):
        batch = admin("POST", "/v1/tasks", 201, body=inventory, key=key)
        run_agent(binary)
        completed(batch)
        card = admin("GET", "/v1/devices/{id}", 200, path="/v1/devices/pc?group=lab")
        observed = card["last_inventory"]
        assert observed["module_install_protocol"] == 1
        assert observed["module_lifecycle_protocol"] == 1
        if modern:
            assert observed["artifact_retry_protocol"] == 1
        else:
            assert "artifact_retry_protocol" not in observed
        return card

    def pin(version):
        return {"version": version, "sha256": releases[version]["release"]["sha256"]}

    def install(status, key, version):
        return modules("POST", "/v1/modules/install", status, key=key,
                       body={"group": "lab", "id": "probe", "expected_devices": ["pc"],
                             **pin(version)})

    def update(status, key, old, new):
        return modules("POST", "/v1/modules/replace", status, key=key,
                       body={"group": "lab", "id": "probe", "expected_devices": ["pc"],
                             **pin(new), "previous": pin(old), "restore": False})

    def observe(wanted_task, version, source):
        value = modules("GET", "/v1/modules/observations", 200,
                        path="/v1/modules/observations?group=lab&id=probe")
        assert [item["id"] for item in value["items"]] == ["pc"]
        item = value["items"][0]
        assert item["latest_task"] == {"id": wanted_task, "status": "applied"}
        observation = item["observation"]
        assert observation["task_id"] == wanted_task and observation["state"] == "installed"
        assert observation["source"] == source
        assert {k: observation[k] for k in ("version", "sha256")} == pin(version)
        assert (stand.work / "installed/probe/module").read_bytes() == artifact
        assert json.loads((stand.work / "installed/probe/release.json").read_text()) == releases[version]

    stand.start()
    admin("POST", "/v1/groups", 201, body={"id": "lab"})
    invitation = admin("POST", "/v1/invitations", 201,
                       body={"device": "pc", "group": "lab", "ttl_seconds": 600})["token"]
    result = subprocess.run([legacy, "agent-enroll"], env=stand.agent_env,
                            input=(invitation + "\n").encode(), capture_output=True, timeout=20)
    assert result.returncode == 0, ("legacy enrollment failed", result.returncode)
    db = stand.work / "agent.sqlite"
    assert db.is_file() and db.stat().st_mode & 0o777 == 0o600
    inode = db.stat().st_ino

    def identity():
        with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
            server, token, confirmed = conn.execute(
                "SELECT server,token,confirmed FROM enrollment WHERE singleton=1").fetchone()
        assert confirmed == 1 and len(token) == 64
        return server, hashlib.sha256(token.encode()).digest()

    enrolled = identity()
    refresh(legacy, "old-inventory", False)
    first = install(201, "old-install", "1.0.0")
    run_agent(legacy)
    observe(completed(first), "1.0.0", "module_install")
    assert db.stat().st_ino == inode and identity() == enrolled
    print("PASS old stock agent enrollment, inventory and signed install under legacy default", flush=True)

    refresh(current, "upgrade-inventory", True)
    second = update(201, "new-replace", "1.0.0", "2.0.0")
    run_agent(current)
    observe(completed(second), "2.0.0", "module_replace")
    assert db.stat().st_ino == inode and identity() == enrolled
    assert install(200, "old-install", "1.0.0") == first
    print("PASS upgrade same credential/SQLite inode/store; exact replacement and historical replay", flush=True)

    stand.stop()
    stand.start("1")
    refresh(legacy, "downgrade-inventory", False)
    before = admin("GET", "/v1/tasks", 200, path="/v1/tasks?group=lab")
    update(409, "old-bounded-refused", "2.0.0", "3.0.0")
    assert admin("GET", "/v1/tasks", 200, path="/v1/tasks?group=lab") == before
    observe(second["task_ids"][0], "2.0.0", "module_replace")
    print("PASS bounded mode refuses legacy observation before dispatch; ordinary inventory works", flush=True)

    refresh(current, "reupgrade-inventory", True)
    third = update(201, "modern-bounded-replace", "2.0.0", "3.0.0")
    run_agent(current)
    observe(completed(third), "3.0.0", "module_replace")
    assert db.stat().st_ino == inode and identity() == enrolled
    events = admin("GET", "/v1/events", 200, path="/v1/events?group=lab")
    applied = [ev for ev in events if ev["event"] == "task.applied"]
    assert sorted(int(ev["object"]) for ev in applied) == sorted(successful)
    assert len(successful) == 7 and all(ev["attempt"] == 1 and ev["actor"] == "agent/pc" for ev in applied)
    print("PASS modern inventory reopens bounded dispatch; seven exact accepted tasks/audits, no invocation", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--legacy-binary", required=True, type=Path)
    parser.add_argument("--current-binary", required=True, type=Path)
    args = parser.parse_args()
    legacy = args.legacy_binary.resolve(strict=True)
    current = args.current_binary.resolve(strict=True)
    if os.getuid() == 0 or not __debug__:
        parser.error("requires an unprivileged user, assertions enabled")
    hashes = [digest(binary) for binary in (legacy, current)]
    if hashes[0] == hashes[1] or not all(os.access(b, os.X_OK) for b in (legacy, current)):
        parser.error("requires distinct executable binaries")
    print(json.dumps({"legacy_sha256": hashes[0], "current_sha256": hashes[1],
                      "platform": "same-host Linux, SQLite, pinned loopback HTTPS"}), flush=True)
    with tempfile.TemporaryDirectory(prefix="mixed-version-", dir=REPO / "core/target") as directory:
        work = Path(directory)
        publisher, releases, artifact = prepare_module_releases(work, ("1.0.0", "2.0.0", "3.0.0"))
        stand = Stand(work, publisher, current)
        try:
            scenario(stand, legacy, current, releases, artifact)
        finally:
            stand.stop()


if __name__ == "__main__":
    main()
