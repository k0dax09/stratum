#!/usr/bin/env python3
"""Two separate stock agents; exact reviewed lifecycle roster through real HTTPS.
Only private disposable module stores are changed; no module execution or host effects.
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time

from api_fixture import ContractClient, tls_fixture

REPO = Path(__file__).resolve().parents[2]
CORE = REPO / "core/target/debug/stratum-core"
CLI = REPO / "cli/stratumctl"
CLEAN = {k: v for k, v in os.environ.items() if not k.startswith(("STRATUM_", "PG"))}
CLEAN["NO_PROXY"] = CLEAN["no_proxy"] = "*"
CLEAN["PYTHONDONTWRITEBYTECODE"] = "1"
DEVICES = ("pc-a", "pc-b")
GROUP, MODULE = "lab", "probe"


def checked(args, env=CLEAN, stdin=None, timeout=30):
    result = subprocess.run(list(map(str, args)), env=env, input=stdin, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} exited {result.returncode}: {result.stderr.decode(errors='replace')[-500:]}")
    return result.stdout


def scenario(work):
    tls_fixture(work)
    key = work / "publisher.pem"
    checked(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key])
    public = checked(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"])[-32:].hex()
    catalog = work / "catalog"
    catalog.mkdir(mode=0o700)
    packages = {}
    for version in ("1.0.0", "2.0.0"):
        source = work / ("probe-" + version + ".go")
        # Two distinct static artifacts: no optional Python runtime on cloud
        # agents, and the fixture never invokes the installed programs.
        source.write_text('package main\nimport "fmt"\nfunc main() { fmt.Println("fixture ' + version + '") }\n')
        artifact = work / ("probe-" + version)
        checked(["go", "build", "-trimpath", "-buildvcs=false", "-o", artifact, source],
                {**CLEAN, "CGO_ENABLED":"0", "GOTOOLCHAIN":"local", "GOPROXY":"off", "GOSUMDB":"off"})
        package = work / (version + ".stratummod")
        checked(["python3", REPO/"sdk/pack_release.py", "--id", MODULE, "--version", version,
                 "--publisher", "lab", "--author", "Fixture", "--license", "Apache-2.0",
                 "--schema", "ping", "--platform", "linux-x86_64-static", "--artifact", artifact,
                 "--key", key, "--package", package])
        packages[version] = package, hashlib.sha256(artifact.read_bytes()).hexdigest()
    old = packages["1.0.0"][1]
    new = packages["2.0.0"][1]
    assert old != new
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"https://127.0.0.1:{port}"
    admin = secrets.token_hex(32)
    database = work / "server.sqlite"
    server_env = {**CLEAN, "STRATUM_CORE_BACKEND": "sqlite", "STRATUM_CORE_DB": str(database),
                  "STRATUM_CORE_ADMIN_TOKEN": admin, "STRATUM_CORE_BIND": f"127.0.0.1:{port}",
                  "STRATUM_CORE_TLS_CERT": str(work/"server.pem"), "STRATUM_CORE_TLS_KEY": str(work/"server.key"),
                  "STRATUM_CORE_MODULE_CATALOG_DIR": str(catalog), "STRATUM_CORE_MODULE_IMPORT": "1",
                  "STRATUM_CORE_MODULE_PUBLISHER": "lab", "STRATUM_CORE_MODULE_PUBLISHER_KEY": public}
    cli_env = {**CLEAN, "STRATUM_CORE_BIN": str(CORE), "STRATUM_CORE_URL": url,
               "STRATUM_CORE_CA_CERT": str(work/"ca.pem"), "STRATUM_CORE_TOKEN": admin}
    client = ContractClient(url, str(work/"ca.pem"), admin, {})
    def cli(*args):
        return json.loads(checked([CLI, *args], cli_env))
    def negative(*args, expected=None, token=None):
        env = cli_env if token is None else {**cli_env, "STRATUM_CORE_TOKEN": token}
        result = subprocess.run([str(CLI), *args], env=env, capture_output=True, timeout=30)
        assert result.returncode != 0, (args, result.stdout)
        if expected:
            assert expected in (result.stdout + result.stderr).decode(errors="replace"), result.stderr
        return json.loads(result.stdout) if result.stdout else None
    def snapshot():
        with sqlite3.connect(database) as conn:
            return tuple(conn.iterdump())
    def plan(state, version, digest):
        before = snapshot()
        result = cli("module-transition-plan", GROUP, MODULE, state, version, digest)
        assert result["status"] == "ready_at_receipt_snapshot"
        assert result["expected_devices"] == list(DEVICES)
        assert all(i["reason"]=="receipt_matched" for i in result["items"])
        assert result["local_grants"] == result["target_compatibility"] == "not_checked"
        assert snapshot() == before
        return result
    envs = {}
    def poll_both(batch):
        for device in DEVICES:
            checked([CORE, "agent-once"], envs[device], timeout=30)
        rows = cli("module-results", GROUP, str(batch["batch_id"]))
        assert {row["id"] for row in rows} == set(batch["task_ids"])
        assert {row["device"] for row in rows} == set(DEVICES)
        assert all(row["status"] == "applied" and row["attempt"] == 1 for row in rows), rows
        return rows
    def flags(receipt):
        # Deliberately reverse the reviewed roster; CLI normalizes exactly.
        return [arg for device in reversed(receipt["expected_devices"]) for arg in ("--expect-device", device)]
    def verify_stored(digest):
        for device in DEVICES:
            artifact = work / device / "modules" / MODULE / "module"
            assert hashlib.sha256(artifact.read_bytes()).hexdigest() == digest
    def mutate(command, request, receipt, *pins):
        return cli(command, GROUP, request, MODULE, *pins, *flags(receipt))
    server = subprocess.Popen([CORE, "server"], env=server_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            assert server.poll() is None
            try:
                client.exchange("GET", "/v1/groups", 200)
                break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("server not ready")
        checked([CLI, "group-create", GROUP], cli_env)
        for device in DEVICES:
            directory = work / device
            directory.mkdir(mode=0o700)
            store = directory / "modules"
            store.mkdir(mode=0o700)
            env = {**CLEAN, "STRATUM_CORE_URL": url, "STRATUM_CORE_CA_CERT": str(work/"ca.pem"),
                   "STRATUM_CORE_AGENT_DB": str(directory/"agent.sqlite"),
                   "STRATUM_MANAGED_MODULE_DIR": str(store), "STRATUM_MODULE_PUBLISHER": "lab",
                   "STRATUM_MODULE_PUBLISHER_KEY": public, "STRATUM_CORE_INVENTORY_GRANT": "inventory.read"}
            for action in ("INSTALL", "UPDATE", "REMOVE", "READ"):
                env[f"STRATUM_CORE_MODULE_{action}_GRANT"] = "module." + action.lower()
                env[f"STRATUM_CORE_MODULE_{action}_ALLOWLIST"] = MODULE
            ticket = checked([CLI, "invite", GROUP, device, "300"], cli_env).strip() + b"\n"
            checked([CORE, "agent-enroll"], env, stdin=ticket)
            envs[device] = env
        viewer = secrets.token_hex(32)
        client.exchange("POST", "/v1/operators", 201, body={"group": GROUP, "id": "reader", "token": viewer, "role": "viewer"})
        for package, sha in packages.values():
            assert cli("module-import", str(package))["sha256"] == sha
        # Ordinary inventory CLI intentionally prints a human-readable line;
        # use the existing JSON task API for the fixture's exact batch IDs.
        inventory = client.exchange("POST", "/v1/tasks", 201,
                                    body={"group": GROUP, "action": {"type":"inventory"},
                                          "expected_devices":list(DEVICES)}, key="inventory")[2]
        poll_both(inventory)
        install_preview = cli("module-install-preview", GROUP, MODULE, "1.0.0", old)
        assert install_preview["expected_devices"] == list(DEVICES)
        installed = mutate("module-install", "install", install_preview, "1.0.0", old)
        poll_both(installed)
        verify_stored(old)
        observed = plan("installed", "1.0.0", old)
        before = snapshot()
        wrong = negative("module-transition-plan", GROUP, MODULE, "installed", "2.0.0", new)
        assert wrong["status"] == "not_ready" and wrong["expected_devices"] is None
        assert all(i["reason"] == "pin_mismatch" for i in wrong["items"])
        negative("module-transition-plan", GROUP, MODULE, "installed", "1.0.0", old, token=viewer)
        assert snapshot() == before
        updated = mutate("module-update", "update", observed, "1.0.0", old, "2.0.0", new)
        poll_both(updated)
        verify_stored(new)
        observed_new = plan("installed", "2.0.0", new)
        rolled_back = mutate("module-update", "rollback", observed_new, "2.0.0", new, "1.0.0", old)
        poll_both(rolled_back)
        verify_stored(old)
        observed = plan("installed", "1.0.0", old)
        removed = mutate("module-remove", "remove", observed, "1.0.0", old)
        poll_both(removed)
        removed_plan = plan("removed", "1.0.0", old)
        restored = mutate("module-restore", "restore", removed_plan, "1.0.0", old, "1.0.0", old)
        poll_both(restored)
        verify_stored(old)
        observed = plan("installed", "1.0.0", old)
        final = mutate("module-remove", "remove-final", observed, "1.0.0", old)
        poll_both(final)
        # After the reviewed two-device snapshot and a successful pinned
        # dispatch, a distinct third registration changes the actual group.
        client.exchange("POST", "/v1/devices", 201, body={"id":"pc-new","group":GROUP,"token":secrets.token_hex(32)})
        after_join = snapshot()
        replay = mutate("module-remove", "remove-final", observed, "1.0.0", old)
        assert replay == final and snapshot() == after_join
        for command, pins in (("module-remove", ("1.0.0", old)),
                              ("module-install", ("1.0.0", old)),
                              ("module-update", ("1.0.0", old, "2.0.0", new)),
                              ("module-restore", ("1.0.0", old, "1.0.0", old))):
            error = negative(command, GROUP, "after-drift-" + command, MODULE, *pins, *flags(observed),
                             expected="group differs from expected devices")
            assert error == {"error":"group differs from expected devices"}
            assert snapshot() == after_join
        drift = negative("module-transition-plan", GROUP, MODULE, "removed", "1.0.0", old)
        assert drift["status"] == "not_ready" and drift["expected_devices"] is None
        assert {i["device"]:i["reason"] for i in drift["items"]} == {
            "pc-a":"receipt_matched", "pc-b":"receipt_matched", "pc-new":"unobserved"}
        assert snapshot() == after_join
        tasks = client.exchange("GET", f"/v1/tasks?group={GROUP}", 200)[2]
        assert len(tasks) == 14 and {t["device"] for t in tasks} == set(DEVICES)
        events = client.exchange("GET", f"/v1/events?group={GROUP}", 200)[2]
        for batch in (inventory, installed, updated, rolled_back, removed, restored, final):
            assert sum(e["event"]=="batch.dispatched" and str(e["object"])==str(batch["batch_id"]) for e in events)==1
        for task in tasks:
            assert sum(e["event"]=="task.applied" and str(e["object"])==str(task["id"]) and e["actor"]=="agent/"+task["device"] and e["attempt"]==1 for e in events)==1
        print("PASS real HTTPS: two separately enrolled stock agents, 14 actual inventory/lifecycle tasks completed once, exact pinned update/rollback/remove/restore; read-only plan made no writes")
        print("PASS actual changed roster: prior idempotent two-member batch replayed exactly, all new pinned lifecycle writers rejected 409 atomically, third member unobserved, no new tasks/audit; no module execution")
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()


if __name__ == "__main__":
    assert os.getuid() != 0 and CORE.is_file() and __debug__
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="transition-plan-", dir=REPO/"core/target") as directory:
        scenario(Path(directory))
