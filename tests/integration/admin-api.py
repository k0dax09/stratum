#!/usr/bin/env python3
"""Validate the generated foundational API with a disposable HTTPS stand."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

from api_fixture import ContractClient, tls_fixture

REPO = Path(__file__).resolve().parents[2]
BINARY = REPO / "core/target/debug/stratum-core"
SPEC = json.loads((REPO / "docs/public/api/admin-draft.openapi.json").read_text())
CLEAN_ENV = {key: value for key, value in os.environ.items()
             if not key.startswith("STRATUM_")}


def repeat_header(client, work, method, path, status, token, headers, body=None):
    """Send actual distinct header field lines; urllib's dict cannot do this."""
    url = urlsplit(client.url)
    context = ssl.create_default_context(cafile=str(work / "ca.pem"))
    connection = http.client.HTTPSConnection(url.hostname, url.port, context=context, timeout=5)
    data = b"" if body is None else json.dumps(body).encode()
    try:
        connection.putrequest(method, path)
        connection.putheader("Authorization", "Bearer " + token)
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Content-Length", str(len(data)))
        for name, value in headers:
            connection.putheader(name, value)
        connection.endheaders(data)
        response = connection.getresponse()
        assert response.status == status, (method, path, response.status, status)
        if status == 401:
            assert response.getheader("WWW-Authenticate") == "Bearer"
        assert isinstance(json.loads(response.read())["error"], str)
    finally:
        connection.close()


def scenario(client, work):
    api = client.request
    token = lambda: secrets.token_hex(32)
    pc, invited, writer, viewer, replacement = (token() for _ in range(5))
    assert api("GET", "/v1/groups", 200) == []
    repeat_header(client, work, "POST", "/v1/groups", 401, client.admin,
                  [("authorization", "Bearer " + viewer)], {"id": "lab"})
    for group in ("lab", "other"):
        api("POST", "/v1/groups", 201, body={"id": group})
    api("POST", "/v1/groups", 409, body={"id": "lab"})
    api("POST", "/v1/devices", 201, body={"id": "pc-a", "group": "lab", "token": pc})
    for role, secret in (("operator", writer), ("viewer", viewer)):
        api("POST", "/v1/operators", 201,
            body={"id": role, "role": role, "group": "lab", "token": secret})
    assert api("GET", "/v1/groups", 200, token=viewer) == ["lab"]
    api("GET", "/v1/groups", 403, token=pc)

    invitation = api("POST", "/v1/invitations", 201,
                     body={"device": "pc-b", "group": "lab", "ttl_seconds": 600})["token"]
    repeat_header(client, work, "POST", "/v1/agent/enroll", 401, invitation,
                  [("authorization", "Bearer " + invitation)], {"token": invited})
    api("POST", "/v1/agent/enroll", 201, token=invitation, body={"token": invited})
    api("POST", "/v1/agent/enroll", 200, token=invitation, body={"token": invited})
    api("POST", "/v1/agent/enroll", 401, token=invitation, body={"token": token()})
    group_path = "?group=lab"
    devices = api("GET", "/v1/devices", 200, token=viewer, path="/v1/devices" + group_path)
    assert devices == [{"id": "pc-a", "last_seen_at": None},
                       {"id": "pc-b", "last_seen_at": None}]
    api("GET", "/v1/devices", 403, token=viewer, path="/v1/devices?group=other")
    card_path = "/v1/devices/pc-a?group=lab"
    before = api("GET", "/v1/devices/{id}", 200, token=viewer, path=card_path)
    assert before["last_inventory"] is None

    packages_path = "/v1/packages?group=lab"
    assert api("GET", "/v1/packages", 200, path=packages_path, token=viewer) == {"packages": []}
    api("PUT", "/v1/packages", 403, path=packages_path, token=viewer, body={"packages": ["bash"]})
    assert api("PUT", "/v1/packages", 200, path=packages_path, token=writer,
               body={"packages": ["coreutils", "bash"]}) == {"packages": ["bash", "coreutils"]}

    task_request = {"group": "lab", "action": {"type": "inventory"},
                    "expected_devices": ["pc-a", "pc-b"]}
    repeat_header(client, work, "POST", "/v1/tasks", 400, writer,
                  [("Idempotency-Key", "inventory"), ("idempotency-key", "different")], task_request)
    assert api("GET", "/v1/tasks", 200, token=viewer, path="/v1/tasks?group=lab") == []
    batch = api("POST", "/v1/tasks", 201, token=writer, body=task_request, key="inventory")
    assert api("POST", "/v1/tasks", 200, token=writer, body=task_request, key="inventory") == batch
    api("POST", "/v1/tasks", 409, token=writer,
        body={**task_request, "action": {"type": "package_check", "package": "bash"}},
        key="inventory")
    api("POST", "/v1/tasks", 403, token=viewer, body=task_request, key="denied")

    for name, credential in (("pc-a", pc), ("pc-b", invited)):
        env = {
            **CLEAN_ENV, "STRATUM_CORE_URL": client.url,
            "STRATUM_CORE_CA_CERT": str(work / "ca.pem"),
            "STRATUM_CORE_AGENT_TOKEN": credential,
            "STRATUM_CORE_AGENT_DB": str(work / f"{name}.sqlite"),
            "STRATUM_CORE_INVENTORY_GRANT": "inventory.read",
        }
        subprocess.run([BINARY, "agent-once"], env=env, check=True,
                       capture_output=True, timeout=15)
    results = api("GET", "/v1/tasks", 200, token=viewer,
                  path=f"/v1/tasks?group=lab&batch_id={batch['batch_id']}")
    assert {task["id"] for task in results} == set(batch["task_ids"])
    assert all(task["status"] == "applied" and task["attempt"] == 1 for task in results)
    after = api("GET", "/v1/devices/{id}", 200, token=viewer, path=card_path)
    assert after["last_seen_at"] is not None and after["last_inventory"] is not None
    observed = after["last_inventory"]
    assert observed == json.loads(next(task["detail"] for task in results if task["device"] == "pc-a"))
    assert observed["logical_cpus"] > 0 and observed["ram_bytes"] > 0
    assert 0 <= observed["root_available_bytes"] <= observed["root_total_bytes"]
    assert observed["distribution"] and observed["architecture"]
    assert observed["module_read_report_protocol"] == 1
    assert isinstance(observed["module_install_platforms"], list)
    assert isinstance(observed["script_engines"], list)

    # An issued batch cannot be cancelled. A read-only package task is
    # cancelled before claim, so no package command is executed.
    cancel = "/v1/batches/{id}/cancel"
    api("POST", cancel, 409, token=writer, path=f"/v1/batches/{batch['batch_id']}/cancel?group=lab")
    check = api("POST", "/v1/tasks", 201, token=writer,
                body={"group": "lab", "action": {"type": "package_check", "package": "bash"}},
                key="check-cancel")
    cancel_path = f"/v1/batches/{check['batch_id']}/cancel?group=lab"
    assert api("POST", cancel, 200, token=writer, path=cancel_path) == check
    assert api("POST", cancel, 200, token=writer, path=cancel_path) == check
    cancelled = api("GET", "/v1/tasks", 200,
                    path=f"/v1/tasks?group=lab&batch_id={check['batch_id']}")
    assert all(item["status"] == "failed" and item["attempt"] == 0 and
               item["detail"] == "cancelled before first claim" for item in cancelled)

    # Query an older batch after creating a newer one; preserve exact scope,
    # cursor and descending recent order, including the device intersection.
    selected = f"/v1/tasks?group=lab&batch_id={batch['batch_id']}"
    recent = api("GET", "/v1/tasks", 200, token=viewer, path=selected+"&recent=true")
    assert recent == list(reversed(results))
    for row in results:
        selected_device = selected + "&device=" + row["device"]
        assert api("GET", "/v1/tasks", 200, token=viewer, path=selected_device) == [row]
        assert api("GET", "/v1/tasks", 200, token=viewer,
                   path=selected_device+f"&after={row['id']}") == []
    assert api("GET", "/v1/tasks", 200, token=viewer,
               path=selected+"&device=missing") == []
    assert api("GET", "/v1/tasks", 200,
               path=f"/v1/tasks?group=other&batch_id={batch['batch_id']}") == []
    api("GET", "/v1/tasks", 403, token=viewer,
        path=f"/v1/tasks?group=other&batch_id={batch['batch_id']}")

    # Exercise the device transport with synthetic label reports. Nothing
    # is executed on the host; the earlier inventory tasks used stock agents.
    label = api("POST", "/v1/tasks", 201, token=writer, key="label-fixture",
                body={"group": "lab", "action": {"type": "device_label", "label": "fixture"}})
    claim = "/v1/agent/claim"
    report = "/v1/agent/tasks/{id}/report"
    api("POST", claim, 403, token=viewer)
    repeat_header(client, work, "POST", claim, 400, pc,
                  [("X-Stratum-Module-Install", "1"), ("x-stratum-module-install", "0")])
    assignment = api("POST", claim, 200, token=pc)
    assert assignment["id"] in label["task_ids"] and assignment["attempt"] == 1
    assert assignment["action"] == {"type": "device_label", "label": "fixture"}
    api("POST", claim, 204, token=pc)
    report_path = f"/v1/agent/tasks/{assignment['id']}/report"
    detail = {"attempt": 1, "outcome": "applied", "detail": "fixture"}
    api("POST", report, 404, path=report_path, token=invited, body=detail)
    api("POST", report, 403, path=report_path, token=viewer, body=detail)
    api("POST", report, 400, path=report_path, token=pc, body={**detail, "attempt": 0})
    api("POST", report, 409, path=report_path, token=pc, body={**detail, "attempt": 2})
    # Two genuine concurrent HTTPS copies of the same receipt both succeed,
    # but only the first may modify the task or create an audit record.
    def concurrent_receipt(_):
        isolated = ContractClient(client.url, str(work / "ca.pem"), client.admin, SPEC)
        return isolated.request("POST", report, 204, path=report_path, token=pc, body=detail)
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(concurrent_receipt, range(2))) == [None, None]
    api("POST", report, 204, path=report_path, token=pc, body=detail)
    api("POST", report, 409, path=report_path, token=pc, body={**detail, "detail": "changed"})
    api("POST", claim, 204, token=pc)
    peer = api("POST", claim, 200, token=invited)
    assert peer["id"] in label["task_ids"] and peer["id"] != assignment["id"]
    api("POST", report, 204, path=f"/v1/agent/tasks/{peer['id']}/report", token=invited,
        body={"attempt": peer["attempt"], "outcome": "failed", "detail": "synthetic failure"})
    api("POST", claim, 204, token=invited)

    # Exact current DB deadline is expired (strict >, never >=), not a
    # sleep-based timing approximation. Only this disposable fixture DB
    # is edited, under an independent SQLite write transaction.
    expired_batch = api("POST", "/v1/tasks", 201, token=writer, key="deadline-fixture",
                        body={"group":"lab","action":{"type":"device_label","label":"deadline"}})
    later_batch = api("POST", "/v1/tasks", 201, token=writer, key="after-deadline-fixture",
                      body={"group":"lab","action":{"type":"device_label","label":"later"}})
    expired = api("POST", claim, 200, token=pc)
    assert expired["id"] in expired_batch["task_ids"] and expired["attempt"] == 1
    # A live oldest lease must block the newer queued task.
    api("POST", claim, 204, token=pc)
    expired_path = f"/v1/agent/tasks/{expired['id']}/report"
    with sqlite3.connect(work / "server.sqlite") as db:
        assert db.execute("UPDATE tasks SET lease_until=CAST(strftime('%s','now') AS INTEGER) WHERE id=? AND status='leased'",
                          (expired["id"],)).rowcount == 1
    expired_detail = {"attempt":1,"outcome":"applied","detail":"deadline"}
    api("POST", report, 409, path=expired_path, token=pc, body=expired_detail)
    renewed = api("POST", claim, 200, token=pc)
    assert renewed["id"] == expired["id"] and renewed["attempt"] == 2
    api("POST", report, 409, path=expired_path, token=pc, body=expired_detail)
    api("POST", report, 204, path=expired_path, token=pc, body={**expired_detail,"attempt":2})
    peer_deadline = api("POST", claim, 200, token=invited)
    assert peer_deadline["id"] in expired_batch["task_ids"]
    api("POST", report, 204, path=f"/v1/agent/tasks/{peer_deadline['id']}/report",
        token=invited, body={"attempt":1,"outcome":"failed","detail":"fixture"})
    for token in (pc, invited):
        later = api("POST", claim, 200, token=token)
        assert later["id"] in later_batch["task_ids"] and later["attempt"] == 1
        assert later["action"] == {"type":"device_label","label":"later"}
        api("POST", report, 204, path=f"/v1/agent/tasks/{later['id']}/report",
            token=token, body={"attempt":1,"outcome":"applied","detail":"later"})
    api("POST", claim, 204, token=pc)
    api("POST", claim, 204, token=invited)

    revoke = "/v1/devices/{id}/key"
    reissue = "/v1/devices/{id}/key/reissue"
    reissue_path = "/v1/devices/pc-a/key/reissue"
    api("POST", reissue, 409, path=reissue_path, body={"ttl_seconds": 600})
    api("DELETE", revoke, 403, token=writer, path="/v1/devices/pc-a/key")
    api("DELETE", revoke, 204, path="/v1/devices/pc-a/key")
    api("DELETE", revoke, 204, path="/v1/devices/pc-a/key")
    api("POST", claim, 401, token=pc)
    second = api("POST", reissue, 201, path=reissue_path, body={"ttl_seconds": 600})["token"]
    api("POST", "/v1/agent/enroll", 201, token=second, body={"token": replacement})
    api("POST", claim, 204, token=replacement)
    api("POST", claim, 401, token=pc)
    assert len(api("GET", "/v1/devices", 200, path="/v1/devices?group=lab")) == 2

    events = api("GET", "/v1/events", 200, token=viewer, path="/v1/events?group=lab")
    assert sum(event["event"] == "batch.cancelled" for event in events) == 1
    assert sum(event["event"] == "device.key_revoked" for event in events) == 1
    assert sum(event["event"] == "device.key_reissued" for event in events) == 1
    assert sum(event["event"] == "task.applied" and event["object"] == str(assignment["id"])
               for event in events) == 1
    assert sum(event["event"] == "task.failed" and event["object"] == str(peer["id"])
               for event in events) == 1
    deadline_reports = [event for event in events if event["event"] == "task.applied"
                        and event["object"] == str(expired["id"])]
    assert len(deadline_reports) == 1 and deadline_reports[0]["attempt"] == 2
    assert api("GET", "/v1/events", 200, token=viewer,
               path=f"/v1/events?group=lab&after={events[-1]['id']}") == []
    expected = {(method, route) for route, methods in SPEC["paths"].items() for method in methods}
    assert client.covered == expected, (expected - client.covered)
    print(f"PASS: actual HTTPS request/response schemas for {len(expected)} foundational operations; "
          "credential lifecycle, group policy, real inventory, duplicate-header rejection, synthetic claim/report, concurrent exact replay, strict deadline, stale-attempt rejection and FIFO live-lease blocking, idempotency and cancellation (no package installs)")


def main():
    global BINARY
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=BINARY)
    BINARY = parser.parse_args().binary.resolve(strict=True)
    if os.getuid() == 0 or not __debug__ or not BINARY.is_file():
        raise SystemExit("run unprivileged with assertions and a local stock build")
    with tempfile.TemporaryDirectory(prefix="admin-api-", dir=REPO / "core/target") as directory:
        work = Path(directory)
        tls_fixture(work)
        admin = secrets.token_hex(32)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        client = ContractClient(f"https://127.0.0.1:{port}", str(work / "ca.pem"), admin, SPEC)
        env = {
            **CLEAN_ENV, "STRATUM_CORE_ADMIN_TOKEN": admin, "STRATUM_CORE_BACKEND": "sqlite",
            "STRATUM_CORE_DB": str(work / "server.sqlite"),
            "STRATUM_CORE_BIND": f"127.0.0.1:{port}",
            "STRATUM_CORE_TLS_CERT": str(work / "server.pem"),
            "STRATUM_CORE_TLS_KEY": str(work / "server.key"),
        }
        with (work / "server.log").open("wb") as log:
            server = subprocess.Popen([BINARY, "server"], env=env, stdout=log, stderr=log)
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise RuntimeError("fixture server exited")
                try:
                    client.request("GET", "/v1/groups", 200)
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("server not ready")
            scenario(client, work)
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


if __name__ == "__main__":
    main()
