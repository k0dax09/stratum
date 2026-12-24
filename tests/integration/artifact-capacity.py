#!/usr/bin/env python3
"""Negotiated artifact budget on an actual disposable HTTPS server.

All credentials and module stores are synthetic and private. The static probe
is installed but never invoked; no package, service or real host changes.
"""

import json
import os
from pathlib import Path
import tempfile

from artifact_fixture import Stand, REPO
from signed_fixture import prepare_module_releases

BINARY = REPO / "core/target/debug/stratum-core"


def scenario(stand, release, artifact):
    admin = stand.admin.request
    modules = stand.modules.request
    token = stand.agent_token
    metadata = release["release"]
    module_input = {"group": "lab", "id": "probe", "version": metadata["version"],
                    "sha256": metadata["sha256"], "expected_devices": ["pc"]}
    claim = "/v1/agent/claim"
    report = "/v1/agent/tasks/{id}/report"
    legacy_headers = {"x-stratum-module-install": "1"}
    modern_headers = {**legacy_headers, "x-stratum-artifact-retry": "1"}

    def claim_job(status, headers):
        return admin("POST", claim, status, token=token, extra_headers=headers)

    def report_failure(task):
        admin("POST", report, 204, path=f"/v1/agent/tasks/{task['id']}/report", token=token,
              body={"attempt": task["attempt"], "outcome": "failed",
                    "detail": "synthetic fixture abandoned before execution"})

    def install(status, key):
        return modules("POST", "/v1/modules/install", status, body=module_input, key=key)

    stand.start()  # no opt-in: existing agents continue to work
    admin("POST", "/v1/groups", 201, body={"id": "lab"})
    admin("POST", "/v1/devices", 201, body={"id": "pc", "group": "lab", "token": token})
    inventory = {"group": "lab", "action": {"type": "inventory"}}
    admin("POST", "/v1/tasks", 201, body=inventory, key="old-inventory")
    old = claim_job(200, {})
    admin("POST", report, 204, path=f"/v1/agent/tasks/{old['id']}/report", token=token,
          body={"attempt": old["attempt"], "outcome": "applied", "detail": json.dumps({
              "architecture": "x86_64", "module_install_protocol": 1,
              "module_lifecycle_protocol": 1,
          })})
    legacy_batch = install(201, "legacy")
    legacy = claim_job(200, legacy_headers)
    assert legacy["id"] == legacy_batch["task_ids"][0]
    stand.stop()
    stand.refused_start("1", "finish unnegotiated live artifact leases")
    stand.start()
    report_failure(legacy)
    stand.stop()
    stand.start("1")
    assert install(200, "legacy") == legacy_batch  # exact replay stays valid
    install(409, "old-incompatible")
    tasks = admin("GET", "/v1/tasks", 200, path="/v1/tasks?group=lab")
    assert len(tasks) == 2, "incompatible dispatch created tasks"

    # New stock agent reports its real retry capability via ordinary inventory.
    admin("POST", "/v1/tasks", 201, body=inventory, key="modern-inventory")
    stand.agent_once()
    card = admin("GET", "/v1/devices/{id}", 200, path="/v1/devices/pc?group=lab")
    assert card["last_inventory"]["artifact_retry_protocol"] == 1
    limited = install(201, "limited")
    assert claim_job(204, legacy_headers) is None
    assignment = claim_job(200, modern_headers)
    assert assignment["id"] == limited["task_ids"][0]
    # A negotiated live lease may survive a configured server restart.
    stand.stop()
    stand.start("1")
    path = f"/v1/agent/module-artifacts/{assignment['id']}?attempt={assignment['attempt']}"
    stand.modules.exchange("GET", path, 403, token=token)
    headers, media, body = stand.modules.exchange(
        "GET", path, 200, token=token, extra_headers={"x-stratum-artifact-retry": "1"})
    assert media == "application/octet-stream" and headers["Cache-Control"] == "no-store"
    assert body == artifact
    report_failure(assignment)
    assert not (stand.work / "installed/probe").exists()

    # Normal stock installation within the bounded policy.
    final = install(201, "actual")
    stand.agent_once()
    rows = admin("GET", "/v1/tasks", 200, path=f"/v1/tasks?group=lab&batch_id={final['batch_id']}")
    assert rows[0]["status"] == "applied" and rows[0]["attempt"] == 1
    assert (stand.work / "installed/probe/module").read_bytes() == artifact
    assert json.loads((stand.work / "installed/probe/release.json").read_text()) == release

    # A non-downloading read action does not require the new capability.
    status_batch = modules("POST", "/v1/modules/status", 201, key="status",
                           body={"group": "lab", "id": "probe", "expected_devices": ["pc"]})
    status = claim_job(200, {"x-stratum-module-lifecycle": "1"})
    assert status["id"] == status_batch["task_ids"][0]
    report_failure(status)
    events = admin("GET", "/v1/events", 200, path="/v1/events?group=lab")
    markers = [event for event in events if event["event"] == "task.artifact_retry_claimed"]
    assert {event["object"] for event in markers} == {
        str(assignment["id"]), str(final["task_ids"][0])}
    assert len(markers) == 2 and all(event["attempt"] == 1 and event["actor"] == "agent/pc"
                                     for event in markers)
    stand.stop()
    stand.refused_start("33", "STRATUM_CORE_ARTIFACT_MAX_IN_FLIGHT must be")
    print("PASS: actual HTTPS legacy default, unnegotiated live lease startup refusal, "
          "bounded dispatch/claim/GET gates, negotiated active restart, stock inventory/install, "
          "non-download action unchanged; exact lease audit markers, no artifact invocation")


if __name__ == "__main__":
    if os.getuid() == 0 or not __debug__ or not BINARY.is_file():
        raise SystemExit("run unprivileged with assertions and a local debug build")
    with tempfile.TemporaryDirectory(prefix="artifact-capacity-", dir=REPO / "core/target") as directory:
        work = Path(directory)
        publisher, releases, artifact = prepare_module_releases(work, ("1.0.0",))
        stand = Stand(work, publisher, BINARY)
        try:
            scenario(stand, releases["1.0.0"], artifact)
        finally:
            stand.stop()
