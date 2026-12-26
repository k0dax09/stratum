#!/usr/bin/env python3
"""Exercise the actual static service-health module and signed package, offline."""
import argparse
import json
from pathlib import Path
import tempfile

from signed_module_fixture import checked_module, REPO


def scenario(artifact, core, work):
    command = checked_module("service-health", ["service.read"], artifact, core, work)
    request = {"id": "service-health", "protocol": 1, "schema": "read_report",
               "inventory": None, "os_release": None, "packages": [],
               "services": [{"name": "fixture-a.service", "state": "active"},
                            {"name": "fixture-b.service", "state": "failed"},
                            {"name": "fixture-c.service", "state": "unknown"},
                            {"name": "fixture-d.service", "state": "query_error"}]}
    result = command(artifact, data=json.dumps(request).encode())
    assert len(result) <= 512
    report = json.loads(result)
    assert report["id"] == "service-health" and report["status"] == "critical"
    assert {m["name"]: m["value"] for m in report["metrics"]} == {
        "services_observed": 4, "services_active": 1, "services_inactive": 0,
        "services_failed": 1, "services_missing": 0, "services_unknown": 1,
        "services_query_error": 1}
    request["services"] = [{"name": "fixture-a.service", "state": "active"}]
    assert json.loads(command(artifact, data=json.dumps(request).encode()))["status"] == "ok"
    request["services"][0]["state"] = "query_error"
    assert json.loads(command(artifact, data=json.dumps(request).encode()))["status"] == "warning"
    request.pop("services")
    request["os_release"] = {"id": "altlinux", "version_id": None}
    command(artifact, data=json.dumps(request).encode(), ok=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--core-bin", type=Path, default=REPO / "core/target/debug/stratum-core")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="stratum-service-health-") as work:
        scenario(args.artifact.resolve(strict=True), args.core_bin.resolve(strict=True), Path(work))
    print("PASS: real static service-health module, exact signed package, stock offline inspector and bounded service report")
