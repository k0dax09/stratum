#!/usr/bin/env python3
"""Sign and inspect actual static maintenance-readiness bytes offline."""
import argparse
import json
from pathlib import Path
import tempfile

from signed_module_fixture import checked_module, REPO


def scenario(artifact, core, work):
    command = checked_module("maintenance-readiness", ["inventory.read", "package.read", "service.read"], artifact, core, work)
    request = {"id": "maintenance-readiness", "protocol": 1, "schema": "read_report",
               "inventory": {"architecture": "x86_64", "logical_cpus": 4, "ram_bytes": 1073741824,
                             "root_total_bytes": 1000, "root_available_bytes": 500},
               "os_release": None,
               "packages": [{"name": "bash", "state": "installed", "version": "5.2.15-alt1"},
                            {"name": "fixture-missing", "state": "missing", "version": None},
                            {"name": "fixture-query", "state": "query_error", "version": None}],
               "services": [{"name": "sshd.service", "state": "active"},
                            {"name": "fixture.service", "state": "inactive"},
                            {"name": "missing.service", "state": "missing"}]}
    def run():
        result = command(artifact, data=json.dumps(request).encode())
        assert len(result) <= 512
        return json.loads(result)
    report = run()
    assert report["id"] == "maintenance-readiness" and report["status"] == "critical"
    assert {m["name"]: m["value"] for m in report["metrics"]} == {
        "root_available_bp": 5000, "packages_requested": 3, "packages_missing": 1,
        "packages_unknown": 1, "services_requested": 3, "services_bad": 1, "services_uncertain": 1}
    request["packages"] = [request["packages"][0]]
    request["services"] = [request["services"][1]]
    assert run()["status"] == "warning"
    request["services"][0]["state"] = "active"
    assert run()["status"] == "ok"
    request["inventory"]["root_available_bytes"] = 50
    assert run()["status"] == "critical"
    request.pop("services")
    command(artifact, data=json.dumps(request).encode(), ok=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--core-bin", type=Path, default=REPO / "core/target/debug/stratum-core")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="stratum-maintenance-readiness-") as work:
        scenario(args.artifact.resolve(strict=True), args.core_bin.resolve(strict=True), Path(work))
    print("PASS: signed static maintenance-readiness module, exact bounded advisory report, missing observations refused")
