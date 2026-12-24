#!/usr/bin/env python3
"""Exercise the actual static capacity module and signed package, offline."""
import argparse
import json
from pathlib import Path
import tempfile

from signed_module_fixture import checked_module, REPO


def scenario(artifact, core, work):
    command = checked_module("capacity-report", ["inventory.read"], artifact, core, work)
    request = {"id": "capacity-report", "protocol": 1, "schema": "read_report",
               "inventory": {"architecture": "x86_64", "logical_cpus": 4, "ram_bytes": 8 * 1024**3,
                             "root_total_bytes": 100 * 1024**3, "root_available_bytes": 4 * 1024**3},
               "os_release": None, "packages": []}
    response = command(artifact, data=json.dumps(request).encode())
    assert len(response) <= 512
    report = json.loads(response)
    assert report["status"] == "critical"
    assert {m["name"]: m["value"] for m in report["metrics"]} == {
        "logical_cpus": 4, "ram_total_mib": 8192, "root_total_mib": 102400,
        "root_available_mib": 4096, "root_available_bp": 400}
    request["inventory"] = None
    request["os_release"] = {"id": "altlinux", "version_id": None}
    command(artifact, data=json.dumps(request).encode(), ok=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--core-bin", type=Path, default=REPO / "core/target/debug/stratum-core")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="stratum-capacity-") as work:
        scenario(args.artifact.resolve(strict=True), args.core_bin.resolve(strict=True), Path(work))
    print("PASS: real static module, exact signed package, stock offline inspector and capacity response")
