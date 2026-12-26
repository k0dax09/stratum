#!/usr/bin/env python3
"""Exercise actual static package-checklist bytes and signature offline."""
import argparse
import json
from pathlib import Path
import tempfile

from signed_module_fixture import checked_module, REPO


def scenario(artifact, core, work):
    command = checked_module("package-checklist", ["package.read"], artifact, core, work)
    request = {"id": "package-checklist", "protocol": 1, "schema": "read_report",
               "inventory": None, "os_release": None,
               "packages": [{"name": "bash", "state": "installed", "version": "5.2.15-alt1"},
                            {"name": "fixture-missing", "state": "missing", "version": None},
                            {"name": "fixture-query", "state": "query_error", "version": None},
                            {"name": "coreutils", "state": "installed", "version": "9.6-alt1"}]}
    result = command(artifact, data=json.dumps(request).encode())
    assert len(result) <= 512
    report = json.loads(result)
    assert report["id"] == "package-checklist" and report["status"] == "critical"
    assert {m["name"]: m["value"] for m in report["metrics"]} == {
        "requested": 4, "installed": 2, "missing": 1, "query_error": 1}
    assert {m["name"]: m["value"] for m in report["labels"]} == {
        "package_1": "installed", "package_2": "missing",
        "package_3": "query_error", "package_4": "installed"}
    request["packages"] = [request["packages"][2]]
    assert json.loads(command(artifact, data=json.dumps(request).encode()))["status"] == "warning"
    request["packages"][0].update(state="installed", version="1.0-alt1")
    assert json.loads(command(artifact, data=json.dumps(request).encode()))["status"] == "ok"
    request["os_release"] = {"id": "altlinux", "version_id": None}
    command(artifact, data=json.dumps(request).encode(), ok=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--core-bin", type=Path, default=REPO / "core/target/debug/stratum-core")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="stratum-package-checklist-") as work:
        scenario(args.artifact.resolve(strict=True), args.core_bin.resolve(strict=True), Path(work))
    print("PASS: real static package-checklist module, signed exact package, stock offline inspector and bounded submission-order report")
