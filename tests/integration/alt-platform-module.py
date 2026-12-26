#!/usr/bin/env python3
"""Sign and inspect exact ALT baseline report module bytes offline."""
import argparse
import json
from pathlib import Path
import tempfile

from signed_module_fixture import checked_module, REPO


def scenario(artifact, core, work):
    command = checked_module("alt-platform-report", ["inventory.read", "os_release.read"], artifact, core, work)
    request = {"id": "alt-platform-report", "protocol": 1, "schema": "read_report",
               "inventory": {"architecture": "x86_64", "logical_cpus": 4, "ram_bytes": 1073741824,
                             "root_total_bytes": 1000, "root_available_bytes": 500},
               "os_release": {"id": "altlinux", "version_id": "11.3"}, "packages": []}

    def report(expected, match):
        response = command(artifact, data=json.dumps(request).encode())
        assert len(response) <= 512
        value = json.loads(response)
        assert value["id"] == request["id"] and value["status"] == expected
        assert {m["name"]: m["value"] for m in value["metrics"]}["baseline_match"] == match
        return value

    assert "repository branch not checked" in report("ok", 1)["summary"]
    request["os_release"]["version_id"] = None
    report("warning", 0)
    request["os_release"]["version_id"] = "10"
    report("warning", 0)
    request["inventory"]["architecture"] = "aarch64"
    report("critical", 0)
    request["os_release"] = None
    command(artifact, data=json.dumps(request).encode(), ok=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--core-bin", type=Path, default=REPO / "core/target/debug/stratum-core")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="stratum-alt-platform-") as work:
        scenario(args.artifact.resolve(strict=True), args.core_bin.resolve(strict=True), Path(work))
    print("PASS: exact signed static ALT platform report, baseline matches and mismatches; no repository attestation")
