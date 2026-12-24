#!/usr/bin/env python3
"""Exercise the actual static capacity module and signed package, offline."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[2]


def scenario(artifact, core, work):
    project = REPO / "modules/capacity-report"
    author = [sys.executable, REPO / "sdk/stratum_module.py"]
    env = {k: v for k, v in os.environ.items() if not k.startswith("STRATUM_")}
    env["STRATUM_CORE_BIN"] = str(core)

    def command(*args, data=None, ok=True):
        result = subprocess.run(args, input=data, env=env, capture_output=True, timeout=15)
        assert (result.returncode == 0) == ok, (args[0], result.returncode, result.stderr)
        if not ok:
            assert not result.stdout
        return result.stdout

    payload = artifact.read_bytes()
    review = json.loads(command(*author, "check", "--directory", project, "--artifact", artifact))
    assert review["release"]["permissions"] == ["inventory.read"]
    assert review["release"]["sha256"] == hashlib.sha256(payload).hexdigest()
    key = work / "publisher.pem"
    command("openssl", "genpkey", "-algorithm", "Ed25519", "-out", key)
    key.chmod(0o600)
    public = command("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER")[-32:].hex()
    package = work / "capacity-report.stratummod"
    packed = json.loads(command(*author, "pack", "--directory", project, "--artifact", artifact,
                               "--key", key, "--output", package, "--expected-unsigned-release-sha256",
                               review["unsigned_release_sha256"]))
    assert packed["public_key"] == public and packed["publication"] == "not_published"
    envelope = json.loads(package.read_bytes())
    assert base64.b64decode(envelope["artifact_base64"], validate=True) == payload
    inspected = json.loads(command(REPO / "cli/stratumctl", "module-package-inspect", package,
                                   "--publisher", "stratum-local", "--public-key", public))
    assert inspected["release"] == review["release"]
    assert inspected["package_sha256"] == hashlib.sha256(package.read_bytes()).hexdigest()
    assert inspected["artifact_verification"] == "verified_shape_and_digest"
    assert inspected["signature_verification"] == "verified_against_supplied_key"
    assert inspected["publisher_policy"] == "not_checked"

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
