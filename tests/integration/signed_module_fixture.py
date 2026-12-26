"""Shared offline conformance checks for native read-only module packages."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

REPO = Path(__file__).resolve().parents[2]


def checked_module(module, permissions, artifact, core, work):
    """Sign and inspect exact bytes with a disposable test publisher."""
    project = REPO / "modules" / module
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
    assert review["release"]["id"] == module
    assert review["release"]["schema"] == "read_report"
    assert review["release"]["permissions"] == permissions
    assert review["release"]["sha256"] == hashlib.sha256(payload).hexdigest()
    key = work / "publisher.pem"
    command("openssl", "genpkey", "-algorithm", "Ed25519", "-out", key)
    key.chmod(0o600)
    public = command("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER")[-32:].hex()
    package = work / f"{module}.stratummod"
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

    return command
