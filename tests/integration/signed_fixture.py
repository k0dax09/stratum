"""Build harmless signed static probe artifacts for private integration tests."""
import json
import os
from pathlib import Path
import subprocess

REPO = Path(__file__).resolve().parents[2]
CLEAN_ENV = {key: value for key, value in os.environ.items()
             if not key.startswith("STRATUM_")}


def prepare_module_releases(work, versions=("1.0.0", "2.0.0")):
    key = work / "publisher.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key],
                   check=True, capture_output=True, timeout=10)
    der = subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"],
                         check=True, capture_output=True, timeout=10).stdout
    assert len(der) == 44 and der[:12].hex() == "302a300506032b6570032100"
    artifact = work / "probe"
    subprocess.run(
        ["go", "-C", str(REPO / "sdk/go"), "build", "-trimpath", "-buildvcs=false",
         "-o", artifact, "./cmd/probe"],
        env={**CLEAN_ENV, "CGO_ENABLED": "0", "GOTOOLCHAIN": "local",
             "GOPROXY": "off", "GOSUMDB": "off"}, check=True, capture_output=True, timeout=60)
    staging = work / "catalog"
    releases = {}
    for version in versions:
        subprocess.run([
            "python3", str(REPO / "sdk/pack_release.py"), "--id", "probe",
            "--version", version, "--publisher", "lab", "--author", "Lab",
            "--license", "Apache-2.0", "--schema", "ping",
            "--platform", "linux-x86_64-static", "--artifact", artifact,
            "--key", key, "--output", staging,
        ], check=True, capture_output=True, timeout=15)
        releases[version] = json.loads((staging / "probe" / version / "release.json").read_text())
    return der[12:].hex(), releases, artifact.read_bytes()
