#!/usr/bin/env python3
"""Build and sign generated author starters offline; only synthetic inputs.
No managed runtime, module installation, privilege grants or host changes.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib

REPO = Path(__file__).resolve().parents[2]
SDK = REPO / "sdk"
FIXTURE = REPO / "core/target/debug/examples/module-bundle-fixture"
ENV = {key: value for key, value in os.environ.items() if not key.startswith("STRATUM_")}
ENV.update(GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off", CGO_ENABLED="0",
           CARGO_NET_OFFLINE="true", PYTHONDONTWRITEBYTECODE="1")
MODULE_LANGUAGES = ("rust", "go", "python3")
SCRIPT_LANGUAGES = ("bash", "lua54")
MODULE_SCHEMAS = ("ping", "package_assess", "read_report")
SCRIPT_SCHEMAS = ("ping", "package_assess")
CAPS = ("inventory.read", "os_release.read", "package.read", "service.read")


def run(args, *, cwd, env=None, data=None, timeout=120, check=True):
    result = subprocess.run([str(x) for x in args], cwd=cwd,
                            env=env or ENV, input=data, capture_output=True, timeout=timeout)
    if check and result.returncode != 0:
        raise RuntimeError(f"{Path(str(args[0])).name} failed ({result.returncode}): "
                           + result.stderr.decode(errors="replace")[-2000:])
    return result


def invocation(schema, module_id):
    if schema == "ping":
        obj = {"id": module_id, "protocol": 1, "schema": "ping", "payload": "ping"}
        expected = {**obj, "payload": "pong"}
    elif schema == "package_assess":
        obj = {"package": "synthetic", "desired_version": "1.0",
               "observation": {"state": "installed", "version": "1.0"}}
        expected = "match"
    else:
        obj = {"id": module_id, "protocol": 1, "schema": "read_report",
               "inventory": {"architecture": "x86_64", "logical_cpus": 2, "ram_bytes": 1024,
                             "root_total_bytes": 1000, "root_available_bytes": 900},
               "os_release": {"id": "fixture", "version_id": "1"},
               "packages": [{"name": "synthetic", "state": "installed", "version": "1.0"}],
               "services": [{"name": "fixture.service", "state": "active"}]}
        expected = None
    return (json.dumps(obj, separators=(",", ":")) + "\n").encode(), expected


def verify_wire(command, schema, module_id, project):
    data, expected = invocation(schema, module_id)
    result = run(command, cwd=project, data=data, timeout=10)
    assert 0 < len(result.stdout) <= 512 and result.stdout.endswith(b"\n")
    actual = json.loads(result.stdout)
    if expected is not None:
        assert actual == expected, (schema, actual)
    else:
        assert actual["id"] == module_id and actual["protocol"] == 1
        assert actual["schema"] == "read_report" and actual["status"] == "ok"
        assert {m["name"]: m["value"] for m in actual["metrics"]} == {
            "packages_observed": 1, "packages_installed": 1, "logical_cpus": 2,
            "services_observed": 1, "services_active": 1, "services_failed": 0}
    malformed = run(command, cwd=project, data=b'{"malformed":true}\n', check=False, timeout=10)
    assert malformed.returncode != 0 and not malformed.stdout


def build(language, project, rust_target):
    out = project / "build"
    out.mkdir()
    if language == "rust":
        env = dict(ENV, CARGO_TARGET_DIR=str(rust_target), RUSTFLAGS="-C target-feature=+crt-static")
        run(["cargo", "generate-lockfile", "--offline"], cwd=project, env=env)
        run(["cargo", "build", "--locked", "--offline", "--release",
             "--target", "x86_64-unknown-linux-gnu"], cwd=project, env=env, timeout=300)
        artifact = out / "module"
        shutil.copyfile(rust_target / "x86_64-unknown-linux-gnu/release/stratum-authored-module", artifact)
        artifact.chmod(0o700)
        return artifact, [artifact]
    if language == "go":
        artifact = out / "module"
        run(["go", "build", "-trimpath", "-buildvcs=false", "-o", artifact, "."], cwd=project)
        return artifact, [artifact]
    source, interpreter, name = {
        "python3": ("main.py", sys.executable, "module"),
        "bash": ("main.sh", "bash", "script"),
        "lua54": ("main.lua", "lua5.4", "script"),
    }[language]
    if language == "lua54" and not shutil.which(interpreter):
        interpreter = "lua"
    artifact = out / name
    run([sys.executable, SDK / "build_script.py", "--language", language,
         "--source", source, "--output", artifact], cwd=project)
    return artifact, [interpreter, artifact]


def verify_signed(kind, artifact, project, key, stage, work):
    script = kind == "script"
    tool = SDK / ("pack_script.py" if script else "pack_release.py")
    receipt = json.loads(run([sys.executable, tool, "--manifest", "manifest.toml", "--artifact", artifact,
                              "--key", key, "--output", stage], cwd=project).stdout)
    directory = Path(receipt["directory"])
    record_path = directory / ("script.json" if script else "release.json")
    packed_path = directory / ("script" if script else "module")
    assert packed_path.read_bytes() == artifact.read_bytes()
    signed = json.loads(record_path.read_text())
    meta = signed["script" if script else "release"]
    manifest = tomllib.loads((project / "manifest.toml").read_text())
    assert all(meta[k] == v for k, v in manifest.items())
    assert meta["sha256"] == hashlib.sha256(artifact.read_bytes()).hexdigest()
    assert meta["size"] == artifact.stat().st_size
    if not script:
        value = {"release": signed, "publisher": manifest["publisher"], "public_key": receipt["public_key"]}
        assert json.loads(run([FIXTURE, packed_path], cwd=project, data=json.dumps(value).encode()).stdout) == meta
        tampered = {**value, "release": {**signed, "release": {**meta, "version": "0.0.0"}}}
        assert run([FIXTURE, packed_path], cwd=project, data=json.dumps(tampered).encode(),
                   check=False).returncode != 0
    else:
        sys.path.insert(0, str(SDK))
        from pack_script import canonical
        sys.path.pop(0)
        pub, message, signature = work / "pub.pem", work / "script-message", work / "script-signature"
        pub.write_bytes(run(["openssl", "pkey", "-in", key, "-pubout"], cwd=project).stdout)
        message.write_bytes(canonical(meta))
        signature.write_bytes(bytes.fromhex(signed["signature"]))
        command = ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub,
                   "-in", message, "-sigfile", signature]
        run(command, cwd=project)
        message.write_bytes(canonical({**meta, "version": "0.0.0"}))
        assert run(command, cwd=project, check=False).returncode != 0


def scenario(work):
    key = work / "publisher.pem"
    run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key], cwd=work)
    assert key.stat().st_mode & 0o077 == 0
    rust_target = work / "rust-target"
    count = 0
    for kind, languages, schemas in (("module", MODULE_LANGUAGES, MODULE_SCHEMAS),
                                     ("script", SCRIPT_LANGUAGES, SCRIPT_SCHEMAS)):
        for language in languages:
            for schema in schemas:
                module_id = f"custom-{language}-{schema}"
                project = work / f"{module_id} with spaces"
                args = [sys.executable, SDK / "new_project.py", "--kind", kind, "--language", language,
                        "--schema", schema, "--id", module_id, "--version", "1.2.3",
                        "--publisher", "lab", "--author", "Synthetic author", "--license", "Apache-2.0",
                        "--output", project]
                for permission in CAPS if schema == "read_report" else ():
                    args += ["--permission", permission]
                run(args, cwd=work)
                artifact, command = build(language, project, rust_target)
                verify_wire(command, schema, module_id, project)
                verify_signed(kind, artifact, project, key, work / f"{kind}-catalog", work)
                count += 1
                print(f"PASS {kind} {language} {schema}: built, exact wire + malformed refusal, signed", flush=True)
    assert count == 13
    print("PASS 13 starter builds, protocol and offline signatures; not sandbox execution or host operations")


if __name__ == "__main__":
    if os.getuid() == 0 or not __debug__ or not FIXTURE.is_file():
        raise SystemExit("requires unprivileged user, assertions, compiled module-bundle-fixture")
    with tempfile.TemporaryDirectory(prefix="sdk-scaffold-", dir=REPO / "core/target") as directory:
        scenario(Path(directory))
