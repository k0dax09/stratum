#!/usr/bin/env python3
"""Stock CLI search against a disposable HTTPS server with a signed cached index.

No network registry, package installation or actual devices are involved.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

from api_fixture import ContractClient, tls_fixture

REPO = Path(__file__).resolve().parents[2]
CORE = REPO / "core/target/debug/stratum-core"
CLI = REPO / "cli/stratumctl"
CLEAN = {k: v for k, v in os.environ.items() if not k.startswith("STRATUM_")}
SPEC = json.loads((REPO / "docs/public/api/modules-draft.openapi.json").read_text())


def checked(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=20, env=CLEAN).stdout


def run(work):
    tls_fixture(work)
    inputs = work / "inputs"
    catalog = work / "catalog"
    cache_dir = work / "cache"
    for path in (inputs, catalog, cache_dir):
        path.mkdir(mode=0o700)
    publisher = work / "publisher.pem"
    registry = work / "registry.pem"
    for key in (publisher, registry):
        checked("openssl", "genpkey", "-algorithm", "Ed25519", "-out", key)
    public = checked("openssl", "pkey", "-in", publisher, "-pubout", "-outform", "DER")[-32:].hex()
    registry_public = checked("openssl", "pkey", "-in", registry, "-pubout", "-outform", "DER")[-32:].hex()
    source = inputs / "probe.py"
    source.write_text("print('offline fixture')\n")
    entries = []
    for module, title in (("probe", "Проверка пакетов"), ("other", "Other tool")):
        package = inputs / f"{module}.stratummod"
        checked(sys.executable, REPO/"sdk/pack_release.py", "--id", module,
                "--version", "1.0.0", "--publisher", "lab", "--author", "Fixture",
                "--license", "MIT", "--schema", "ping", "--platform", "linux-x86_64-python3",
                "--artifact", source, "--key", publisher, "--package", package)
        card = inputs / f"{module}.toml"
        card.write_text("title=" + json.dumps(title, ensure_ascii=False) + "\n")
        entries.append(f'[[releases]]\npackage="{package.name}"\ncard="{card.name}"\n')
    now = int(time.time())
    manifest = inputs / "catalog.toml"
    manifest.write_text(f'registry_id="fixture"\nsequence=7\ngenerated_at={now-1}\n'
                        f'expires_at={now+600}\n[publishers]\nlab="{public}"\n' + "".join(entries))
    output = work / "static"
    checked(sys.executable, REPO/"sdk/build_registry.py", "--manifest", manifest,
            "--key", registry, "--output", output, "--core-bin", CORE)
    # Seed the private fixture cache while no server runs. The real index
    # reader must reverify the signed bytes at startup.
    cache = cache_dir / "index.json"
    cache.write_bytes((output/"index-v1.json").read_bytes())
    cache.chmod(0o600)
    before = cache.read_bytes()
    admin = secrets.token_hex(32)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"https://127.0.0.1:{port}"
    env = {**CLEAN, "STRATUM_CORE_ADMIN_TOKEN": admin, "STRATUM_CORE_BACKEND": "sqlite",
           "STRATUM_CORE_DB": str(work/"server.sqlite"), "STRATUM_CORE_BIND": f"127.0.0.1:{port}",
           "STRATUM_CORE_TLS_CERT": str(work/"server.pem"), "STRATUM_CORE_TLS_KEY": str(work/"server.key"),
           "STRATUM_CORE_MODULE_CATALOG_DIR": str(catalog),
           "STRATUM_CORE_MODULE_PUBLISHER": "lab", "STRATUM_CORE_MODULE_PUBLISHER_KEY": public,
           "STRATUM_CORE_MODULE_REGISTRY": "1", "STRATUM_CORE_MODULE_REGISTRY_ID": "fixture",
           "STRATUM_CORE_MODULE_REGISTRY_KEY": registry_public,
           "STRATUM_CORE_MODULE_REGISTRY_ORIGIN": "https://registry.invalid",
           "STRATUM_CORE_MODULE_REGISTRY_CA": str(work/"ca.pem"),
           "STRATUM_CORE_MODULE_REGISTRY_CACHE": str(cache)}
    cli_env = {**CLEAN, "STRATUM_CORE_URL": url, "STRATUM_CORE_CA_CERT": str(work/"ca.pem"),
               "STRATUM_CORE_TOKEN": admin}
    client = ContractClient(url, str(work/"ca.pem"), admin, SPEC)
    route = "/v1/module-registry/releases"
    with (work/"server.log").open("wb") as log:
        server = subprocess.Popen([CORE, "server"], env=env, stdout=log, stderr=log)
        try:
            for _ in range(100):
                assert server.poll() is None, (work/"server.log").read_text()
                try:
                    snapshot = client.request("GET", route, 200)
                    break
                except OSError:
                    time.sleep(.1)
            else:
                raise RuntimeError("fixture did not start")
            assert len(snapshot["releases"]) == 2 and snapshot["status"] == "fresh"
            result = subprocess.run([CLI, "module-registry-search",
                                     "--query", "ПАКЕТОВ", "--publisher", "lab"],
                                    env=cli_env, capture_output=True, check=True, timeout=15)
            found = json.loads(result.stdout)
            expected = {**snapshot, "releases": [r for r in snapshot["releases"] if r["id"] == "probe"]}
            assert found == expected
            from urllib.parse import urlencode
            assert client.request("GET", route, 200, path=route + "?" +
                                  urlencode({"q": "ПАКЕТОВ", "publisher": "lab"})) == expected
            # The import switch is deliberately off: preview is still safe
            # and useful. The configured origin cannot be contacted.
            entry = found["releases"][0]
            selector = {"sequence":found["sequence"], "id":entry["id"],
                        "version":entry["version"], "package_sha256":entry["package_sha256"]}
            preview_route = "/v1/module-registry/import-preview"
            preview = client.request("POST", preview_route, 200, body=selector)
            assert preview == {"sequence":7, "entry":entry, "catalog_status":"absent",
                               "local_release":None, "publisher_policy":"identity_allowed",
                               "historical_version_reserved":False, "import_enabled":False,
                               "package_verification":"not_checked"}, preview
            result = subprocess.run([CLI, "module-registry-import-preview",
                                     str(selector["sequence"]), selector["id"], selector["version"],
                                     selector["package_sha256"]], env=cli_env, capture_output=True,
                                     check=True, timeout=15)
            assert json.loads(result.stdout) == preview
            client.request("POST", preview_route, 409, body={**selector, "sequence":6})
            client.request("POST", preview_route, 400, body={**selector, "sequence":0})
            client.request("GET", route, 400, path=route+"?publisher=lab&publisher=other")
            assert client.request("GET", route, 200) == snapshot
            assert cache.read_bytes() == before
            assert not list(catalog.iterdir()) or all(p.name.startswith(".") for p in catalog.iterdir())
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=CORE)
    parser.add_argument("--cli", type=Path, default=CLI)
    args = parser.parse_args()
    CORE, CLI = args.binary.resolve(), args.cli.resolve()
    if os.getuid() == 0 or not __debug__:
        parser.error("run unprivileged with assertions")
    for path in (CORE, CLI):
        if not path.is_file() or not os.access(path, os.X_OK):
            parser.error(f"not an executable file: {path}")
    with tempfile.TemporaryDirectory(prefix="stratum-registry-search-") as directory:
        run(Path(directory).resolve())
    print("PASS: stock CLI, signed cached registry search over HTTPS, Cyrillic query, exact preview and pins, no catalog/cache changes")
