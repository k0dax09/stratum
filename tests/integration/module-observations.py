"""Exercise stock HTTPS lifecycle receipts on a disposable Linux test stand.

Only the test agent's private store is changed. The signed executable is never
invoked, and no host packages, services, or real device credentials are used.
"""
import base64
import copy
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from jsonschema import Draft202012Validator

REPO = Path(__file__).resolve().parents[2]
BINARY = REPO / "core/target/debug/stratum-core"
CLI = REPO / "cli/stratumctl"
assert os.getuid() != 0, "run as an unprivileged test user"
assert BINARY.is_file(), "build stratum-core before running this fixture"
WORK = Path(tempfile.mkdtemp(prefix="module-observations-live-", dir=REPO / "core/target"))
STORE = WORK / "modules"
CATALOG = WORK / "catalog"
STORE.mkdir(mode=0o700)
CATALOG.mkdir(mode=0o700)
AUDIT_DIR = WORK / "audit"
AUDIT_DIR.mkdir(mode=0o700)
AUDIT_PATH = AUDIT_DIR / "import-errors.json"
CLEAN_ENV = {key: value for key, value in os.environ.items() if not key.startswith("STRATUM_")}
SPEC = json.loads((REPO / "docs/public/api/modules-draft.openapi.json").read_text())
VALIDATOR = Draft202012Validator({
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$ref": "#/components/schemas/ModuleObservationsResponse",
    "components": SPEC["components"],
})
AUDIT_VALIDATOR = Draft202012Validator({
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$ref": "#/components/schemas/AdmissionErrorHistory",
    "components": SPEC["components"],
})


def run(args, cwd=WORK, **kwargs):
    return subprocess.run([str(arg) for arg in args], cwd=cwd, check=True,
                          capture_output=True, **kwargs)


def prepare_releases():
    run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", "publisher.pem"])
    public = run(["openssl", "pkey", "-in", "publisher.pem", "-pubout", "-outform", "DER"]).stdout[12:].hex()
    artifact = WORK / "probe"
    run(["go", "build", "-trimpath", "-buildvcs=false", "-o", artifact, "./cmd/probe"],
        cwd=REPO / "sdk/go", env={**CLEAN_ENV, "CGO_ENABLED": "0", "GOTOOLCHAIN": "local",
                                 "GOPROXY": "off", "GOSUMDB": "off"})
    releases = {}
    for version in ("1.0.0", "2.0.0"):
        run(["python3", REPO / "sdk/pack_release.py", "--id", "probe", "--version", version,
             "--publisher", "lab", "--author", "Lab", "--license", "Apache-2.0",
             "--schema", "ping", "--platform", "linux-x86_64-static", "--artifact", artifact,
             "--key", WORK / "publisher.pem", "--output", CATALOG])
        record = json.loads((CATALOG / "probe" / version / "release.json").read_text())
        releases[version] = record["release"]["sha256"]
    return public, releases


def prepare_tls():
    run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key",
         "-out", "ca.pem", "-days", "1", "-subj", "/CN=Disposable observation CA",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign"])
    run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key",
         "-out", "server.csr", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1"])
    run(["openssl", "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
         "-CAcreateserial", "-days", "1", "-copy_extensions", "copy", "-out", "server.pem"])


PUBLIC_KEY, RELEASES = prepare_releases()
prepare_tls()
initial = json.loads(run([BINARY, "catalog-admission-audit-init", AUDIT_PATH]).stdout)
AUDIT_VALIDATOR.validate(initial)
assert initial["sequence"] == 0 and initial["items"] == []

ADMIN, AGENT, VIEWER = (secrets.token_hex(32) for _ in range(3))
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    PORT = sock.getsockname()[1]
URL = f"https://127.0.0.1:{PORT}"
CONTEXT = ssl.create_default_context(cafile=str(WORK / "ca.pem"))
SERVER_ENV = {
    **CLEAN_ENV,
    "STRATUM_CORE_ADMIN_TOKEN": ADMIN,
    "STRATUM_CORE_BIND": f"127.0.0.1:{PORT}",
    "STRATUM_CORE_DB": str(WORK / "server.sqlite"),
    "STRATUM_CORE_TLS_CERT": str(WORK / "server.pem"),
    "STRATUM_CORE_TLS_KEY": str(WORK / "server.key"),
    "STRATUM_CORE_MODULE_CATALOG_DIR": str(CATALOG),
    "STRATUM_CORE_MODULE_IMPORT": "1",
    "STRATUM_CORE_MODULE_IMPORT_AUDIT_FILE": str(AUDIT_PATH),
    "STRATUM_CORE_MODULE_PUBLISHER": "lab",
    "STRATUM_CORE_MODULE_PUBLISHER_KEY": PUBLIC_KEY,
}
CLI_ENV = {**CLEAN_ENV, "STRATUM_CORE_BIN": str(BINARY), "STRATUM_CORE_URL": URL, "STRATUM_CORE_CA_CERT": str(WORK / "ca.pem"),
           "STRATUM_CORE_TOKEN": ADMIN}


def api(path, method="GET", body=None, token=ADMIN):
    request = urllib.request.Request(
        URL + path, data=None if body is None else json.dumps(body).encode(), method=method,
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, context=CONTEXT, timeout=10) as response:
            data = response.read()
            return response.status, json.loads(data) if data else None
    except urllib.error.HTTPError as error:
        data = error.read()
        try:
            return error.code, json.loads(data) if data else None
        except ValueError:
            return error.code, None


def cli(*args):
    return json.loads(run([CLI, *args], env=CLI_ENV).stdout)


def poll():
    env = {
        **CLEAN_ENV,
        "STRATUM_CORE_URL": URL,
        "STRATUM_CORE_CA_CERT": str(WORK / "ca.pem"),
        "STRATUM_CORE_AGENT_TOKEN": AGENT,
        "STRATUM_CORE_AGENT_DB": str(WORK / "agent.sqlite"),
        "STRATUM_CORE_INVENTORY_GRANT": "inventory.read",
        "STRATUM_MANAGED_MODULE_DIR": str(STORE),
        "STRATUM_MODULE_PUBLISHER": "lab",
        "STRATUM_MODULE_PUBLISHER_KEY": PUBLIC_KEY,
    }
    for action in ("INSTALL", "UPDATE", "REMOVE", "READ"):
        env[f"STRATUM_CORE_MODULE_{action}_GRANT"] = f"module.{action.lower()}"
        env[f"STRATUM_CORE_MODULE_{action}_ALLOWLIST"] = "probe"
    result = subprocess.run([BINARY, "agent-once"], env=env, capture_output=True)
    with (WORK / "agent.log").open("ab") as log:
        log.write(result.stderr)
    assert result.returncode == 0, f"agent failed: {WORK}"


def observation():
    value = cli("module-observations", "lab", "probe")
    VALIDATOR.validate(value)
    code, scoped = api("/v1/modules/observations?group=lab&id=probe", token=VIEWER)
    assert code == 200 and scoped == value
    return value["items"][0]


def verify_task(task_id, state, source, version):
    item = observation()
    assert item["latest_task"] == {"id": task_id, "status": "applied"}, (item, api("/v1/tasks?group=lab"))
    observed = item["observation"]
    assert observed["task_id"] == task_id and observed["state"] == state and observed["source"] == source
    assert observed["version"] == version
    assert observed["sha256"] == (RELEASES[version] if version else None)


def verify_upload_slot():
    # Keep one small, incomplete authorized request open. A second request
    # must fail before its JSON is parsed; reads must keep working.
    before = api("/v1/modules")
    with socket.create_connection(("127.0.0.1", PORT), timeout=5) as raw:
        with CONTEXT.wrap_socket(raw, server_hostname="127.0.0.1") as pending:
            pending.sendall((
                "POST /v1/modules/import HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{PORT}\r\n"
                f"Authorization: Bearer {ADMIN}\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: 4096\r\nConnection: close\r\n\r\n{"
            ).encode("ascii"))
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                status, _ = api("/v1/modules/import", "POST", {})
                if status == 409:
                    break
                assert status == 422
                time.sleep(0.1)
            else:
                raise RuntimeError("incomplete import did not reserve its slot")
            assert api("/v1/modules") == before
            assert cli("module-admission-errors")["sequence"] == 0
    # Disconnect while decoding; the next request must be allowed to parse.
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        status, _ = api("/v1/modules/import", "POST", {})
        if status == 422:
            break
        assert status == 409
        time.sleep(0.1)
    else:
        raise RuntimeError("disconnected upload did not release its slot")
    assert cli("module-admission-errors")["sequence"] == 0
    print("PASS: partial HTTPS import holds one slot, second 409, reader available, "
          "disconnect releases slot, no pre-body journal event")


def verify_admission_unavailability():
    # JSON extraction errors never enter the authorized admission handler.
    assert api("/v1/modules/import", "POST", {})[0] == 422
    assert cli("module-admission-errors")["sequence"] == 0
    existing = CATALOG / "probe/1.0.0"
    request = {"signed_release": json.loads((existing / "release.json").read_text()),
               "artifact_base64": base64.b64encode((existing / "module").read_bytes()).decode()}
    # The server has already loaded a verified catalog snapshot. Simulate a
    # damaged sibling afterwards and ensure a valid request is not blamed.
    invalid_entry = CATALOG / "unexpected"
    invalid_entry.write_bytes(b"fixture corruption")
    before = api("/v1/modules")
    code, error = api("/v1/modules/import", "POST", request)
    assert code == 503 and error == {"error": "module catalog temporarily unavailable"}
    assert api("/v1/modules") == before
    assert invalid_entry.read_bytes() == b"fixture corruption"
    invalid_entry.unlink()
    code, receipt = api("/v1/modules/import", "POST", request)
    assert code == 200 and receipt["status"] == "already_present"

    malformed = copy.deepcopy(request)
    malformed["artifact_base64"] = "!"
    assert api("/v1/modules/import", "POST", malformed)[0] == 400
    malformed = copy.deepcopy(request)
    malformed["signed_release"]["release"].update(id="../private",version="bad/path",sha256="0"*64)
    assert api("/v1/modules/import", "POST", malformed)[0] == 400
    history = cli("module-admission-errors")
    AUDIT_VALIDATOR.validate(history)
    assert history["sequence"] == 3 and history["dropped"] == 0
    assert [event["kind"] for event in history["items"]] == ["unavailable", "rejected", "rejected"]
    assert history["items"][-1]["claimed"] == {"id": None, "version": None, "sha256": None}
    assert api("/v1/modules/admission-errors") == (200, history)
    assert "../private" not in json.dumps(history) and PUBLIC_KEY not in json.dumps(history)


def scenario():
    verify_upload_slot()
    verify_admission_unavailability()
    for group in ("lab", "other"):
        assert api("/v1/groups", "POST", {"id": group})[0] == 201
    assert api("/v1/devices", "POST", {"id": "pc", "group": "lab", "token": AGENT})[0] == 201
    assert api("/v1/operators", "POST", {"id": "reader", "role": "viewer", "group": "lab", "token": VIEWER})[0] == 201
    assert api("/v1/modules/observations?group=other&id=probe", token=VIEWER)[0] == 403
    assert api("/v1/modules/observations?group=lab&id=probe", token=AGENT)[0] == 403
    assert api("/v1/modules/admission-errors", token=VIEWER)[0] == 403
    assert api("/v1/modules/admission-errors", token=AGENT)[0] == 403
    existing = CATALOG / "probe/1.0.0"
    # Keep the denied body small: an early rejection may close a connection
    # before a client that streams a complete large upload can read the 403.
    unauthorized = {"signed_release": json.loads((existing / "release.json").read_text()),
                    "artifact_base64": ""}
    assert api("/v1/modules/import", "POST", unauthorized, token=VIEWER)[0] == 403
    assert api("/v1/modules/import", "POST", {}, token=VIEWER)[0] == 403
    assert api("/v1/modules/import", "POST", {}, token=AGENT)[0] == 403
    assert cli("module-admission-errors")["sequence"] == 3
    assert observation()["observation"] is None
    run([CLI, "inventory", "lab", "inventory"], env=CLI_ENV)
    poll()
    assert observation()["observation"] is None

    task = cli("module-install", "lab", "install", "probe", "1.0.0", RELEASES["1.0.0"])["task_ids"][0]
    pending = observation()
    assert pending["latest_task"] == {"id": task, "status": "queued"} and pending["observation"] is None
    poll()
    verify_task(task, "installed", "module_install", "1.0.0")

    task = cli("module-update", "lab", "update", "probe", "1.0.0", RELEASES["1.0.0"],
               "2.0.0", RELEASES["2.0.0"])["task_ids"][0]
    pending = observation()
    assert pending["latest_task"] == {"id": task, "status": "queued"}
    assert pending["observation"]["version"] == "1.0.0"
    poll()
    verify_task(task, "installed", "module_replace", "2.0.0")

    task = cli("module-remove", "lab", "remove", "probe", "2.0.0", RELEASES["2.0.0"])["task_ids"][0]
    poll()
    verify_task(task, "removed", "module_remove", "2.0.0")
    task = cli("module-status", "lab", "status", "probe")["task_ids"][0]
    poll()
    verify_task(task, "removed", "module_status", "2.0.0")
    task = cli("module-restore", "lab", "restore", "probe", "2.0.0", RELEASES["2.0.0"],
               "2.0.0", RELEASES["2.0.0"])["task_ids"][0]
    poll()
    verify_task(task, "installed", "module_replace", "2.0.0")
    before = api("/v1/tasks?group=lab")[1]
    for _ in range(3):
        verify_task(task, "installed", "module_replace", "2.0.0")
    assert api("/v1/tasks?group=lab")[1] == before


def stop(process):
    if process is None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def launch():
    with (WORK / "server.log").open("a") as log:
        process = subprocess.Popen([BINARY, "server"], env=SERVER_ENV, stdout=log, stderr=log)
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError(f"server exited: {WORK}")
        try:
            if api("/v1/groups")[0] == 200:
                return process
        except OSError:
            time.sleep(0.1)
    stop(process)
    raise RuntimeError("server not ready")


process = None
try:
    process = launch()
    scenario()
    before = cli("module-admission-errors")
    assert before["sequence"] == 3  # unrelated successful lifecycle reads/actions do not add errors
    package = WORK / "portable probe.stratummod"
    legacy = WORK / "portable-legacy"
    pack_args = ["python3", REPO/"sdk/pack_release.py", "--artifact", WORK/"probe",
                 "--key", WORK/"publisher.pem", "--id", "portable-probe", "--version", "1.0.0",
                 "--publisher", "lab", "--author", "Lab", "--license", "Apache-2.0", "--schema", "ping"]
    author = WORK / "existing-author-module"
    author.mkdir()
    tool = REPO / "sdk/stratum_module.py"
    run(["python3", tool, "init", "--non-interactive", "--manifest-only",
         "--language", "go", "--id", "portable-probe", "--version", "1.0.0",
         "--publisher", "lab", "--author", "Lab", "--license", "Apache-2.0",
         "--schema", "ping", "--title", "Portable test", "--description", "Fixture module",
         "--no-source-repo"], cwd=author)
    run(["python3", tool, "pack", "--artifact", WORK/"probe",
         "--key", WORK/"publisher.pem", "--output", package], cwd=author)
    assert (author/"registry-card.toml").is_file()
    raw = package.read_bytes()
    encrypted = json.loads(raw)
    assert set(encrypted) == {"signed_release", "artifact_base64"}
    bad = WORK / "invalid-signature.stratummod"
    forged = copy.deepcopy(encrypted)
    forged["signed_release"]["signature"] = "00" * 64
    bad.write_text(json.dumps(forged))
    bad_result = subprocess.run([CLI,"module-import",bad],env=CLI_ENV,capture_output=True,timeout=35)
    assert bad_result.returncode != 0
    assert not (CATALOG/"portable-probe").exists()
    denial = cli("module-admission-errors")
    assert denial["sequence"] == 4 and denial["items"][-1]["kind"] == "rejected"
    receipt = cli("module-import", package)
    assert receipt["status"] == "imported" and receipt["id"] == "portable-probe"
    assert package.read_bytes() == raw
    assert (CATALOG/"portable-probe/1.0.0/module").read_bytes() == (WORK/"probe").read_bytes()
    assert cli("module-import", package)["status"] == "already_present"
    run([*pack_args, "--output", legacy])
    assert cli("module-import", legacy/"portable-probe/1.0.0")["status"] == "already_present"
    print("PASS: author init/pack signed single-file package imported through stock HTTPS CLI, bad signature refused, exact legacy and package replay agree")
    before = cli("module-admission-errors")
    assert before["sequence"] == 4
    stop(process)
    process = None
    process = launch()
    assert cli("module-admission-errors") == before
    stop(process)
    process = None
    # A missing configured journal must not be silently reinitialized on startup.
    saved = AUDIT_PATH.with_suffix(".saved")
    AUDIT_PATH.rename(saved)
    try:
        refused = subprocess.run([BINARY, "server"], env=SERVER_ENV, capture_output=True, timeout=10)
        assert refused.returncode != 0 and not AUDIT_PATH.exists()
    finally:
        saved.rename(AUDIT_PATH)
    print(f"PASS actual local HTTPS signed lifecycle, durable admission errors after restart and missing-file refusal, scoped reader, JSONSchema, no tasks on reads: {WORK}")
finally:
    stop(process)
