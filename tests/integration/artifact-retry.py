#!/usr/bin/env python3
"""Stock-agent pre-execution artifact failure test via pinned loopback TLS.

The server is a disposable protocol fixture. Only signed harmless artifacts
are installed/replaced in a private test store; nothing is invoked.
"""
import argparse
import http.server
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from api_fixture import tls_fixture
from signed_fixture import prepare_module_releases

REPO = Path(__file__).resolve().parents[2]
BINARY = REPO / "core/target/debug/stratum-core"
CLEAN_ENV = {key: value for key, value in os.environ.items()
             if not key.startswith("STRATUM_")}




class Fixture:
    def __init__(self, work, artifact, binary):
        self.work = work
        self.binary = binary
        self.token = secrets.token_hex(32)
        self.artifact = artifact
        self.assignment = None
        self.mode = None
        self.reports = []
        self.claim_capabilities = []
        self.download_capabilities = []
        self.unexpected_errors = []
        fixture = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                # Never write synthetic credentials or raw artifact requests.
                pass

            def reply(self, status, value=None):
                data = b"" if value is None else json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if data:
                    self.wfile.write(data)

            def authorized(self):
                if self.headers.get("Authorization") != f"Bearer {fixture.token}":
                    self.reply(401, {"error": "fixture credential rejected"})
                    return False
                return True

            def do_POST(self):
                if not self.authorized():
                    return
                assignment = fixture.assignment
                if self.path == "/v1/agent/claim":
                    fixture.claim_capabilities.append(self.headers.get("x-stratum-artifact-retry"))
                    self.reply(200, assignment)
                elif self.path == f"/v1/agent/tasks/{assignment['id']}/report":
                    report = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    assert report["attempt"] == assignment["attempt"]
                    fixture.reports.append(report)
                    self.reply(204)
                else:
                    self.reply(404, {"error": "fixture unexpected route"})

            def do_GET(self):
                if not self.authorized():
                    return
                assignment = fixture.assignment
                wanted = f"/v1/agent/module-artifacts/{assignment['id']}?attempt={assignment['attempt']}"
                if self.path != wanted:
                    self.reply(404, {"error": "fixture unexpected artifact"})
                    return
                fixture.download_capabilities.append(self.headers.get("x-stratum-artifact-retry"))
                if isinstance(fixture.mode, int):
                    self.reply(fixture.mode, {"error": "fixture download status"})
                    return
                data = fixture.artifact
                if fixture.mode == "oversize":
                    data += b"x"
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                if fixture.mode == "truncated":
                    self.send_header("Connection", "close")
                    self.close_connection = True
                    data = data[:16]
                self.end_headers()
                try:
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                    # A size-header rejection may close before receiving body.
                    pass

        class FixtureServer(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                error = sys.exc_info()[1]
                if isinstance(error, (BrokenPipeError, ConnectionResetError, ssl.SSLError)):
                    return  # client rejected/closed an incomplete response
                fixture.unexpected_errors.append(type(error).__name__)
                super().handle_error(request, client_address)

        self.server = FixtureServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(work / "server.pem", work / "server.key")
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def serve_assignment(self, task, attempt, action, mode):
        self.assignment = {"id": task, "attempt": attempt, "lease_until": int(time.time()) + 150,
                           "action": action}
        self.mode = mode

    def agent(self, env, command="agent-once"):
        return subprocess.run([self.binary, command], env=env, capture_output=True, timeout=15)


def scenario(work, binary):
    tls_fixture(work)
    public, releases, artifact = prepare_module_releases(work)
    fixture = Fixture(work, artifact, binary)
    store = work / "installed"
    store.mkdir(mode=0o700)
    env = {
        **CLEAN_ENV, "STRATUM_CORE_URL": fixture.url,
        "STRATUM_CORE_CA_CERT": str(work / "ca.pem"),
        "STRATUM_CORE_AGENT_TOKEN": fixture.token,
        "STRATUM_CORE_AGENT_DB": str(work / "agent.sqlite"),
        "STRATUM_MANAGED_MODULE_DIR": str(store),
        "STRATUM_MODULE_PUBLISHER": "lab", "STRATUM_MODULE_PUBLISHER_KEY": public,
        "STRATUM_CORE_MODULE_INSTALL_GRANT": "module.install",
        "STRATUM_CORE_MODULE_INSTALL_ALLOWLIST": "probe",
        "STRATUM_CORE_MODULE_UPDATE_GRANT": "module.update",
        "STRATUM_CORE_MODULE_UPDATE_ALLOWLIST": "probe",
    }
    install = {"type": "module_install", "release": releases["1.0.0"]}

    def installed_release():
        return json.loads((store / "probe/release.json").read_text())

    try:
        transient_modes = (503, 429, 408, 502, 504, "truncated")
        for attempt, mode in enumerate(transient_modes, start=1):
            fixture.serve_assignment(17, attempt, install, mode)
            n = len(fixture.reports)
            downloads = len(fixture.download_capabilities)
            result = fixture.agent(env)
            assert len(fixture.download_capabilities) == downloads + 1, "artifact was not requested"
            assert result.returncode != 0, (
                f"transient fetch {mode} was reported as terminal: {fixture.reports[n:]}"
            )
            assert len(fixture.reports) == n, "deferred fetch generated a terminal report"
            assert not (store / "probe").exists(), "artifact installed on failed fetch"
        success_attempt = len(transient_modes) + 1
        fixture.serve_assignment(17, success_attempt, install, "success")
        assert fixture.agent(env).returncode == 0
        report = fixture.reports[-1]
        assert report["attempt"] == success_attempt and report["outcome"] == "applied"
        assert json.loads(report["detail"])["installed"] is True
        assert installed_release() == releases["1.0.0"]
        assert (store / "probe/module").read_bytes() == artifact

        previous = releases["1.0.0"]["release"]
        replace = {"type": "module_replace", "previous": {
            "version": previous["version"], "sha256": previous["sha256"]},
            "release": releases["2.0.0"], "restore": False}
        fixture.serve_assignment(18, 1, replace, 502)
        n = len(fixture.reports)
        assert fixture.agent(env).returncode != 0
        assert len(fixture.reports) == n and installed_release() == releases["1.0.0"]
        fixture.serve_assignment(18, 2, replace, "success")
        assert fixture.agent(env).returncode == 0
        assert fixture.reports[-1]["outcome"] == "applied"
        assert installed_release() == releases["2.0.0"]

        for task, mode in ((19, 403), (20, "oversize"), (22, 500)):
            fixture.serve_assignment(task, 1, install, mode)
            n = len(fixture.reports)
            assert fixture.agent(env).returncode == 0
            assert len(fixture.reports) == n + 1
            assert fixture.reports[-1]["outcome"] == "failed"
            assert fixture.reports[-1]["detail"] == "module download rejected or size mismatch"
            assert installed_release() == releases["2.0.0"]

        fixture.serve_assignment(21, 1, install, 401)
        n = len(fixture.reports)
        assert fixture.agent(env, "agent-run").returncode == 77
        assert len(fixture.reports) == n
        assert fixture.claim_capabilities and all(value == "1" for value in fixture.claim_capabilities)
        assert fixture.download_capabilities and all(value == "1" for value in fixture.download_capabilities)
        assert not fixture.unexpected_errors, fixture.unexpected_errors
        print("PASS: real stock agent synthetic pinned HTTPS artifact retries; "
              "408/429/502/503/504/truncated deferred without report, later install/replace applied, "
              "403/500/size mismatch terminal, 401 exits 77, retry capability advertised. "
              "Private store only; artifact never executed.")
    finally:
        fixture.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=BINARY)
    args = parser.parse_args()
    if os.getuid() == 0 or not __debug__:
        parser.error("run unprivileged with assertions enabled")
    try:
        binary = args.binary.resolve(strict=True)
    except OSError:
        parser.error("candidate binary does not exist")
    if not binary.is_file() or not os.access(binary, os.X_OK):
        parser.error("candidate binary must be an executable file")
    with tempfile.TemporaryDirectory(prefix="stratum-artifact-retry-") as directory:
        scenario(Path(directory), binary)


if __name__ == "__main__":
    main()
