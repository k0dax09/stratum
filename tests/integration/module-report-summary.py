#!/usr/bin/env python3
"""Exercise the exact CLI over pinned HTTPS with synthetic module receipt rows.

This tests presentation and read-only access, not server-side receipt validation
or isolated execution. The separate alpha-demo tests real agents and storage.
"""
import argparse
import http.server
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import threading

from api_fixture import tls_fixture

REPO = Path(__file__).resolve().parents[2]


def scenario(cli, work):
    tls_fixture(work)
    pin = {"id": "maintenance-readiness", "version": "0.1.0", "sha256": "a" * 64}
    action = {"type": "module_invoke", "release": {"release": pin},
              "input": {"kind": "read_report"}}
    report = {"id": pin["id"], "protocol": 1, "schema": "read_report",
              "status": "critical", "summary": "Disk full", "metrics": [], "labels": []}
    receipt = {"module": pin["id"], "current": {"version": pin["version"], "sha256": pin["sha256"]},
               "result": {"kind": "read_report", "report": report}}
    def row(number, status, detail):
        return {"id": number, "batch_id": 42, "device": f"pc-{number}",
                "action": action, "status": status, "detail": detail}
    rows = [
        row(1, "applied", json.dumps(receipt)),
        row(2, "queued", json.dumps(receipt)),
        row(3, "failed", "local policy refused"),
        row(4, "applied", json.dumps({**receipt, "current": {"version": "0.1.1", "sha256": "b" * 64}})),
    ]
    path = "/v1/tasks?group=lab&batch_id=42"
    token = secrets.token_hex(32)
    requests = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            requests.append((self.command, self.path))
            if self.path != path or self.headers.get("Authorization") != "Bearer " + token:
                self.send_error(403)
                return
            payload = json.dumps(rows).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self):
            requests.append((self.command, self.path))
            self.send_error(405)

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(work / "server.pem", work / "server.key")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        env = {k: v for k, v in os.environ.items() if not k.startswith("STRATUM_")}
        env.update(STRATUM_CORE_URL=f"https://127.0.0.1:{server.server_port}",
                   STRATUM_CORE_TOKEN=token, STRATUM_CORE_CA_CERT=str(work / "ca.pem"))
        try:
            command = [str(cli), "module-results", "lab", "42"]
            raw = subprocess.check_output(command, env=env, text=True, timeout=15)
            assert json.loads(raw) == rows
            summary = subprocess.check_output([*command, "--report-summary"],
                                              env=env, text=True, timeout=15)
            decoded = [line.split(maxsplit=4) for line in summary.splitlines()]
            assert decoded[1:] == [
                ["pc-1", pin["id"], "applied", "critical", "Disk full"],
                ["pc-2", pin["id"], "queued", "-", "-"],
                ["pc-3", pin["id"], "failed", "-", "local policy refused"],
                ["pc-4", pin["id"], "applied", "unconfirmed", "Некорректная квитанция отчёта"],
            ], decoded
            assert requests == [("GET", path), ("GET", path)], requests
        finally:
            server.shutdown()
            thread.join(timeout=5)
    print("PASS: exact CLI pinned HTTPS report summary, no false healthy results, one GET each and raw JSON unchanged")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=REPO / "cli/stratumctl")
    args = parser.parse_args()
    if not args.cli.is_file() or not os.access(args.cli, os.X_OK):
        parser.error("--cli must be an executable file")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="stratum-summary-") as directory:
        scenario(args.cli.resolve(strict=True), Path(directory))
