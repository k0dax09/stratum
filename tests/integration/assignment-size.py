#!/usr/bin/env python3
"""Validate stock agent's received assignment envelope over pinned HTTPS."""

import argparse
import http.server
import json
import os
from pathlib import Path
import secrets
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time

from api_fixture import tls_fixture

LIMIT = 32 * 1024
CLEAN_ENV = {k: v for k, v in os.environ.items() if not k.startswith("STRATUM_")}


class Fixture:
    def __init__(self, work):
        self.token = secrets.token_hex(32)
        self.payload = b""
        self.chunked = False
        self.claims = 0
        self.reports = []
        self.errors = []
        fixture = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_POST(self):
                if self.headers.get("Authorization") != f"Bearer {fixture.token}":
                    fixture.errors.append("unexpected fixture credential")
                    self.send_response(401)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/v1/agent/claim":
                    fixture.claims += 1
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    if fixture.chunked:
                        self.send_header("Transfer-Encoding", "chunked")
                    else:
                        self.send_header("Content-Length", str(len(fixture.payload)))
                    self.end_headers()
                    try:
                        if fixture.chunked:
                            for offset in range(0, len(fixture.payload), 4096):
                                chunk = fixture.payload[offset:offset + 4096]
                                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                            self.wfile.write(b"0\r\n\r\n")
                        else:
                            self.wfile.write(fixture.payload)
                    except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                        # Bounded reader can deliberately close early.
                        pass
                elif self.path == "/v1/agent/tasks/23/report":
                    body = self.rfile.read(int(self.headers["Content-Length"]))
                    fixture.reports.append(json.loads(body))
                    self.send_response(204)
                    self.end_headers()
                else:
                    fixture.errors.append("unexpected path")
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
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


def padded_assignment(size):
    wire = json.dumps({"id": 23, "attempt": 1, "lease_until": int(time.time()) + 150,
                       "action": {"type": "device_label", "label": "size-fixture"}},
                      separators=(",", ":")).encode()
    assert len(wire) < size
    return wire + b" " * (size - len(wire))


def run_case(binary, work, fixture, label, payload, chunked, accepted, expected_error=None):
    fixture.payload, fixture.chunked = payload, chunked
    claims, reports = fixture.claims, len(fixture.reports)
    db = work / f"{label}.sqlite"
    env = {**CLEAN_ENV, "STRATUM_CORE_URL": fixture.url,
           "STRATUM_CORE_CA_CERT": str(work / "ca.pem"),
           "STRATUM_CORE_AGENT_TOKEN": fixture.token,
           "STRATUM_CORE_AGENT_DB": str(db)}
    result = subprocess.run([str(binary), "agent-once"], env=env, cwd=work,
                            capture_output=True, timeout=15)
    assert fixture.claims == claims + 1, f"{label}: fixture not contacted"
    assert not fixture.errors, f"{label}: invalid fixture exchange"
    if accepted:
        assert result.returncode == 0, f"{label}: valid response rejected"
        assert fixture.reports[reports:] == [{"attempt": 1, "outcome": "applied", "detail": "size-fixture"}]
        connection = sqlite3.connect(db)
        try:
            assert connection.execute("SELECT task_id,label FROM device_label").fetchall() == [(23, "size-fixture")]
        finally:
            connection.close()
        print(f"PASS {label} exact valid response, one applied report and DB label", flush=True)
        return None
    if result.returncode == 0 or len(fixture.reports) != reports or db.exists():
        return (f"{label}: invalid response accepted or executed: exit={result.returncode}, "
                f"reports={len(fixture.reports) - reports}, db_created={db.exists()}")
    if expected_error and expected_error not in result.stderr.decode(errors="replace"):
        return f"{label}: expected assignment refusal: {expected_error}"
    print(f"PASS {label} rejected without local DB or terminal report", flush=True)
    return None


def scenario(binary, work):
    tls_fixture(work)
    fixture = Fixture(work)
    try:
        errors = []
        for chunked in (False, True):
            shape = "chunked" if chunked else "content-length"
            run_case(binary, work, fixture, shape + "-boundary", padded_assignment(LIMIT), chunked, True)
            error = run_case(binary, work, fixture, shape + "-oversized", padded_assignment(LIMIT + 1),
                             chunked, False, "assignment response exceeds size limit")
            if error:
                errors.append(error)
            error = run_case(binary, work, fixture, shape + "-malformed", b'{"id":23', chunked, False)
            if error:
                errors.append(error)
            for field in ("id", "attempt", "lease_until"):
                for invalid in ((-1,) if field == "lease_until" else (0, -1)):
                    assignment = json.loads(padded_assignment(LIMIT))
                    assignment[field] = invalid
                    error = run_case(
                        binary, work, fixture, f"{shape}-{field}-{invalid}",
                        json.dumps(assignment).encode(), chunked, False,
                        "invalid assignment envelope",
                    )
                    if error:
                        errors.append(error)
        if errors:
            raise AssertionError("\n".join(errors))
        print("PASS assignment envelope size and framing checks", flush=True)
    finally:
        fixture.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path,
                        default=Path(__file__).resolve().parents[2] / "core/target/debug/stratum-core")
    binary = parser.parse_args().binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="stratum-assignment-size-") as directory:
        scenario(binary, Path(directory))


if __name__ == "__main__":
    main()
