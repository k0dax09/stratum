#!/usr/bin/env python3
"""Agent database identity checks on disposable SQLite files and pinned HTTPS."""

import argparse
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

from api_fixture import tls_fixture

CLEAN_ENV = {k: v for k, v in os.environ.items() if not k.startswith("STRATUM_")}
LABEL_SCHEMA = """CREATE TABLE device_label (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    task_id INTEGER NOT NULL, label TEXT NOT NULL);"""
ENROLLMENT_SCHEMA = """CREATE TABLE enrollment (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    server TEXT NOT NULL, token TEXT NOT NULL,
    confirmed INTEGER NOT NULL CHECK(confirmed IN(0,1)));"""


def write_db(path, schema, values=None, mode=0o600):
    connection = sqlite3.connect(path)
    try:
        connection.executescript(schema)
        if values:
            connection.execute(*values)
        connection.commit()
    finally:
        connection.close()
    path.chmod(mode)


def digest(path):
    return hashlib.sha256(path.read_bytes()).digest()


def query(path, statement):
    connection = sqlite3.connect(path)
    try:
        return connection.execute(statement).fetchall()
    finally:
        connection.close()


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


class Fixture:
    def __init__(self, work):
        self.token = secrets.token_hex(32)
        self.invitation = secrets.token_hex(32)
        self.enrollments = 0
        self.claims = 0
        self.reports = 0
        self.errors = []
        fixture = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def reply(self, status, value=None):
                data = b"" if value is None else json.dumps(value).encode()
                self.send_response(status)
                if status != 204:
                    self.send_header("Content-Length", str(len(data)))
                if data:
                    self.send_header("Content-Type", "application/json")
                self.end_headers()
                if data:
                    self.wfile.write(data)

            def do_POST(self):
                authorization = self.headers.get("Authorization")
                if self.path == "/v1/agent/enroll":
                    if authorization != f"Bearer {fixture.invitation}":
                        fixture.errors.append("bad enrollment credential")
                        self.reply(401)
                        return
                    request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    token = request.get("token", "")
                    if len(token) != 64:
                        fixture.errors.append("bad enrollment frame")
                        self.reply(400)
                        return
                    fixture.enrollments += 1
                    fixture.token = token
                    self.reply(201)
                    return
                if authorization != f"Bearer {fixture.token}":
                    fixture.errors.append("bad agent credential")
                    self.reply(401)
                    return
                if self.path == "/v1/agent/claim":
                    fixture.claims += 1
                    self.reply(200, {"id": 23, "attempt": 1, "lease_until": int(time.time()) + 150,
                                     "action": {"type": "device_label", "label": "db-fixture"}})
                elif self.path == "/v1/agent/tasks/23/report":
                    report = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    if report != {"attempt": 1, "outcome": "applied", "detail": "db-fixture"}:
                        fixture.errors.append("invalid report")
                        self.reply(400)
                        return
                    fixture.reports += 1
                    self.reply(204)
                else:
                    fixture.errors.append("unexpected request")
                    self.reply(404)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(work / "server.pem", work / "server.key")
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.server.server_port}"
        self.ca = work / "ca.pem"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def agent(self, binary, path, command="agent-once", saved=False):
        env = {**CLEAN_ENV, "STRATUM_CORE_URL": self.url,
               "STRATUM_CORE_CA_CERT": str(self.ca), "STRATUM_CORE_AGENT_DB": str(path)}
        if not saved:
            env["STRATUM_CORE_AGENT_TOKEN"] = self.token
        invitation = (self.invitation + "\n").encode() if command in ("agent-enroll", "agent-reissue") else b""
        return subprocess.run([str(binary), command], env=env, input=invitation,
                              capture_output=True, timeout=15)


def stock_server_db(binary, work):
    path = work / "source-server.sqlite"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    admin = secrets.token_hex(32)
    env = {**CLEAN_ENV, "STRATUM_CORE_BIND": f"127.0.0.1:{port}",
           "STRATUM_CORE_ADMIN_TOKEN": admin, "STRATUM_CORE_BACKEND": "sqlite",
           "STRATUM_CORE_DB": str(path)}
    process = subprocess.Popen([str(binary), "server"], env=env, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    try:
        request = urllib.request.Request(f"http://127.0.0.1:{port}/v1/groups",
                                         headers={"Authorization": "Bearer " + admin})
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise AssertionError("stock server fixture exited")
            try:
                with client.open(request, timeout=2) as response:
                    assert response.code == 200 and json.load(response) == []
                break
            except urllib.error.URLError:
                time.sleep(0.1)
        else:
            raise AssertionError("stock server DB fixture did not start")
    finally:
        stop(process)
    assert query(path, "SELECT count(*) FROM groups") == [(0,)]
    # SQLite backup API takes a detached consistent copy (binary fixture only).
    destination = work / "server-detached.sqlite"
    src, dst = sqlite3.connect(path), sqlite3.connect(destination)
    try:
        src.backup(dst)
    finally:
        src.close()
        dst.close()
    destination.chmod(0o600)
    return destination


def accepted_label(binary, fixture, path, saved=False):
    before = fixture.reports
    result = fixture.agent(binary, path, saved=saved)
    assert result.returncode == 0, "legitimate agent database refused"
    assert fixture.reports == before + 1 and not fixture.errors
    assert query(path, "SELECT task_id,label FROM device_label") == [(23, "db-fixture")]


def refusal(binary, fixture, path, target, command, label, *, saved=False):
    before = digest(target)
    mode = target.stat().st_mode
    counts = fixture.enrollments, fixture.reports
    before_claims = fixture.claims
    result = fixture.agent(binary, path, command, saved=saved)
    changed = before != digest(target) or target.stat().st_mode != mode
    if result.returncode == 0 or changed or (fixture.enrollments, fixture.reports) != counts:
        return f"{label}: foreign/local-unsafe DB not refused: exit={result.returncode}, bytes_changed={changed}, exchange_changed={(fixture.enrollments, fixture.reports) != counts}"
    if saved and command == "agent-once" and fixture.claims != before_claims:
        return f"{label}: claimed using a malformed saved credential"
    if fixture.errors:
        return f"{label}: fixture protocol exchange error"
    print(f"PASS {label}: refused without file change or terminal report/enrollment", flush=True)
    return None


def scenario(binary, work):
    tls_fixture(work)
    fixture = Fixture(work)
    errors = []
    try:
        # Old label-only files often predate the private-mode rule.
        legacy_label = work / "legacy-label.sqlite"
        write_db(legacy_label, LABEL_SCHEMA, ("INSERT INTO device_label VALUES(1,1,?)", ("legacy",)), 0o644)
        accepted_label(binary, fixture, legacy_label)
        assert legacy_label.stat().st_mode & 0o777 == 0o644
        print("PASS old label-only DB retained mode and updated label", flush=True)

        legacy_enrollment = work / "legacy-enrollment.sqlite"
        write_db(legacy_enrollment, ENROLLMENT_SCHEMA,
                 ("INSERT INTO enrollment VALUES(1,?,?,1)", (fixture.url + "/", fixture.token)))
        accepted_label(binary, fixture, legacy_enrollment, saved=True)
        print("PASS old enrollment-only DB and saved HTTPS credential", flush=True)

        # Reissue from the historical enrollment-only schema when pending_reissue
        # did not yet exist. The next process must use the newly saved key.
        old_token = fixture.token
        before = fixture.enrollments
        result = fixture.agent(binary, legacy_enrollment, "agent-reissue", saved=True)
        assert result.returncode == 0 and fixture.enrollments == before + 1
        assert fixture.token != old_token
        assert query(legacy_enrollment, "SELECT count(*) FROM pending_reissue") == [(0,)]
        accepted_label(binary, fixture, legacy_enrollment, saved=True)
        print("PASS reissue from legacy enrollment-only DB and next stored-key claim", flush=True)

        fresh = work / "fresh-enrollment.sqlite"
        before = fixture.enrollments
        result = fixture.agent(binary, fresh, "agent-enroll")
        assert result.returncode == 0 and fixture.enrollments == before + 1
        assert fresh.stat().st_mode & 0o777 == 0o600
        accepted_label(binary, fixture, fresh, saved=True)
        print("PASS fresh enrollment and stored credential/label with private mode", flush=True)

        fresh_label = work / "fresh-label.sqlite"
        accepted_label(binary, fixture, fresh_label)
        # Check the newly created file without masking independent refusal cases.
        if fresh_label.stat().st_mode & 0o777 != 0o600:
            errors.append("fresh label DB not created with mode 0600")
        else:
            print("PASS fresh label DB mode 0600", flush=True)

        detached = stock_server_db(binary, work)
        for command in ("agent-once", "agent-enroll"):
            server = work / f"server-{command}.sqlite"
            server.write_bytes(detached.read_bytes())
            server.chmod(0o600)
            error = refusal(binary, fixture, server, server, command, f"server DB/{command}")
            if error:
                errors.append(error)
            other = work / f"unrelated-{command}.sqlite"
            write_db(other, "CREATE TABLE marker(value TEXT);",
                     ("INSERT INTO marker VALUES(?)", ("preserve",)))
            error = refusal(binary, fixture, other, other, command, f"unrelated DB/{command}")
            if error:
                errors.append(error)

        for label, schema in (
            ("mismatched-columns", LABEL_SCHEMA.replace("label TEXT NOT NULL", "label TEXT NOT NULL, custom TEXT")),
            ("future-schema", LABEL_SCHEMA + "PRAGMA user_version=9;"),
            ("orphan-reissue", "CREATE TABLE pending_reissue(singleton INTEGER PRIMARY KEY, invitation_digest BLOB NOT NULL, token TEXT NOT NULL);"),
        ):
            path = work / f"{label}.sqlite"
            write_db(path, schema)
            error = refusal(binary, fixture, path, path, "agent-once", label)
            if error:
                errors.append(error)

        # table_info hides both virtual and stored generated columns. The
        # exact local schema must reject these even when ordinary fields match.
        for kind in ("VIRTUAL", "STORED"):
            schema = LABEL_SCHEMA.replace(
                "label TEXT NOT NULL", f"label TEXT NOT NULL, extra TEXT GENERATED ALWAYS AS (label || 'x') {kind}")
            for command in ("agent-once", "agent-enroll"):
                label = f"generated-{kind.lower()}-{command}"
                path = work / f"{label}.sqlite"
                write_db(path, schema)
                error = refusal(binary, fixture, path, path, command, label)
                if error:
                    errors.append(error)

        hidden_enrollment = ENROLLMENT_SCHEMA.replace(
            "token TEXT NOT NULL", "token TEXT NOT NULL, extra TEXT GENERATED ALWAYS AS (server || 'x') VIRTUAL")
        for command in ("agent-once", "agent-reissue"):
            label = f"generated-enrollment-{command}"
            path = work / f"{label}.sqlite"
            write_db(path, hidden_enrollment,
                     ("INSERT INTO enrollment(singleton,server,token,confirmed) VALUES(1,?,?,1)",
                      (fixture.url + "/", fixture.token)))
            error = refusal(binary, fixture, path, path, command, label, saved=True)
            if error:
                errors.append(error)

        # All stock Stratum files leave SQLite's application_id at zero.
        # Matching names should not override an explicit foreign marker.
        for command in ("agent-once", "agent-enroll"):
            label = f"foreign-application-id-{command}"
            path = work / f"{label}.sqlite"
            write_db(path, LABEL_SCHEMA + "PRAGMA application_id=305419896;")
            error = refusal(binary, fixture, path, path, command, label)
            if error:
                errors.append(error)

        public = work / "public-enrollment.sqlite"
        write_db(public, ENROLLMENT_SCHEMA,
                 ("INSERT INTO enrollment VALUES(1,?,?,1)", (fixture.url + "/", fixture.token)), 0o644)
        error = refusal(binary, fixture, public, public, "agent-once", "credential DB mode0644")
        if error:
            errors.append(error)

        for kind in ("symlink", "hardlink"):
            target = work / f"{kind}-target.sqlite"
            write_db(target, LABEL_SCHEMA, ("INSERT INTO device_label VALUES(1,1,?)", ("preserve",)))
            path = work / f"{kind}.sqlite"
            if kind == "symlink":
                path.symlink_to(target)
            else:
                os.link(target, path)
            error = refusal(binary, fixture, path, target, "agent-once", kind)
            if error:
                errors.append(error)

        if errors:
            raise AssertionError("\n".join(errors))
        print("PASS agent database identity and compatibility checks", flush=True)
    finally:
        fixture.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path,
                        default=Path(__file__).resolve().parents[2] / "core/target/debug/stratum-core")
    binary = parser.parse_args().binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="stratum-agent-db-boundary-") as directory:
        scenario(binary, Path(directory))


if __name__ == "__main__":
    main()
