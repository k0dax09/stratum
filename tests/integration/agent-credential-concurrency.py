#!/usr/bin/env python3
"""Local concurrent credential replacement and lost-response recovery fixture."""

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

CLEAN_ENV = {k: v for k, v in os.environ.items() if not k.startswith("STRATUM_")}


class Fixture:
    def __init__(self, work):
        self.initial = secrets.token_hex(32)
        self.invitation = secrets.token_hex(32)
        self.invalid = secrets.token_hex(32)
        self.token = None
        self.accepted = None
        self.mode = "hold"
        self.requests = 0
        self.invalid_requests = 0
        self.retry_same_token = False
        self.arrived = threading.Event()
        self.release = threading.Event()
        self.errors = []
        fixture = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def reply(self, status):
                self.send_response(status)
                if status != 204:
                    self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self):
                authorization = self.headers.get("Authorization")
                if self.path == "/v1/agent/claim":
                    self.reply(204 if authorization == f"Bearer {fixture.token}" else 401)
                    return
                if self.path != "/v1/agent/enroll":
                    fixture.errors.append("unexpected path")
                    self.reply(404)
                    return
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                token = request.get("token")
                if not isinstance(token, str) or len(token) != 64:
                    fixture.errors.append("invalid token shape")
                    self.reply(400)
                    return
                if authorization == f"Bearer {fixture.initial}":
                    fixture.token = token
                    self.reply(201)
                    return
                if authorization != f"Bearer {fixture.invitation}":
                    fixture.invalid_requests += 1
                    self.reply(401)
                    return
                fixture.requests += 1
                if fixture.requests == 1:
                    fixture.accepted = fixture.token = token
                    fixture.arrived.set()
                    if fixture.mode == "hold":
                        if not fixture.release.wait(timeout=12):
                            fixture.errors.append("held response timed out")
                            self.reply(503)
                            return
                        self.reply(201)
                    else:
                        # The server accepted and stored the new token, but the
                        # client sees a transient error instead of confirmation.
                        self.reply(503)
                else:
                    fixture.retry_same_token = token == fixture.accepted
                    if not fixture.retry_same_token:
                        fixture.errors.append("retry changed accepted token")
                    self.reply(200 if fixture.retry_same_token else 409)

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
        self.release.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def env(self, db):
        return {**CLEAN_ENV, "STRATUM_CORE_URL": self.url,
                "STRATUM_CORE_CA_CERT": str(self.ca), "STRATUM_CORE_AGENT_DB": str(db)}

    def agent(self, binary, db, command, invitation=None):
        data = b"" if invitation is None else (invitation + "\n").encode()
        return subprocess.run([str(binary), command], env=self.env(db), input=data,
                              capture_output=True, timeout=15)


def record(db):
    connection = sqlite3.connect(db)
    try:
        token, confirmed = connection.execute("SELECT token,confirmed FROM enrollment WHERE singleton=1").fetchone()
        pending = connection.execute("SELECT token FROM pending_reissue WHERE singleton=1").fetchall()
        return token, confirmed, pending
    finally:
        connection.close()


def enroll(binary, fixture, db):
    assert fixture.agent(binary, db, "agent-enroll", fixture.initial).returncode == 0
    assert record(db) == (fixture.token, 1, [])
    assert fixture.agent(binary, db, "agent-once").returncode == 0


def concurrent_case(binary, work):
    fixture = Fixture(work)
    db = work / "concurrent.sqlite"
    first = None
    try:
        enroll(binary, fixture, db)
        old_token = fixture.token
        first = subprocess.Popen([str(binary), "agent-reissue"], env=fixture.env(db),
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        first.stdin.write((fixture.invitation + "\n").encode())
        first.stdin.close()
        first.stdin = None
        assert fixture.arrived.wait(timeout=5), "valid reissue did not reach fixture"
        assert record(db)[2] == [(fixture.accepted,)]
        second = fixture.agent(binary, db, "agent-reissue", fixture.invalid)
        assert second.returncode != 0, "incorrect invitation accepted"
        fixture.release.set()
        stdout, _ = first.communicate(timeout=10)
        succeeded = first.returncode == 0 and b"agent key replaced" in stdout
        token, confirmed, pending = record(db)
        after = fixture.agent(binary, db, "agent-once")
        if not (succeeded and token == fixture.accepted and token != old_token and confirmed == 1
                and pending == [] and after.returncode == 0 and fixture.invalid_requests == 0):
            return ("concurrent reissue lost or misreported credential: "
                    f"first_success={succeeded}, pending_empty={not pending}, "
                    f"local_matches_accepted={token == fixture.accepted}, "
                    f"second_network_requests={fixture.invalid_requests}, next_claim_ok={after.returncode == 0}")
        assert not fixture.errors
        print("PASS competing reissue refused locally; accepted credential persisted and next claim works", flush=True)
        return None
    finally:
        fixture.release.set()
        if first is not None and first.poll() is None:
            first.terminate()
            try:
                first.wait(timeout=5)
            except subprocess.TimeoutExpired:
                first.kill()
                first.wait(timeout=5)
        fixture.close()


def mixed_local_case(binary, legacy, work):
    fixture = Fixture(work)
    db = work / "mixed-local.sqlite"
    first = None
    try:
        enroll(binary, fixture, db)
        old_token = fixture.token
        first = subprocess.Popen([str(binary), "agent-reissue"], env=fixture.env(db),
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        first.stdin.write((fixture.invitation + "\n").encode())
        first.stdin.close()
        first.stdin = None
        assert fixture.arrived.wait(timeout=5)
        # A previously built CLI is unaware of flock. Its invalid invitation
        # must not cause the new command to report an unpersisted key as success.
        second = fixture.agent(legacy, db, "agent-reissue", fixture.invalid)
        assert second.returncode != 0 and fixture.invalid_requests == 1
        fixture.release.set()
        stdout, stderr = first.communicate(timeout=10)
        assert first.returncode != 0 and b"agent key replaced" not in stdout
        assert b"credential state changed" in stderr
        token, confirmed, pending = record(db)
        assert token == old_token and confirmed == 1 and len(pending) == 1
        # In the real system an administrator must revoke/reissue a fresh
        # invitation after a conflicting old client. Simulate only that step.
        fixture.invitation = secrets.token_hex(32)
        fixture.requests = 0
        assert fixture.agent(binary, db, "agent-reissue", fixture.invitation).returncode == 0
        assert record(db) == (fixture.accepted, 1, [])
        assert fixture.agent(binary, db, "agent-once").returncode == 0
        assert not fixture.errors
        print("PASS older concurrent CLI cannot cause misleading success; fresh invitation recovers", flush=True)
    finally:
        fixture.release.set()
        if first is not None and first.poll() is None:
            first.terminate()
            try:
                first.wait(timeout=5)
            except subprocess.TimeoutExpired:
                first.kill()
                first.wait(timeout=5)
        fixture.close()


def lost_response_case(binary, work):
    fixture = Fixture(work)
    fixture.mode = "lost"
    db = work / "retry.sqlite"
    try:
        enroll(binary, fixture, db)
        old_token = fixture.token
        failed = fixture.agent(binary, db, "agent-reissue", fixture.invitation)
        assert failed.returncode != 0 and fixture.requests == 1
        assert record(db) == (old_token, 1, [(fixture.accepted,)])
        success = fixture.agent(binary, db, "agent-reissue", fixture.invitation)
        assert success.returncode == 0 and fixture.requests == 2 and fixture.retry_same_token
        assert record(db) == (fixture.accepted, 1, [])
        assert fixture.agent(binary, db, "agent-once").returncode == 0
        assert not fixture.errors
        print("PASS accepted-but-unconfirmed reissue retry reused exact pending token", flush=True)
    finally:
        fixture.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path,
                        default=Path(__file__).resolve().parents[2] / "core/target/debug/stratum-core")
    parser.add_argument("--legacy-binary", type=Path, help="optional old local CLI that does not coordinate locking")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="stratum-credential-concurrency-") as directory:
        work = Path(directory)
        tls_fixture(work)
        error = concurrent_case(binary, work)
        lost_response_case(binary, work)
        if error:
            raise AssertionError(error)
        if args.legacy_binary:
            mixed_local_case(binary, args.legacy_binary.resolve(strict=True), work)
        print("PASS local credential replacement serialization and recovery", flush=True)


if __name__ == "__main__":
    main()
