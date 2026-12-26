#!/usr/bin/env python3
"""Stock HTTPS agent outage/recovery/revocation test, only on loopback."""

import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
import re
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.request
import urllib.error

REPO = Path(__file__).resolve().parents[2]
BINARY = REPO / "core/target/debug/stratum-core"
AGENT_BINARY = BINARY
CLEAN_ENV = {key: value for key, value in os.environ.items()
             if not key.startswith("STRATUM_")}


def wait_until(predicate, *, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.1)
    raise RuntimeError("condition did not become true before deadline")


def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def prepare_tls(work):
    commands = [
        ["req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", "ca.key", "-out", "ca.pem", "-days", "1",
         "-subj", "/CN=Temporary reconnect CA",
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign"],
        ["req", "-new", "-newkey", "rsa:2048", "-nodes",
         "-keyout", "server.key", "-out", "server.csr",
         "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1"],
        ["x509", "-req", "-in", "server.csr", "-CA", "ca.pem",
         "-CAkey", "ca.key", "-CAcreateserial", "-days", "1",
         "-copy_extensions", "copy", "-out", "server.pem"],
    ]
    for args in commands:
        subprocess.run(["openssl", *args], cwd=work, check=True,
                       capture_output=True, timeout=10)


def lost_report_ack(work, backend, opener, agent_env, task):
    """Relay only this synthetic agent's HTTPS requests to the actual core."""
    report_path = f"/v1/agent/tasks/{task}/report"
    trace = []
    report_bodies = []
    forwarded = []

    class Relay(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            assert self.path in ("/v1/agent/claim", report_path), self.path
            length = int(self.headers.get("Content-Length", "0"))
            assert 0 <= length <= 32768
            body = self.rfile.read(length)
            trace.append(self.path)
            if self.path == report_path:
                report_bodies.append(body)
                if len(report_bodies) == 1:
                    # Temporary overload before committing anything.
                    self.send_response(503)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
            headers = {key: value for key, value in self.headers.items()
                       if key.lower() in ("authorization", "content-type")
                       or key.lower().startswith("x-stratum-")}
            request = urllib.request.Request(backend + self.path, method="POST",
                                             headers=headers, data=body)
            try:
                with opener.open(request, timeout=5) as reply:
                    status, data = reply.status, reply.read()
            except urllib.error.HTTPError as reply:
                status, data = reply.code, reply.read()
            if self.path == report_path:
                forwarded.append(status)
                if len(report_bodies) == 2:
                    # The core has committed and replied 204, but the agent
                    # receives no reply. The exact replay must not re-execute.
                    self.close_connection = True
                    return
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            if data:
                self.send_header("Content-Type", "application/json")
            self.end_headers()
            if data:
                self.wfile.write(data)

    relay = HTTPServer(("127.0.0.1", 0), Relay)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(work / "server.pem", work / "server.key")
    relay.socket = tls.wrap_socket(relay.socket, server_side=True)
    thread = threading.Thread(target=relay.serve_forever, daemon=True)
    thread.start()
    agent = None
    try:
        env = {**agent_env, "STRATUM_CORE_URL": f"https://127.0.0.1:{relay.server_port}"}
        with (work / "relay-agent.log").open("wb") as log:
            agent = subprocess.Popen([AGENT_BINARY, "agent-run"], env=env, stdout=log, stderr=log)
        wait_until(lambda: len(trace) >= 3)
        assert trace[:3] == ["/v1/agent/claim", report_path, report_path], trace
        wait_until(lambda: len(forwarded) >= 2, timeout=25)
        assert trace[:4] == ["/v1/agent/claim", report_path, report_path, report_path], trace
        assert len(report_bodies) == 3 and report_bodies[0] == report_bodies[1] == report_bodies[2]
        assert forwarded == [204, 204], forwarded
        wait_until(lambda: f"task {task} applied, attempt 1" in (work / "relay-agent.log").read_text())
    finally:
        stop(agent)
        relay.shutdown()
        relay.server_close()
        thread.join(timeout=5)


def scenario(work, report_retry_only=False):
    prepare_tls(work)
    admin, token = secrets.token_hex(32), secrets.token_hex(32)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"https://127.0.0.1:{port}"
    context = ssl.create_default_context(cafile=str(work / "ca.pem"))
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    server_env = {
        **CLEAN_ENV,
        "STRATUM_CORE_ADMIN_TOKEN": admin,
        "STRATUM_CORE_BIND": f"127.0.0.1:{port}",
        "STRATUM_CORE_BACKEND": "sqlite",
        "STRATUM_CORE_DB": str(work / "server.sqlite"),
        "STRATUM_CORE_TLS_CERT": str(work / "server.pem"),
        "STRATUM_CORE_TLS_KEY": str(work / "server.key"),
    }
    agent_env = {
        **CLEAN_ENV,
        "STRATUM_CORE_URL": url,
        "STRATUM_CORE_CA_CERT": str(work / "ca.pem"),
        "STRATUM_CORE_AGENT_TOKEN": token,
        "STRATUM_CORE_AGENT_DB": str(work / "agent.sqlite"),
        "STRATUM_CORE_INVENTORY_GRANT": "inventory.read",
    }

    def api(path, method="GET", body=None, key=None):
        headers = {"Authorization": "Bearer " + admin,
                   "Content-Type": "application/json"}
        if key:
            headers["Idempotency-Key"] = key
        req = urllib.request.Request(
            url + path, data=None if body is None else json.dumps(body).encode(),
            method=method, headers=headers)
        with opener.open(req, timeout=5) as response:
            data = response.read()
            return response.status, json.loads(data) if data else None

    def start_server():
        with (work / "server.log").open("ab") as log:
            process = subprocess.Popen([BINARY, "server"], env=server_env,
                                       stdout=log, stderr=log)
        try:
            def ready():
                if process.poll() is not None:
                    raise RuntimeError("fixture server exited")
                try:
                    return api("/v1/groups")[0] == 200
                except OSError:
                    return False
            wait_until(ready)
        except BaseException:
            stop(process)
            raise
        return process

    def enqueue(key):
        status, value = api("/v1/tasks", "POST", {
            "group": "lab", "action": {"type": "inventory"},
            "expected_devices": ["pc"],
        }, key=key)
        assert status == 201 and len(value["task_ids"]) == 1
        return value["task_ids"][0]

    def applied(task):
        _, rows = api("/v1/tasks?group=lab")
        matching = [row for row in rows if row["id"] == task]
        assert len(matching) == 1
        row = matching[0]
        assert row["status"] != "failed"
        return row["status"] == "applied" and row["attempt"] == 1

    def failures():
        if agent.poll() is not None:
            raise RuntimeError("agent exited before credential revocation")
        return [line for line in (work / "agent.log").read_text().splitlines()
                if line.startswith("agent poll failed:")]

    def failure(number, delay):
        lines = wait_until(lambda: failures() if len(failures()) >= number else None)
        assert len(lines) == number, f"unexpected number of retries: {len(lines)}"
        match = re.search(r"; retry in (\d+)ms$", lines[-1])
        assert match, "missing exact retry delay"
        actual = int(match.group(1))
        assert delay * 1000 <= actual <= min(delay * 1000 * 4 // 3, 30000), actual
        return time.monotonic(), actual / 1000

    server = agent = None
    try:
        server = start_server()
        assert api("/v1/groups", "POST", {"id": "lab"})[0] == 201
        assert api("/v1/devices", "POST", {
            "id": "pc", "group": "lab", "token": token,
        })[0] == 201

        retry = enqueue("lost-report")
        lost_report_ack(work, url, opener, agent_env, retry)
        assert applied(retry)
        events = api("/v1/events?group=lab")[1]
        assert sum(event["event"] == "task.applied" and str(event["object"]) == str(retry)
                   and event["attempt"] == 1 for event in events) == 1
        print("PASS: exact report re-delivered after HTTP 503 and lost committed reply; one lease and audit receipt")
        if report_retry_only:
            return

        with (work / "agent.log").open("ab") as log:
            agent = subprocess.Popen([AGENT_BINARY, "agent-run"], env=agent_env,
                                     stdout=log, stderr=log)
        initial = enqueue("initial")
        wait_until(lambda: applied(initial))
        stop(server)
        server = None

        first, first_delay = failure(1, 3)
        second, _ = failure(2, 6)
        assert second - first >= first_delay - 0.3, "poll retries form a tight loop"
        server = start_server()
        recovery = enqueue("recovery")
        wait_until(lambda: applied(recovery))
        # A subsequent outage begins again with the normal interval.
        assert len(failures()) == 2
        stop(server)
        server = None
        failure(3, 3)
        server = start_server()
        final = enqueue("after-reset")
        wait_until(lambda: applied(final))

        # Revoked credentials are terminal, regardless of retry state.
        assert api("/v1/devices/pc/key", "DELETE")[0] == 204
        assert agent.wait(timeout=10) == 77
        assert "agent credential rejected (HTTP 401)" in (work / "agent.log").read_text()
        assert api("/v1/tasks?group=lab")[1] and all(
            applied(task) for task in (initial, recovery, final))
        events = api("/v1/events?group=lab")[1]
        for task in (initial, recovery, final):
            assert sum(event["event"] == "task.applied" and
                       str(event["object"]) == str(task) and
                       event["actor"] == "agent/pc" and event["attempt"] == 1
                       for event in events) == 1
        print("PASS: HTTPS outage retry, bounded 3–4/6–8-second delays, reset to 3–4 seconds, "
              "3 tasks applied once, revoked key exits 77")
    finally:
        stop(agent)
        stop(server)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=BINARY,
                        help="exact stock server/agent binary (debug or installed release)")
    parser.add_argument("--agent-binary", type=Path,
                        help="optional separate agent executable (defaults to --binary)")
    parser.add_argument("--report-retry-only", action="store_true")
    args = parser.parse_args()
    BINARY = args.binary.resolve()
    AGENT_BINARY = args.agent_binary.resolve() if args.agent_binary else BINARY
    if os.getuid() == 0 or not __debug__:
        parser.error("run unprivileged with assertions")
    for binary in (BINARY, AGENT_BINARY):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"binary is not an executable file: {binary}")
    with tempfile.TemporaryDirectory(prefix="agent-reconnect-", dir=REPO / "core/target") as path:
        scenario(Path(path), report_retry_only=args.report_retry_only)
