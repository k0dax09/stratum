#!/usr/bin/env python3
"""Validate rollout API schemas using synthetic protocol fixtures only.

No package or Btrfs command is executed. Synthetic reports and the explicitly
expired disposable lease exercise API behavior, not physical recovery.
"""

import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import stat
import sys
import tempfile
import time

from api_fixture import ContractClient, tls_fixture, validate

REPO = Path(__file__).resolve().parents[2]
NATIVE_PG = sys.argv[1:] == ["--native-postgres-transport"]
if not NATIVE_PG:
    import sqlite3
BINARY = Path("/opt/stratum-core") if NATIVE_PG else REPO / "core/target/debug/stratum-core"
CLI = Path("/opt/stratumctl") if NATIVE_PG else REPO / "core/bin/stratumctl"
API = REPO / "docs/public/api"
ADMIN = json.loads((API / "admin-draft.openapi.json").read_text())
ROLLOUT = json.loads((API / "rollout-draft.openapi.json").read_text())
CLEAN_ENV = {key: value for key, value in os.environ.items()
             if not key.startswith("STRATUM_")}
STAGES = ("test", "pilot", "production")


class NativeTransportClient(ContractClient):
    """Native guest transport assertions only; schema validator runs on host."""
    def request(self, method, route, status, *, path=None, token=None, body=None,
                key=None, extra_headers=None):
        _, _, value = self.exchange(method, path or route, status, token=token,
                                     body=body, key=key, extra_headers=extra_headers)
        self.covered.add((method.lower(), route))
        return value


class Stand:
    def __init__(self, work):
        self.work = work
        self.client_type = NativeTransportClient if NATIVE_PG else ContractClient
        self.db = work / "server.sqlite"
        tls_fixture(work)
        admin = secrets.token_hex(32)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        url = f"https://127.0.0.1:{port}"
        self.admin = self.client_type(url, str(work / "ca.pem"), admin, ADMIN)
        self.rollout = self.client_type(url, str(work / "ca.pem"), admin, ROLLOUT)
        self.env = {
            **CLEAN_ENV, "STRATUM_CORE_ADMIN_TOKEN": admin, "STRATUM_CORE_BACKEND": "sqlite",
            "STRATUM_CORE_DB": str(self.db), "STRATUM_CORE_BIND": f"127.0.0.1:{port}",
            "STRATUM_CORE_TLS_CERT": str(work / "server.pem"),
            "STRATUM_CORE_TLS_KEY": str(work / "server.key"),
        }
        self.process = None
        if NATIVE_PG:
            root = Path(os.environ["STRATUM_PG_FIXTURE_DIR"])
            self.env.update(STRATUM_CORE_BACKEND="postgres",
                            STRATUM_CORE_PG_SOCKET_DIR=str(root/"socket"),
                            STRATUM_CORE_PG_DATABASE="stratum_experiment",
                            STRATUM_CORE_PG_USER="stratum_experiment",
                            STRATUM_CORE_PG_PASSWORD=os.environ["STRATUM_PG_TEST_PASSWORD"])
            self.psql("-f", str(REPO/"deploy/postgres/0001_server.sql"))

    def psql(self, *args):
        assert NATIVE_PG and self.process is None
        env = {**CLEAN_ENV, "PGPASSWORD": os.environ["STRATUM_PG_TEST_PASSWORD"]}
        root = Path(os.environ["STRATUM_PG_FIXTURE_DIR"])
        command = [str(Path(os.environ["STRATUM_PG_BINDIR"])/"psql"), "-X", "-qAt",
                   "-v", "ON_ERROR_STOP=1", "-h", str(root/"socket"), "-U",
                   "stratum_experiment", "-d", "stratum_experiment", *args]
        return subprocess.run(command, env=env, check=True, capture_output=True,
                              timeout=15).stdout.decode().strip()

    def start(self, secure=True):
        assert self.process is None
        env = dict(self.env)
        client = self.admin
        if not secure:
            # Only for the negative test on this stand's numeric loopback
            # address. Never downgrade a real server or send real credentials.
            env.pop("STRATUM_CORE_TLS_CERT")
            env.pop("STRATUM_CORE_TLS_KEY")
            client = self.client_type(self.admin.url.replace("https://", "http://", 1),
                                    str(self.work / "ca.pem"), self.admin.admin, ADMIN)
        with (self.work / "server.log").open("ab") as log:
            self.process = subprocess.Popen([BINARY, "server"], env=env,
                                            stdout=log, stderr=log)
        for _ in range(100):
            if self.process.poll() is not None:
                raise RuntimeError("fixture server exited")
            try:
                client.request("GET", "/v1/groups", 200)
                return client
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("server readiness deadline exceeded")

    def stop(self):
        if self.process is None:
            return
        self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process = None

    def upgrade_fixture(self):
        assert self.process is None
        if NATIVE_PG:
            for filename in ("rollout-schema-apply.sql", "rollout-stage-schema-apply.sql",
                             "rollout-probe-schema-apply.sql", "recovery-schema-apply.sql",
                             "recovery-health-schema-apply.sql"):
                self.psql("-f", str(REPO/"deploy/postgres"/filename))
            assert self.psql("-c","SELECT max(version) FROM stratum_schema_migrations") == "6"
            return
        with sqlite3.connect(self.db) as db, sqlite3.connect(self.work / "backup.sqlite") as backup:
            db.backup(backup)
            assert backup.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            for filename in ("rollout-schema-sqlite.sql", "rollout-stage-schema-sqlite.sql",
                             "rollout-probe-schema-sqlite.sql", "recovery-schema-sqlite.sql",
                             "recovery-health-schema-sqlite.sql"):
                db.executescript((REPO / "core/deploy" / filename).read_text())
            assert db.execute("PRAGMA user_version").fetchone()[0] == 6
            assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

    def expire_fixture_lease(self, task):
        assert self.process is None
        if NATIVE_PG:
            assert type(task) is int and task > 0
            assert self.psql("-c",f"UPDATE tasks SET lease_until=floor(extract(epoch FROM clock_timestamp()))::bigint-1 WHERE id={task} AND status='leased' AND attempt=1 RETURNING id") == str(task)
            return
        with sqlite3.connect(self.db) as db:
            changed = db.execute("UPDATE tasks SET lease_until=CAST(strftime('%s','now') AS INTEGER)-1 "
                                 "WHERE id=? AND status='leased' AND attempt=1", (task,)).rowcount
            assert changed == 1

    def expire_health(self, nonce):
        assert self.process is None
        if NATIVE_PG:
            assert len(nonce) == 64 and all(c in "0123456789abcdef" for c in nonce)
            assert self.psql("-c",f"UPDATE recovery_health_challenges SET expires_at=issued_at+1 WHERE nonce='{nonce}' RETURNING nonce") == nonce
            assert self.psql("-c","SELECT count(*) FROM recovery_health_proofs") == "0"
            return
        with sqlite3.connect(self.db) as db:
            assert db.execute("UPDATE recovery_health_challenges SET expires_at=issued_at+1 WHERE nonce=?", (nonce,)).rowcount == 1
            assert db.execute("SELECT count(*) FROM recovery_health_proofs").fetchone()[0] == 0


def provider_key(work):
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out",
                    str(work / "provider.pem")], check=True, capture_output=True, timeout=10)
    der = subprocess.run(["openssl", "pkey", "-in", str(work / "provider.pem"),
                          "-pubout", "-outform", "DER"],
                         check=True, capture_output=True, timeout=10).stdout
    assert len(der) == 44 and der[:12].hex() == "302a300506032b6570032100"
    return der[12:].hex()


def synthetic_proof(work, challenge):
    # Deliberately synthetic UUIDs/transactions. No filesystem/kernel state
    # is inspected and no physical recovery is asserted.
    observation = {
        "provider": "btrfs-v1", "package": challenge["package"],
        "version": challenge["from_version"], "rpm_verified": True,
        "fsid": "99" * 16, "source_uuid": "11" * 16,
        "snapshot_uuid": challenge["snapshot_id"], "snapshot_generation": 18,
        "snapshot_change_transaction": 13, "snapshot_creation_transaction": 13,
        "snapshot_readonly": True, "restored_uuid": "33" * 16,
        "restored_parent_uuid": challenge["snapshot_id"], "boot_id": "55" * 16,
    }
    keys = ROLLOUT["components"]["schemas"]["Challenge"]["properties"]
    canonical = [{key: challenge[key] for key in keys}, observation]
    message = b"STRATUM-RECOVERY-PROOF-V1\0" + json.dumps(
        canonical, ensure_ascii=False, separators=(",", ":")).encode()
    input_file = work / "proof-message"
    input_file.write_bytes(message)
    signature = subprocess.run(
        ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(work / "provider.pem"),
         "-in", str(input_file)], check=True, capture_output=True, timeout=10).stdout
    assert len(signature) == 64
    return {"challenge": challenge, "observation": observation, "signature": signature.hex()}


def scenario(stand):
    admin = stand.admin.request
    rollout = stand.rollout.request
    tokens = {stage: secrets.token_hex(32) for stage in STAGES}
    viewer = secrets.token_hex(32)
    stand.start()
    rollout("GET", "/v1/rollouts", 503)
    for stage in STAGES:
        admin("POST", "/v1/groups", 201, body={"id": stage})
        admin("POST", "/v1/devices", 201, body={
            "id": f"pc-{stage}", "group": stage, "token": tokens[stage]})
        admin("PUT", "/v1/packages", 200, path=f"/v1/packages?group={stage}",
              body={"packages": ["fixture"]})
    admin("POST", "/v1/operators", 201, body={
        "id": "viewer", "group": "test", "role": "viewer", "token": viewer})
    stand.stop()
    stand.upgrade_fixture()
    stand.start()
    assert rollout("GET", "/v1/rollouts", 200) == {"items": [], "next": None}
    rollout("GET", "/v1/rollouts", 403, token=viewer)
    rollout("GET", "/v1/rollouts", 400, path="/v1/rollouts?before_at=1")
    for token in tokens.values():
        # Claim empty queue only for actual heartbeat; no local agent is launched.
        admin("POST", "/v1/agent/claim", 204, token=token)
    plan = {
        "name": "fixture", "from_version": "1.0-alt1", "version": "2.0-alt1",
        **{stage: {"group": stage, "targets": [
            {"device_id": f"pc-{stage}", "snapshot_id": byte * 16}]}
           for stage, byte in zip(STAGES, ("11", "22", "33"))},
    }
    payload = {"id": "r1", "plan": plan}
    view = rollout("POST", "/v1/rollouts", 201, body=payload)
    assert view["phase"] == "open" and view["plan"] == plan
    assert rollout("POST", "/v1/rollouts", 200, body=payload) == view
    rollout("POST", "/v1/rollouts", 409, body={"id": "r1", "plan": {**plan, "version": "3.0-alt1"}})
    assert rollout("GET", "/v1/rollouts/{id}", 200, path="/v1/rollouts/r1") == view
    page = rollout("GET", "/v1/rollouts", 200)
    assert page["items"][0]["id"] == "r1"
    view_route = "/v1/rollouts/{id}/recovery"
    view_path = "/v1/rollouts/r1/recovery"
    rollout("GET", view_route, 409, path=view_path)
    submit_route = "/v1/rollouts/{id}/stages/{stage}/submit"
    get_route = "/v1/rollouts/{id}/stages/{stage}"

    def submit(stage, status):
        return rollout("POST", submit_route, status,
                       path=f"/v1/rollouts/r1/stages/{stage}/submit", body={"approve": stage})

    def claim(stage):
        return admin("POST", "/v1/agent/claim", 200, token=tokens[stage])

    def synthetic_report(stage, assignment):
        # A protocol-only fixture report; no package command was run.
        admin("POST", "/v1/agent/tasks/{id}/report", 204,
              path=f"/v1/agent/tasks/{assignment['id']}/report", token=tokens[stage],
              body={"attempt": assignment["attempt"], "outcome": "applied",
                       "detail": json.dumps([{"package": "fixture", "installed": True,
                                              "version": "2.0-alt1"}])})

    rollout("GET", get_route, 404, path="/v1/rollouts/r1/stages/test")
    submit("pilot", 409)
    test_batch = submit("test", 201)
    assert submit("test", 200) == test_batch
    assert rollout("GET", get_route, 200, path="/v1/rollouts/r1/stages/test") == test_batch
    first = claim("test")
    assert first["action"]["type"] == "package_update_exact"
    assert first["id"] == test_batch["task_ids"][0]
    synthetic_report("test", first)
    pending = submit("pilot", 202)
    assert pending["state"] == "awaiting_fresh_checks"
    assert submit("pilot", 202) == pending
    probe = claim("test")
    assert probe["action"]["type"] == "package_list_check"
    assert probe["id"] in pending["probes"][0]["task_ids"]
    synthetic_report("test", probe)
    pilot_batch = submit("pilot", 201)
    pilot = claim("pilot")
    assert pilot["id"] == pilot_batch["task_ids"][0]
    assert pilot["action"]["type"] == "package_update_exact"
    # Do not execute or report the pilot's synthetic update.

    public = provider_key(stand.work)
    key_route = "/v1/devices/{id}/recovery-key"
    key_path = "/v1/devices/pc-pilot/recovery-key"
    bound = rollout("PUT", key_route, 201, path=key_path, body={"public_key": public})
    assert rollout("PUT", key_route, 200, path=key_path, body={"public_key": public}) == bound
    rollout("PUT", key_route, 409, path=key_path, body={"public_key": "ff" * 32})
    stopped = rollout("POST", "/v1/rollouts/{id}/stop", 200, path="/v1/rollouts/r1/stop",
                      body={"reason": "fixture stopped"})
    assert stopped["phase"] == "stopped"
    submit("production", 409)
    live = rollout("GET", view_route, 200, path=view_path)
    assert {task["disposition"] for task in live["tasks"]} == {"reported_applied", "issued_live"}
    fence_path="/v1/reconciliation/fences?group=pilot&source=rollout"
    visible=stand.admin.exchange("GET",fence_path,200)[2]
    assert len(visible["items"])==1 and visible["items"][0]["id"]==str(pilot["id"])
    assert visible["items"][0]["state"]=="issued_live"
    challenge_route = "/v1/rollouts/{id}/recovery/challenges"
    challenge_path = "/v1/rollouts/r1/recovery/challenges"
    challenge_body = {"task_id": pilot["id"]}
    rollout("POST", challenge_route, 409, path=challenge_path, body=challenge_body)

    stand.stop()
    stand.expire_fixture_lease(pilot["id"])
    stand.start()
    uncertain = rollout("GET", view_route, 200, path=view_path)
    assert {task["disposition"] for task in uncertain["tasks"]} == {"reported_applied", "uncertain_fenced"}
    visible=stand.admin.exchange("GET",fence_path,200)[2]
    assert len(visible["items"])==1 and visible["items"][0]["state"]=="uncertain_fenced"
    assert visible["items"][0]["id"]==str(pilot["id"])
    admin("POST", "/v1/agent/claim", 204, token=tokens["pilot"])
    challenge = rollout("POST", challenge_route, 201, path=challenge_path, body=challenge_body)
    assert rollout("POST", challenge_route, 200, path=challenge_path, body=challenge_body) == challenge
    assert challenge["task_id"] == pilot["id"] and challenge["attempt"] == 1
    proof = synthetic_proof(stand.work, challenge)
    proof_route = "/v1/agent/recovery-proofs"
    # Real loopback HTTP accepted ordinary reads but must not accept the
    # otherwise valid proof, nor parse an invalid JSON object first.
    stand.stop()
    if NATIVE_PG:
        env = dict(stand.env)
        env.pop("STRATUM_CORE_TLS_CERT")
        env.pop("STRATUM_CORE_TLS_KEY")
        refusal = subprocess.run([BINARY,"server"],env=env,capture_output=True,timeout=5)
        assert refusal.returncode != 0 and b"requires HTTPS" in refusal.stderr
        print("PASS: PostgreSQL server cannot start on plaintext listener")
    else:
        loopback_http = stand.start(secure=False)
        loopback_http.exchange("POST", proof_route, 403, token=tokens["pilot"], body=proof)
        loopback_http.exchange("POST", proof_route, 403, token=tokens["pilot"], body={})
        stand.stop()
        print("PASS: proof denied over real numeric-loopback HTTP; same challenge survives TLS restart")
    stand.start()
    rollout("POST", proof_route, 403, token=tokens["test"], body=proof)
    rollout("POST", proof_route, 400, token=tokens["pilot"], body={**proof, "signature": "00" * 64})
    receipt = rollout("POST", proof_route, 201, token=tokens["pilot"], body=proof)
    assert receipt["fence_cleared"] is False
    rollout("POST", proof_route, 409, token=tokens["pilot"], body=proof)
    inspected = rollout("GET", "/v1/rollouts/{id}/recovery/proofs/{task_id}", 200,
                        path=f"/v1/rollouts/r1/recovery/proofs/{pilot['id']}")
    assert inspected["receipt"] == receipt
    assert inspected["disposition"] == "uncertain_fenced"
    assert rollout("GET", view_route, 200, path=view_path) == uncertain
    admin("POST", "/v1/agent/claim", 204, token=tokens["pilot"])
    health_route = "/v1/rollouts/{id}/recovery/health-challenges"
    health_path = "/v1/rollouts/r1/recovery/health-challenges"
    health = rollout("POST", health_route, 201, path=health_path, body=challenge_body)
    cli_env = {**CLEAN_ENV, "STRATUM_CORE_URL": stand.admin.url,
               "STRATUM_CORE_CA_CERT": str(stand.work / "ca.pem"),
               "STRATUM_CORE_TOKEN": stand.admin.admin}
    cli = subprocess.run([CLI, "rollout-health-challenge", "r1", str(pilot["id"])],
                         env=cli_env, check=True, capture_output=True, timeout=10)
    assert json.loads(cli.stdout) == health
    def signed_health(challenge):
        observation = {**proof["observation"], "boot_id": "66" * 16}
        keys = ROLLOUT["components"]["schemas"]["HealthChallenge"]["properties"]
        canonical = [{key: challenge[key] for key in keys}, observation]
        source = stand.work / "health-message"
        source.write_bytes(b"STRATUM-RECOVERY-HEALTH-V1\0" + json.dumps(
            canonical, ensure_ascii=False, separators=(",", ":")).encode())
        signature = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey",
                    str(stand.work / "provider.pem"), "-in", str(source)],
                    check=True, capture_output=True, timeout=10).stdout
        return {"challenge": challenge, "observation": observation, "signature": signature.hex()}

    agent_db = stand.work / "enrolled-agent.sqlite"
    # Native PG fixture's minimal ALT Python has no sqlite3 module.
    # Exercise explicit synthetic agent tokens in that fixture; the strict
    # host test uses a real read-only enrolled local SQLite DB and stock reissue.
    agent_bytes = None
    if not NATIVE_PG:
        with sqlite3.connect(agent_db) as db:
            db.execute("CREATE TABLE enrollment(singleton INTEGER PRIMARY KEY CHECK(singleton=1),server TEXT NOT NULL,token TEXT NOT NULL,confirmed INTEGER NOT NULL CHECK(confirmed IN(0,1)))")
            db.execute("INSERT INTO enrollment VALUES(1,?,?,1)", (stand.admin.url.rstrip("/")+"/",tokens["pilot"]))
        agent_db.chmod(0o600)
        agent_bytes = agent_db.read_bytes()
    agent_env = {**CLEAN_ENV, "STRATUM_CORE_URL": stand.admin.url,
                 "STRATUM_CORE_CA_CERT": str(stand.work / "ca.pem"),
                 "STRATUM_CORE_AGENT_DB": str(agent_db),
                 "STRATUM_CORE_RECOVERY_HEALTH_PROOF_GRANT": "recovery.health.proof.submit"}
    if NATIVE_PG:
        agent_env["STRATUM_CORE_AGENT_TOKEN"] = tokens["pilot"]
    def submit_health(payload, expected=None, env=agent_env, args=()):
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        result = subprocess.run([BINARY, "agent-recovery-health-proof-submit", *args],
                                input=raw, env=env, capture_output=True, timeout=10)
        if NATIVE_PG:
            assert not agent_db.exists()
        else:
            assert agent_db.read_bytes() == agent_bytes
        assert tokens["pilot"].encode() not in result.stderr + result.stdout
        assert b"private_marker_not_echoed" not in result.stderr + result.stdout
        if expected is None:
            assert result.returncode == 0, result.stderr.decode(errors="replace")
            return json.loads(result.stdout)
        assert result.returncode != 0 and not result.stdout
        assert expected.encode() in result.stderr, result.stderr.decode(errors="replace")

    health_proof = signed_health(health)
    submit_health(health_proof, "not granted", {k:v for k,v in agent_env.items() if k!="STRATUM_CORE_RECOVERY_HEALTH_PROOF_GRANT"})
    submit_health(health_proof, "stdin", args=("extra",))
    submit_health(b"x" * 16385, "oversized")
    submit_health({**health_proof, "signature": "ff" * 64}, "400")
    submit_health(health_proof, "403", {**agent_env, "STRATUM_CORE_AGENT_TOKEN": tokens["test"]})
    submit_health(health_proof, "requires HTTPS", {**agent_env, "STRATUM_CORE_URL": stand.admin.url.replace("https://","http://"), "STRATUM_CORE_AGENT_TOKEN": tokens["pilot"]})
    submit_health(health_proof, "configured CA", {k:v for k,v in agent_env.items() if k!="STRATUM_CORE_CA_CERT"})
    submit_health({**health_proof, "private_marker_not_echoed": "secret"}, "invalid recovery health proof JSON")
    # Actual API revoke/reissue and the existing stock re-enrolment command,
    # separate from submission: the latter cannot mutate the local DB.
    admin("DELETE", "/v1/devices/{id}/key", 204, path="/v1/devices/pc-pilot/key")
    submit_health(health_proof, "401")
    invitation = admin("POST", "/v1/devices/{id}/key/reissue", 201,
                       path="/v1/devices/pc-pilot/key/reissue", body={"ttl_seconds":600})["token"]
    if NATIVE_PG:
        replacement = secrets.token_hex(32)
        admin("POST", "/v1/agent/enroll", 201, token=invitation, body={"token":replacement})
        agent_env["STRATUM_CORE_AGENT_TOKEN"] = replacement
    else:
        reissued = subprocess.run([BINARY,"agent-reissue"], env=agent_env, input=(invitation+"\n").encode(),
                                 check=True, capture_output=True, timeout=10)
        assert reissued.stdout.strip() == b"agent key replaced"
        with sqlite3.connect(agent_db) as db:
            replacement = db.execute("SELECT token FROM enrollment WHERE confirmed=1").fetchone()[0]
        agent_bytes = agent_db.read_bytes()
    assert replacement != tokens["pilot"]
    submit_health(health_proof, "409")
    # Exercise real expiry/renewal without waiting 120s, by changing only a
    # disposable fixture's deadline while its server is stopped.
    stand.stop()
    stand.expire_health(health["nonce"])
    time.sleep(2)
    stand.start()
    submit_health(health_proof, "409")
    health = rollout("POST", health_route, 201, path=health_path, body=challenge_body)
    assert health["nonce"] != health_proof["challenge"]["nonce"]
    health_proof = signed_health(health)
    before_health = rollout("GET", view_route, 200, path=view_path)
    before_health_fences=stand.admin.exchange("GET",fence_path,200)[2]["items"]
    # Revocation/reissue may clear the obsolete lease timestamp, but must
    # retain the same issued task's uncertainty.
    assert len(before_health_fences)==1 and before_health_fences[0]["id"]==str(pilot["id"])
    assert before_health_fences[0]["state"]=="uncertain_fenced"
    current = next(task for task in before_health["tasks"] if task["task_id"] == pilot["id"])
    assert current["disposition"] == "uncertain_fenced" and current["attempt"] == pilot["attempt"]
    result = submit_health(health_proof)
    assert result["nonce"] == health["nonce"] and result["fence_cleared"] is False
    if not NATIVE_PG:
        validate(result, {"$ref":"#/components/schemas/ProofReceipt"}, ROLLOUT)
    submit_health(health_proof, "409")
    rollout("POST", "/v1/agent/recovery-health-proofs", 409, token=replacement, body=health_proof)
    assert rollout("GET", view_route, 200, path=view_path) == before_health
    assert stand.admin.exchange("GET",fence_path,200)[2]["items"]==before_health_fences
    admin("POST", "/v1/agent/claim", 204, token=replacement)
    expected = {(method, route) for route, methods in ROLLOUT["paths"].items()
                for method in methods}
    assert stand.rollout.covered == expected, expected - stand.rollout.covered
    label = "native PG18 transport (schema validation on host)" if NATIVE_PG else "response schemas validated"
    print(f"PASS: actual HTTPS rollout {label}, schema gate and disposable v6 migrations, stock CLI and health agent transport, "
          "202 fresh probe, synthetic signed proof and persistent fence. Fixture reports/expiry only; "
          "no actual RPM, Btrfs, package update or physical recovery.")


def main():
    if os.getuid() == 0 or not __debug__ or not BINARY.is_file():
        raise SystemExit("run unprivileged with assertions and a local debug build")
    if sys.argv[1:] not in ([], ["--native-postgres-transport"]):
        raise SystemExit("usage: rollout-api.py [--native-postgres-transport]")
    parent = REPO / "core/target"
    if NATIVE_PG:
        parent = Path(os.environ["STRATUM_PG_FIXTURE_DIR"]).resolve(strict=True)
        assert parent.is_relative_to("/work") and (parent/"stratum-experiment.fixture").is_file()
        assert 'ALT_BRANCH_ID=p11' in Path("/etc/os-release").read_text().replace('"','')
        assert (parent/"data/PG_VERSION").read_text().strip() == "18"
        socket_dir = parent/"socket"
        assert stat.S_IMODE(socket_dir.stat().st_mode) == 0o700
        assert stat.S_ISSOCK((socket_dir/".s.PGSQL.5432").stat().st_mode)
    with tempfile.TemporaryDirectory(prefix="rollout-api-", dir=parent) as directory:
        stand = Stand(Path(directory))
        try:
            scenario(stand)
        finally:
            stand.stop()


if __name__ == "__main__":
    main()
