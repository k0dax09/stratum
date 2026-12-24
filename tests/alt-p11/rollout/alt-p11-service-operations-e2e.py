"""Disposable stock CLI + enrolled agent + real inert systemd unit test."""
from contextlib import contextmanager
import http.client
import http.server
import json
import os
from pathlib import Path
import pwd
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from api_fixture import ContractClient, tls_fixture

CORE = "/opt/stratum-core"
CLI = "/opt/stratumctl"
UNIT = "stratum-service-control-fixture.service"
JOURNAL = Path("/var/lib/stratum-service-helper-experiment/journal")
GRANT = "STRATUM_CORE_SERVICE_OPERATION_GRANT"
DEVICE = "STRATUM_CORE_SERVICE_OPERATION_DEVICE"
GROUP = "STRATUM_CORE_SERVICE_OPERATION_GROUP"
PATH = "/usr/sbin:/usr/bin:/sbin:/bin"


def env(**values):
    return {"PATH": PATH, "LC_ALL": "C", **values}


def uid_args(uid):
    account = pwd.getpwuid(uid)
    return {"user": uid, "group": account.pw_gid, "extra_groups": []}


def owned_dir(parent, name, uid):
    path = parent / name
    path.mkdir(mode=0o700)
    os.chown(path, uid, pwd.getpwuid(uid).pw_gid)
    return path


def outcome(data):
    return data["terminal"]["receipt"]["report"]


def replay():
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(15)
        stream.connect("/run/stratum-service-helper-experiment.sock")
        frame=sys.stdin.buffer.readline(769)
        assert 0<len(frame)<=768 and frame.endswith(b"\n") and not sys.stdin.buffer.read(1)
        stream.sendall(frame)
        stream.shutdown(socket.SHUT_WR)
        reply = stream.makefile("rb").read(256)
    sys.stdout.buffer.write(reply)


@contextmanager
def receipt_loss_relay(work, backend_port, op_id):
    """Fixed-route fault injector for this no-NIC guest; never logs auth."""
    claim = f"/v1/agent/service-operations/{op_id}/claim"
    enrollment = "/v1/agent/enroll"
    receipt = "/v1/agent/service-operations/receipt"
    counters = {"dropped": 0, "claims": []}
    context = ssl.create_default_context(cafile=str(work / "ca.pem"))

    class Relay(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            size = self.headers.get("Content-Length", "")
            auth = self.headers.get("Authorization", "")
            if (self.path not in (enrollment, claim, receipt)
                    or not size.isascii() or not size.isdigit() or len(size) > 4
                    or not 0 < int(size) <= 2048 or len(auth) != 71
                    or not auth.startswith("Bearer ")):
                self.send_error(400)
                return
            self.connection.settimeout(8)
            body = self.rfile.read(int(size))
            if len(body) != int(size):
                return
            if self.path == receipt:
                assert json.loads(body)["id"] == op_id
                counters["dropped"] += 1
                # Do not forward, answer, or reuse this connection.
                self.close_connection = True
                return
            upstream = http.client.HTTPSConnection(
                "127.0.0.1", backend_port, context=context, timeout=8)
            try:
                upstream.request("POST", self.path, body, {
                    "Authorization": auth, "Content-Type": "application/json"})
                result = upstream.getresponse()
                data = result.read(8193)
                assert len(data) <= 8192
                if self.path == claim:
                    counters["claims"].append(result.status)
                self.send_response(result.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            finally:
                upstream.close()

    with http.server.HTTPServer(("127.0.0.1", 0), Relay) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(work / "server.pem", work / "server.key")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"https://127.0.0.1:{server.server_port}", counters
        finally:
            server.shutdown()
            thread.join(timeout=10)


def signed_policy_bytes(public,epoch,device,boot,anchor_unix,anchor_boot):
    """Pure exact nine-line policy encoder; root supplies all trusted inputs."""
    def hex_value(value,length):
        return isinstance(value,str) and len(value)==length and value!="0"*length and all(c in "0123456789abcdef" for c in value)
    assert hex_value(public,64) and hex_value(epoch,32) and hex_value(boot,32)
    assert device in ("pc-lab","pc-loss")
    assert type(anchor_unix) is int and type(anchor_boot) is int and 0<=anchor_unix<2**63 and 0<=anchor_boot<2**63
    return (f"schema\t2\nuid\t611\nunit\t{UNIT}\tstart,stop,restart\n"
            f"key\t{public}\nepoch\t{epoch}\ndevice\t{device}\ngroup\tlab\n"
            f"boot\t{boot}\nanchor\t{anchor_unix}\t{anchor_boot}\n").encode()


def signed_policy(public, epoch, device):
    """Only the marked no-NIC root guest caller sets the trusted scope."""
    root=JOURNAL.parent
    path=root/"policy.tsv"
    assert os.geteuid()==0 and root.stat().st_uid==0
    assert root.stat().st_mode&0o777==0o700 and not root.is_symlink()
    socket_unit="stratum-service-helper-experiment.socket"
    subprocess.run(["systemctl","stop",socket_unit],check=True,env=env(),timeout=15)
    assert not Path("/run/stratum-service-helper-experiment.sock").exists()
    # No in-flight connection may still authorize against the old root policy.
    for _ in range(100):
        active=subprocess.check_output(["systemctl","list-units","--no-legend","--plain",
                      "--state=active,activating,deactivating,reloading",
                      "stratum-service-helper-experiment@*.service"],env=env(),timeout=5)
        if not active.strip():break
        time.sleep(.1)
    else:raise AssertionError("signed helper did not drain")
    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-","")
    anchor_boot=time.clock_gettime_ns(time.CLOCK_BOOTTIME)//1_000_000_000
    anchor_unix=time.time_ns()//1_000_000_000
    policy=signed_policy_bytes(public,epoch,device,boot,anchor_unix,anchor_boot)
    fd,temp=tempfile.mkstemp(prefix=".signed-policy-",dir=root)
    with os.fdopen(fd,"wb") as f:
        os.fchmod(f.fileno(),0o600);f.write(policy);f.flush();os.fsync(f.fileno())
    os.replace(temp,path)
    directory=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(directory)
    finally:os.close(directory)
    assert path.stat().st_uid==0 and path.stat().st_mode&0o777==0o600 and path.stat().st_nlink==1
    subprocess.run(["systemctl","start",socket_unit],check=True,env=env(),timeout=15)
    assert Path("/run/stratum-service-helper-experiment.sock").is_socket()


def test(work, profile=1):
    signed=profile==2
    assert os.geteuid() == 0 and work.parent == Path("/run")
    flags=Path("/proc/cmdline").read_text().split()
    assert "stratum_service_e2e_fixture=1" in flags
    assert signed==("stratum_service_lease_signed_fixture=1" in flags)
    tls_fixture(work)
    os.chmod(work / "ca.pem", 0o644)
    os.chmod(work / "ca.key", 0o600)
    os.chmod(work / "server.pem", 0o644)
    os.chmod(work / "server.key", 0o600)
    os.chown(work / "server.key", 613, pwd.getpwuid(613).pw_gid)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"https://127.0.0.1:{port}"
    admin = secrets.token_hex(32)
    ca = str(work / "ca.pem")
    operator_env = env(STRATUM_CORE_URL=url, STRATUM_CORE_TOKEN=admin,
                       STRATUM_CORE_CA_CERT=ca)
    server_env = env(
        **{key: os.environ[key] for key in (
            "STRATUM_CORE_PG_SOCKET_DIR", "STRATUM_CORE_PG_DATABASE",
            "STRATUM_CORE_PG_USER", "STRATUM_CORE_PG_PASSWORD")},
        STRATUM_CORE_ADMIN_TOKEN=admin, STRATUM_CORE_BACKEND="postgres",
        STRATUM_CORE_SERVICE_OPERATIONS_EXPERIMENT=str(profile),
        STRATUM_CORE_BIND=f"127.0.0.1:{port}",
        STRATUM_CORE_TLS_CERT=str(work / "server.pem"),
        STRATUM_CORE_TLS_KEY=str(work / "server.key"),
    )
    public=None
    if signed:
        seed=work/"lease.seed"
        fd=os.open(seed,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:
            f.write(secrets.token_bytes(32));f.flush();os.fsync(f.fileno())
        os.chown(seed,613,pwd.getpwuid(613).pw_gid)
        public=subprocess.check_output([CORE,"service-lease-public-key",seed],
            env=env(),timeout=10,**uid_args(613)).decode().strip()
        server_env["STRATUM_CORE_SERVICE_OPERATION_LEASE_KEY_FILE"]=str(seed)
    client = ContractClient(url, ca, admin, {})
    agent_paths = {uid: owned_dir(work, f"agent-{uid}", uid)
                   for uid in (611, 612)}

    def cli(*args):
        return subprocess.run(
            [CLI, *args], env=operator_env, capture_output=True,
            check=True, timeout=20).stdout

    def agent(*args, uid=611, device="pc-lab", group="lab", grant=True,
              stdin=None, override=False, success=True, endpoint=url, local_db=None, legacy=False):
        values = env(
            STRATUM_CORE_URL=endpoint, STRATUM_CORE_CA_CERT=ca,
            STRATUM_CORE_AGENT_DB=str(local_db or agent_paths[uid] / "enrollment.sqlite"),
            **{DEVICE: device, GROUP: group})
        if grant:
            values[GRANT] = "service.control.experiment.signed" if signed and not legacy else "service.control.experiment"
        if override:
            values["STRATUM_CORE_AGENT_TOKEN"] = "11" * 32
        proc = subprocess.run([CORE, *args], input=stdin, check=False,
                              env=values, capture_output=True, timeout=35,
                              **uid_args(uid))
        assert (proc.returncode == 0) == success, (
            args, uid, proc.returncode, proc.stderr.decode(errors="replace"))
        return proc

    def replay_frame(frame):
        return subprocess.run([sys.executable,__file__,"--replay"],input=frame,check=True,
                              env=env(PYTHONDONTWRITEBYTECODE="1"),capture_output=True,timeout=20,
                              **uid_args(611)).stdout

    def observe():
        return json.loads(agent("agent-service-operation-observe").stdout)

    def inspect(op_id):
        return json.loads(cli("service-operation-inspect", op_id))

    def submit(n, verb, before, device="pc-lab"):
        op_id = f"{n:032x}"
        path = work / "request.json"
        path.write_text(json.dumps({"id": op_id, "epoch": epoch,
                                    "device": device, "group": "lab",
                                    "command": {"unit": UNIT, "verb": verb,
                                                "before": before}}))
        result = json.loads(cli("service-operation-submit", str(path), "--lab-only"))
        assert result["phase"] == "queued" and result["issue"] is None, result
        return op_id

    def apply(op_id, expected):
        record = json.loads(agent("agent-service-operation-run", op_id, epoch).stdout)
        assert record == inspect(op_id) and record["phase"] == expected, record
        return outcome(record)

    def pid():
        return int(subprocess.check_output(
            ["systemctl", "show", "--property=MainPID", "--value", "--", UNIT],
            env=env(), timeout=5))

    log = work / "server.log"
    with log.open("ab") as stream:
        server = subprocess.Popen([CORE, "server"], env=server_env,
                                  stdout=stream, stderr=stream, **uid_args(613))
        try:
            for _ in range(100):
                assert server.poll() is None, log.read_text()
                try:
                    client.exchange("GET", "/v1/groups", 200)
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise AssertionError("HTTPS fixture failed to start")
            client.exchange("POST", "/v1/groups", 201, body={"id": "lab"})
            for uid, device in ((611, "pc-lab"), (612, "pc-other")):
                invite = cli("invite", "lab", device, "300").strip() + b"\n"
                agent("agent-enroll", uid=uid, device=device, stdin=invite)
            epoch = json.loads(cli("service-operation-epoch", "--lab-only"))["epoch"]
            if signed:
                assert public is not None
                signed_policy(public,epoch,"pc-lab")
            old = observe()
            assert old["state"] == "inactive" and pid() == 0, old
            start = submit(1, "start", old)
            if signed:
                downgraded=agent("agent-service-operation-run",start,epoch,legacy=True,success=False)
                assert b"HTTP 409" in downgraded.stderr and inspect(start)["phase"]=="queued"
                unsigned="\t".join(("control",start,"start",UNIT,old["boot"],old["state"],
                                      old["invocation"] or "-",str(old["changed"])))+"\n"
                assert replay_frame(unsigned.encode())==b"ERR\tlease_profile_denied\n"
                assert not list(JOURNAL.iterdir()) and pid()==0
            denied = agent("agent-service-operation-run", start, epoch, grant=False,
                           success=False)
            assert b"not granted" in denied.stderr and inspect(start)["phase"] == "queued"
            denied = agent("agent-service-operation-run", start, epoch, override=True,
                           success=False)
            assert b"token override" in denied.stderr and inspect(start)["phase"] == "queued"
            denied = agent("agent-service-operation-run", start, "ee"*16, success=False)
            assert b"HTTP 409" in denied.stderr and inspect(start)["phase"] == "queued"
            helper_socket = Path("/run/stratum-service-helper-experiment.sock")
            assert helper_socket.stat().st_mode & 0o777 == 0o660
            try:
                helper_socket.chmod(0o666)
                denied = agent("agent-service-operation-run", start, epoch, success=False)
                assert b"unsafe helper socket" in denied.stderr
                assert inspect(start)["phase"] == "queued"
            finally:
                helper_socket.chmod(0o660)
            other = submit(2, "start", old, "pc-other")
            denied = agent("agent-service-operation-run", other, epoch,
                           uid=612, device="pc-other", success=False)
            assert b"helper" in denied.stderr and inspect(other)["phase"] == "queued"
            assert not list(JOURNAL.iterdir()) and pid() == 0
            print("PASS: saved enrollment, wrong UID, no grant, token override and wrong epoch leave operations queued", flush=True)

            began = apply(start, "applied")["after"]
            pid1 = pid()
            assert began == observe() and began["state"] == "active" and pid1 > 0

            noop = submit(7, "start", began)
            assert apply(noop, "applied")["after"] == began and observe() == began and pid() == pid1
            stale = submit(3, "start", old)
            assert apply(stale, "denied") == {"outcome": "denied",
                                             "reason": "stale_precondition"}
            assert not (JOURNAL / stale).exists() and began == observe() and pid() == pid1

            restart = submit(4, "restart", began)
            restarted = apply(restart, "applied")["after"]
            pid2 = pid()
            assert restarted == observe() and restarted["state"] == "active"
            assert restarted["invocation"] != began["invocation"] and pid2 > 0 and pid2 != pid1
            denied = agent("agent-service-operation-run", restart, epoch, success=False)
            assert b"HTTP 204" in denied.stderr and restarted == observe() and pid() == pid2
            j = (JOURNAL / restart).read_bytes().splitlines(keepends=True)
            prefix=b"control-signed-v1\t" if signed else b"control\t"
            assert len(j)==3 and j[0]==b"done\n" and j[1].startswith(prefix)
            reply=replay_frame(j[1])
            if signed:
                # Alter only one hex digit of the signature; exact scope is unchanged.
                bad=j[1][:-2]+(b"0" if j[1][-2:-1]!=b"0" else b"1")+b"\n"
                assert replay_frame(bad)==b"ERR\tinvalid_lease_signature\n"
                assert (JOURNAL/restart).read_bytes()==b"".join(j)
                assert observe()==restarted and pid()==pid2
            assert reply == j[2] and restarted == observe() and pid() == pid2

            stop = submit(5, "stop", restarted)
            stopped = apply(stop, "applied")["after"]
            assert stopped == observe() and stopped["state"] == "inactive" and pid() == 0
            assert stopped["changed"] > restarted["changed"]
            assert {path.name for path in JOURNAL.iterdir()} == {start, noop, restart, stop}
            print("PASS: real inert start/restart/stop, stale denial and exact historical replay with unchanged invocation", flush=True)

            scope = submit(6, "start", stopped)
            denied = agent("agent-service-operation-run", scope, epoch,
                           group="wrong", success=False)
            assert b"binding mismatch" in denied.stderr and inspect(scope)["phase"] == "issued"
            assert not (JOURNAL / scope).exists() and stopped == observe() and pid() == 0
            print("PASS: wrong expected group consumes no local action (server claim stays issued)", flush=True)
            print("PASS: unsafe socket mode leaves queued and exact active-start no-op preserves PID", flush=True)

            # Start the inert fixture again as an independent enrolled lab
            # device. Drop its restart receipt after real systemd completion.
            admin_before = observe()
            assert admin_before == stopped
            pid_before = pid()
            assert pid_before == 0
            # UID612 cannot execute; instead enroll a separate UID611
            # credential for a dedicated fixture device via the relay.
            # Leave pc-other queued; it remains an independent denial proof.
            lost_id = f"{10:032x}"
            if signed:
                # Explicit isolated root policy rotation: stop/drain helper then
                # pin a new synthetic scope, with no old-scope unfence/reissue.
                signed_policy(public,epoch,"pc-loss")
                assert replay_frame(j[1])==b"ERR\tlease_scope_denied\n"
                assert (JOURNAL/restart).read_bytes()==b"".join(j)
                assert observe()==stopped and pid()==0
            with receipt_loss_relay(work, port, lost_id) as (endpoint, traffic):
                # Bootstrap the service once using root-owned local fixture
                # setup, not a second remote claim: only restart below is
                # fault-injected through the enrolled stock agent.
                subprocess.run(["systemctl", "--job-mode=fail", "start", "--", UNIT],
                               check=True, env=env(), timeout=15)
                pre_loss = observe()
                prior_pid = pid()
                assert pre_loss["state"] == "active" and prior_pid > 0
                invite = cli("invite", "lab", "pc-loss", "300").strip() + b"\n"
                loss_db = agent_paths[611] / "receipt-loss.sqlite"
                agent("agent-enroll", device="pc-loss", stdin=invite,
                      endpoint=endpoint, local_db=loss_db)
                lost = submit(10, "restart", pre_loss, "pc-loss")
                assert lost == lost_id
                failed = agent("agent-service-operation-run", lost, epoch, device="pc-loss",
                               endpoint=endpoint, local_db=loss_db, success=False)
                assert b"receipt unconfirmed" in failed.stderr and traffic["dropped"] == 1, failed.stderr
                after_loss = observe()
                post_pid = pid()
                assert after_loss["state"] == "active" and after_loss["invocation"] != pre_loss["invocation"]
                assert prior_pid != post_pid and post_pid > 0
                assert (JOURNAL / lost).read_bytes().startswith(b"done\n")
                issued = inspect(lost)
                assert issued["phase"] == "issued" and issued["terminal"] is None
                failed = agent("agent-service-operation-run", lost, epoch, device="pc-loss",
                               endpoint=endpoint, local_db=loss_db, success=False)
                assert b"HTTP 204" in failed.stderr and traffic == {"dropped": 1, "claims": [200, 204]}
                assert after_loss == observe() and pid() == post_pid
                delay = issued["issue"]["deadline"] - time.time() + 1
                assert 0 <= delay <= 92, delay
                print("Waiting for real 90-second helper operation lease after receipt loss", flush=True)
                time.sleep(delay)
                if signed:
                    exact=(JOURNAL/lost).read_bytes().splitlines(keepends=True)
                    assert len(exact)==3 and exact[1].startswith(b"control-signed-v1\t")
                    assert replay_frame(exact[1])==b"ERR\tlease_expired_or_future\n"
                    assert after_loss==observe() and pid()==post_pid
                    assert (JOURNAL/lost).read_bytes()==b"".join(exact)
                    print("PASS: signed helper rejected unsigned, tampered, old-scope and expired frames",flush=True)
                terminal = inspect(lost)
                assert terminal["phase"] == "uncertain"
                assert terminal["terminal"]["receipt"] == {"kind": "fence", "reason": "lease_expired"}
                client.exchange("POST", "/v1/service-operations", 409, body={
                    "id": f"{11:032x}", "epoch": epoch, "device": "pc-loss", "group": "lab",
                    "command": {"unit": UNIT, "verb": "restart", "before": after_loss}})
                assert after_loss == observe() and pid() == post_pid
            print("PASS: dropped TLS receipt after one real restart; no retry, real lease expiry and device fence", flush=True)

        finally:
            server.terminate()
            try:
                server.wait(8)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


if __name__ == "__main__":
    if sys.argv[1:] == ["--replay"]:
        assert os.getresuid() == (611, 611, 611)
        replay()
    else:
        assert len(sys.argv) in (2,3)
        profile=int(sys.argv[2]) if len(sys.argv)==3 else 1
        assert profile in (1,2)
        test(Path(sys.argv[1]),profile)
