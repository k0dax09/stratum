#!/usr/bin/env python3
"""Disposable CLI-first Stratum demo: actual two stock agents, signed module,
offline queue/reconnect, exact audit. No production services or host changes.
Explicit blocked mode verifies refusal rather than pretending module executed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import stat
import subprocess
import tempfile
import time

from api_fixture import ContractClient, tls_fixture

REPO = Path(__file__).resolve().parents[2]
CORE = REPO/"core/target/debug/stratum-core"
CLI = REPO/"cli/stratumctl"
MOD = "health-report"
VERSION = "1.0.0"
GROUP = "lab"
DEVICES = ("pc-online", "pc-offline")
CLEAN = {k:v for k,v in os.environ.items()
         if not k.startswith(("STRATUM_", "PG"))}
CLEAN["LC_ALL"]="C"
CLEAN["PYTHONDONTWRITEBYTECODE"]="1"


def check(cmd, *, env=CLEAN, cwd=None, stdin=None, timeout=30):
    p=subprocess.run(list(map(str,cmd)), env=env, cwd=cwd, input=stdin,
                     capture_output=True, timeout=timeout)
    if p.returncode:
        # No credentials, payload bodies, or raw command argv in evidence.
        raise RuntimeError(f"fixture command {Path(cmd[0]).name} exited {p.returncode}")
    return p.stdout


def wait_until(predicate, timeout=35):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        value=predicate()
        if value:
            return value
        time.sleep(.15)
    raise RuntimeError("fixture condition not reached within deadline")


def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def message(stage, **facts):
    print(json.dumps({"stage":stage,**facts},ensure_ascii=False,sort_keys=True),flush=True)


class PostgreSQL:
    """Fresh private Unix-socket cluster, app role gets only v1 bootstrap grants.
    No global packages, unit files, service manager, TCP listeners or ambient DSN.
    """
    def __init__(self,bindir):
        self.bindir=Path(bindir).resolve(strict=True)
        self.temp=tempfile.TemporaryDirectory(prefix="stratum-alpha-pg-",dir="/tmp")
        self.work=Path(self.temp.name)
        self.data=self.work/"data"
        self.sock=self.work/"sock";self.sock.mkdir(mode=0o700)
        self.owner_password=secrets.token_hex(32)
        self.app_password=secrets.token_hex(32)
        self.env={**CLEAN,"PGHOST":str(self.sock),"PGPORT":"5432",
                  "PGUSER":"stratum_owner","PGPASSWORD":self.owner_password}

    def pg(self,name,*args,stdin=None,timeout=30):
        return check([self.bindir/name,*args],env=self.env,stdin=stdin,timeout=timeout)

    def query(self,sql,db="stratum_demo"):
        return self.pg("psql","-X","-qAt","-v","ON_ERROR_STOP=1","-d",db,"-c",sql).decode().strip()

    def init(self):
        version=self.pg("initdb","--version").decode().strip()
        assert version.startswith("initdb (PostgreSQL) 18."),version
        pw=self.work/"pw"
        fd=os.open(pw,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:f.write(self.owner_password+"\n")
        try:
            self.pg("initdb","--no-instructions","--auth-local=scram-sha-256","--auth-host=reject",
                    "--username=stratum_owner","--pwfile="+str(pw),"--locale=C","-D",self.data,timeout=45)
        finally:pw.unlink(missing_ok=True)
        with (self.data/"postgresql.conf").open("a") as f:
            f.write(f"\nlisten_addresses = ''\nunix_socket_directories = '{self.sock}'\nunix_socket_permissions = 0700\nlog_min_error_statement = panic\nlog_parameter_max_length = 0\nlog_parameter_max_length_on_error = 0\n")
        self.start()
        self.pg("psql","-X","-q","-v","ON_ERROR_STOP=1","-d","postgres",stdin=(
            "CREATE ROLE stratum_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS "
            f"PASSWORD '{self.app_password}';\n"
            "CREATE DATABASE stratum_demo OWNER stratum_owner TEMPLATE template0;\n"
            "REVOKE ALL ON DATABASE stratum_demo FROM PUBLIC;\n"
            "GRANT CONNECT ON DATABASE stratum_demo TO stratum_app;\n").encode())
        self.query("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
        self.pg("psql","-X","-q","-v","ON_ERROR_STOP=1","-d","stratum_demo","-f",REPO/"deploy/postgres/schema-apply.sql")
        self.pg("psql","-X","-q","-v","ON_ERROR_STOP=1","-d","stratum_demo",stdin=b"""
GRANT USAGE ON SCHEMA public TO stratum_app;
GRANT SELECT ON stratum_schema_migrations TO stratum_app;
GRANT SELECT, INSERT ON groups, identities, revoked_agent_keys, batches, events TO stratum_app;
GRANT SELECT, INSERT, UPDATE ON devices, invitations, key_reissue_invitations, tasks TO stratum_app;
GRANT SELECT, INSERT, DELETE ON group_packages TO stratum_app;
GRANT USAGE, SELECT ON batches_id_seq, tasks_id_seq, events_id_seq TO stratum_app;
""")
        assert self.query("SELECT max(version) FROM stratum_schema_migrations")=="1"
        assert self.query("SHOW listen_addresses")==""
        assert self.query("SELECT rolsuper::text FROM pg_roles WHERE rolname='stratum_app'")=="false"
        message("backend",type="postgres",version=self.query("SHOW server_version"),scope="private Unix socket; v1 non-superuser app")

    def start(self):
        self.pg("pg_ctl","-D",self.data,"-l",self.work/"postgres.log","-w","-t","20","start")

    def stop(self):
        if (self.data/"postmaster.pid").exists():
            self.pg("pg_ctl","-D",self.data,"-m","fast","-w","-t","20","stop")

    def close(self):
        self.stop(); self.temp.cleanup()

    def core_env(self):
        return {"STRATUM_CORE_BACKEND":"postgres","STRATUM_CORE_PG_SOCKET_DIR":str(self.sock),
                "STRATUM_CORE_PG_DATABASE":"stratum_demo","STRATUM_CORE_PG_USER":"stratum_app",
                "STRATUM_CORE_PG_PASSWORD":self.app_password}


def safe_policy(path):
    assert path.is_absolute() and path.resolve(strict=True)==path
    for parent in (path,*path.parents):
        m=parent.lstat()
        assert m.st_uid==0 and not m.st_mode&0o022,"policy must be root-owned and protected"
        assert stat.S_ISREG(m.st_mode) if parent==path else stat.S_ISDIR(m.st_mode)
    policy=json.loads(path.read_text())
    permissions=next(m["permissions"] for m in policy["modules"] if m["id"]==MOD)
    assert "inventory.read" in permissions


def scenario(work, args):
    # Prepare one genuine static Rust SDK read-only module and separate test key.
    tls_fixture(work)
    key=work/"publisher.pem"
    check(["openssl","genpkey","-algorithm","Ed25519","-out",key])
    os.chmod(key,0o600)
    public=check(["openssl","pkey","-in",key,"-pubout","-outform","DER"])
    assert len(public)==44 and public[:12].hex()=="302a300506032b6570032100"
    public=public[12:].hex()
    artifact=work/"health-report"
    target=work/"static-target"
    check(["cargo","build","--manifest-path",REPO/"sdk/Cargo.toml","--locked","--offline",
           "--release","--example","read_report","--target","x86_64-unknown-linux-gnu"],
          cwd=REPO,env={**CLEAN,"RUSTFLAGS":"-C target-feature=+crt-static",
                        "CARGO_TARGET_DIR":str(target),"CARGO_BUILD_JOBS":"1"},timeout=240)
    artifact.write_bytes((target/"x86_64-unknown-linux-gnu/release/examples/read_report").read_bytes())
    assert b"INTERP" not in check(["readelf","-l",artifact]),"artifact must have no dynamic interpreter"
    assert artifact.stat().st_size<=8*1024*1024
    sha=hashlib.sha256(artifact.read_bytes()).hexdigest()
    def package(version,target):
        check(["python3",REPO/"sdk/pack_release.py","--id",MOD,"--version",version,
               "--publisher","alpha-lab","--author","Stratum lab","--license","Apache-2.0",
               "--schema","read_report","--platform","linux-x86_64-static","--permission","inventory.read",
               "--artifact",artifact,"--key",key,"--package",target],timeout=30)
    good=work/"health-report.stratummod"; package(VERSION,good)
    bad=work/"tampered.stratummod"; package("2.0.0",bad)
    packet=json.loads(bad.read_text());sig=packet["signed_release"]["signature"]
    packet["signed_release"]["signature"]=("0" if sig[0]!="0" else "1")+sig[1:]
    bad.write_text(json.dumps(packet,separators=(",",":")))
    catalog=work/"catalog";catalog.mkdir(mode=0o700)
    audit=work/"admission";audit.mkdir(mode=0o700)
    check([CORE,"catalog-admission-audit-init",audit/"errors.json"])
    if args.expect_blocked:
        # Deliberately untrusted ordinary-user file: real agent must refuse it.
        policy=work/"untrusted-policy.json"
        policy.write_text(json.dumps({"modules":[{"id":MOD,"permissions":["inventory.read"]}]}))
        # Independent real namespace preflight, identical isolation options as
        # stock runtime. This never launches the signed module or bypasses it.
        probe=subprocess.run(["/usr/bin/bwrap","--unshare-all","--unshare-user","--disable-userns",
                              "--cap-drop","ALL","--die-with-parent","--as-pid-1","--new-session",
                              "--clearenv","--ro-bind","/usr","/usr","--ro-bind","/lib","/lib",
                              "--ro-bind","/lib64","/lib64","--","/usr/bin/true"],
                             env=CLEAN,capture_output=True,timeout=10)
        message("sandbox_preflight",exit=probe.returncode,detail=probe.stderr.decode(errors="replace").strip()[:300])
    else:
        policy=Path(args.capability_policy)
        safe_policy(policy)

    admin=secrets.token_hex(32)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    url=f"https://127.0.0.1:{port}"
    client=ContractClient(url,str(work/"ca.pem"),admin,{})
    pg=None
    server=None
    agents={}
    try:
        if args.pg_bindir:
            pg=PostgreSQL(args.pg_bindir);pg.init()
            backend=pg.core_env()
        else:
            backend={"STRATUM_CORE_BACKEND":"sqlite","STRATUM_CORE_DB":str(work/"server.sqlite")}
            message("backend",type="sqlite",scope="v1 disposable database")
        server_env={**CLEAN,**backend,"STRATUM_CORE_ADMIN_TOKEN":admin,
                    "STRATUM_CORE_BIND":f"127.0.0.1:{port}",
                    "STRATUM_CORE_TLS_CERT":str(work/"server.pem"),"STRATUM_CORE_TLS_KEY":str(work/"server.key"),
                    "STRATUM_CORE_MODULE_CATALOG_DIR":str(catalog),"STRATUM_CORE_MODULE_IMPORT":"1",
                    "STRATUM_CORE_MODULE_IMPORT_AUDIT_FILE":str(audit/"errors.json"),
                    "STRATUM_CORE_MODULE_PUBLISHER":"alpha-lab","STRATUM_CORE_MODULE_PUBLISHER_KEY":public}
        cli_env={**CLEAN,"STRATUM_CORE_BIN":str(CORE),"STRATUM_CORE_URL":url,
                 "STRATUM_CORE_CA_CERT":str(work/"ca.pem"),"STRATUM_CORE_TOKEN":admin}
        def api(method,path,code=200,**kw):
            return client.exchange(method,path,code,**kw)[2]
        def cli(*argv):
            return check([CLI,*argv],env=cli_env,timeout=25)
        def cli_json(*argv):
            return json.loads(cli(*argv))
        def start_server():
            nonlocal server
            with (work/"server.log").open("ab") as log:
                server=subprocess.Popen([CORE,"server"],env=server_env,stdout=log,stderr=log)
            def ready():
                assert server.poll() is None,"fixture server exited"
                try:return api("GET","/v1/groups") is not None
                except OSError:return False
            wait_until(ready,15)
        start_server()
        cli("group-create",GROUP)
        agent_env={}
        for device in DEVICES:
            d=work/device;d.mkdir(mode=0o700)
            store=d/"modules";store.mkdir(mode=0o700)
            env={**CLEAN,"STRATUM_CORE_URL":url,"STRATUM_CORE_CA_CERT":str(work/"ca.pem"),
                 "STRATUM_CORE_AGENT_DB":str(d/"agent.sqlite"),
                 "STRATUM_MANAGED_MODULE_DIR":str(store),
                 "STRATUM_MODULE_PUBLISHER":"alpha-lab","STRATUM_MODULE_PUBLISHER_KEY":public,
                 "STRATUM_CORE_MODULE_INSTALL_GRANT":"module.install","STRATUM_CORE_MODULE_INSTALL_ALLOWLIST":MOD,
                 "STRATUM_CORE_MODULE_RUN_GRANT":"module.run","STRATUM_CORE_MODULE_RUN_ALLOWLIST":MOD,
                 "STRATUM_CORE_INVENTORY_GRANT":"inventory.read","STRATUM_TRUSTED_MODULES":MOD,
                 "STRATUM_MODULE_CAPABILITY_FILE":str(policy)}
            ticket=cli("invite",GROUP,device,"300").strip()+b"\n"
            check([CORE,"agent-enroll"],env=env,stdin=ticket)
            assert (d/"agent.sqlite").is_file()
            agent_env[device]=env
        def start_agent(device):
            assert device not in agents
            with (work/device/"agent.log").open("ab") as log:
                agents[device]=subprocess.Popen([CORE,"agent-run"],env=agent_env[device],stdout=log,stderr=log)
        def stop_agent(device):
            stop(agents.pop(device))
        for d in DEVICES:start_agent(d)
        def rows(batch):
            data=cli_json("module-results",GROUP,str(batch["batch_id"]))
            assert {x["device"] for x in data}==set(DEVICES)
            assert {x["id"] for x in data}==set(batch["task_ids"])
            return {x["device"]:x for x in data}
        def terminal(batch,status):
            data=rows(batch)
            for d,p in agents.items():assert p.poll() is None,f"{d} unexpectedly exited"
            return data if all(x["status"]==status and x["attempt"]==1 for x in data.values()) else None
        # Actual compatibility inventory is required for both devices before
        # assigning managed modules. Obtain it once, then take B fully offline.
        inv=api("POST","/v1/tasks",201,body={"group":GROUP,"action":{"type":"inventory"},"expected_devices":list(sorted(DEVICES))},key="alpha-inventory")
        inventory=wait_until(lambda:terminal(inv,"applied"))
        expected_cpus=sum(1 for line in Path("/proc/cpuinfo").read_text().splitlines()
                          if line.partition(":")[0].strip()=="processor")
        for row in inventory.values():
            detail=json.loads(row["detail"])
            assert detail["module_install_protocol"]==detail["module_read_report_protocol"]==1
            assert detail["logical_cpus"]==expected_cpus>0
        db_inode=(work/DEVICES[1]/"agent.sqlite").stat().st_ino
        stop_agent(DEVICES[1])
        assert not any((work/DEVICES[1]/"modules").iterdir())
        message("enrolled_and_offline",devices=list(DEVICES),actual_inventory_task_ids=inv["task_ids"],
                logical_cpus=expected_cpus,offline_process_absent=True)

        assert cli_json("modules")["items"]==[]
        admitted=cli_json("module-import",str(good));assert admitted["status"]=="imported" and admitted["sha256"]==sha
        assert cli_json("module-import",str(good))["status"]=="already_present"
        before=cli_json("modules")
        err_before=cli_json("module-admission-errors")["sequence"]
        tampered=subprocess.run([CLI,"module-import",str(bad)],env=cli_env,capture_output=True,timeout=25)
        assert tampered.returncode!=0
        assert cli_json("modules")==before
        errors=cli_json("module-admission-errors")
        assert errors["sequence"]==err_before+1 and errors["items"][-1]["kind"]=="rejected"
        assert errors["items"][-1]["claimed"]["version"]=="2.0.0"
        admissions=cli_json("module-admissions")["items"]
        assert len(admissions)==1 and admissions[0]["sha256"]==sha
        message("signed_module",sha256=sha,package_sha256=hashlib.sha256(good.read_bytes()).hexdigest(),
                tampered_signature_rejected=True,admission=admissions[0])
        def install():return cli_json("module-install",GROUP,"alpha-install",MOD,VERSION,sha)
        queued=install()
        def split():
            data=rows(queued)
            a,b=data[DEVICES[0]],data[DEVICES[1]]
            if a["status"]=="failed":raise RuntimeError("online module install failed")
            return data if a["status"]=="applied" and b["status"]=="queued" else None
        pending=wait_until(split)
        assert pending[DEVICES[1]]["attempt"]==0 and pending[DEVICES[1]]["detail"] is None
        assert pending[DEVICES[0]]["attempt"]==1
        assert not any((work/DEVICES[1]/"modules").iterdir())
        assert install()==queued
        message("offline_queue",batch=queued,online="applied",offline="queued",offline_attempt=0)
        # Prove queue/admissions/audit persist across actual server restart.
        stop(server);server=None
        if pg:pg.stop();pg.start()
        start_server()
        assert install()==queued and rows(queued)[DEVICES[1]]["status"]=="queued"
        assert cli_json("module-admissions")["items"]==admissions
        start_agent(DEVICES[1])
        installed=wait_until(lambda:terminal(queued,"applied"))
        assert (work/DEVICES[1]/"agent.sqlite").stat().st_ino==db_inode
        for d,row in installed.items():
            receipt=json.loads(row["detail"])
            assert receipt["installed"] is True and receipt["sha256"]==sha and receipt["version"]==VERSION
            module=work/d/"modules"/MOD/"module"
            assert hashlib.sha256(module.read_bytes()).hexdigest()==sha
        message("reconnected_and_installed",batch=queued,saved_enrollment_reused=True,
                both="applied",attempts=[x["attempt"] for x in installed.values()],sha256=sha)
        def report():return cli_json("module-report",GROUP,"alpha-report",MOD,VERSION,sha,"--inventory")
        invoked=report()
        expected_status="failed" if args.expect_blocked else "applied"
        results=wait_until(lambda:terminal(invoked,expected_status))
        assert report()==invoked and install()==queued
        for d,row in results.items():
            if args.expect_blocked:
                assert row["detail"]=="publisher policy parents must be root-owned and non-writable",row["detail"]
            else:
                detail=json.loads(row["detail"])
                assert detail["current"]["sha256"]==sha
                observed=detail["result"]["report"]
                assert observed["id"]==MOD and observed["status"]=="ok"
                assert {m["name"]:m["value"] for m in observed["metrics"]}["logical_cpus"]==expected_cpus
        # Exercise the actual CLI on the persisted real agent outcomes. A
        # refused module must never be presented as a healthy report.
        def report_summary():
            output=cli("module-results",GROUP,str(invoked["batch_id"]),"--report-summary").decode()
            table=[line.split(maxsplit=4) for line in output.splitlines()]
            assert len(table)==len(DEVICES)+1,table
            by_device={row[0]:row[1:] for row in table[1:]}
            assert set(by_device)==set(DEVICES)
            for d,row in results.items():
                if args.expect_blocked:
                    expected=[MOD,"failed","-",row["detail"]]
                else:
                    report=json.loads(row["detail"])["result"]["report"]
                    expected=[MOD,"applied",report["status"],report["summary"]]
                assert by_device[d]==expected,by_device
            return output
        initial_summary=report_summary()
        events=api("GET",f"/v1/events?group={GROUP}")
        for batch,data in ((inv,inventory),(queued,installed),(invoked,results)):
            assert sum(e["event"]=="batch.dispatched" and str(e["object"])==str(batch["batch_id"]) and e["actor"]=="admin" for e in events)==1
            for d,row in data.items():
                assert sum(e["event"]==("task.applied" if row["status"]=="applied" else "task.failed")
                           and str(e["object"])==str(row["id"]) and e["actor"]=="agent/"+d and e["attempt"]==1 for e in events)==1
        assert len(api("GET",f"/v1/tasks?group={GROUP}"))==6
        message("report_and_audit",batch=invoked,status=expected_status,one_event_per_task=True,
                ordinary_task_count=6,duplicate_batches=0,module_executed=not args.expect_blocked)
        if args.restore_rehearsal:
            # Stop both enrolled agents and the source server before capturing
            # the database and its external signed catalog. This is one
            # synthetic point-in-time backup, not recovery of a real fleet.
            for device in DEVICES:stop_agent(device)
            stop(server);server=None
            source=work/"server.sqlite"
            # SIGTERM can leave a WAL and SHM. Never discard a WAL or
            # allow backup/checkpoint to alter the stopped original. Copy
            # its fully stopped file set, omit reconstructible SHM only from
            # the shadow, and let SQLite resolve the shadow's WAL/journal.
            original_paths=[Path(str(source)+ext) for ext in ("","-wal","-shm","-journal")]
            original_hashes={p:hashlib.sha256(p.read_bytes()).hexdigest()
                             for p in original_paths if p.exists()}
            backup=work/"backup";backup.mkdir(mode=0o700)
            shadow=backup/"shadow.sqlite"
            for ext in ("","-wal","-journal"):
                p=Path(str(source)+ext)
                if p in original_hashes:shutil.copyfile(p,Path(str(shadow)+ext))
            snapshot=backup/"snapshot.sqlite"
            read_db=sqlite3.connect(shadow)
            write_db=sqlite3.connect(snapshot)
            try:read_db.backup(write_db)
            finally:write_db.close();read_db.close()
            with sqlite3.connect(snapshot) as db:
                db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            db.close()
            snapshot.chmod(0o400)
            pin=hashlib.sha256(snapshot.read_bytes()).hexdigest()
            restored=work/"restored"
            stage=json.loads(check(["python3",REPO/"tools/sqlite-restore-stage.py",
                         "--core",CORE,"--expected-sha256",pin,snapshot,restored]))
            assert stage["activated"] is False and stage["staged_sha256"]==pin
            clone=restored/"snapshot.sqlite";clone.chmod(0o600)
            catalog_copy=restored/"catalog";shutil.copytree(catalog,catalog_copy)
            audit_copy=restored/"admission";shutil.copytree(audit,audit_copy)
            server_env.update(STRATUM_CORE_DB=str(clone),
                              STRATUM_CORE_MODULE_CATALOG_DIR=str(catalog_copy),
                              STRATUM_CORE_MODULE_IMPORT_AUDIT_FILE=str(audit_copy/"errors.json"))
            start_server()
            assert len(api("GET",f"/v1/tasks?group={GROUP}"))==6
            assert api("GET",f"/v1/events?group={GROUP}")==events
            assert rows(inv)==inventory and rows(queued)==installed and rows(invoked)==results
            assert report_summary()==initial_summary
            assert cli_json("module-admissions")["items"]==admissions and cli_json("modules")==before
            assert cli_json("module-admission-errors")==errors and install()==queued and report()==invoked
            for d in DEVICES:start_agent(d)
            new=api("POST","/v1/tasks",201,body={"group":GROUP,"action":{"type":"inventory"},
                                   "expected_devices":list(sorted(DEVICES))},key="after-restore-inventory")
            after_restore=wait_until(lambda:terminal(new,"applied"))
            assert all(json.loads(row["detail"])["logical_cpus"]==expected_cpus for row in after_restore.values())
            assert len(api("GET",f"/v1/tasks?group={GROUP}"))==8
            assert rows(inv)==inventory and rows(queued)==installed and rows(invoked)==results
            assert {p:hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in original_paths if p.exists()}==original_hashes
            assert hashlib.sha256(snapshot.read_bytes()).hexdigest()==pin and snapshot.stat().st_mode&0o777==0o400
            restored_events=api("GET",f"/v1/events?group={GROUP}")
            assert restored_events[:len(events)]==events
            assert sum(e["event"]=="batch.dispatched" and e["object"]==str(new["batch_id"]) for e in restored_events)==1
            assert all(sum(e["event"]=="task.applied" and e["object"]==str(row["id"]) and
                           e["actor"]=="agent/"+device and e["attempt"]==1 for e in restored_events)==1
                       for device,row in after_restore.items())
            message("restored",snapshot_sha256=pin,original_unchanged=True,
                    previous_tasks=6,new_tasks=2,saved_enrollment_reused=True,
                    admitted_catalog_preserved=True,audit_preserved=True,duplicate_tasks=0)
            print("PASS: isolated SQLite restore rehearsal, source unchanged, existing agents report new inventory without reenrollment.")
        if args.expect_blocked:
            print("PASS: cloud partial gate; real signed install/offline/reconnect/audit and real core inventory; module run denied by protected policy (no execution claim).")
        else:
            print("PASS: actual signed module execution/report, offline reconnect, exact audit/no duplicate.")
    finally:
        for process in agents.values():stop(process)
        stop(server)
        if pg:pg.close()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pg-bindir",help="absolute bin directory of already verified PostgreSQL 18; otherwise explicit SQLite fixture")
    p.add_argument("--restore-rehearsal",action="store_true",
                   help="add a disposable staged SQLite restore, retaining agent enrollments and signed catalog")
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--expect-blocked",action="store_true",help="explicit restricted-cloud negative gate; does not claim module execution")
    mode.add_argument("--capability-policy",help="preinstalled root-owned real policy allowing health-report inventory.read; require real module report")
    args=p.parse_args()
    if args.restore_rehearsal and args.pg_bindir:
        p.error("--restore-rehearsal is SQLite v0/v1 only")
    assert os.getuid()!=0 and __debug__ and CORE.is_file()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="alpha-demo-",dir=REPO/"core/target") as path:
        scenario(Path(path),args)
if __name__=="__main__":
    main()
