#!/usr/bin/env python3
"""Real pinned HTTPS, stock CLI, synthetic reports only (no service execution)."""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import sys
import time
import stat
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor

from api_fixture import ContractClient

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("rollout_fixture", REPO/"tests/integration/rollout-api.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
NATIVE_PG = sys.argv[1:] == ["--native-postgres-transport"]
if not NATIVE_PG:
    import sqlite3
SCHEMA = json.loads((REPO/"docs/public/api/service-operations-draft.openapi.json").read_text())
EPOCH = "/v1/service-operations/epoch"
OPS = "/v1/service-operations"
VIEW = OPS+"/{id}"
CLAIM = "/v1/agent/service-operations/{id}/claim"
REPORT = "/v1/agent/service-operations/receipt"
FENCES = "/v1/reconciliation/fences"

def test(stand):
    admin = stand.admin
    api = stand.client_type(admin.url, str(stand.work/"ca.pem"), admin.admin, SCHEMA)
    def call(method, route, status, **kw):
        return api.request(method, route, status, **kw)
    def cli(*args):
        env = {**fixture.CLEAN_ENV, "STRATUM_CORE_URL":admin.url,
               "STRATUM_CORE_TOKEN":admin.admin, "STRATUM_CORE_CA_CERT":str(stand.work/"ca.pem")}
        return json.loads(subprocess.run([fixture.CLI if NATIVE_PG else REPO/"cli/stratumctl", *args], env=env, check=True,
                                         capture_output=True, timeout=12).stdout)
    stand.start()
    call("POST",EPOCH,503)
    assert call("GET",FENCES,200,path=FENCES+"?group=lab&source=service")["supported"] is False
    stand.stop()
    stand.upgrade_fixture()
    stand.env["STRATUM_CORE_SERVICE_OPERATIONS_EXPERIMENT"]="1"
    stand.start()
    call("POST",EPOCH,503) # V6 remains unchanged
    stand.stop()
    if NATIVE_PG:
        stand.psql("-f",str(REPO/"deploy/postgres/service-operations-schema-apply.sql"))
        assert stand.psql("-c","SELECT max(version) FROM stratum_schema_migrations")=="7"
    else:
        with sqlite3.connect(stand.db) as db:
            db.executescript((REPO/"deploy/service-operations-schema-sqlite.sql").read_text())
            assert db.execute("PRAGMA user_version").fetchone()==(7,)
    stand.start()
    a,b,c,d,e = [secrets.token_hex(32) for _ in range(5)]
    operator = secrets.token_hex(32)
    for group in ("lab", "other"):
        admin.request("POST","/v1/groups",201,body={"id":group})
    for device,group,token in (("pc-a","lab",a),("pc-b","other",b),("pc-c","lab",c),("pc-d","lab",d),("pc-e","lab",e)):
        admin.request("POST","/v1/devices",201,body={"id":device,"group":group,"token":token})
    admin.request("POST","/v1/operators",201,body={"id":"op","role":"operator","group":"lab","token":operator})
    call("POST",EPOCH,403,token=operator)
    call("POST",EPOCH,403,token=a)
    call("POST",EPOCH,401,token=secrets.token_hex(32))
    _,_,error = api.exchange("POST",EPOCH,400,body={"epoch":"11"*16})
    assert error["error"]
    call("GET",VIEW,503,path=OPS+"/"+"11"*16)
    epoch = cli("service-operation-epoch","--lab-only")["epoch"]
    assert call("POST",EPOCH,200)=={"epoch":epoch}
    command = {"unit":"stratum-service-control-fixture.service","verb":"restart",
               "before":{"boot":"12"*16,"state":"active","invocation":"34"*16,"changed":10}}
    op = {"id":"56"*16,"epoch":epoch,"device":"pc-a","group":"lab","command":command}
    path=OPS+"/"+op["id"]
    claim=CLAIM.replace("{id}",op["id"])
    call("POST",OPS,403,token=operator,body=op)
    call("POST",OPS,403,token=a,body=op)
    call("POST",OPS,409,body={**op,"epoch":"99"*16})
    call("POST",OPS,400,body={**op,"command":{**command,"unit":"sshd.service"}})
    file=stand.work/"request.json"
    file.write_text(json.dumps(op))
    queued=cli("service-operation-submit",str(file),"--lab-only")
    assert queued["phase"]=="queued" and queued["issue"] is None and queued["terminal"] is None
    assert call("POST",OPS,200,body=op)==queued
    assert cli("service-operation-inspect",op["id"])==queued
    call("GET",VIEW,403,path=path,token=a)
    call("POST",CLAIM,403,path=claim,token=b,body={"epoch":epoch})
    call("POST",CLAIM,403,path=claim,token=c,body={"epoch":epoch})
    call("POST",CLAIM,403,path=claim,token=operator,body={"epoch":epoch})
    call("POST",CLAIM,409,path=claim,token=a,body={"epoch":"99"*16})
    assert call("GET",VIEW,200,path=path)==queued
    # Multiple clients racing for the same ID: exactly one assignment.
    def race(_):
        try:
            _,_,value=api.exchange("POST",claim,200,token=a,body={"epoch":epoch})
            return value
        except AssertionError as e:
            assert e.args[0][2]==204, e
            return None
    with ThreadPoolExecutor(max_workers=4) as pool:
        assignments=[x for x in pool.map(race,range(4)) if x is not None]
    assert len(assignments)==1
    assignment=assignments[0]
    if not NATIVE_PG:
        from api_fixture import validate
        validate(assignment,SCHEMA["components"]["schemas"]["ServiceAssignment"],SCHEMA)
    assert assignment["id"]==op["id"] and assignment["epoch"]==epoch
    assert assignment["deadline"]-assignment["issued_at"]==90
    call("POST",CLAIM,204,path=claim,token=a,body={"epoch":epoch})
    report={key:assignment[key] for key in ("id","epoch","issued_at","deadline")}
    report["report"]={"outcome":"applied","after":{**command["before"],"invocation":"78"*16,"changed":11}}
    call("POST",REPORT,403,token=b,body=report)
    call("POST",REPORT,409,token=a,body={**report,"deadline":report["deadline"]+1})
    call("POST",REPORT,400,token=a,body={**report,"report":{"outcome":"applied","after":command["before"]}})
    terminal=call("POST",REPORT,200,token=a,body=report)
    assert terminal["phase"]=="applied" and terminal["terminal"]["receipt"]["report"]==report["report"]
    assert call("POST",REPORT,200,token=a,body=report)==terminal
    call("POST",REPORT,409,token=a,body={**report,"report":{"outcome":"uncertain"}})
    # Credential revocation then re-enrollment cannot use the old assignment.
    rotated={**op,"id":"91"*16,"device":"pc-d"}
    call("POST",OPS,200,body=rotated)
    rotated_claim=CLAIM.replace("{id}",rotated["id"])
    issued=call("POST",CLAIM,200,path=rotated_claim,token=d,body={"epoch":epoch})
    admin.request("DELETE","/v1/devices/{id}/key",204,path="/v1/devices/pc-d/key")
    revoked_visibility=call("GET",FENCES,200,path=FENCES+"?group=lab&source=service&device=pc-d")
    assert len(revoked_visibility["items"])==1
    assert revoked_visibility["items"][0]["reason"]=="credential_inactive"
    assert revoked_visibility["items"][0]["terminal_at"] is None
    old_report={key:issued[key] for key in ("id","epoch","issued_at","deadline")}
    old_report["report"]={"outcome":"uncertain"}
    call("POST",REPORT,401,token=d,body=old_report)
    ticket=admin.request("POST","/v1/devices/{id}/key/reissue",201,path="/v1/devices/pc-d/key/reissue",body={"ttl_seconds":300})["token"]
    new=secrets.token_hex(32)
    admin.request("POST","/v1/agent/enroll",201,token=ticket,body={"token":new})
    call("POST",REPORT,403,token=new,body=old_report)
    assert call("GET",VIEW,200,path=OPS+"/"+rotated["id"])["terminal"]["receipt"]=={"kind":"fence","reason":"credential_inactive"}

    # Exercise actual deadline passage with running server, not a DB edit.
    expiring={**op,"id":"92"*16,"device":"pc-e"}
    call("POST",OPS,200,body=expiring)
    expiry_claim=CLAIM.replace("{id}",expiring["id"])
    expiring_assignment=call("POST",CLAIM,200,path=expiry_claim,token=e,body={"epoch":epoch})
    expiry_report={key:expiring_assignment[key] for key in ("id","epoch","issued_at","deadline")}
    expiry_report["report"]={"outcome":"uncertain"}
    delay=expiring_assignment["deadline"]-time.time()+1
    assert -3 <= delay <= 92, delay
    print("Waiting for genuine 90-second lease expiration",flush=True)
    time.sleep(max(delay,0))
    visible=call("GET",FENCES,200,path=FENCES+"?group=lab&source=service&device=pc-e")
    assert len(visible["items"])==1 and visible["items"][0]["reason"]=="lease_expired"
    assert visible["items"][0]["terminal_at"] is None and visible["items"][0]["state"]=="uncertain_fenced"
    call("POST",REPORT,409,token=e,body=expiry_report)
    call("POST",CLAIM,204,path=expiry_claim,token=e,body={"epoch":epoch})
    assert call("GET",VIEW,200,path=OPS+"/"+expiring["id"])["terminal"]["receipt"]=={"kind":"fence","reason":"lease_expired"}

    # Another issued operation becomes permanently uncertain after process restart.
    second={**op,"id":"89"*16,"device":"pc-c"}
    call("POST",OPS,200,body=second)
    second_claim=CLAIM.replace("{id}",second["id"])
    call("POST",CLAIM,200,path=second_claim,token=c,body={"epoch":epoch})
    stand.stop()
    stand.start()
    call("POST",CLAIM,503,path=second_claim,token=c,body={"epoch":epoch})
    next_epoch=call("POST",EPOCH,200)["epoch"]
    assert next_epoch != epoch
    assert call("GET",VIEW,200,path=path)==terminal
    fenced=call("GET",VIEW,200,path=OPS+"/"+second["id"])
    assert fenced["phase"]=="uncertain" and fenced["terminal"]["receipt"]=={"kind":"fence","reason":"epoch_closed"}
    call("POST",CLAIM,409,path=second_claim,token=c,body={"epoch":epoch})
    call("POST",OPS,409,body={**second,"id":"90"*16,"epoch":next_epoch})
    assert call("GET",VIEW,200,path=OPS+"/"+second["id"])==fenced
    stand.stop()
    if NATIVE_PG:
        for table,count in (("tasks","0"),("service_operation_issues","4"),("service_operation_epochs","2")):
            assert stand.psql("-c",f"SELECT count(*) FROM {table}")==count
    else:
        with sqlite3.connect(stand.db) as db:
            assert db.execute("SELECT count(*) FROM tasks").fetchone()==(0,)
            assert db.execute("SELECT count(*) FROM service_operation_issues").fetchone()==(4,)
            assert db.execute("SELECT count(*) FROM service_operation_epochs").fetchone()==(2,)
        # Real cleartext listener: forwarded scheme cannot bypass middleware.
        stand.env.pop("STRATUM_CORE_SERVICE_OPERATIONS_EXPERIMENT")
        plain=stand.start(secure=False)
        plain.exchange("POST",EPOCH,403,extra_headers={"X-Forwarded-Proto":"https"})
        plain.exchange("GET",FENCES+"?group=lab&source=service",403,extra_headers={"X-Forwarded-Proto":"https"})
        stand.stop()
    assert api.covered=={(method,route) for route,methods in SCHEMA["paths"].items() for method in methods}
    print(("PASS: native PG18 HTTPS service operations" if NATIVE_PG else "PASS: SQLite HTTPS service operations") + "; stock CLI, v6/opt-in/role/epoch gates, one claim race, exact receipt, revocation, real expiry, restart fence; zero ordinary tasks.")

if __name__=="__main__":
    assert os.getuid()!=0 and __debug__ and fixture.BINARY.is_file()
    assert sys.argv[1:] in ([],["--native-postgres-transport"])
    parent=REPO/"core/target"
    if NATIVE_PG:
        parent=Path(os.environ["STRATUM_PG_FIXTURE_DIR"]).resolve(strict=True)
        assert parent.is_relative_to("/work") and (parent/"stratum-experiment.fixture").is_file()
        assert 'ALT_BRANCH_ID=p11' in Path("/etc/os-release").read_text().replace('"','')
        assert (parent/"data/PG_VERSION").read_text().strip()=="18"
        assert stat.S_IMODE((parent/"socket").stat().st_mode)==0o700
    with tempfile.TemporaryDirectory(prefix="service-http-",dir=parent) as tmp:
        stand=fixture.Stand(Path(tmp))
        try:
            test(stand)
        finally:
            stand.stop()
