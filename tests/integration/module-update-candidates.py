#!/usr/bin/env python3
"""Actual stock HTTPS/SQLite and CLI update discovery; no module execution."""
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time

from api_fixture import ContractClient,tls_fixture

REPO=Path(__file__).resolve().parents[2]
BINARY=REPO/"core/target/debug/stratum-core"
CLI=REPO/"cli/stratumctl"
SPEC=json.loads((REPO/"docs/public/api/modules-draft.openapi.json").read_text())
CLEAN={k:v for k,v in os.environ.items() if not k.startswith(("STRATUM_","PG"))}
ROUTE="/v1/modules/update-candidates"


def run(args,env=CLEAN,ok=True):
    result=subprocess.run(list(map(str,args)),env=env,capture_output=True,timeout=30)
    assert (result.returncode==0)==ok,(Path(args[0]).name,result.returncode)
    return result.stdout


def scenario(work, bounded=False):
    tls_fixture(work)
    key=work/"publisher.pem"
    run(["openssl","genpkey","-algorithm","Ed25519","-out",key])
    public=run(["openssl","pkey","-in",key,"-pubout","-outform","DER"])[-32:].hex()
    source=work/"module.py";source.write_text("print('fixture only')\n")
    catalog=work/"catalog";catalog.mkdir(mode=0o700)
    def package(id,version,permissions):
        path=work/f"{id}-{version}.stratummod"
        args=["python3",REPO/"sdk/pack_release.py","--id",id,"--version",version,
              "--publisher","lab","--author","Lab","--license","Apache-2.0",
              "--schema","read_report" if permissions else "ping",
              "--platform","linux-x86_64-python3","--artifact",source,"--key",key,"--package",path]
        for permission in permissions: args += ["--permission",permission]
        run(args)
        return path,json.loads(path.read_text())["signed_release"]
    releases={v:package("probe",v,permissions) for v,permissions in [
        ("1.0.0",["inventory.read"]),("2.0.0",["service.read"]),
        ("10.0.0",["inventory.read","service.read"]),("99.0.0-rc1",[])]}
    plain=package("plain","1.0.0",[])
    admin=secrets.token_hex(32);viewer=secrets.token_hex(32);agent=secrets.token_hex(32)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    url=f"https://127.0.0.1:{port}"
    db=work/"server.sqlite"
    server_env={**CLEAN,"STRATUM_CORE_BACKEND":"sqlite","STRATUM_CORE_DB":str(db),
        "STRATUM_CORE_ADMIN_TOKEN":admin,"STRATUM_CORE_BIND":f"127.0.0.1:{port}",
        "STRATUM_CORE_TLS_CERT":str(work/"server.pem"),"STRATUM_CORE_TLS_KEY":str(work/"server.key"),
        "STRATUM_CORE_MODULE_CATALOG_DIR":str(catalog),"STRATUM_CORE_MODULE_IMPORT":"1",
        "STRATUM_CORE_MODULE_PUBLISHER":"lab","STRATUM_CORE_MODULE_PUBLISHER_KEY":public}
    if bounded: server_env["STRATUM_CORE_ARTIFACT_MAX_IN_FLIGHT"]="1"
    cli_env={**CLEAN,"STRATUM_CORE_BIN":str(BINARY),"STRATUM_CORE_URL":url,
             "STRATUM_CORE_CA_CERT":str(work/"ca.pem"),"STRATUM_CORE_TOKEN":admin}
    client=ContractClient(url,str(work/"ca.pem"),admin,SPEC)
    proc=subprocess.Popen([BINARY,"server"],env=server_env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        deadline=time.monotonic()+15
        while time.monotonic()<deadline:
            assert proc.poll() is None
            try:
                client.exchange("GET","/v1/groups",200);break
            except OSError:time.sleep(.1)
        else: raise RuntimeError("server not ready")
        for group in ("lab","other","empty","big"):
            client.exchange("POST","/v1/groups",201,body={"id":group})
        for device,group,token in (("pc","lab",agent),("peer","other",secrets.token_hex(32))):
            client.exchange("POST","/v1/devices",201,body={"group":group,"id":device,"token":token})
        client.exchange("POST","/v1/operators",201,body={"group":"lab","id":"reader","token":viewer,"role":"viewer"})
        for path,signed in [*releases.values(),plain]:
            receipt=json.loads(run([CLI,"module-import",path],cli_env))
            assert receipt["sha256"]==signed["release"]["sha256"]
        def get(id="probe",device="pc",group="lab",token=admin,code=200):
            return client.request("GET",ROUTE,code,path=f"{ROUTE}?group={group}&id={id}&device={device}",token=token)
        def snapshot():
            with sqlite3.connect(db) as con:return tuple(con.iterdump())
        # Exact install preview must reuse the real dispatch compatibility
        # gate and neither reserve an idempotency key nor write any audit/job.
        route="/v1/modules/install-preview"
        preview_body={"group":"lab","id":"probe","version":"2.0.0","sha256":releases["2.0.0"][1]["release"]["sha256"],"expected_devices":["pc"]}
        before=snapshot()
        for token in (viewer,agent):client.request("POST",route,403,body=preview_body,token=token)
        client.request("POST",route,409,body=preview_body)
        assert snapshot()==before
        with sqlite3.connect(db) as con:
            batch=con.execute("INSERT INTO batches(actor,request_key,group_id,action) VALUES('admin','preview-inventory','lab','{\"type\":\"inventory\"}') RETURNING id").fetchone()[0]
            con.execute("INSERT INTO tasks(batch_id,device_id,status,attempt,detail) VALUES (?,'pc','applied',1,?)",(batch,json.dumps({"architecture":"x86_64","module_install_protocol":1,"module_install_platforms":["linux-x86_64-python3"],"module_read_report_protocol":1,"module_service_report_protocol":1})))
        before=snapshot()
        if bounded:
            client.request("POST",route,409,body=preview_body)
            assert snapshot()==before
            with sqlite3.connect(db) as con:
                con.execute("UPDATE tasks SET detail=json_set(detail,'$.artifact_retry_protocol',1) WHERE batch_id=?",(batch,))
            before=snapshot()
        preview=client.request("POST",route,200,body=preview_body)
        assert preview=={"group":"lab","expected_devices":["pc"],"release":releases["2.0.0"][1]["release"],"status":"checked_at_snapshot","required_local_grant":"module.install","local_grants":"not_checked","claim_capabilities":"not_checked"}
        assert json.loads(run([CLI,"module-install-preview","lab","probe","2.0.0",preview_body["sha256"]],cli_env))==preview
        for change,code in (({"sha256":"11"*32},409),({"expected_devices":["peer"]},409),({"expected_devices":["pc","pc"]},400),({"expected_devices":[]},400),({"group":"absent"},404),({"version":"absent"},404)):
            client.request("POST",route,code,body={**preview_body,**change})
        assert snapshot()==before
        with sqlite3.connect(db) as con:con.execute("INSERT INTO devices(id,group_id) VALUES ('preview-new','lab')")
        before=snapshot();client.request("POST",route,409,body=preview_body);assert snapshot()==before
        with sqlite3.connect(db) as con:con.execute("DELETE FROM devices WHERE id='preview-new'")
        with sqlite3.connect(db) as con:con.executemany("INSERT INTO devices(id,group_id) VALUES (?,'lab')",[(f"preview-{i:02d}",) for i in range(64)])
        before=snapshot();client.request("POST",route,409,body=preview_body)
        client.request("POST",route,400,body={**preview_body,"expected_devices":["pc"]+[f"preview-{i:02d}" for i in range(64)]})
        assert snapshot()==before
        with sqlite3.connect(db) as con:
            con.execute("DELETE FROM devices WHERE id LIKE 'preview-%'")
            devices=[f"preview-{i:02d}" for i in range(63)]
            con.executemany("INSERT INTO devices(id,group_id) VALUES (?,'lab')",[(device,) for device in devices])
            detail=con.execute("SELECT detail FROM tasks WHERE batch_id=? AND device_id='pc'",(batch,)).fetchone()[0]
            con.executemany("INSERT INTO tasks(batch_id,device_id,status,attempt,detail) VALUES (?,?,'applied',1,?)",[(batch,device,detail) for device in devices])
        before=snapshot()
        full=client.request("POST",route,200,body={**preview_body,"expected_devices":list(reversed(["pc"]+devices))})
        assert full["expected_devices"]==sorted(["pc"]+devices) and snapshot()==before
        with sqlite3.connect(db) as con:
            con.execute("DELETE FROM tasks WHERE device_id LIKE 'preview-%'")
            con.execute("DELETE FROM devices WHERE id LIKE 'preview-%'")
        print("PASS: exact install preview pin/roster/inventory, role gates and no writes, changed roster denied")
        before=snapshot()
        assert get()["status"]=="unobserved"
        get(token=viewer,code=403);get(token=agent,code=403);get(device="peer",code=404)
        get(group="other",code=404);get(id="os-release",code=400)
        assert snapshot()==before
        def seed(id,signed,state="installed",at=None,device="pc",group="lab"):
            with sqlite3.connect(db) as con:
                batch=con.execute("INSERT INTO batches(actor,request_key,group_id,action) VALUES('admin',?,?,?) RETURNING id",
                    (secrets.token_hex(8),group,json.dumps({"type":"module_status","id":id}))).fetchone()[0]
                detail=json.dumps({"module":id,"state":state,"release":signed})
                task=con.execute("INSERT INTO tasks(batch_id,device_id,status,attempt,detail) VALUES(?,?,'applied',1,?) RETURNING id",(batch,device,detail)).fetchone()[0]
                con.execute("INSERT INTO events(group_id,actor,event,object,attempt,at) VALUES(?,?,'task.applied',?,1,coalesce(?,CAST(strftime('%s','now') AS INTEGER)))",(group,"agent/"+device,str(task),at))
            return task
        seed("probe",None,"missing")
        assert get()["status"]=="missing"
        task=seed("probe",releases["1.0.0"][1])
        before=snapshot()
        result=get()
        assert result["status"]=="candidates" and result["observation"]["task_id"]==task
        assert result["installed"]==releases["1.0.0"][1]["release"]
        assert [c["release"]["version"] for c in result["candidates"]]==["10.0.0","2.0.0"]
        assert result["candidates"][0]["permission_added"]==["service.read"]
        assert result["candidates"][0]["permission_removed"]==[]
        assert result["candidates"][1]["permission_added"]==["service.read"]
        assert result["candidates"][1]["permission_removed"]==["inventory.read"]
        assert result["excluded_uncomparable"]==1 and result["excluded_policy"]==0
        assert json.loads(run([CLI,"module-update-candidates","lab","probe","pc"],cli_env))==result
        overview_route="/v1/modules/update-overview"
        overview_path=overview_route+"?group=lab&id=probe"
        overview=client.request("GET",overview_route,200,path=overview_path)
        assert overview["group"]=="lab" and overview["module"]=="probe"
        assert overview["counts"]["candidates"]==1 and sum(overview["counts"].values())==1
        assert overview["roster_limit"]==64 and len(overview["items"])==1
        item=overview["items"][0]
        assert item["device"]=="pc" and item["status"]==result["status"]
        assert item["observation"]==result["observation"] and item["installed"]==result["installed"]
        assert item["highest_candidate"]==result["candidates"][0] and item["candidate_count"]==len(result["candidates"])
        client.request("GET",overview_route,403,path=overview_path,token=viewer)
        client.request("GET",overview_route,403,path=overview_path,token=agent)
        client.request("GET",overview_route,404,path=overview_route+"?group=absent&id=probe")
        for path in (overview_path+"&device=pc",overview_path+"&group=other",overview_route+"?group=lab&id=os-release"):
            client.request("GET",overview_route,400,path=path)
        cli_overview=json.loads(run([CLI,"module-update-overview","lab","probe"],cli_env))
        # Two separate reads may use different seconds or run slowly under
        # CI; compare the payload, not equality of their evaluation times.
        assert isinstance(cli_overview.pop("observed_at"),int)
        overview.pop("observed_at")
        assert cli_overview==overview
        observations_route="/v1/modules/observations"
        observations_path=observations_route+"?group=lab&id=probe"
        public_rows=client.request("GET",observations_route,200,path=observations_path,token=viewer)
        assert len(public_rows["items"])==1
        assert public_rows["items"][0]["observation"]["task_id"]==task
        assert json.loads(run([CLI,"module-observations","lab","probe"],cli_env))==public_rows
        client.request("GET",observations_route,403,path=observations_route+"?group=other&id=probe",token=viewer)
        client.request("GET",observations_route,403,path=observations_path,token=agent)
        with sqlite3.connect(db) as con:
            assert con.execute("PRAGMA user_version").fetchone()==(0,)
        assert snapshot()==before
        seed("probe",releases["99.0.0-rc1"][1])
        assert get()["status"]=="unsupported_version"
        seed("probe",releases["10.0.0"][1])
        assert get()["status"]=="no_comparable_later"
        seed("plain",plain[1])
        assert get("plain")["status"]=="no_later_local_release"
        foreign=json.loads(json.dumps(releases["1.0.0"][1]));foreign["release"]["publisher"]="foreign"
        seed("probe",foreign)
        assert get()["status"]=="publisher_mismatch"
        tampered=json.loads(json.dumps(releases["1.0.0"][1]));tampered["release"]["sha256"]="cd"*32
        seed("probe",tampered)
        assert get()["status"]=="current_release_unverified"
        seed("probe",releases["1.0.0"][1],at=1)
        assert get()["status"]=="stale"
        seed("probe",releases["1.0.0"][1])
        with sqlite3.connect(db) as con:
            batch=con.execute("INSERT INTO batches(actor,request_key,group_id,action) VALUES('admin','pending','lab',?) RETURNING id",
                (json.dumps({"type":"module_status","id":"probe"}),)).fetchone()[0]
            con.execute("INSERT INTO tasks(batch_id,device_id) VALUES(?,'pc')",(batch,))
        before=snapshot()
        result=get();assert result["status"]=="stale" and not result["candidates"]
        assert snapshot()==before
        # A complete overview is bounded at 64, never a partial count. No
        # observation jobs created: synthetic rows represent historical data.
        empty=client.request("GET",overview_route,200,path=overview_route+"?group=empty&id=probe")
        assert empty["items"]==[] and len(empty["counts"])==11 and not any(empty["counts"].values())
        empty_plan=json.loads(run([CLI,"module-transition-plan","empty","probe","installed","1.0.0",
                                   releases["1.0.0"][1]["release"]["sha256"]],cli_env,ok=False))
        assert empty_plan["status"]=="empty_group" and empty_plan["items"]==[] and empty_plan["expected_devices"] is None
        with sqlite3.connect(db) as con:
            con.executemany("INSERT INTO devices(id,group_id) VALUES (?,'lab')",[(item,) for item in ("fresh","old","unsupported","missing","unknown","newest","foreign-pc","unverified","invalid","removed")])
            con.executemany("INSERT INTO devices(id,group_id) VALUES (?,'big')",[(f"bulk-{i:02d}",) for i in range(64)])
        seed("probe",releases["1.0.0"][1],device="fresh")
        seed("probe",releases["1.0.0"][1],at=1,device="old")
        seed("probe",releases["99.0.0-rc1"][1],device="unsupported")
        seed("probe",None,"missing",device="missing")
        seed("probe",releases["10.0.0"][1],device="newest")
        seed("probe",foreign,device="foreign-pc")
        seed("probe",tampered,device="unverified")
        seed("probe",releases["1.0.0"][1],"missing",device="invalid")
        seed("probe",releases["1.0.0"][1],"removed",device="removed")
        before=snapshot()
        mixed=client.request("GET",overview_route,200,path=overview_path)
        assert [i["device"] for i in mixed["items"]]==sorted(["pc","fresh","old","unsupported","missing","unknown","newest","foreign-pc","unverified","invalid","removed"])
        assert mixed["counts"]=={"candidates":1,"stale":2,"unsupported_version":1,"missing":1,"unobserved":1,
            "no_comparable_later":1,"publisher_mismatch":1,"current_release_unverified":1,"invalid_report":1,"removed":1,"no_later_local_release":0}
        assert sum(mixed["counts"].values())==11
        mixed_plan=json.loads(run([CLI,"module-transition-plan","lab","probe","installed","1.0.0",
                                   releases["1.0.0"][1]["release"]["sha256"]],cli_env,ok=False))
        assert mixed_plan["status"]=="not_ready" and mixed_plan["expected_devices"] is None
        reasons={item["device"]:item["reason"] for item in mixed_plan["items"]}
        assert reasons["fresh"]=="receipt_matched" and reasons["old"]==reasons["pc"]=="stale"
        assert reasons["unknown"]=="unobserved" and reasons["missing"]=="missing"
        assert reasons["newest"]==reasons["unsupported"]=="pin_mismatch" and reasons["removed"]=="state_mismatch"
        plain_overview=client.request("GET",overview_route,200,path=overview_route+"?group=lab&id=plain")
        assert plain_overview["counts"]["no_later_local_release"]==1 and plain_overview["counts"]["unobserved"]==10
        for item in mixed["items"]:
            point=get(device=item["device"])
            for field in ("status","last_seen_at","latest_task","observation","installed","excluded_uncomparable","excluded_policy"):
                assert item[field]==point[field],(item["device"],field)
            assert item["candidate_count"]==len(point["candidates"])
            assert item["highest_candidate"]==(point["candidates"][0] if point["candidates"] else None)
        bulk=client.request("GET",overview_route,200,path=overview_route+"?group=big&id=probe")
        assert len(bulk["items"])==bulk["counts"]["unobserved"]==64
        assert sum(bulk["counts"].values())==64 and not any(i["highest_candidate"] for i in bulk["items"])
        assert snapshot()==before
        # Repeated verified releases must compare identically to point reads,
        # without letting a stale or tampered receipt reuse another's result.
        for i in range(60):
            seed("probe", releases["1.0.0"][1], device=f"bulk-{i:02d}", group="big")
        seed("probe", releases["2.0.0"][1], device="bulk-60", group="big")
        seed("probe", tampered, device="bulk-61", group="big")
        seed("probe", releases["1.0.0"][1], at=1, device="bulk-62", group="big")
        before=snapshot()
        repeated=client.request("GET",overview_route,200,path=overview_route+"?group=big&id=probe")
        assert repeated["counts"]["candidates"]==61
        assert repeated["counts"]["current_release_unverified"]==1
        assert repeated["counts"]["stale"]==1 and repeated["counts"]["unobserved"]==1
        assert sum(repeated["counts"].values())==64
        for index in (0,59,60,61,62,63):
            item=repeated["items"][index]
            point=get(device=item["device"],group="big")
            for field in ("status","last_seen_at","latest_task","observation","installed","excluded_uncomparable","excluded_policy"):
                assert item[field]==point[field],(item["device"],field)
            assert item["candidate_count"]==len(point["candidates"])
            assert item["highest_candidate"]==(point["candidates"][0] if point["candidates"] else None)
        assert snapshot()==before
        with sqlite3.connect(db) as con:
            con.execute("INSERT INTO devices(id,group_id) VALUES ('bulk-extra','big')")
            # Malformed historical action would cause a JSON query error if
            # history were loaded before the bounded roster check.
            bad_batch=con.execute("INSERT INTO batches(actor,request_key,group_id,action) VALUES('admin','oversize-malformed','big','not-json') RETURNING id").fetchone()[0]
            con.execute("INSERT INTO tasks(batch_id,device_id) VALUES (?,'bulk-extra')",(bad_batch,))
        before=snapshot()
        error=client.request("GET",overview_route,409,path=overview_route+"?group=big&id=probe")
        assert error=={"error":"group update overview exceeds 64 devices"}
        assert json.loads(run([CLI,"module-update-overview","big","probe"],cli_env,ok=False))==error
        assert json.loads(run([CLI,"module-transition-plan","big","probe","installed","1.0.0",
                               releases["1.0.0"][1]["release"]["sha256"]],cli_env,ok=False))==error
        assert snapshot()==before
        print("PASS: group overview exact per-device projections, admin roles, 0/1/64/65 roster, no partial counts, no writes")
        print("PASS: actual pinned TLS module observations/update discovery and stock CLI, exact historical receipt+pin, numeric versions and permission diffs, stale/unknown/missing/publisher/unsupported states, admin/group/device gates, unchanged logical DB; no module execution or registry request.")
    finally:
        proc.terminate()
        try:proc.wait(timeout=5)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()


if __name__=="__main__":
    assert os.getuid()!=0 and __debug__
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="update-candidates-",dir=REPO/"core/target") as path:
        scenario(Path(path))
    with tempfile.TemporaryDirectory(prefix="update-candidates-bounded-",dir=REPO/"core/target") as path:
        scenario(Path(path),bounded=True)
