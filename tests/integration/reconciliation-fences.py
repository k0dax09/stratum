#!/usr/bin/env python3
"""Real stock TLS/CLI, synthetic DB records; never executes host operations."""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile
import time
from api_fixture import ContractClient, validate

REPO=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("rollout_fixture",REPO/"tests/integration/rollout-api.py")
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
SCHEMA=json.loads((REPO/"docs/public/api/service-operations-draft.openapi.json").read_text())
ROUTE="/v1/reconciliation/fences"
OPS="/v1/service-operations"
COMMAND={"unit":"stratum-service-control-fixture.service","verb":"restart",
         "before":{"boot":"12"*16,"state":"active","invocation":"34"*16,"changed":10}}


def scenario(stand):
    tokens={k:secrets.token_hex(32) for k in ("operator","viewer","a","b","c","d")}
    admin=stand.admin
    api=ContractClient(admin.url,str(stand.work/"ca.pem"),admin.admin,{})
    def get(source, status=200, token=None, group="lab", extra=""):
        _,_,body=api.exchange("GET",f"{ROUTE}?group={group}&source={source}{extra}",status,token=token)
        if status==200:validate(body,SCHEMA["components"]["schemas"]["ReconciliationPage"],SCHEMA)
        return body
    def call(method,path,status,**kw):
        return api.exchange(method,path,status,**kw)[2]
    stand.start()
    for group in ("lab","other"):
        admin.request("POST","/v1/groups",201,body={"id":group})
    for key,group,id in (("a","lab","pc-a"),("b","other","pc-b"),("c","lab","pc-c"),("d","lab","pc-d")):
        admin.request("POST","/v1/devices",201,body={"id":id,"group":group,"token":tokens[key]})
    for key in ("operator","viewer"):
        admin.request("POST","/v1/operators",201,body={"id":key,"role":key,"group":"lab","token":tokens[key]})
    old=get("service",token=tokens["operator"])
    assert old["supported"] is False and old["items"]==[] and old["next_after"] is None
    assert get("rollout",token=tokens["viewer"])["supported"] is False
    get("service",403,token=tokens["operator"],group="other")
    get("service",403,token=tokens["a"])
    get("service",401,token=secrets.token_hex(32))
    get("service",400,extra="&after=not-hex")
    get("rollout",400,extra="&after=-1")
    stand.stop();stand.upgrade_fixture()
    # V6 old schema supports stopped rollout visibility but not services.
    stand.start()
    assert get("service")["supported"] is False and get("rollout")["supported"] is True
    stand.stop()
    with sqlite3.connect(stand.db) as db:
        db.executescript((REPO/"deploy/service-operations-schema-sqlite.sql").read_text())
    stand.env["STRATUM_CORE_SERVICE_OPERATIONS_EXPERIMENT"]="1"
    stand.start()
    epoch=call("POST",OPS+"/epoch",200)["epoch"]
    def issue(n,device,group,key):
        id=f"{n:02x}"*16
        row={"id":id,"epoch":epoch,"device":device,"group":group,"command":COMMAND}
        call("POST",OPS,200,body=row)
        ticket=call("POST","/v1/agent/service-operations/"+id+"/claim",200,token=tokens[key],body={"epoch":epoch})
        return row,ticket
    a,ai=issue(1,"pc-a","lab","a")
    b,bi=issue(2,"pc-b","other","b")
    c,ci=issue(3,"pc-c","lab","c")
    d,di=issue(4,"pc-d","lab","d")
    receipt={k:ci[k] for k in ("id","epoch","issued_at","deadline")}
    receipt["report"]={"outcome":"uncertain"}
    call("POST","/v1/agent/service-operations/receipt",200,token=tokens["c"],body=receipt)
    page=get("service",token=tokens["operator"])
    assert [i["id"] for i in page["items"]]==[a["id"],c["id"],d["id"]]
    assert [i["state"] for i in page["items"]]==["issued_live","uncertain_fenced","issued_live"]
    assert page["items"][1]["reason"]=="agent_uncertain"
    assert get("service",token=tokens["viewer"],extra="&device=pc-a")["items"]==[page["items"][0]]
    assert get("service",extra="&after="+a["id"])["items"]==page["items"][1:]
    assert get("service",extra="&device=pc-b")["items"]==[]
    serialized=json.dumps(page)
    for forbidden in ("credential","invocation","authorization","boot",b["id"],tokens["a"]):
        assert forbidden not in serialized,forbidden
    assert all("receipt" not in item for item in page["items"])
    assert get("service",group="other")["items"][0]["id"]==b["id"]
    env={**fixture.CLEAN_ENV,"STRATUM_CORE_URL":admin.url,"STRATUM_CORE_CA_CERT":str(stand.work/"ca.pem"),
         "STRATUM_CORE_TOKEN":tokens["operator"]}
    cli=json.loads(subprocess.run([fixture.CLI,"reconciliation-fences","lab","service","--device","pc-a"],
                  env=env,check=True,capture_output=True,timeout=15).stdout)
    assert cli["items"]==[page["items"][0]]
    stand.stop()
    # Disposable synthetic stopped-rollout rows, grouped independently of service IDs.
    with sqlite3.connect(stand.db) as db:
        for index,(device,group,lease,phase,attempt) in enumerate((
            ("pc-a","lab",None,"stopped",1),("pc-c","lab",int(time.time())+600,"stopped",1),
            ("pc-b","other",None,"stopped",1),("pc-d","lab",None,"open",1),
            ("pc-d","lab",None,"stopped",0)),1):
            rollout=f"roll-{index}"
            db.execute("INSERT INTO rollout_plans(id,plan,phase,reason,stopped_at,created_at) VALUES(?,?,?,?,?,1)",
                       (rollout,"{}",phase,"fixture" if phase=="stopped" else None,
                        1 if phase=="stopped" else None))
            bid=db.execute("INSERT INTO batches(actor,request_key,group_id,action) VALUES('admin',?,?,?) RETURNING id",
                           (rollout,group,'{"type":"inventory"}')).fetchone()[0]
            db.execute("INSERT INTO rollout_stages(rollout_id,stage,batch_id,approved_at) VALUES(?,'test',?,1)",(rollout,bid))
            db.execute("INSERT INTO tasks(batch_id,device_id,status,attempt,lease_until) VALUES(?,?,?,?,?)",
                       (bid,device,"leased" if lease is not None else "queued",attempt,lease))
        # Exercise the real DB page limit/cursor in a separate scoped group.
        for index in range(53):
            rollout=f"page-{index}"
            db.execute("INSERT INTO rollout_plans(id,plan,phase,reason,stopped_at,created_at) VALUES(?,?,'stopped','fixture',1,1)",(rollout,"{}"))
            bid=db.execute("INSERT INTO batches(actor,request_key,group_id,action) VALUES('admin',?,'other','{}') RETURNING id",(rollout,)).fetchone()[0]
            db.execute("INSERT INTO rollout_stages(rollout_id,stage,batch_id,approved_at) VALUES(?,'test',?,1)",(rollout,bid))
            db.execute("INSERT INTO tasks(batch_id,device_id,status,attempt) VALUES(?,'pc-b','queued',1)",(bid,))
        # Expired actual issue (synthetic DB-time advancement only; no host action).
        db.execute("UPDATE service_operation_issues SET issued_at=?,deadline=? WHERE operation_id=?",
                   (di["issued_at"]-100,di["issued_at"]-10,d["id"]))
        db.execute("UPDATE service_operations SET created_at=? WHERE id=?",(di["issued_at"]-100,d["id"]))
        db.commit()
    # After restart old epoch is not active, even if historical deadline still in future.
    stand.env.pop("STRATUM_CORE_SERVICE_OPERATIONS_EXPERIMENT")
    stand.start()
    def logical_snapshot():
        with sqlite3.connect(stand.db) as db:
            return tuple(db.iterdump())
    before=logical_snapshot()
    page=get("service")
    assert [i["state"] for i in page["items"]]==["uncertain_fenced"]*3
    assert page["items"][0]["reason"]=="epoch_not_active"
    assert page["items"][1]["reason"]=="agent_uncertain"
    roll=get("rollout",token=tokens["viewer"])
    assert [i["rollout_id"] for i in roll["items"]]==["roll-1","roll-2"]
    assert [i["state"] for i in roll["items"]]==["uncertain_fenced","issued_live"]
    assert get("rollout",extra="&after="+roll["items"][0]["id"])["items"]==roll["items"][1:]
    assert get("rollout",extra="&device=pc-b")["items"]==[]
    other=get("rollout",group="other")
    assert other["items"][0]["rollout_id"]=="roll-3"
    assert len(other["items"])==50 and other["next_after"]==other["items"][-1]["id"]
    remainder=get("rollout",group="other",extra="&after="+other["next_after"])
    assert len(remainder["items"])==4 and remainder["next_after"] is None
    assert len({x["id"] for x in other["items"]+remainder["items"]})==54
    assert all(x["group"]=="other" for x in other["items"]+remainder["items"])
    assert logical_snapshot()==before
    print("PASS: actual scoped HTTPS and stock CLI, service historical/derived and stopped rollout fences, no DB mutation")


if __name__=="__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="reconciliation-",dir=REPO/"core/target") as directory:
        stand=fixture.Stand(Path(directory))
        try:scenario(stand)
        finally:stand.stop()
