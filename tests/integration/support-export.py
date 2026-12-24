#!/usr/bin/env python3
"""Stock support export across scoped real TLS, with no private/raw output."""
import importlib.util
import http.server
import socket
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile

REPO=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("rollout_fixture",REPO/"tests/integration/rollout-api.py")
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)


def scenario(stand):
    admin=stand.admin
    tokens={x:secrets.token_hex(32) for x in ("reader","agent","outside")}
    group="private-classroom"
    outside="private-other"
    names=("private-pc-01","private-pc-02","outside-private-pc")
    stand.start()
    for g in (group,outside):admin.request("POST","/v1/groups",201,body={"id":g})
    for i,name in enumerate(names):
        admin.request("POST","/v1/devices",201,body={"id":name,"group":group if i<2 else outside,
                       "token":tokens["agent"] if i==0 else secrets.token_hex(32)})
    for key,g in (("reader",group),("outside",outside)):
        admin.request("POST","/v1/operators",201,body={"id":key,"group":g,"role":"viewer","token":tokens[key]})
    env={**fixture.CLEAN_ENV,"STRATUM_CORE_URL":admin.url,"STRATUM_CORE_CA_CERT":str(stand.work/"ca.pem"),
         "STRATUM_CORE_TOKEN":tokens["reader"],"STRATUM_CORE_BIN":str(fixture.BINARY)}
    output=stand.work/"reports";output.mkdir(mode=0o700)
    def invoke(path, *, target=group, changes=None, want=True):
        e={**env,**(changes or {})}
        result=subprocess.run([fixture.CLI,"support-export",target,path],
                              env=e,capture_output=True,text=True,timeout=25)
        if want:assert result.returncode==0,result.stderr
        else:assert result.returncode!=0
        for secret in (*tokens.values(),admin.admin,*names,group,outside,admin.url):
            assert secret not in result.stdout+result.stderr
        return result
    out=output/"support.json"
    invoke(out)
    assert out.stat().st_mode&0o777==0o600 and out.stat().st_nlink==1
    data=json.loads(out.read_text())
    assert data["schema"]==1 and data["database_schema_version"] in (0,1)
    assert data["devices"]["total"]==2 and data["devices"]["never_seen"]==2
    assert data["trust"]["statuses"]=={"not_reported":2}
    assert data["fences"]["service"]["supported"] is False
    assert data["fences"]["rollout"]["supported"] is False
    # A real listening loopback proxy trap: even with NO_PROXY cleared and
    # all supported proxy variables pointing to it, the client must use TLS
    # directly to the configured server. Never send a credential to the trap.
    with socket.socket() as proxy:
        proxy.bind(("127.0.0.1",0));proxy.listen(1);proxy.settimeout(.2)
        proxy_url=f"http://127.0.0.1:{proxy.getsockname()[1]}"
        changes={key:proxy_url for key in ("HTTP_PROXY","HTTPS_PROXY","ALL_PROXY",
                                          "http_proxy","https_proxy","all_proxy")}
        changes.update(NO_PROXY="",no_proxy="")
        proxied=output/"proxy-ignored.json";invoke(proxied,changes=changes)
        assert json.loads(proxied.read_text())["devices"]["total"]==2
        try:
            attempted,_=proxy.accept()
        except TimeoutError:
            pass
        else:
            attempted.close()
            raise AssertionError("configured server client contacted ambient proxy")
    raw=out.read_bytes()
    for secret in (*tokens.values(),admin.admin,*names,group,outside,admin.url,str(stand.work)):
        assert secret.encode() not in raw
    invoke(out,want=False);assert out.read_bytes()==raw
    race=output/"race.json"
    def contender(_):
        return subprocess.run([fixture.CLI,"support-export",group,race],env=env,
                              capture_output=True,text=True,timeout=25)
    with ThreadPoolExecutor(max_workers=2) as pool:outcomes=list(pool.map(contender,range(2)))
    assert sum(r.returncode==0 for r in outcomes)==1
    assert race.stat().st_mode&0o777==0o600 and race.stat().st_nlink==1
    assert json.loads(race.read_text())["devices"]["total"]==2
    for r in outcomes:
        for secret in (*tokens.values(),admin.admin,*names,group,outside,admin.url):
            assert secret not in r.stdout+r.stderr
    for i,changes,target in ((1,{"STRATUM_CORE_TOKEN":tokens["outside"]},group),
                             (2,{"STRATUM_CORE_TOKEN":tokens["agent"]},group),
                             (3,{"STRATUM_CORE_TOKEN":secrets.token_hex(32)},group),
                             (4,{"STRATUM_CORE_URL":"http://127.0.0.1:9"},group)):
        path=output/f"rejected{i}.json";invoke(path,target=target,changes=changes,want=False)
        assert not path.exists()
    unknown=output/"unknown.json"
    invoke(unknown,target="nonexistent-group",changes={"STRATUM_CORE_TOKEN":admin.admin},want=False)
    assert not unknown.exists()
    linked=output/"linked.json";linked.symlink_to(out)
    invoke(linked,want=False);assert linked.is_symlink() and out.read_bytes()==raw
    symlink=stand.work/"linked-directory";symlink.symlink_to(output,target_is_directory=True)
    invoke(symlink/"refused.json",want=False);assert not (output/"refused.json").exists()
    public=stand.work/"unprotected";public.mkdir(mode=0o755);public.chmod(0o755)
    invoke(public/"refused.json",want=False);assert not (public/"refused.json").exists()
    # Create actual HTTPS inventory receipt containing deliberately private
    # application detail. Export only sees the existing redacted policy view.
    inv=admin.request("POST","/v1/tasks",201,body={"group":group,"action":{"type":"inventory"},
                      "expected_devices":list(names[:2])},key="private-request")
    assignment=admin.request("POST","/v1/agent/claim",200,token=tokens["agent"])
    assert assignment["id"] in inv["task_ids"]
    private_digest="ab"*32
    private_detail="raw-private-inventory-data"
    admin.request("POST","/v1/agent/tasks/{id}/report",204,
                  path=f"/v1/agent/tasks/{assignment['id']}/report",token=tokens["agent"],
                  body={"attempt":1,"outcome":"applied","detail":json.dumps(
                      {"module_trust":{"status":"file","policy_sha256":private_digest,"revision":1},
                       "secret_fixture":private_detail})})
    stand.stop();stand.upgrade_fixture()
    with sqlite3.connect(stand.db) as db:
        db.executescript((REPO/"deploy/service-operations-schema-sqlite.sql").read_text())
        # Synthetic historical stopped task rows to proof actual 50-row sample
        # cutoff. No source is executed; IDs/details must not enter report.
        for i in range(51):
            name=f"private-rollout-{i}"
            db.execute("INSERT INTO rollout_plans(id,plan,phase,reason,stopped_at,created_at) VALUES(?,'{}','stopped','private-reason',1,1)",(name,))
            batch=db.execute("INSERT INTO batches(actor,request_key,group_id,action) VALUES('admin',?,?,'{}') RETURNING id",(name,group)).fetchone()[0]
            db.execute("INSERT INTO rollout_stages(rollout_id,stage,batch_id,approved_at) VALUES(?,'test',?,1)",(name,batch))
            db.execute("INSERT INTO tasks(batch_id,device_id,status,attempt) VALUES(?,?,'queued',1)",(batch,names[1]))
    stand.env["STRATUM_CORE_SERVICE_OPERATIONS_EXPERIMENT"]="1"
    stand.start()
    ops="/v1/service-operations"
    epoch=admin.exchange("POST",ops+"/epoch",200)[2]["epoch"]
    opid="45"*16
    command={"unit":"stratum-service-control-fixture.service","verb":"restart",
             "before":{"boot":"12"*16,"state":"active","invocation":"34"*16,"changed":10}}
    admin.exchange("POST",ops,200,body={"id":opid,"epoch":epoch,"device":names[0],"group":group,"command":command})
    issued=admin.exchange("POST","/v1/agent/service-operations/"+opid+"/claim",200,
                          token=tokens["agent"],body={"epoch":epoch})[2]
    receipt={k:issued[k] for k in ("id","epoch","issued_at","deadline")}
    receipt["report"]={"outcome":"uncertain"}
    admin.exchange("POST","/v1/agent/service-operations/receipt",200,token=tokens["agent"],body=receipt)
    def logical_snapshot():
        with sqlite3.connect(stand.db) as db:return tuple(db.iterdump())
    before=logical_snapshot()
    latest=output/"support-v7.json";invoke(latest)
    latest_raw=latest.read_bytes()
    report=json.loads(latest_raw)
    assert report["database_schema_version"]==7
    assert report["devices"]["total"]==2 and report["devices"]["never_seen"]==1
    assert report["trust"]["statuses"]=={"not_reported":1,"server_policy_unavailable":1}
    assert report["trust"]["roster_matches_devices"] is True
    assert report["fences"]["service"]["states"]=={"uncertain_fenced":1}
    assert report["fences"]["service"]["persisted_uncertain"]==1
    assert report["fences"]["rollout"]["sample_count"]==50 and report["fences"]["rollout"]["truncated"] is True
    for secret in (*tokens.values(),admin.admin,*names,group,outside,admin.url,str(stand.work),
                   private_digest,private_detail,opid,epoch,"private-rollout-","private-reason"):
        assert secret.encode() not in latest_raw
    assert logical_snapshot()==before
    # Hostile HTTPS response fixture with genuine CA/leaf and no proxy:
    # malformed/unknown/missing fields, oversized body, no redirect follow.
    hostile=stand.work/"hostile";hostile.mkdir(mode=0o700)
    fixture.tls_fixture(hostile)
    seen=[]
    mode={"status":200,"media":"application/json","body":b"[]"}
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            seen.append(self.path.split("?",1)[0])
            self.send_response(mode["status"])
            self.send_header("Content-Type",mode["media"])
            self.send_header("Content-Length",str(len(mode["body"])))
            if mode["status"]==302:self.send_header("Location","/unexpected-redirect")
            self.end_headers()
            try:self.wfile.write(mode["body"])
            except (BrokenPipeError,ConnectionResetError,ssl.SSLError):pass
    fake=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(hostile/"server.pem",hostile/"server.key")
    fake.socket=context.wrap_socket(fake.socket,server_side=True)
    thread=threading.Thread(target=fake.serve_forever,daemon=True);thread.start()
    fake_origin=f"https://127.0.0.1:{fake.server_port}"
    try:
        changes={"STRATUM_CORE_URL":fake_origin,"STRATUM_CORE_CA_CERT":str(hostile/"ca.pem")}
        cases=[(200,"application/json",b"x"*(512*1024+1)),
               (200,"application/json",b'[{"id":"pc","last_seen_at":null,"secret":"bad-private"}]'),
               (200,"application/json",b'[{"id":"missing-nullable"}]'),
               (200,"text/plain",b'[]'),(302,"application/json",b'[]')]
        for i,(status,media,body) in enumerate(cases):
            mode.update(status=status,media=media,body=body)
            seen.clear()
            rejected=output/f"hostile{i}.json"
            result=invoke(rejected,changes=changes,want=False)
            assert not rejected.exists() and seen==["/v1/devices"],seen
            assert "bad-private" not in result.stdout+result.stderr
        # Invalid origins fail before any HTTPS request is made, rather than
        # trimming a path/query/fragment or accepting embedded credentials.
        for i,origin in enumerate((fake_origin+"/forbidden",fake_origin+"/?query",
                                   fake_origin+"/#fragment",fake_origin.replace("https://","https://unexpected@"))):
            seen.clear()
            rejected=output/f"invalid-origin{i}.json"
            invoke(rejected,changes={**changes,"STRATUM_CORE_URL":origin},want=False)
            assert not rejected.exists() and not seen
        seen.clear()
        rejected=output/"wrong-ca.json"
        invoke(rejected,changes={**changes,"STRATUM_CORE_CA_CERT":str(stand.work/"ca.pem")},want=False)
        assert not rejected.exists() and not seen
    finally:
        fake.shutdown();fake.server_close();thread.join(timeout=5)
    print("PASS: real scoped TLS support export, old/v7 counts, truncated sample, logical DB unchanged, no identifiers/credential/path or origin in report; proxy ignored, invalid origins and wrong CA make no authenticated request, redirect not followed")


if __name__=="__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="support-export-",dir=REPO/"core/target") as directory:
        stand=fixture.Stand(Path(directory))
        try:scenario(stand)
        finally:stand.stop()
