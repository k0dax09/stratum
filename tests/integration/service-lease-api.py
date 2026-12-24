#!/usr/bin/env python3
"""Real stock HTTPS signer + independent OpenSSL verification + helper library fixture.
No host service, root socket, clock change, or ALT/PG acceptance claim.
"""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile
from api_fixture import ContractClient, validate

REPO=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("rollout_fixture",REPO/"tests/integration/rollout-api.py")
fixture=importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
SCHEMA=json.loads((REPO/"docs/public/api/service-operations-draft.openapi.json").read_text())

def test(stand):
    api=ContractClient(stand.admin.url,str(stand.work/"ca.pem"),stand.admin.admin,SCHEMA)
    def exchange(method,path,status,**kw):
        return api.exchange(method,path,status,**kw)[2]
    def pubkey(path,success=True):
        command=subprocess.run([fixture.BINARY,"service-lease-public-key",path],capture_output=True,env=fixture.CLEAN_ENV,timeout=5)
        assert (command.returncode==0)==success
        return command.stdout.decode().strip()
    seed=stand.work/"lease-seed"
    fd=os.open(seed,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    raw=secrets.token_bytes(32)
    with os.fdopen(fd,"wb") as file:file.write(raw)
    pub=pubkey(seed)
    assert len(pub)==64 and raw.hex() not in pub
    link=stand.work/"seed-link";link.symlink_to(seed)
    pubkey(link,False)
    os.chmod(seed,0o644);pubkey(seed,False);os.chmod(seed,0o600)
    hard=stand.work/"seed-hard";hard.hardlink_to(seed);pubkey(seed,False);hard.unlink()
    # Derive independent Ed25519 public key from fixture seed only.
    private_der=stand.work/"lease-test-der"
    private_der.write_bytes(bytes.fromhex("302e020100300506032b657004220420")+raw)
    os.chmod(private_der,0o600)
    derived=subprocess.run(["openssl","pkey","-inform","DER","-in",private_der,"-pubout","-outform","DER"],
                           check=True,capture_output=True,timeout=5).stdout
    private_der.unlink()
    assert derived.hex()=="302a300506032b6570032100"+pub
    pub_der=stand.work/"lease-public.der";pub_der.write_bytes(derived)
    stand.start();stand.stop();stand.upgrade_fixture()
    with sqlite3.connect(stand.db) as db:
        db.executescript((REPO/"deploy/service-operations-schema-sqlite.sql").read_text())
        assert db.execute("PRAGMA user_version").fetchone()==(7,)
    # Actual server refuses malformed/ambiguous profile and missing key.
    stand.env["STRATUM_CORE_SERVICE_OPERATIONS_EXPERIMENT"]="2"
    try:
        stand.start()
    except RuntimeError:
        pass
    else:
        raise AssertionError("signed profile started without key")
    finally:stand.stop()
    stand.env["STRATUM_CORE_SERVICE_OPERATION_LEASE_KEY_FILE"]=str(seed)
    stand.start()
    try:
        stand.admin.request("POST","/v1/groups",201,body={"id":"lab"})
        token=secrets.token_hex(32);other=secrets.token_hex(32)
        for name,key in (("pc-lab",token),("pc-other",other)):
            stand.admin.request("POST","/v1/devices",201,body={"id":name,"group":"lab","token":key})
        epoch=exchange("POST","/v1/service-operations/epoch",200)["epoch"]
        operation={"id":"11"*16,"epoch":epoch,"device":"pc-lab","group":"lab",
                   "command":{"unit":"stratum-service-control-fixture.service","verb":"restart",
                              "before":{"boot":"33"*16,"state":"active","invocation":"44"*16,"changed":7}}}
        exchange("POST","/v1/service-operations",200,body=operation)
        claim=f"/v1/agent/service-operations/{operation['id']}/claim"
        claim_body={"epoch":epoch,"authorization_profile":"signed-v1"}
        exchange("POST",claim,409,token=token,body={"epoch":epoch})
        exchange("POST",claim,403,token=other,body=claim_body)
        exchange("POST",claim,409,token=token,body={**claim_body,"epoch":"55"*16})
        assert exchange("GET","/v1/service-operations/"+operation["id"],200)["phase"]=="queued"
        a=exchange("POST",claim,200,token=token,body=claim_body)
        validate(a,SCHEMA["components"]["schemas"]["ServiceAssignment"],SCHEMA)
        frame=a["authorization"]
        assert set(a)=={"id","epoch","device","group","command","issued_at","deadline","authorization"}
        assert raw.hex() not in frame and token not in frame
        fields=frame.rstrip("\n").split("\t")
        assert fields==["control-signed-v1",operation["id"],epoch,"pc-lab","lab",
                         "stratum-service-control-fixture.service","restart","33"*16,"active","44"*16,"7",
                         str(a["issued_at"]),str(a["deadline"]),fields[-1]]
        assert a["deadline"]-a["issued_at"]==90
        message=stand.work/"lease-message";signature=stand.work/"lease-signature"
        message.write_bytes(b"STRATUM-SERVICE-LEASE-V1\0"+"\t".join(fields[1:-1]).encode()+b"\n")
        signature.write_bytes(bytes.fromhex(fields[-1]))
        verify=["openssl","pkeyutl","-verify","-pubin","-inkey",pub_der,"-keyform","DER",
                "-rawin","-in",message,"-sigfile",signature]
        assert subprocess.run(verify,capture_output=True,timeout=5).returncode==0
        altered=bytearray(message.read_bytes());altered[-3]^=1;message.write_bytes(altered)
        assert subprocess.run(verify,capture_output=True,timeout=5).returncode!=0
        exchange("POST",claim,204,token=token,body=claim_body)
        # Simulated denied outcome only: no root execution on cloud.
        receipt={"id":a["id"],"epoch":epoch,"issued_at":a["issued_at"],"deadline":a["deadline"],
                 "report":{"outcome":"denied","reason":"policy_denied"}}
        assert exchange("POST","/v1/agent/service-operations/receipt",200,token=token,body=receipt)["phase"]=="denied"
    finally:stand.stop()
    # Use exact returned packet to execute root helper library with fake
    # callback and deterministic same-boot clock. No host unit operations.
    (stand.work/"signed.frame").write_text(frame)
    (stand.work/"policy.tsv").write_text(f"schema\t2\nuid\t611\nunit\tstratum-service-control-fixture.service\trestart\nkey\t{pub}\nepoch\t{epoch}\ndevice\tpc-lab\ngroup\tlab\nboot\t{'33'*16}\nanchor\t{a['issued_at']}\t100\n")
    subprocess.run(["cargo","test","--manifest-path",REPO/"core/tests/service-helper-experiment/Cargo.toml",
                    "--locked","--offline","signed_http_assignment_matches_root_verifier","--","--ignored","--nocapture"],
                   env={**os.environ,"STRATUM_SIGNED_LEASE_FIXTURE":str(stand.work)},check=True,timeout=120)
    with sqlite3.connect(stand.db) as db:
        assert db.execute("SELECT count(*) FROM tasks").fetchone()==(0,)
        assert db.execute("SELECT count(*) FROM service_operation_issues").fetchone()==(1,)
    print("PASS: actual TLS profile 2 canonical signature, OpenSSL independent verify, root helper parser and synthetic journal execution, one issuance, no ordinary tasks.")

if __name__=="__main__":
    assert os.getuid()!=0 and __debug__ and fixture.BINARY.is_file()
    with tempfile.TemporaryDirectory(prefix="service-lease-http-",dir=REPO/"core/target") as directory:
        stand=fixture.Stand(Path(directory))
        try:test(stand)
        finally:stand.stop()
