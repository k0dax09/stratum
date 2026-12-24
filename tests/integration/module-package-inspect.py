#!/usr/bin/env python3
"""Exercise the offline stock package inspector with real SDK signing."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

REPO=Path(__file__).resolve().parents[2]
CORE=REPO/"core/target/debug/stratum-core"
CLI=REPO/"cli/stratumctl"
CLEAN={k:v for k,v in os.environ.items() if not k.startswith("STRATUM_")}


def scenario(work):
    secret_artifact=b"# synthetic artifact marker: DO-NOT-PRINT-ARTIFACT\nprint('fixture only')\n"
    artifact=work/"script.py"; artifact.write_bytes(secret_artifact)
    key=work/"publisher.pem"; other=work/"other.pem"
    for path in (key,other):
        subprocess.run(["openssl","genpkey","-algorithm","Ed25519","-out",path],check=True,capture_output=True)
    def public(path):
        return subprocess.check_output(["openssl","pkey","-in",path,"-pubout","-outform","DER"])[-32:].hex()
    trusted=public(key); wrong=public(other)
    package=work/"my module.stratummod"
    signed=subprocess.run(["python3",REPO/"sdk/pack_release.py","--id","probe","--version","2.0.0",
        "--publisher","lab","--author","Author","--license","Apache-2.0","--schema","read_report",
        "--permission","inventory.read","--permission","service.read","--platform","linux-x86_64-python3",
        "--artifact",artifact,"--key",key,"--package",package],env=CLEAN,check=True,capture_output=True)
    assert json.loads(signed.stdout)["public_key"]==trusted
    original=package.read_bytes(); envelope=json.loads(original)
    marker=work/"network-called"
    curl=work/"curl"
    curl.write_text('#!/bin/sh\ntouch "$NETWORK_MARKER"\nexit 99\n');curl.chmod(0o700)
    catalog=work/"not-a-catalog"
    env={**CLEAN,"STRATUM_CORE_BIN":str(CORE),"STRATUM_CORE_URL":"http://invalid.invalid:1",
         "STRATUM_CORE_TOKEN":"fixture-token-never-print", "NETWORK_MARKER":str(marker),"PATH":str(work)+":"+CLEAN["PATH"],
         "STRATUM_CORE_MODULE_PUBLISHER":"lab","STRATUM_CORE_MODULE_PUBLISHER_KEY":trusted,
         "STRATUM_CORE_MODULE_CATALOG_DIR":str(catalog)}
    def run(*args,ok=True,command=CLI):
        result=subprocess.run([command,"module-package-inspect",*args],env=env,capture_output=True,timeout=8)
        assert (result.returncode==0)==ok,(command.name,args[0] if args else "no-file",result.returncode,result.stderr[:100])
        output=result.stdout+result.stderr
        for forbidden in (base64.b64encode(secret_artifact),b"DO-NOT-PRINT-ARTIFACT",envelope["signed_release"]["signature"].encode(),trusted.encode(),wrong.encode(),b"fixture-token-never-print",b"PRIVATE KEY-----"):
            assert forbidden not in output
        assert not marker.exists(),"offline inspector attempted curl"
        assert not catalog.exists(),"offline inspector modified a catalog"
        if not ok:
            assert not result.stdout,"failed inspection emitted metadata"
            return result.stderr
        return json.loads(result.stdout)
    checked=("--publisher","lab","--public-key",trusted)
    unverified=run(package)
    assert unverified=={"format":"stratummod-v1","package_size":len(original),
        "package_sha256":hashlib.sha256(original).hexdigest(),"release":envelope["signed_release"]["release"],
        "artifact_verification":"verified_shape_and_digest","signature_verification":"not_checked","publisher_policy":"not_checked"}
    verified=run(package,*checked)
    assert verified=={**unverified,"signature_verification":"verified_against_supplied_key"}
    assert run(package,*checked,command=CORE)==verified
    assert run(package,"--publisher","other","--public-key",trusted,ok=False)
    assert run(package,"--publisher","lab","--public-key",wrong,ok=False)
    for options in [("--publisher","lab"),("--public-key",trusted),("--publisher","lab","--public-key","0"*64),
                    ("--publisher","lab","--public-key",trusted.upper()),("--publisher","lab","--public-key","not-a-key"),
                    ("--publisher","lab","--public-key",trusted,"--install")]:
        run(package,*options,ok=False)
    def variant(name,change):
        value=json.loads(original);change(value)
        path=work/(name+".stratummod");path.write_text(json.dumps(value));return path
    forged=variant("forged",lambda value:value["signed_release"].update(signature="ab"*64))
    assert run(forged)["signature_verification"]=="not_checked"
    run(forged,*checked,ok=False)
    changed=variant("changed",lambda value:value["signed_release"]["release"].update(version="9.0.0"))
    assert run(changed)["release"]["version"]=="9.0.0"
    run(changed,*checked,ok=False)
    damaged=variant("damaged",lambda value:value.update(artifact_base64=base64.b64encode(secret_artifact[:-1]+b"x").decode()))
    wrong_size=variant("wrong-size",lambda value:value["signed_release"]["release"].update(size=1))
    extra=variant("extra",lambda value:value.update(unsigned="invalid"))
    bad_encoding=variant("noncanonical",lambda value:value.update(artifact_base64=value["artifact_base64"].rstrip("=")))
    dup=work/"duplicate.stratummod";dup.write_bytes(b'{"artifact_base64":"",'+original.lstrip()[1:])
    truncated=work/"truncated.stratummod";truncated.write_bytes(original[:len(original)//2])
    huge=work/"huge.stratummod";huge.touch();os.truncate(huge,12*1024*1024+1)
    link=work/"link.stratummod";link.symlink_to(package)
    directory=work/"real-parent";directory.mkdir();inside=directory/"in.stratummod";inside.write_bytes(original)
    alias=work/"parent-link";alias.symlink_to(directory,target_is_directory=True)
    fifo=work/"pipe.stratummod";os.mkfifo(fifo)
    wrong_extension=work/"wrong.zip";wrong_extension.write_bytes(original)
    for invalid in (damaged,wrong_size,extra,bad_encoding,dup,truncated,huge,link,alias/inside.name,fifo,wrong_extension,work/"missing.stratummod"):
        run(invalid,ok=False)
    assert package.read_bytes()==original
    # Existing transport helper remains byte-for-byte compatible.
    assert subprocess.check_output([CORE,"module-package-envelope",package],env=env)==original
    print("PASS: real SDK signing and offline stock CLI/core inspect; explicit publisher+Ed25519 key, unchecked versus verified, exact hashes, strict malformed/unsafe inputs, no network or raw artifact/key output")


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("package inspection fixture requires assertions")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="module-inspect-",dir=REPO/"core/target") as tmp:
        scenario(Path(tmp))
