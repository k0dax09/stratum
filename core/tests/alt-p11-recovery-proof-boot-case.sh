#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $1 == test && $EUID == 0 && $(findmnt -n -o FSROOT /) == /restored-root && $(ls /sys/class/net) == lo ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o FSROOT /home) == /@home ]]
grep -Fxq home-after /home/home-marker
top=/mnt/stratum-root-top;install -d -m 0700 "$top"
mount -t btrfs -o subvolid=5,nosuid,nodev /dev/vda "$top"
trap 'umount "$top"' EXIT
/opt/btrfs-receipt-fixture observe-restored > /tmp/stratum-restored-observation.json
python3 - <<'PY'
import json, subprocess, time, pathlib
top=pathlib.Path("/mnt/stratum-root-top")
challenge=json.loads((top/"recovery-fixture-challenge.json").read_text())
observation=json.loads(pathlib.Path("/tmp/stratum-restored-observation.json").read_text())
der=(top/"recovery-fixture-pub.der").read_bytes()
assert len(der)==44 and der[:12]==bytes.fromhex("302a300506032b6570032100")
public=der[12:].hex()
assert observation["snapshot_uuid"]==challenge["snapshot_id"]
def sign(challenge,obs):
    data=b"STRATUM-RECOVERY-PROOF-V1\x00"+json.dumps([challenge,obs],separators=(",",":"),ensure_ascii=False).encode()
    # OpenSSL Ed25519 raw input requires a seekable file for one-shot signing.
    p=pathlib.Path("/tmp/stratum-proof-message")
    p.write_bytes(data)
    signature=subprocess.check_output(["openssl","pkeyutl","-sign","-rawin","-inkey",str(top/"recovery-fixture-key.pem"),"-in",str(p)])
    assert len(signature)==64
    return {"challenge":challenge,"observation":obs,"signature":signature.hex()}
def verify(expected,proof,accept=True):
    data={"challenge":expected,"proof":proof,"public_key":public,"now":int(time.time())}
    result=subprocess.run(["/opt/proof-verifier"],input=json.dumps(data),text=True,capture_output=True)
    if accept:
        assert result.returncode==0,(result.stdout,result.stderr)
        print(result.stdout.strip())
    else:
        assert result.returncode!=0,result.stdout
real=sign(challenge,observation)
verify(challenge,real)
verify(dict(challenge,task_id=43),real,False)
verify(challenge,sign(challenge,dict(observation,version="2.0-alt1")),False)
verify(challenge,sign(challenge,dict(observation,restored_parent_uuid="00"*16)),False)
print("PASS: actual restored root signed exact challenge; wrong target, version and parent denied")
PY
rm -f /tmp/stratum-restored-observation.json /tmp/stratum-proof-message
