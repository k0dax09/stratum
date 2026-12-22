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
import json, subprocess, time, pathlib, secrets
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
if pathlib.Path("/opt/health-verifier").is_file():
    # A second independent challenge and a fresh kernel/RPM observation.
    accepted=int(time.time())
    receipt={"nonce":challenge["nonce"],"task_id":challenge["task_id"],"attempt":challenge["attempt"],"accepted_at":accepted,"fence_cleared":False}
    hchallenge={"recovery_nonce":challenge["nonce"],"nonce":secrets.token_hex(32),"rollout_id":challenge["rollout_id"],"device":challenge["device"],"task_id":challenge["task_id"],"attempt":challenge["attempt"],"restored_uuid":observation["restored_uuid"],"issued_at":accepted,"expires_at":accepted+120}
    fresh=json.loads(subprocess.check_output(["/opt/btrfs-receipt-fixture","observe-restored"],text=True))
    def health_sign(c,o):
        data=b"STRATUM-RECOVERY-HEALTH-V1\x00"+json.dumps([c,o],separators=(",",":"),ensure_ascii=False).encode()
        p=pathlib.Path("/tmp/stratum-proof-message");p.write_bytes(data)
        sig=subprocess.check_output(["openssl","pkeyutl","-sign","-rawin","-inkey",str(top/"recovery-fixture-key.pem"),"-in",str(p)])
        assert len(sig)==64
        return {"challenge":c,"observation":o,"signature":sig.hex()}
    def health_verify(h,accept=True,now=None):
        payload=dict(old_challenge=challenge,prior=real,receipt=receipt,expected=hchallenge,health=h,public_key=public,now=int(time.time()) if now is None else now)
        r=subprocess.run(["/opt/health-verifier"],input=json.dumps(payload),text=True,capture_output=True)
        assert (r.returncode==0)==accept,(r.returncode,r.stdout,r.stderr)
        if accept: print(r.stdout.strip())
    h=health_sign(hchallenge,fresh)
    health_verify(h)
    health_verify(dict(h,signature=real["signature"]),False)
    health_verify(health_sign(hchallenge,dict(fresh,version="2.0-alt1")),False)
    health_verify(health_sign(hchallenge,dict(fresh,restored_uuid="44"*16)),False)
    health_verify(h,False,hchallenge["expires_at"]+1)
    print("PASS: actual fresh root health signed independently; old signature, wrong version/root and expiry denied (offline only)")
PY
rm -f /tmp/stratum-restored-observation.json /tmp/stratum-proof-message
