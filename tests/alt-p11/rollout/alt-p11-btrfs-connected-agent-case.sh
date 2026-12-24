#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $1 == test && $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | awk '{print $2}') == btrfs ]]
[[ $(findmnt -n -o FSROOT /home) == /@home ]]
trap 'printf "BTRFS_CONNECTED_AGENT_FAIL=line-%s\n" "$LINENO" >&2' ERR
top=/mnt/stratum-root-top
install -d -m 0700 "$top"
mount -t btrfs -o subvolid=5,nosuid,nodev /dev/vda "$top"
tmp=$(mktemp -d /tmp/stratum-connected-agent.XXXXXX)
trap 'umount /mnt/connected-exchange 2>/dev/null || :; umount "$top"; rm -rf "$tmp"' EXIT
cmd=$(</proc/cmdline)
fixture=/opt/fleet-fixture
phase=active
[[ $cmd != *stratum_connected_prepare=1* ]] || phase=prepare
[[ $cmd != *stratum_btrfs_phase=restored* ]] || phase=restored
[[ $cmd != *stratum_connected_health=1* ]] || phase=health
systemctl stop stratum-agent stratum-package-helper-experiment.socket || :
if [[ $phase == prepare ]];then
  [[ $(findmnt -n -o FSROOT /) == /@ && $(ls /sys/class/net) == lo ]]
  [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-1.0-alt1.noarch ]]
  artifact=stratum-rollout-fixture-2.0-alt1.noarch.rpm
  root=/var/lib/stratum-package-helper-experiment
  key=$(< /opt/root-update-fingerprint)
  [[ $key =~ ^[A-Fa-f0-9]{40}$ && $(sha256sum /opt/root-update-rpm|cut -d' ' -f1) == $(< /opt/root-update-sha256) ]]
  install -m 0755 /opt/preflight-core /usr/local/bin/stratum-core
  install -m 0755 /opt/btrfs-helper /opt/d3-package-helper
  install -m 0600 /opt/root-update-rpm "$root/$artifact"
  mv "$root/trust" "$root/trust-v1";mv "$root/verify" "$root/verify-v1"
  install -d -m 0700 "$root/trust" "$root/verify"
  gpg --homedir "$root/trust" --batch --import /opt/root-update-public
  [[ $(gpg --homedir "$root/trust" --batch --with-colons --fingerprint|awk -F: '$1=="fpr"{print $10;exit}') == "$key" ]]
  rpm --dbpath "$root/verify" --initdb
  rpm --dbpath "$root/verify" --import /opt/root-update-public
  rpm --import /opt/root-update-public
  printf '%s\n' 'STRATUM_CORE_PACKAGE_UPDATE_GRANT=package.update' 'STRATUM_CORE_PACKAGE_UPDATE_ALLOWLIST=stratum-rollout-fixture' 'STRATUM_CORE_RECOVERY_PROOF_GRANT=recovery.proof.submit' >>/etc/stratum/agent.env
  # Private key exists only on the top-level of this disposable Btrfs guest,
  # outside @ and root-before. It is never sent to the host/server.
  openssl genpkey -algorithm ED25519 -out "$top/connected-provider-key.pem"
  chmod 600 "$top/connected-provider-key.pem"
  openssl pkey -in "$top/connected-provider-key.pem" -pubout -outform DER -out "$tmp/pub.der"
  sync
  PYTHONDONTWRITEBYTECODE=1 python3 - <<'PY'
import sys
from pathlib import Path
sys.path.insert(0,"/opt")
from btrfs_snapshot_experiment import snapshot,flags,READONLY
top=Path("/mnt/stratum-root-top")
assert not (top/"root-before").exists()
snapshot(top,top/"@","root-before",True)
assert flags(top/"root-before") & READONLY
assert not (top/"root-before"/"connected-provider-key.pem").exists()
PY
  /opt/btrfs-receipt-fixture issue >"$top/stratum-receipt.tsv"
  chmod 600 "$top/stratum-receipt.tsv"
  sid=$(cut -f6 "$top/stratum-receipt.tsv"); [[ $sid =~ ^[0-9a-f]{32}$ ]]
  digest=$(sha256sum "$top/stratum-receipt.tsv"|cut -d' ' -f1)
  printf '%s\t%s\n' "$sid" "$digest" >"$root/snapshot.tsv"
  printf 'stratum-rollout-fixture\t1.0-alt1\t2.0-alt1\t%s\t%s\t%s\t%s\t%s\n' "$artifact" "$(< /opt/root-update-sha256)" "$key" "$sid" "$digest" >"$root/update.tsv"
  install -d -m 0700 /mnt/connected-exchange
  [[ $(blockdev --getsize64 /dev/vdb) == 8388608 ]]
  mount /dev/vdb /mnt/connected-exchange
  python3 - "$tmp/pub.der" "$sid" <<'PY'
import json,pathlib,sys
der=pathlib.Path(sys.argv[1]).read_bytes()
assert len(der)==44 and der[:12]==bytes.fromhex("302a300506032b6570032100")
pathlib.Path("/mnt/connected-exchange/handoff.json").write_text(json.dumps({"snapshot_id":sys.argv[2],"public_key":der[12:].hex()}))
PY
  sync
  echo 'PASS: pre-update Btrfs snapshot and provider public key prepared outside @'
  exit
fi
# One private point-to-point NIC only, no host or external routes.
if [[ ! -d /sys/module/e1000 ]];then "$fixture/insmod" "$fixture/e1000.ko";fi
ip link set lo up
# e1000 may appear asynchronously after module insertion/udev. Never
# broaden the permitted network topology: wait for exactly one NIC.
iface=""
for _ in {1..80};do
  mapfile -t interfaces < <(ls /sys/class/net|grep -Fxv lo || :)
  (( ${#interfaces[@]} <= 1 )) || exit 1
  if (( ${#interfaces[@]} == 1 ));then iface=${interfaces[0]};break;fi
  sleep .2
done
[[ -n $iface ]] || { echo 'FAIL: private e1000 NIC did not enumerate' >&2;exit 1; }
ip link set "$iface" up
ip addr add 192.168.240.2/30 dev "$iface"
ip route add 192.168.231.1/32 via 192.168.240.1 dev "$iface"
[[ -z $(ip route show default) ]]
export STRATUM_CORE_URL=https://stratum-fleet.test:8092 STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
ready=0
for _ in {1..180};do
  if [[ $(curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -s --max-time 2 -o /dev/null -w '%{http_code}' "$STRATUM_CORE_URL/v1/groups") == 401 ]];then ready=1;break;fi
  sleep .5
done
[[ $ready == 1 ]]
if [[ $phase == active ]];then
  [[ $(findmnt -n -o FSROOT /) == /@ ]]
  [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-1.0-alt1.noarch ]]
  systemctl start stratum-package-helper-experiment.socket
  systemctl start stratum-agent
  [[ $(systemctl show stratum-agent -p User --value) == stratum-agent ]]
  pid=$(systemctl show stratum-agent -p MainPID --value)
  [[ $(awk '/^Uid:/{print $2}' "/proc/$pid/status") == $(id -u stratum-agent) && $(id -u stratum-agent) != 0 ]]
  applied=0
  for _ in {1..150};do
    if [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-2.0-alt1.noarch ]] && journalctl -u stratum-agent --no-pager -o cat |grep -F '500' >/dev/null;then applied=1;break;fi
    sleep .5
  done
  [[ $applied == 1 ]]
  systemctl stop stratum-agent stratum-package-helper-experiment.socket
  grep -Fxq STRATUM_D3_FIXTURE_V2 /usr/share/stratum-rollout-fixture/marker
  grep -Fxq STRATUM_D3_FIXTURE_V1 "$top/root-before/usr/share/stratum-rollout-fixture/marker"
  echo home-after > /home/home-marker
  sync
  echo 'PASS: stock nonroot agent applied exact signed RPM 2.0 with real Btrfs receipt; server report failure observed'
else
  [[ $(findmnt -n -o FSROOT /) == /restored-root && $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-1.0-alt1.noarch ]]
  grep -Fxq home-after /home/home-marker
  install -d -m 0700 /mnt/connected-exchange
  [[ $(blockdev --getro /dev/vdb) == 1 ]]
  mount -o ro,noload /dev/vdb /mnt/connected-exchange
  # Observe real kernel lineage in network-private namespace, no root signing
  # process handles the agent's credential or connects to the server.
  unshare --net --mount --propagation private /bin/bash -euc '
    mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys
    [[ $(ls /sys/class/net) == lo ]]
    exec /opt/btrfs-receipt-fixture observe-restored
  ' >"$tmp/observation.json"
  # Sign in a separate network-private process. Only public challenge and
  # observation enter; the dedicated fixture key stays outside the restored @.
  unshare --net --mount --propagation private python3 - "$tmp" "$phase" <<'PY'
import json,pathlib,subprocess,sys
t=pathlib.Path(sys.argv[1])
health=sys.argv[2]=="health"
name="health-challenge.json" if health else "challenge.json"
c=json.loads((pathlib.Path("/mnt/connected-exchange")/name).read_text())
o=json.loads((t/"observation.json").read_text())
assert c["device"]=="vm-test" and o["version"]=="1.0-alt1" and o["rpm_verified"]
if health:
    assert c["restored_uuid"]==o["restored_uuid"] and c["recovery_nonce"]!=c["nonce"] and c["expires_at"]-c["issued_at"]==120
    domain=b"STRATUM-RECOVERY-HEALTH-V1\x00"
else:
    assert c["snapshot_id"]==o["snapshot_uuid"] and c["from_version"]==o["version"]
    domain=b"STRATUM-RECOVERY-PROOF-V1\x00"
message=t/"proof-message"
message.write_bytes(domain+json.dumps([c,o],separators=(",",":"),ensure_ascii=False).encode())
sig=subprocess.check_output(["openssl","pkeyutl","-sign","-rawin","-inkey","/mnt/stratum-root-top/connected-provider-key.pem","-in",str(message)])
assert len(sig)==64
(t/"proof.json").write_text(json.dumps({"challenge":c,"observation":o,"signature":sig.hex()}))
PY
  systemctl start stratum-agent
  # Explicit one-shot transport as the same non-root agent, pipe only the
  # signed public proof, not the private key or admin credentials.
  token=$(sed -n 's/^STRATUM_CORE_AGENT_TOKEN=//p' /etc/stratum/agent.env)
  [[ $token =~ ^[0-9a-fA-F]{64}$ ]]
  if [[ $phase == health ]];then
    submit=agent-recovery-health-proof-submit
    grant=STRATUM_CORE_RECOVERY_HEALTH_PROOF_GRANT=recovery.health.proof.submit
  else
    submit=agent-recovery-proof-submit
    grant=STRATUM_CORE_RECOVERY_PROOF_GRANT=recovery.proof.submit
  fi
  send_proof(){
    runuser -u stratum-agent -- env STRATUM_CORE_URL="$STRATUM_CORE_URL" STRATUM_CORE_CA_CERT="$STRATUM_CORE_CA_CERT" STRATUM_CORE_AGENT_DB=/var/lib/stratum-agent/device.sqlite STRATUM_CORE_AGENT_TOKEN="$token" "$grant" /usr/local/bin/stratum-core "$submit" <"$tmp/proof.json"
  }
  send_proof >"$tmp/receipt.json"
  jq -e --slurpfile proof "$tmp/proof.json" '.fence_cleared==false and .nonce==$proof[0].challenge.nonce and .task_id==$proof[0].challenge.task_id and .attempt==$proof[0].challenge.attempt' "$tmp/receipt.json" >/dev/null
  if send_proof >"$tmp/replay.log" 2>&1;then exit 1;fi
  grep -Fq '409' "$tmp/replay.log"
  sleep 5
  systemctl stop stratum-agent
  [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-1.0-alt1.noarch ]]
  grep -Fxq home-after /home/home-marker
  if [[ $phase == health ]];then
    echo 'PASS: fresh restored Btrfs boot observed kernel/RPM, signed exact health challenge, stock nonroot HTTPS agent transported proof, replay denied, RPM 1.0 and @home preserved'
  else
    echo 'PASS: actual restored Btrfs root signed server challenge; stock nonroot agent transported proof, replay denied, 1.0 preserved'
  fi
fi
