#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $1 == test && $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o FSTYPE /) == btrfs && $(ls /sys/class/net) == lo ]]
[[ $(findmnt -n -o FSROOT /home) == /@home ]]
cmdline=$(cat /proc/cmdline)
if [[ $cmdline == *stratum_btrfs_phase=restored* ]];then
  [[ $(findmnt -n -o FSROOT /) == /restored-root ]]
  [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-1.0-alt1.noarch ]]
  grep -Fxq STRATUM_D3_FIXTURE_V1 /usr/share/stratum-rollout-fixture/marker
  grep -Fxq home-after /home/home-marker
  rpm -V stratum-rollout-fixture
  if [[ $cmdline == *stratum_btrfs_helper_fixture=1* ]];then
    top=/mnt/stratum-root-top;install -d -m 0700 "$top"
    mount -t btrfs -o subvolid=5,nosuid,nodev /dev/vda "$top"
    trap 'umount "$top"' EXIT
    /opt/btrfs-receipt-fixture verify-restored
  fi
  echo 'PASS: restored Btrfs root booted, signed RPM back to 1.0, separate home change preserved'
else
  [[ $(findmnt -n -o FSROOT /) == /@ ]]
  [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-1.0-alt1.noarch ]]
  grep -Fxq STRATUM_D3_FIXTURE_V1 /usr/share/stratum-rollout-fixture/marker
  report=$(runuser -u stratum-agent -- /opt/preflight-core snapshot-preflight)
  printf '%s\n' "$report"
  jq -e '.root_fs=="btrfs" and .candidate=="btrfs_root_at" and .verified==false' <<<"$report" >/dev/null
  top=/mnt/stratum-root-top;install -d -m 0700 "$top"
  mount -t btrfs -o subvolid=5,nosuid,nodev /dev/vda "$top"
  trap 'umount "$top"' EXIT
  grep -Fxq home-before /home/home-marker
  sync
  PYTHONDONTWRITEBYTECODE=1 python3 - <<'PY'
import sys
from pathlib import Path
sys.path.insert(0,"/opt")
from btrfs_snapshot_experiment import snapshot, flags, READONLY
top=Path("/mnt/stratum-root-top")
assert top.is_mount() and not (top/"root-before").exists()
snapshot(top,top/"@","root-before",True)
assert flags(top/"root-before") & READONLY
assert (top/"root-before/usr/share/stratum-rollout-fixture/marker").read_text().strip()=="STRATUM_D3_FIXTURE_V1"
PY
  key=$(cat /opt/root-update-fingerprint)
  [[ $key =~ ^[A-Fa-f0-9]{40}$ ]]
  gnupg=$(mktemp -d);chmod 700 "$gnupg"
  gpg --homedir "$gnupg" --batch --import /opt/root-update-public
  [[ $(gpg --homedir "$gnupg" --batch --with-colons --fingerprint|awk -F: '$1=="fpr"{print $10;exit}') == "$key" ]]
  rm -rf -- "$gnupg"
  [[ $(sha256sum /opt/root-update-rpm|cut -d' ' -f1) == $(cat /opt/root-update-sha256) ]]
  if [[ $cmdline == *stratum_btrfs_helper_fixture=1* ]];then
    root=/var/lib/stratum-package-helper-experiment
    /opt/btrfs-receipt-fixture issue > "$top/stratum-receipt.tsv"
    chmod 600 "$top/stratum-receipt.tsv"
    sid=$(cut -f6 "$top/stratum-receipt.tsv");[[ $sid =~ ^[0-9a-f]{32}$ ]]
    cp -p "$top/stratum-receipt.tsv" /tmp/stratum-original-receipt
    artifact=stratum-rollout-fixture-2.0-alt1.noarch.rpm
    install -m 0600 /opt/root-update-rpm "$root/$artifact"
    mv "$root/trust" "$root/trust-v1";mv "$root/verify" "$root/verify-v1"
    install -d -m 0700 "$root/trust" "$root/verify"
    gpg --homedir "$root/trust" --batch --import /opt/root-update-public
    rpm --dbpath "$root/verify" --initdb
    rpm --dbpath "$root/verify" --import /opt/root-update-public
    rpm --import /opt/root-update-public
    configure_policy(){
      local digest
      digest=$(sha256sum "$top/stratum-receipt.tsv"|cut -d' ' -f1)
      printf '%s\t%s\n' "$sid" "$digest" > "$root/snapshot.tsv"
      printf 'stratum-rollout-fixture\t1.0-alt1\t2.0-alt1\t%s\t%s\t%s\t%s\t%s\n' "$artifact" "$(cat /opt/root-update-sha256)" "$key" "$sid" "$digest" > "$root/update.tsv"
    }
    install -m 0755 /opt/btrfs-helper /opt/d3-package-helper
    configure_policy
    systemctl start stratum-package-helper-experiment.socket
    submit(){
      runuser -u stratum-agent -- python3 - "$1" "$2" <<'PYTEST'
import socket,sys
sid, outcome=sys.argv[1:]
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(110);s.connect("/run/stratum-package-helper.sock")
s.sendall(f"update-exact\tstratum-rollout-fixture\t1.0-alt1\t2.0-alt1\t{sid}\n".encode());s.shutdown(socket.SHUT_WR)
reply=b""
while len(reply)<512:
    packet=s.recv(512)
    if not packet: break
    reply+=packet
s.close()
if outcome=="ok": assert reply==b"OK 2.0-alt1\n", reply
else: assert reply.startswith(b"ERR "),reply
print(reply.decode().strip())
PYTEST
    }
    submit 00000000000000000000000000000000 denied
    awk 'BEGIN{FS=OFS="\t"}{$7=$7+1;print}' /tmp/stratum-original-receipt > "$top/stratum-receipt.tsv"
    configure_policy
    submit "$sid" denied
    [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-1.0-alt1.noarch ]]
    cp -p /tmp/stratum-original-receipt "$top/stratum-receipt.tsv"
    configure_policy
    submit "$sid" ok
    submit "$sid" ok
    systemctl stop stratum-package-helper-experiment.socket
    echo 'PASS: Btrfs helper denied tampered generation and wrong snapshot, genuine receipt applied'
  else
    rpm --import /opt/root-update-public
    rpm -Kv /opt/root-update-rpm
    rpm -Uvh /opt/root-update-rpm
  fi
  [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-2.0-alt1.noarch ]]
  grep -Fxq STRATUM_D3_FIXTURE_V2 /usr/share/stratum-rollout-fixture/marker
  echo home-after >/home/home-marker
  sync
  grep -Fxq STRATUM_D3_FIXTURE_V1 "$top/root-before/usr/share/stratum-rollout-fixture/marker"
  echo 'PASS: Btrfs root @ snapshot before exact signed RPM update, actual root 2.0, snapshot still 1.0'
fi
