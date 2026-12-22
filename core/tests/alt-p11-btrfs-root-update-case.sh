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
  rpm --import /opt/root-update-public
  rpm -Kv /opt/root-update-rpm
  rpm -Uvh /opt/root-update-rpm
  [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-2.0-alt1.noarch ]]
  grep -Fxq STRATUM_D3_FIXTURE_V2 /usr/share/stratum-rollout-fixture/marker
  echo home-after >/home/home-marker
  sync
  grep -Fxq STRATUM_D3_FIXTURE_V1 "$top/root-before/usr/share/stratum-rollout-fixture/marker"
  echo 'PASS: Btrfs root @ snapshot before exact signed RPM update, actual root 2.0, snapshot still 1.0'
fi
