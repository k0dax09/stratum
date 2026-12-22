#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $1 == test && $EUID == 0 && $(findmnt -n -o SOURCE,FSTYPE /|xargs) == '/dev/vda ext4' ]]
[[ $(ls /sys/class/net) == lo && $(blockdev --getsize64 /dev/vdb) == 4294967296 ]]
[[ $(blkid -s TYPE -o value /dev/vdb) == btrfs ]]
modprobe btrfs
top=/mnt/stratum-root-rescue;install -d -m 0700 "$top"
mount -t btrfs -o subvolid=5,nosuid,nodev /dev/vdb "$top"
trap 'umount "$top"' EXIT
grep -Fxq STRATUM_D3_FIXTURE_V2 "$top/@/usr/share/stratum-rollout-fixture/marker"
grep -Fxq STRATUM_D3_FIXTURE_V1 "$top/root-before/usr/share/stratum-rollout-fixture/marker"
PYTHONDONTWRITEBYTECODE=1 python3 - <<'PY'
import sys
from pathlib import Path
sys.path.insert(0,"/opt")
from btrfs_snapshot_experiment import snapshot,flags,READONLY
top=Path("/mnt/stratum-root-rescue")
assert top.is_mount() and flags(top/"root-before") & READONLY
assert not (top/"restored-root").exists()
snapshot(top,top/"root-before","restored-root",False)
assert not flags(top/"restored-root") & READONLY
PY
printf '/dev/vda / btrfs subvol=restored-root,defaults 0 0\n/dev/vda /home btrfs subvol=@home,defaults 0 0\n' > "$top/restored-root/etc/fstab"
[[ $(rpm --root "$top/restored-root" -q stratum-rollout-fixture) == stratum-rollout-fixture-1.0-alt1.noarch ]]
[[ $(rpm --root "$top/@" -q stratum-rollout-fixture) == stratum-rollout-fixture-2.0-alt1.noarch ]]
sync
echo 'PASS: offline rescue created writable restored root from immutable before snapshot, active root kept 2.0'
