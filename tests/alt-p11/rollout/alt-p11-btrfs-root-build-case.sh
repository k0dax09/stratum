#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $1 == test && $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' && $(ls /sys/class/net) == lo ]]
[[ $(blockdev --getsize64 /dev/vdb) == 4294967296 && $(blkid -s TYPE -o value /dev/vdb) == btrfs ]]
modprobe btrfs
top=/mnt/stratum-root-builder
install -d -m 0700 "$top"
mount -t btrfs -o subvolid=5,nosuid,nodev /dev/vdb "$top"
trap 'umount "$top"' EXIT
[[ $(findmnt -n -o FSTYPE "$top") == btrfs ]]
PYTHONDONTWRITEBYTECODE=1 python3 - <<'PY'
import sys
from pathlib import Path
sys.path.insert(0,"/opt")
from btrfs_snapshot_experiment import create
top=Path("/mnt/stratum-root-builder")
assert top.is_mount() and list(top.iterdir())==[]
create(top,"@")
create(top,"@home")
PY
# Copy only this disposable ALT guest root while dropping runtime mounts/logs.
tar -C / --one-file-system --numeric-owner --acls --xattrs    --exclude=./mnt --exclude=./proc --exclude=./sys --exclude=./dev --exclude=./run    --exclude=./tmp --exclude=./home --exclude=./var/log --exclude=./var/tmp -cpf - . |
tar -C "$top/@" --numeric-owner --acls --xattrs -xpf -
for item in mnt proc sys dev run home var/log;do install -d -m 0755 "$top/@/$item";done
for item in tmp var/tmp;do install -d -m 1777 "$top/@/$item";done
printf '/dev/vda / btrfs subvol=@,defaults 0 0\n/dev/vda /home btrfs subvol=@home,defaults 0 0\n' > "$top/@/etc/fstab"
install -m 0755 /opt/root-update-case "$top/@/opt/fleet-case"
echo 'home-before' > "$top/@home/home-marker"
chmod 0644 "$top/@home/home-marker"
[[ -x "$top/@/usr/bin/rpm" && -x "$top/@/lib/systemd/systemd" ]]
sync
echo 'PASS: dedicated ALT Btrfs @/@home image populated from disposable ext4 guest'
