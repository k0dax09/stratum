#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $1 == test && $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
[[ $(ls /sys/class/net) == lo && $(blockdev --getsize64 /dev/vdb) == 536870912 ]]
[[ $(blkid -s TYPE -o value /dev/vdb) == btrfs ]]
modprobe btrfs
mnt=/mnt/stratum-btrfs-lab
install -d -m 0700 "$mnt"
mount -t btrfs -o nosuid,nodev,noexec /dev/vdb "$mnt"
trap 'umount "$mnt"' EXIT
[[ $(findmnt -n -o SOURCE,FSTYPE "$mnt" | xargs) == '/dev/vdb btrfs' ]]
before=$(rpm -q stratum-rollout-fixture)
python3 /opt/btrfs_snapshot_experiment.py
[[ $(rpm -q stratum-rollout-fixture) == "$before" ]]
echo 'PASS: ALT kernel Btrfs data-disk experiment only, root and RPM unchanged'
