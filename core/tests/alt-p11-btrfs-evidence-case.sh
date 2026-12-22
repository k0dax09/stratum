#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $1 == test && $EUID == 0 && $(ls /sys/class/net) == lo ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
[[ $(blockdev --getro /dev/vdb) == 1 && $(blockdev --getsize64 /dev/vdb) == 4294967296 ]]
modprobe btrfs
mnt=/mnt/stratum-btrfs-evidence
install -d -m 0700 "$mnt"
mount -t btrfs -o ro,nologreplay,subvolid=5,nosuid,nodev,noexec /dev/vdb "$mnt"
trap 'umount "$mnt"' EXIT
grep -Fxq STRATUM_D3_FIXTURE_V2 "$mnt/@/usr/share/stratum-rollout-fixture/marker"
grep -Fxq STRATUM_D3_FIXTURE_V1 "$mnt/root-before/usr/share/stratum-rollout-fixture/marker"
grep -Fxq STRATUM_D3_FIXTURE_V1 "$mnt/restored-root/usr/share/stratum-rollout-fixture/marker"
/opt/btrfs-evidence-fixture
echo 'PASS: read-only evidence disk, wrong lineage and changed receipt rejected'
