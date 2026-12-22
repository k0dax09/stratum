#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $1 == test && $EUID == 0 && $(findmnt -n -o SOURCE,FSTYPE /|xargs) == '/dev/vda ext4' ]]
[[ $(ls /sys/class/net) == lo && $(blockdev --getsize64 /dev/vdb) == 4294967296 ]]
[[ $(blkid -s TYPE -o value /dev/vdb) == btrfs ]]
modprobe btrfs
top=/mnt/stratum-proof-prep;install -d -m 0700 "$top"
mount -t btrfs -o subvolid=5,nosuid,nodev /dev/vdb "$top"
trap 'umount "$top"' EXIT
grep -Fxq STRATUM_D3_FIXTURE_V1 "$top/restored-root/usr/share/stratum-rollout-fixture/marker"
grep -Fxq STRATUM_D3_FIXTURE_V2 "$top/@/usr/share/stratum-rollout-fixture/marker"
# Fixture trust establishment, not real enrollment. Keep key outside restored root.
[[ ! -e "$top/recovery-fixture-key.pem" ]]
openssl genpkey -algorithm ED25519 -out "$top/recovery-fixture-key.pem" >/dev/null 2>&1
chmod 600 "$top/recovery-fixture-key.pem"
openssl pkey -in "$top/recovery-fixture-key.pem" -pubout -outform DER > "$top/recovery-fixture-pub.der"
sid=$(cut -f6 "$top/stratum-receipt.tsv");[[ $sid =~ ^[0-9a-f]{32}$ ]]
now=$(date +%s)
jq -nc --arg sid "$sid" --arg nonce "$(openssl rand -hex 32)" --argjson now "$now" '{rollout_id:"fixture",task_id:42,attempt:1,device:"vm-test",package:"stratum-rollout-fixture",from_version:"1.0-alt1",target_version:"2.0-alt1",snapshot_id:$sid,nonce:$nonce,issued_at:$now,expires_at:($now+300)}' > "$top/recovery-fixture-challenge.json"
install -m 0755 /opt/proof-case "$top/restored-root/opt/fleet-case"
install -m 0755 /opt/proof-verifier "$top/restored-root/opt/proof-verifier"
if [[ -x /opt/health-verifier ]];then
    install -m 0755 /opt/health-verifier "$top/restored-root/opt/health-verifier"
fi
install -m 0755 /opt/issuer "$top/restored-root/opt/btrfs-receipt-fixture"
sync
echo 'PASS: fixture key and exact expiring challenge prepared outside restored root'
