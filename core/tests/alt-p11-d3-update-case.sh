#!/usr/bin/env bash
# Guest-only exact update, with a provider receipt from a read-only harness disk.
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' && $(ls /sys/class/net) == lo ]]
trap 'printf "D3_UPDATE_FAIL=line-%s\n" "$LINENO" >&2' ERR
mode=$(sed -n 's/.*stratum_d3_update_mode=\([^ ]*\).*/\1/p' /proc/cmdline)
[[ $mode == apply || $mode == restore ]]
postcheck=$(sed -n 's/.*stratum_d3_postcheck=\([^ ]*\).*/\1/p' /proc/cmdline)
[[ -z $postcheck || $postcheck == healthy || $postcheck == fault ]]
name=stratum-rollout-fixture
root=/var/lib/stratum-package-helper-experiment
[[ $(rpm -q "$name") == "$name-1.0-alt1.noarch" ]]
grep -Fxq STRATUM_D3_FIXTURE_V1 /usr/share/stratum-rollout-fixture/marker
[[ ! -e $root/snapshot.tsv ]]
if [[ $mode == restore ]]; then
  [[ ! -b /dev/vdb ]]
  echo 'PASS: restored snapshot has exact old RPM and old marker, no update receipt'
  exit 0
fi
[[ $(blockdev --getro /dev/vdb) == 1 ]]
install -d -m 0700 /mnt/d3-provider
mount -o ro,noload /dev/vdb /mnt/d3-provider
trap 'umount /mnt/d3-provider 2>/dev/null || true' EXIT
findmnt -n -o OPTIONS /mnt/d3-provider | grep -Eq '(^|,)ro(,|$)'
read -r sid base < /mnt/d3-provider/snapshot.tsv
[[ $sid =~ ^[A-Fa-f0-9]{32}$ && $base =~ ^[A-Fa-f0-9]{64}$ ]]
fp=$(cat /opt/d3-update-fingerprint)
[[ $fp =~ ^[A-Fa-f0-9]{40}$ ]]
artifact="$name-2.0-alt1.noarch.rpm"
install -m 0600 /opt/d3-update.rpm "$root/$artifact"
mv "$root/trust" "$root/trust-v1"
mv "$root/verify" "$root/verify-v1"
install -d -m 0700 "$root/trust" "$root/verify"
gpg --homedir "$root/trust" --batch --import /opt/d3-update-public.asc
[[ $(gpg --homedir "$root/trust" --batch --with-colons --fingerprint | awk -F: '$1=="fpr"{print $10;exit}') == "$fp" ]]
rpm --dbpath "$root/verify" --initdb
rpm --dbpath "$root/verify" --import /opt/d3-update-public.asc
rpm --import /opt/d3-update-public.asc
install -m 0600 /mnt/d3-provider/update.tsv "$root/update.tsv"
systemctl start stratum-package-helper-experiment.socket
client() { runuser -u stratum-agent -- python3 /opt/d3-helper-client.py "$1"; }
req=$(printf 'update-exact\t%s\t1.0-alt1\t2.0-alt1\t%s' "$name" "$sid")
[[ $(client "$req") == 'ERR snapshot_required' ]]
[[ $(rpm -q "$name") == "$name-1.0-alt1.noarch" ]]
printf '%s\t%s\n' "$sid" "$(printf '0%.0s' {1..64})" > "$root/snapshot.tsv"
[[ $(client "$req") == 'ERR snapshot_mismatch' ]]
[[ $(rpm -q "$name") == "$name-1.0-alt1.noarch" ]]
echo 'PASS: missing and mismatched provider receipt denied; RPM stayed at 1.0'
install -m 0600 /mnt/d3-provider/snapshot.tsv "$root/snapshot.tsv"
wrong=$(printf 'update-exact\t%s\t3.0-alt1\t2.0-alt1\t%s' "$name" "$sid")
[[ $(client "$wrong") == 'ERR not_approved' ]]
[[ $(client "$req") == 'OK 2.0-alt1' ]]
[[ $(rpm -q "$name") == "$name-2.0-alt1.noarch" ]]
grep -Fxq STRATUM_D3_FIXTURE_V2 /usr/share/stratum-rollout-fixture/marker
[[ $(client "$req") == 'OK 2.0-alt1' ]]
[[ $(rpm -q "$name" | wc -l) == 1 ]]
echo 'PASS: signed exact update 1.0 to 2.0 with provider receipt, nonroot client, idempotent retry'
systemctl stop stratum-package-helper-experiment.socket

# Corrupt only the disposable synthetic marker, after a successful exact update.
# A known failed health check exits 42; other failures do not authorize restore.
if [[ -n $postcheck ]]; then
  marker=/usr/share/stratum-rollout-fixture/marker
  if [[ $postcheck == fault ]]; then printf '%s\n' STRATUM_D3_INJECTED_FAULT > "$marker"; fi
  if rpm -V "$name" && grep -Fxq STRATUM_D3_FIXTURE_V2 "$marker"; then
    [[ $postcheck == healthy ]]
    echo 'D3_POSTCHECK=healthy'
  else
    [[ $postcheck == fault && $(rpm -q "$name") == "$name-2.0-alt1.noarch" ]]
    grep -Fxq STRATUM_D3_INJECTED_FAULT "$marker"
    echo 'D3_POSTCHECK=failed'
    exit 42
  fi
fi
