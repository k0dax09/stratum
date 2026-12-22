#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $1 == test && $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
[[ $(ls /sys/class/net) == lo ]]
before=$(rpm -q stratum-rollout-fixture)
report=$(runuser -u stratum-agent -- /opt/preflight-core snapshot-preflight)
printf '%s\n' "$report"
jq -e '.root_fs=="ext4" and .candidate==null and .verified==false and (.available_bytes_estimate|type)=="number" and .available_bytes_estimate>0' <<<"$report" >/dev/null
[[ $(rpm -q stratum-rollout-fixture) == "$before" ]]
echo 'PASS: nonroot ALT ext4 snapshot preflight refuses provider eligibility; package unchanged; no daemon'
