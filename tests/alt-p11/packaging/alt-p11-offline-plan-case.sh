#!/usr/bin/env bash
set -Eeuo pipefail
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
[[ $(ls /sys/class/net) == lo ]]
if rpm -q postgresql18-server stratum; then exit 1; fi
! rpm -q postgresql18-server
! rpm -q stratum
echo 'PASS: dependency fixture has neither PostgreSQL 18 nor Stratum installed'
# Only the official cached prior p11 snapshot, with no internet access.
apt-get -y --no-remove --download-only --print-uris install postgresql18-server apt-repo-tools bash coreutils glibc-core libgcc1 systemd curl jq openssl util-linux
echo 'PASS: ALT APT dependency resolution completed without network'
