#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' && $(ls /sys/class/net) == lo ]]
mode=$(sed -n 's/.*stratum_d3_mode=\([^ ]*\).*/\1/p' /proc/cmdline)
[[ $mode == apply || $mode == restore ]]
! rpm -q stratum-rollout-fixture
[[ ! -e /usr/share/stratum-rollout-fixture/marker && $(cat /opt/d3-baseline) == 'BASELINE' ]]
if [[ $mode == restore ]]; then
  echo 'PASS: restored overlay has original marker and no synthetic RPM'
  exit 0
fi
echo 'PASS: snapshot baseline has no synthetic RPM'
tmp=$(mktemp -d /tmp/stratum-snapshot.XXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
trap 'printf "D3_SNAPSHOT_FAIL=line-%s\n" "$LINENO" >&2' ERR
repo=/opt/d3-fixture-repo
fp=$(cat /opt/expected-fingerprint)
[[ $fp =~ ^[0-9A-Fa-f]{40}$ && $(cat "$repo/FINGERPRINT") == "$fp" ]]
cat > /etc/apt/vendors.list.d/stratum-d3.list <<VENDOR
simple-key "stratum-d3" {
    Fingerprint "$fp";
    Name "Stratum D3 disposable fixture";
};
VENDOR
printf 'rpm [stratum-d3] file://%s noarch classic\n' "$repo" > "$tmp/sources.list"
mkdir -m 0700 "$tmp/keys"
mkdir -p "$tmp"/{source-parts,lists/partial,cache/archives/partial}
gpg --homedir "$tmp/keys" --batch --import "$repo/public.asc"
actual=$(gpg --homedir "$tmp/keys" --batch --with-colons --fingerprint | awk -F: '$1=="fpr"{print $10; exit}')
[[ $actual == "$fp" ]]
rpm --import "$repo/public.asc"
apt() { apt-get -o "Dir::Etc::SourceList=$tmp/sources.list" -o "Dir::Etc::SourceParts=$tmp/source-parts" -o "Dir::State::Lists=$tmp/lists" -o "Dir::Cache=$tmp/cache" -o "APT::GPG::Homedir=$tmp/keys" "$@"; }
apt update
apt --simulate --no-remove --no-upgrade install stratum-rollout-fixture=1.0-alt1
apt -y --no-remove --no-upgrade install stratum-rollout-fixture=1.0-alt1
[[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-1.0-alt1.noarch ]]
grep -Fxq 'STRATUM_D3_FIXTURE_V1' /usr/share/stratum-rollout-fixture/marker
printf 'MUTATED\n' > /opt/d3-baseline
sync
echo 'PASS: changed overlay contains installed synthetic RPM and modified marker'
