#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' && $(ls /sys/class/net) == lo ]]
! rpm -q postgresql18-server
! rpm -q stratum
[[ ! -e /etc/stratum/server.env ]]
tmp=$(mktemp -d /tmp/stratum-apt-trust.XXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
trap 'printf "SIGNED_CONSUMER_FAIL=line-%s\n" "$LINENO" >&2' ERR
repo=/opt/signed-repo
fp=$(cat /opt/expected-fingerprint)
[[ $fp =~ ^[0-9A-Fa-f]{40}$ && $(cat "$repo/FINGERPRINT") == "$fp" ]]
cat > /etc/apt/vendors.list.d/stratum-fixture.list <<VENDOR
simple-key "stratum-fixture" {
    Fingerprint "$fp";
    Name "Stratum disposable fixture key";
};
VENDOR
printf 'rpm [stratum-fixture] file://%s x86_64 classic\nrpm [stratum-fixture] file://%s noarch classic\n' "$repo" "$repo" > "$tmp/sources.list"
mkdir -m 0700 "$tmp/aptkeys"
mkdir -p "$tmp"/{source-parts,negative/lists/partial,negative/cache/archives/partial,positive/lists/partial,positive/cache/archives/partial}
apt() {
    local mode=$1; shift
    apt-get -o "Dir::Etc::SourceList=$tmp/sources.list" \
      -o "Dir::Etc::SourceParts=$tmp/source-parts" \
      -o "Dir::State::Lists=$tmp/$mode/lists" \
      -o "Dir::Cache=$tmp/$mode/cache" \
      -o "APT::GPG::Homedir=$tmp/aptkeys" "$@"
}
# Fresh keyring, explicitly configured vendor fingerprint, no key yet.
if apt negative update > "$tmp/reject.log" 2>&1; then
  cat "$tmp/reject.log"; echo 'Untrusted APT update unexpectedly succeeded' >&2; exit 1
fi
cat "$tmp/reject.log"
grep -Eiq 'known key|public key|NO_PUBKEY|signature|not signed' "$tmp/reject.log"
if apt negative -y --no-remove install stratum > "$tmp/reject-install.log" 2>&1; then
  cat "$tmp/reject-install.log"; echo 'Untrusted installation unexpectedly succeeded' >&2; exit 1
fi
! rpm -q stratum
echo 'PASS: APT denied local repository without expected public key'
gpg --homedir "$tmp/aptkeys" --batch --import "$repo/public.asc"
actual=$(gpg --homedir "$tmp/aptkeys" --batch --with-colons --fingerprint | awk -F: '$1=="fpr"{print $10; exit}')
[[ $actual == "$fp" ]]
rpm --import "$repo/public.asc"
# Preserve the trust path for the official dependency RPMs in this guest.
gpg --homedir "$tmp/aptkeys" --batch --no-default-keyring --keyring /usr/lib/alt-gpgkeys/pubring.gpg --armor --export > "$tmp/official.asc"
rpm --import "$tmp/official.asc"
apt positive update
apt positive -y --no-remove install stratum=0.1.0-alt1 postgresql18-server
rpm -q stratum postgresql18-server
[[ $(rpm -q stratum) == stratum-0.1.0-alt1.x86_64 ]]
[[ ! -e /etc/stratum/server.env ]]
for service in stratum-server stratum-agent; do if systemctl is-active --quiet "$service"; then exit 1; fi; done
apt positive -y --no-remove install stratum=0.1.0-alt2
[[ $(rpm -q stratum) == stratum-0.1.0-alt2.x86_64 ]]
echo 'PASS: trusted indexed APT installed and upgraded Stratum and resolved PostgreSQL dependencies without NIC'
source /opt/stratum-service-case
