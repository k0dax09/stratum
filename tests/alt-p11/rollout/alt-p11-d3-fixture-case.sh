#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' && $(ls /sys/class/net) == lo ]]
tmp=$(mktemp -d /tmp/stratum-d3-build.XXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
trap 'printf "D3_FIXTURE_FAIL=line-%s\n" "$LINENO" >&2' ERR
mkdir -p "$tmp/top"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS} "$tmp/keys" "$tmp/officialdb" "$tmp/testdb"
chmod 0700 "$tmp/keys"
export GNUPGHOME="$tmp/keys"
rpm --dbpath "$tmp/officialdb" --initdb
rpm --dbpath "$tmp/testdb" --initdb
if ! command -v genbasedir >/dev/null; then
  gpg --batch --no-default-keyring --keyring /usr/lib/alt-gpgkeys/pubring.gpg --armor --export > "$tmp/official.asc"
  rpm --dbpath "$tmp/officialdb" --import "$tmp/official.asc"
  rpm --dbpath "$tmp/officialdb" -Kv /opt/d3-indexer.rpm > "$tmp/verify.log" 2>&1
  grep -Eiq 'RSA.*[Ss]ignature.*: OK' "$tmp/verify.log"
  rpm --import "$tmp/official.asc"
  rpm -U /opt/d3-indexer.rpm
fi
version=$(sed -n 's/.*stratum_fixture_version=\([^ ]*\).*/\1/p' /proc/cmdline)
version=${version:-1.0}
[[ $version == 1.0 || $version == 2.0 ]]
marker="STRATUM_D3_FIXTURE_V${version%%.*}"
cat > "$tmp/top/SPECS/fixture.spec" <<'SPEC'
Name: stratum-rollout-fixture
Version: @VERSION@
Release: alt1
Summary: Harmless Stratum rollout package fixture
License: MIT
Group: System/Base
BuildArch: noarch
AutoReqProv: no
%global __spec_install_post %{nil}
%global debug_package %{nil}
%description
A synthetic test package with exactly one inert marker file, never for release.
%install
install -d %{buildroot}/usr/share/stratum-rollout-fixture
printf '@MARKER@\n' > %{buildroot}/usr/share/stratum-rollout-fixture/marker
chmod 0644 %{buildroot}/usr/share/stratum-rollout-fixture/marker
%files
/usr/share/stratum-rollout-fixture/marker
SPEC
sed -i -e "s/@VERSION@/$version/g" -e "s/@MARKER@/$marker/g" "$tmp/top/SPECS/fixture.spec"
chmod 0711 "$tmp"
chown -R nobody:nobody "$tmp/top"
runuser -u nobody -- rpmbuild --define "_topdir $tmp/top" -bb "$tmp/top/SPECS/fixture.spec"
pkg="$tmp/top/RPMS/noarch/stratum-rollout-fixture-$version-alt1.noarch.rpm"
[[ -f $pkg && -z $(rpm -qp --scripts "$pkg") ]]
[[ $(rpm -qpl "$pkg") == /usr/share/stratum-rollout-fixture/marker ]]
repo=/opt/d3-fixture-repo
mkdir -p "$repo/noarch/RPMS.classic"
install -m 0644 "$pkg" "$repo/noarch/RPMS.classic/"
gpg --batch --gen-key <<'KEY'
Key-Type: RSA
Key-Length: 2048
Name-Real: Stratum D3 disposable fixture
Name-Email: stratum-d3@example.invalid
Expire-Date: 1d
%no-protection
%commit
KEY
fp=$(gpg --batch --with-colons --fingerprint stratum-d3@example.invalid | awk -F: '$1=="fpr"{print $10; exit}')
[[ $fp =~ ^[0-9A-Fa-f]{40}$ ]]
printf '%s\n' "$fp" > "$repo/FINGERPRINT"
gpg --batch --armor --export "$fp" > "$repo/public.asc"
rpm --dbpath "$tmp/testdb" --import "$repo/public.asc"
rpm --define "_gpg_name $fp" --define "_gpg_path $GNUPGHOME" --define '_gpg_digest_algo SHA256' --addsign "$repo/noarch/RPMS.classic/${pkg##*/}"
rpm --dbpath "$tmp/testdb" -Kv "$repo/noarch/RPMS.classic/${pkg##*/}" > "$tmp/verify.log" 2>&1
cat "$tmp/verify.log"
grep -Eiq "RSA.*[Ss]ignature.*key ID ${fp: -8}: OK" "$tmp/verify.log"
genbasedir --create --bloat --sign --default-key="$fp" --topdir="$repo" noarch classic
grep -Fq 'BEGIN PGP SIGNATURE' "$repo/noarch/base/release"
chmod -R a+rX "$repo"
echo "D3_FIXTURE_FP=$fp"
echo 'PASS: synthetic noarch RPM contains one inert file, signed RPM and APT index'
