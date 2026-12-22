#!/usr/bin/env bash
# Run only in a disposable offline builder guest.
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' && $(ls /sys/class/net) == lo ]]
tmp=$(mktemp -d /tmp/stratum-repo-build.XXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
trap 'printf "REPO_BUILD_FAIL=line-%s\n" "$LINENO" >&2' ERR
export GNUPGHOME="$tmp/gnupg"
mkdir -m 0700 "$GNUPGHOME" "$tmp/officialdb" "$tmp/testdb"
rpm --dbpath "$tmp/officialdb" --initdb
rpm --dbpath "$tmp/testdb" --initdb
# Obtain the ALT distribution's public keyring from the existing native guest.
gpg --batch --no-default-keyring --keyring /usr/lib/alt-gpgkeys/pubring.gpg --armor --export > "$tmp/alt-public.asc"
rpm --dbpath "$tmp/officialdb" --import "$tmp/alt-public.asc"
repo=/opt/signed-repo
mkdir -p "$repo"/{x86_64,noarch}/RPMS.classic
for pkg in /opt/deps/*.rpm; do
  rpm --dbpath "$tmp/officialdb" -Kv "$pkg" > "$tmp/verify.log" 2>&1 || { cat "$tmp/verify.log"; exit 1; }
  grep -Eiq '(RSA|DSA).*[Ss]ignature.*: OK' "$tmp/verify.log"
  arch=$(rpm -qp --queryformat '%{ARCH}' "$pkg")
  [[ $arch == x86_64 || $arch == noarch ]]
  install -m 0644 "$pkg" "$repo/$arch/RPMS.classic/"
done
echo 'PASS: official bundle RPM signatures verified'
# Installing the index generator is confined to the builder guest.
rpm --import "$tmp/alt-public.asc"
rpm -U /opt/deps/apt-repo-tools-*.rpm
command -v genbasedir
gpg --batch --gen-key <<'KEY'
Key-Type: RSA
Key-Length: 2048
Name-Real: Stratum offline repository test fixture
Name-Email: stratum-repo-test@example.invalid
Expire-Date: 1d
%no-protection
%commit
KEY
fp=$(gpg --batch --with-colons --fingerprint stratum-repo-test@example.invalid | awk -F: '$1=="fpr"{print $10; exit}')
[[ $fp =~ ^[0-9A-Fa-f]{40}$ ]]
printf '%s\n' "$fp" > "$repo/FINGERPRINT"
gpg --batch --armor --export "$fp" > "$repo/public.asc"
rpm --dbpath "$tmp/testdb" --import "$repo/public.asc"
for pkg in /opt/stratum-repo/x86_64/RPMS.classic/stratum-*.rpm; do
  dest="$repo/x86_64/RPMS.classic/${pkg##*/}"
  install -m 0644 "$pkg" "$dest"
  rpm --define "_gpg_name $fp" --define "_gpg_path $GNUPGHOME" --define '_gpg_digest_algo SHA256' --addsign "$dest"
  rpm --dbpath "$tmp/testdb" -Kv "$dest" > "$tmp/verify.log" 2>&1
  grep -Eiq "RSA.*[Ss]ignature.*key ID ${fp: -8}: OK" "$tmp/verify.log"
done
for arch in x86_64 noarch; do
  genbasedir --create --bloat --sign --default-key="$fp" --topdir="$repo" "$arch" classic
  grep -Fq 'BEGIN PGP SIGNATURE' "$repo/$arch/base/release"
done
chmod -R a+rX "$repo"
echo "REPO_PUBLIC_FINGERPRINT=$fp"
echo 'PASS: native ALT created signed indexed APT repository'
