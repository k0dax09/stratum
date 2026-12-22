#!/usr/bin/env bash
# Test only as root in the disposable disk-backed ALT p11 QEMU guest.
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
[[ $(ls /sys/class/net) == lo ]]
tmp=$(mktemp -d /tmp/stratum-sign.XXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
trap 'printf "SIGN_CASE_FAIL=line-%s\n" "$LINENO" >&2' ERR
export GNUPGHOME="$tmp/gnupg"
mkdir -m 0700 "$GNUPGHOME" "$tmp/emptydb" "$tmp/trusteddb"
rpm --dbpath "$tmp/emptydb" --initdb
rpm --dbpath "$tmp/trusteddb" --initdb
pkg=$(find /opt/stratum-repo/x86_64/RPMS.classic -maxdepth 1 -name 'stratum-0.1.0-alt1.x86_64.rpm' -print -quit)
[[ -f $pkg ]]
cp -- "$pkg" "$tmp/unsigned.rpm"
cp -- "$pkg" "$tmp/signed.rpm"
# RED: the candidate is unsigned; digest verification alone is not a signature.
if rpm --dbpath "$tmp/emptydb" -Kv "$tmp/unsigned.rpm" | grep -Eiq '(RSA|DSA).*[Ss]ignature.*: OK'; then
  echo 'Unsigned candidate unexpectedly has a trusted signature' >&2; exit 1
fi
echo 'PASS: unsigned RPM not mistaken for a signed RPM'
# Only a disposable ephemeral fixture key; never from the host.
gpg --batch --gen-key <<'KEY'
Key-Type: RSA
Key-Length: 2048
Name-Real: Stratum disposable test fixture
Name-Email: stratum-test@example.invalid
Expire-Date: 1d
%no-protection
%commit
KEY
fingerprint=$(gpg --batch --with-colons --fingerprint stratum-test@example.invalid | awk -F: '$1=="fpr"{print $10; exit}')
[[ $fingerprint =~ ^[0-9A-Fa-f]{40}$ ]]
keyid=${fingerprint: -8}
gpg --batch --armor --export "$fingerprint" > "$tmp/public.asc"
# Sign a copy, leave the previously tested unsigned source unmodified.
rpm --define "_gpg_name $fingerprint" --define "_gpg_path $GNUPGHOME" --define '_gpg_digest_algo SHA256' --addsign "$tmp/signed.rpm"
if rpm --dbpath "$tmp/emptydb" -Kv "$tmp/signed.rpm" > "$tmp/untrusted.log" 2>&1; then
  cat "$tmp/untrusted.log"; echo 'Unknown signer was accepted' >&2; exit 1
fi
cat "$tmp/untrusted.log"
grep -Eiq 'NOKEY|NOTTRUSTED|public key not available' "$tmp/untrusted.log"
echo 'PASS: RPM signature rejected without test public key'
rpm --dbpath "$tmp/trusteddb" --import "$tmp/public.asc"
rpm --dbpath "$tmp/trusteddb" -Kv "$tmp/signed.rpm" > "$tmp/trusted.log" 2>&1
cat "$tmp/trusted.log"
grep -Eiq "(RSA|DSA).*[Ss]ignature.*key ID $keyid: OK" "$tmp/trusted.log"
echo 'PASS: RPM signature verified against expected disposable key'
