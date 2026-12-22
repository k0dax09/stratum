#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' && $(ls /sys/class/net) == lo ]]
trap 'printf "D3_HELPER_FAIL=line-%s\n" "$LINENO" >&2' ERR
! rpm -q stratum-rollout-fixture
if ! getent passwd stratum-agent >/dev/null; then
  install -d -m 0755 /etc/sysusers.d
  printf '%s\n' 'u stratum-agent - "Stratum agent" /var/lib/stratum-agent /sbin/nologin' >/etc/sysusers.d/stratum-d3.conf
  systemd-sysusers /etc/sysusers.d/stratum-d3.conf
fi
getent passwd stratum-agent >/dev/null
name=stratum-rollout-fixture
version=1.0-alt1
fixture=/opt/d3-fixture-repo
fp=$(cat /opt/expected-fingerprint)
[[ $fp =~ ^[0-9A-Fa-f]{40}$ && $(cat "$fixture/FINGERPRINT") == "$fp" ]]
artifact="$name-$version.noarch.rpm"
root=/var/lib/stratum-package-helper-experiment
install -d -m 0700 "$root" "$root/trust" "$root/verify"
install -m 0600 "$fixture/noarch/RPMS.classic/$artifact" "$root/$artifact"
gpg --homedir "$root/trust" --batch --import "$fixture/public.asc"
actual=$(gpg --homedir "$root/trust" --batch --with-colons --fingerprint | awk -F: '$1=="fpr"{print $10;exit}')
[[ $actual == "$fp" ]]
rpm --dbpath "$root/verify" --initdb
rpm --dbpath "$root/verify" --import "$fixture/public.asc"
rpm --import "$fixture/public.asc"
digest=$(sha256sum "$root/$artifact" | cut -d' ' -f1)
printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$version" "$artifact" "$digest" "$fp" > "$root/policy.tsv"
# Neither root authority nor APT commands are delegated to the unprivileged client.
install -m 0644 "$fixture/noarch/RPMS.classic/$artifact" /opt/public-fixture.rpm
if runuser -u stratum-agent -- rpm -i /opt/public-fixture.rpm > /tmp/direct.log 2>&1; then cat /tmp/direct.log; exit 1; fi
! rpm -q "$name"
echo 'PASS: agent UID cannot install RPM directly'
cat > /etc/systemd/system/stratum-package-helper-experiment.socket <<'UNIT'
[Unit]
Description=Guest-only D3 helper socket experiment
[Socket]
ListenStream=/run/stratum-package-helper-experiment.sock
SocketUser=root
SocketGroup=stratum-agent
SocketMode=0660
Accept=yes
MaxConnections=4
UNIT
cat > /etc/systemd/system/stratum-package-helper-experiment@.service <<'UNIT'
[Unit]
Description=Guest-only D3 helper per connection experiment
[Service]
Type=exec
User=root
Group=root
ExecStart=/opt/d3-package-helper
StandardInput=socket
StandardOutput=socket
StandardError=journal
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
TimeoutStartSec=120
UNIT
cat > /opt/d3-helper-client.py <<'PY'
import socket, sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.settimeout(120)
s.connect('/run/stratum-package-helper-experiment.sock')
s.sendall(sys.argv[1].encode()+b'\n')
s.shutdown(socket.SHUT_WR)
with s.makefile('rb') as f:
    r=f.readline(513).decode('ascii')
    print(r.rstrip('\n'))
    assert r.endswith('\n')
PY
chmod 0644 /opt/d3-helper-client.py
systemctl daemon-reload
systemctl start stratum-package-helper-experiment.socket
client() { runuser -u stratum-agent -- python3 /opt/d3-helper-client.py "$1"; }
[[ $(python3 /opt/d3-helper-client.py $'install-exact\tstratum-rollout-fixture\t1.0-alt1') == 'ERR peer_denied' ]]
if runuser -u nobody -- python3 /opt/d3-helper-client.py $'install-exact\tstratum-rollout-fixture\t1.0-alt1' >/tmp/other.log 2>&1; then cat /tmp/other.log; exit 1; fi
[[ $(client $'install-exact\tstratum-rollout-fixture\t1.0-alt2') == 'ERR not_approved' ]]
[[ $(client $'exec\tstratum-rollout-fixture\t1.0-alt1') == 'ERR invalid_request' ]]
[[ $(client $'install-exact\tother\t1.0-alt1') == 'ERR not_approved' ]]
cp "$root/$artifact" "$root/backup.rpm"
printf 'tampered\n' >> "$root/$artifact"
[[ $(client $'install-exact\tstratum-rollout-fixture\t1.0-alt1') == 'ERR digest_mismatch' ]]
! rpm -q "$name"
mv "$root/backup.rpm" "$root/$artifact"
echo 'PASS: socket rejects other UID, arbitrary action, wrong version and changed artifact'
[[ $(client $'install-exact\tstratum-rollout-fixture\t1.0-alt1') == 'OK 1.0-alt1' ]]
[[ $(rpm -q "$name") == "$name-$version.noarch" ]]
grep -Fxq 'STRATUM_D3_FIXTURE_V1' /usr/share/stratum-rollout-fixture/marker
[[ $(client $'install-exact\tstratum-rollout-fixture\t1.0-alt1') == 'OK 1.0-alt1' ]]
[[ $(rpm -q "$name" | wc -l) == 1 ]]
echo 'PASS: nonroot agent UID installs only the approved signed exact RPM through bounded helper; replay is idempotent'
systemctl stop stratum-package-helper-experiment.socket
