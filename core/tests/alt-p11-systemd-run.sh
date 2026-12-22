#!/bin/bash
# Runs only in the isolated ALT QEMU fixture, as a systemd oneshot.
set -euo pipefail
finish() {
  local rc=$?
  if ((rc)); then
    systemctl status stratum-server stratum-agent stratum-agent-second --no-pager || true
  fi
  printf 'STRATUM_ALT_VM_EXIT=%s\n' "$rc" >/dev/ttyS0
  systemctl --no-block poweroff
}
trap finish EXIT
[[ $(</proc/1/comm) == systemd ]]
systemctl --version | head -1
ip link set lo up
export STRATUM_CORE_URL=https://127.0.0.1:8081 STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
export STRATUM_CORE_TOKEN
STRATUM_CORE_TOKEN=$(openssl rand -hex 32)
umask 077
cd /etc/stratum
openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj '/CN=Stratum test CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' \
  -keyout ca.key -out ca.pem 2>/dev/null
openssl req -new -newkey rsa:2048 -noenc -subj /CN=localhost \
  -addext subjectAltName=IP:127.0.0.1 -keyout server.key -out server.csr 2>/dev/null
openssl x509 -req -days 1 -copy_extensions copy -in server.csr -CA ca.pem \
  -CAkey ca.key -CAcreateserial -out server.pem 2>/dev/null
chmod 644 ca.pem
chown stratum-server:stratum-server server.key server.pem
cat > server.env <<ENV
STRATUM_CORE_BIND=127.0.0.1:8081
STRATUM_CORE_TLS_CERT=/etc/stratum/server.pem
STRATUM_CORE_TLS_KEY=/etc/stratum/server.key
STRATUM_CORE_ADMIN_TOKEN=$STRATUM_CORE_TOKEN
ENV
cat > agent.env <<ENV
STRATUM_CORE_URL=$STRATUM_CORE_URL
STRATUM_CORE_CA_CERT=$STRATUM_CORE_CA_CERT
STRATUM_CORE_INVENTORY_GRANT=inventory.read
ENV
cp agent.env agent-second.env
ctl() { setpriv --reuid=1000 --regid=1000 --clear-groups stratumctl "$@"; }
systemctl start stratum-server
for _ in {1..60}; do ctl groups >/dev/null 2>&1 && break; sleep .1; done
ctl group-create classroom
enroll() {
  local name=$1 state=$2
  install -d -m 700 -o stratum-agent -g stratum-agent "$state"
  ctl invite classroom "$name" |
    env -u STRATUM_CORE_TOKEN STRATUM_CORE_AGENT_DB="$state/device.sqlite" \
      setpriv --reuid=stratum-agent --regid=stratum-agent --clear-groups stratum-core agent-enroll
}
enroll pc-01 /var/lib/stratum-agent
enroll pc-02 /var/lib/stratum-agent-second
systemctl start stratum-agent
ctl inventory classroom systemd-inventory
for _ in {1..45}; do
  rows=$(ctl tasks classroom)
  if grep -Eq 'pc-01[[:space:]]+inventory[[:space:]]+applied' <<<"$rows"; then break; fi
  sleep 1
done
grep -Eq 'pc-01[[:space:]]+inventory[[:space:]]+applied' <<<"$rows"
grep -Eq 'pc-02[[:space:]]+inventory[[:space:]]+queued' <<<"$rows"
printf '%s\n' "$rows"
systemctl start stratum-agent-second
for _ in {1..45}; do
  rows=$(ctl tasks classroom)
  if grep -Eq 'pc-02[[:space:]]+inventory[[:space:]]+applied' <<<"$rows"; then break; fi
  sleep 1
done
grep -Eq 'pc-02[[:space:]]+inventory[[:space:]]+applied' <<<"$rows"
printf "%s\n" "$rows"
for service in stratum-server stratum-agent stratum-agent-second; do
  systemctl is-active --quiet "$service"
  printf '%s active, MainPID=%s\n' "$service" "$(systemctl show -p MainPID --value "$service")"
done
for device in pc-01 pc-02; do
  report=$(ctl device classroom "$device")
  grep -F 'Дистрибутив и версия: altlinux 11' <<<"$report"
  grep -E '^(Процессор:|Установлено памяти:|Корневой раздел:)' <<<"$report"
done
echo 'PASS: ALT p11 systemd services and grouped inventory'
