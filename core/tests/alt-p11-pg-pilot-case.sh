#!/usr/bin/env bash
# Runs only in the disposable independent QEMU disks.
set -Eeuo pipefail
umask 077
role=${1:?guest role}
[[ $role == server || $role == agent ]]
trap 'printf "PILOT_CASE_FAIL=%s:line-%s\n" "$role" "$LINENO" >&2' ERR
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
echo "STRATUM_PG_PILOT_ENV=$role:ALT-p11:$(uname -r):$(hostname):ext4:systemd"
fixture=/opt/pilot-fixture
temp=$(mktemp -d /tmp/stratum-pilot.XXXXXX)
trap 'rm -rf -- "$temp"' EXIT
if [[ ! -d /sys/module/e1000 ]]; then "$fixture/insmod" "$fixture/e1000.ko"; fi
iface=$(ls /sys/class/net | grep -Fxv lo)
[[ $(wc -l <<<"$iface") == 1 ]]
ip link set lo up
ip link set "$iface" up
address=192.168.231.2
if [[ $role == server ]]; then address=192.168.231.1; fi
ip addr add "$address/24" dev "$iface"
[[ -z $(ip route show default) ]]
printf '%s\n' '192.168.231.1 stratum-pilot.test' >> /etc/hosts
export STRATUM_CORE_URL=https://stratum-pilot.test:8092
tar -xzf "$fixture/release.tar.gz" -C "$temp"
cd "$temp"/stratum-linux-*
install -m 0644 "$fixture/ca.pem" "$temp/ca.pem"
export STRATUM_CORE_CA_CERT="$temp/ca.pem"
operator=$(<"$fixture/operator.key")
auth() {
  local bearer=$1 route=$2; shift 2
  printf 'Authorization: Bearer %s\n' "$bearer" |
    curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$route" "$@"
}
status() {
  local bearer=$1 route=$2; shift 2
  printf 'Authorization: Bearer %s\n' "$bearer" |
    curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -sS --max-time 4 -H @- -o /dev/null -w '%{http_code}' "$STRATUM_CORE_URL$route" "$@"
}
cli() { STRATUM_CORE_TOKEN="$operator" /usr/local/bin/stratumctl "$@"; }
wait_groups() {
  local credential=$1
  for _ in {1..170}; do
    if auth "$credential" /v1/groups >/dev/null 2>&1; then return; fi
    sleep .5
  done
  return 1
}
wait_applied() {
  local n=$1
  for _ in {1..100}; do
    if auth "$operator" '/v1/tasks?group=pilot' 2>/dev/null |
       jq -e --argjson n "$n" 'length==$n and all(.[]; .status=="applied" and .attempt==1)' >/dev/null; then return; fi
    sleep .4
  done
  return 1
}

if [[ $role == server ]]; then
  bash install.sh server
  bash postgres/bootstrap-alt.sh --fresh-local-alt-p11
  install -m 0640 -o root -g stratum-server "$fixture/server.key" /etc/stratum/tls/server.key
  install -m 0644 "$fixture/server.pem" /etc/stratum/tls/server.pem
  install -m 0644 "$fixture/ca.pem" /etc/stratum/ca.pem
  sed -i 's/^STRATUM_CORE_BIND=.*/STRATUM_CORE_BIND=192.168.231.1:8092/' /etc/stratum/server.env
  printf '%s\n' 'STRATUM_CORE_PG_ALLOW_PRIVATE_HTTPS=1' >> /etc/stratum/server.env
  systemctl enable --now stratum-server
  admin=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env)
  wait_groups "$admin"
  STRATUM_CORE_TOKEN="$admin" /usr/local/bin/stratumctl group-create pilot
  STRATUM_CORE_TOKEN="$admin" /usr/local/bin/stratumctl group-create control
  jq -R '{id:"agent-vm",group:"pilot",token:.}' "$fixture/agent.key" >"$temp/register-agent.json"
  auth "$admin" /v1/devices -H 'Content-Type: application/json' --data-binary @"$temp/register-agent.json" >/dev/null
  jq -R '{id:"pilot-op",group:"pilot",role:"operator",token:.}' "$fixture/operator.key" >"$temp/register-op.json"
  auth "$admin" /v1/operators -H 'Content-Type: application/json' --data-binary @"$temp/register-op.json" >/dev/null
  [[ $(runuser -u postgres -- psql -X -At --host=/run/stratum-pg --dbname=stratum -c 'SHOW listen_addresses') == '' ]]
  [[ ! -e /var/lib/stratum-server/server.sqlite ]]
  wait_applied 4
  auth "$operator" '/v1/events?group=pilot' | jq -e '
    ([.[]|select(.event=="batch.dispatched" and .actor=="operator/pilot-op")]|length==4) and
    ([.[]|select(.event=="task.leased" and .actor=="agent/agent-vm")]|length==4) and
    ([.[]|select(.event=="task.applied" and .actor=="agent/agent-vm")]|length==4)
  ' >/dev/null
  echo 'PASS: pilot server scoped audit, four distinct batches/results and Unix-socket-only PostgreSQL'
  # Leave enough time for the other guest to read the final persisted result.
  sleep 8
else
  bash install.sh agent
  install -m 0644 "$fixture/ca.pem" /etc/stratum/ca.pem
  cat > /etc/stratum/agent.env <<'AGENT'
STRATUM_CORE_URL=https://stratum-pilot.test:8092
STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
STRATUM_CORE_INVENTORY_GRANT=inventory.read
STRATUM_CORE_PACKAGE_GRANT=package.read
AGENT
  printf 'STRATUM_CORE_AGENT_TOKEN=%s\n' "$(<"$fixture/agent.key")" >>/etc/stratum/agent.env
  chmod 0600 /etc/stratum/agent.env
  [[ ! -e /usr/bin/postgres ]]
  wait_groups "$operator"
  auth "$operator" /v1/groups | jq -e '. == ["pilot"]' >/dev/null
  [[ $(status "$operator" '/v1/tasks?group=control') == 403 ]]
  if curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -sS --max-time 4 \
    'https://192.168.231.1:8092/v1/groups' -o /dev/null 2>"$temp/tls-mismatch"; then
    cert_rc=0
  else
    cert_rc=$?
  fi
  [[ $cert_rc == 60 ]]
  echo 'PASS: separate agent verifies server hostname and its pinned CA; cross-group access denied'
  systemctl start stratum-agent
  cli package-check pilot warmup bash
  wait_applied 1
  systemctl stop stratum-agent
  [[ $(systemctl is-active stratum-agent || true) == inactive ]]
  first=$(cli package-check pilot deferred-bash bash)
  cli inventory pilot deferred-inventory
  [[ $(cli package-check pilot deferred-bash bash) == "$first" ]]
  auth "$operator" '/v1/tasks?group=pilot' | jq -e '
    map([.status,.attempt]) == [["applied",1],["queued",0],["queued",0]] and
    (map(.id)|unique|length)==3
  ' >/dev/null
  echo 'PILOT_AGENT_STOPPED_QUEUE=2'
  systemctl start stratum-agent
  wait_applied 3
  expected=$(LC_ALL=C rpm -q --queryformat '%{EVR}\n' -- bash)
  auth "$operator" '/v1/tasks?group=pilot' | jq -e --arg expected "$expected" '
    (.[1].detail|fromjson|.package=="bash" and .installed and .version==$expected) and
    (.[2].detail|fromjson|.distribution=="altlinux")
  ' >/dev/null
  cli inventory pilot final-audit
  wait_applied 4
  auth "$operator" '/v1/events?group=pilot' | jq -e '
    ([.[]|select(.event=="batch.dispatched")]|length==4) and
    ([.[]|select(.event=="task.applied")]|length==4)
  ' >/dev/null
  printf 'PASS: pilot agent offline queue resumed without duplicate; Bash %s, inventory and audit across guests\n' "$expected"
fi
