#!/usr/bin/env bash
# Separate disposable ALT p11 guests, point-to-point Unix-socket NICs only.
set -Eeuo pipefail
umask 077
role=${1:?role required}
[[ $role == server || $role == test || $role == pilot || $role == production || $role == control ]]
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
trap 'printf "D3_FLEET_FAIL=%s:line-%s\n" "$role" "$LINENO" >&2' ERR
fixture=/opt/fleet-fixture
tmp=$(mktemp -d /tmp/stratum-fleet.XXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
if [[ ! -d /sys/module/e1000 ]]; then "$fixture/insmod" "$fixture/e1000.ko"; fi
ip link set lo up
roles=(test pilot production control)
if [[ $role == server ]]; then
  ip addr add 192.168.231.1/32 dev lo
  for i in 0 1 2 3; do
    mac=$(printf '52:54:00:44:00:%02x' "$((i+1))")
    iface=$(for p in /sys/class/net/*; do [[ $(cat "$p/address") == "$mac" ]] && basename "$p" || :; done)
    [[ -n $iface ]]; ip link set "$iface" up
    ip addr add "192.168.$((240+i)).1/30" dev "$iface"
  done
else
  idx=; for i in 0 1 2 3; do [[ ${roles[i]} == "$role" ]] && idx=$i || :; done
  [[ -n $idx ]]
  iface=$(ls /sys/class/net | grep -Fxv lo)
  [[ $(wc -l <<<"$iface") == 1 ]]
  ip link set "$iface" up
  ip addr add "192.168.$((240+idx)).2/30" dev "$iface"
  ip route add 192.168.231.1/32 via "192.168.$((240+idx)).1" dev "$iface"
fi
[[ -z $(ip route show default) ]]
printf '%s\n' '192.168.231.1 stratum-fleet.test' >> /etc/hosts
export STRATUM_CORE_URL=https://stratum-fleet.test:8092
export STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
tar -xzf "$fixture/release.tar.gz" -C "$tmp"
cd "$tmp"/stratum-linux-*
if [[ $role == server ]]; then
  bash install.sh server
  install -m 0755 "$fixture/stratum-core" /usr/local/bin/stratum-core
  bash postgres/bootstrap-alt.sh --fresh-local-alt-p11
  install -m 0640 -o root -g stratum-server "$fixture/server.key" /etc/stratum/tls/server.key
  install -m 0644 "$fixture/server.pem" /etc/stratum/tls/server.pem
  install -m 0644 "$fixture/ca.pem" /etc/stratum/ca.pem
  sed -i 's/^STRATUM_CORE_BIND=.*/STRATUM_CORE_BIND=192.168.231.1:8092/' /etc/stratum/server.env
  printf '%s\n' 'STRATUM_CORE_PG_ALLOW_PRIVATE_HTTPS=1' >> /etc/stratum/server.env
  systemctl start stratum-server
  admin=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env)
  export STRATUM_TOKEN="$admin"
  api() { printf 'Authorization: Bearer %s\n' "$admin" | curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$1" "${@:2}"; }
  ctl() { STRATUM_CORE_TOKEN="$admin" /usr/local/bin/stratumctl "$@"; }
  for _ in {1..120}; do if api /v1/groups >/dev/null 2>&1; then break; fi; sleep .5; done
  api /v1/groups >/dev/null
  for stage in "${roles[@]}"; do
    ctl group-create "fleet-$stage"
    ctl packages-set "fleet-$stage" stratum-rollout-fixture
    jq -R --arg stage "$stage" '{id:("vm-"+$stage),group:("fleet-"+$stage),token:.}' "$fixture/$stage.key" > "$tmp/register.json"
    api /v1/devices -H 'Content-Type: application/json' --data-binary @"$tmp/register.json" >/dev/null
  done
  # Each physical VM has its own heartbeat and credentials. Wait before submitting any job.
  for _ in {1..160}; do
    ready=1
    for stage in "${roles[@]}"; do
      if ! api "/v1/devices?group=fleet-$stage" | jq -e --arg id "vm-$stage" 'length==1 and .[0].id==$id and (.[0].last_seen_at|type)=="number"' >/dev/null; then ready=0; fi
    done
    [[ $ready == 1 ]] && break; sleep .5
  done
  [[ $ready == 1 ]]
  sleep 4
  cat > "$tmp/plan.json" <<'PLAN'
{"versions":{"stratum-rollout-fixture":"1.0-alt1"},"test":{"group":"fleet-test","devices":["vm-test"]},"pilot":{"group":"fleet-pilot","devices":["vm-pilot"]},"production":{"group":"fleet-production","devices":["vm-production"]}}
PLAN
  rollout() { python3 "$fixture/rollout.py" --state "$tmp/state.json" "$@"; }
  rollout init "$tmp/plan.json" --server "$STRATUM_CORE_URL" --ca-cert "$STRATUM_CORE_CA_CERT" --exact
  if rollout submit pilot --approve pilot > "$tmp/early.log" 2>&1; then cat "$tmp/early.log"; exit 1; fi
  grep -Fq 'test is not verified' "$tmp/early.log"
  echo 'PASS: fleet blocks pilot before test has been verified'
  for stage in test pilot production; do
    rollout submit "$stage" --approve "$stage"
    verified=0
    for _ in {1..120}; do
      if rollout check "$stage" > "$tmp/check.log" 2>&1; then verified=1; break; fi
      if grep -Fq ': failed' "$tmp/check.log"; then break; fi
      sleep .5
    done
    cat "$tmp/check.log"; [[ $verified == 1 ]]
    api "/v1/tasks?group=fleet-$stage" | jq -e --arg id "vm-$stage" 'length==1 and .[0].device==$id and .[0].status=="applied" and .[0].attempt==1 and .[0].action.type=="package_list_install_exact" and .[0].action.packages[0].version=="1.0-alt1" and (.[0].detail|fromjson|.[0].installed and .[0].version=="1.0-alt1")' >/dev/null
    api "/v1/events?group=fleet-$stage" | jq -e '[.[]|select(.event=="task.applied")]|length==1' >/dev/null
    case $stage in
      test) api '/v1/tasks?group=fleet-pilot' | jq -e 'length==0' >/dev/null; api '/v1/tasks?group=fleet-production' | jq -e 'length==0' >/dev/null;;
      pilot) api '/v1/tasks?group=fleet-production' | jq -e 'length==0' >/dev/null;;
    esac
    echo "PASS: verified exact staged installation $stage"
  done
  api '/v1/tasks?group=fleet-control' | jq -e 'length==0' >/dev/null
  echo 'PASS: all three distinct target guests verified, control received no task'
  sleep 5
  systemctl stop stratum-server
else
  bash install.sh agent
  install -m 0755 "$fixture/stratum-core" /usr/local/bin/stratum-core
  install -m 0644 "$fixture/ca.pem" /etc/stratum/ca.pem
  cat >/etc/stratum/agent.env <<'AGENT'
STRATUM_CORE_URL=https://stratum-fleet.test:8092
STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
STRATUM_CORE_PACKAGE_GRANT=package.read
STRATUM_CORE_PACKAGE_INSTALL_GRANT=package.install
STRATUM_CORE_PACKAGE_INSTALL_ALLOWLIST=stratum-rollout-fixture
AGENT
  printf '%s\n' "STRATUM_CORE_AGENT_TOKEN=$(<"$fixture/agent.key")" >>/etc/stratum/agent.env
  chmod 0600 /etc/stratum/agent.env
  ! rpm -q stratum-rollout-fixture
  # Explicit fixture-only local authority; helper has separate root identity and private network.
  root=/var/lib/stratum-package-helper-experiment
  artifact=stratum-rollout-fixture-1.0-alt1.noarch.rpm
  fp=$(cat "$fixture/expected-fingerprint")
  [[ $fp =~ ^[0-9A-Fa-f]{40}$ && $(cat "$fixture/repo/FINGERPRINT") == "$fp" ]]
  install -d -m 0700 "$root" "$root/trust" "$root/verify"
  install -m 0600 "$fixture/repo/noarch/RPMS.classic/$artifact" "$root/$artifact"
  gpg --homedir "$root/trust" --batch --import "$fixture/repo/public.asc"
  actual=$(gpg --homedir "$root/trust" --batch --with-colons --fingerprint | awk -F: '$1=="fpr"{print $10;exit}')
  [[ $actual == "$fp" ]]
  rpm --dbpath "$root/verify" --initdb
  rpm --dbpath "$root/verify" --import "$fixture/repo/public.asc"
  rpm --import "$fixture/repo/public.asc"
  digest=$(sha256sum "$root/$artifact" | cut -d' ' -f1)
  printf 'stratum-rollout-fixture\t1.0-alt1\t%s\t%s\t%s\n' "$artifact" "$digest" "$fp" > "$root/policy.tsv"
  install -m 0755 "$fixture/helper" /opt/d3-package-helper
  cat > /etc/systemd/system/stratum-package-helper-experiment.socket <<'UNIT'
[Unit]
Description=Guest-only fleet D3 helper socket
[Socket]
ListenStream=/run/stratum-package-helper.sock
SocketUser=root
SocketGroup=stratum-agent
SocketMode=0660
Accept=yes
MaxConnections=4
UNIT
  cat > /etc/systemd/system/stratum-package-helper-experiment@.service <<'UNIT'
[Unit]
Description=Guest-only D3 helper per connection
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
PrivateNetwork=yes
TimeoutStartSec=120
UNIT
  systemctl daemon-reload
  systemctl start stratum-package-helper-experiment.socket
  # Wait for server listener; register API has no external dependency.
  ready=0; for _ in {1..160}; do
    if [[ $(curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -s --max-time 2 -o /dev/null -w '%{http_code}' "$STRATUM_CORE_URL/v1/groups") == 401 ]]; then ready=1; break; fi
    sleep .5
  done
  [[ $ready == 1 ]]
  # An early boot may race registration; restart only this test service until it stays active.
  for _ in {1..15}; do
    systemctl reset-failed stratum-agent || :
    systemctl start stratum-agent || :
    sleep 4
    if systemctl is-active --quiet stratum-agent; then break; fi
  done
  systemctl is-active --quiet stratum-agent
  [[ $(systemctl show stratum-agent -p User --value) == stratum-agent ]]
  agent_pid=$(systemctl show stratum-agent -p MainPID --value)
  [[ $(awk '/^Uid:/{print $2}' "/proc/$agent_pid/status") == $(id -u stratum-agent) && $(id -u stratum-agent) != 0 ]]
  echo "D3_AGENT_ACTIVE=$role:nonroot"
  # Previous stages must continue sending heartbeats until the server has completed production.
  misses=0; ended=0
  for _ in {1..220}; do
    if curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -s --max-time 2 -o /dev/null "$STRATUM_CORE_URL/v1/groups"; then misses=0; else misses=$((misses+1)); fi
    if (( misses >= 5 )); then ended=1; break; fi
    sleep 1
  done
  [[ $ended == 1 ]]
  if [[ $role == control ]]; then
    ! rpm -q stratum-rollout-fixture
    [[ ! -e /usr/share/stratum-rollout-fixture/marker ]]
    echo 'PASS: control VM unchanged (no package, no marker)'
  else
    [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-1.0-alt1.noarch ]]
    grep -Fxq STRATUM_D3_FIXTURE_V1 /usr/share/stratum-rollout-fixture/marker
    echo "PASS: separate $role VM installed exact fixture by nonroot stock agent"
  fi
  systemctl stop stratum-agent stratum-package-helper-experiment.socket
fi
