#!/usr/bin/env bash
# Real server + real agent client, one disposable ALT p11 guest.
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' && $(ls /sys/class/net) == lo ]]
tmp=$(mktemp -d /tmp/stratum-d3-gate.XXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
trap 'printf "D3_GATE_FAIL=line-%s\n" "$LINENO" >&2' ERR
cd "$tmp"
python3 /opt/test_rollout.py -v
systemctl stop stratum-agent
systemctl start stratum-server
export STRATUM_CORE_URL=https://127.0.0.1:8092 STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
admin=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env)
[[ $admin =~ ^[A-Fa-f0-9]{64}$ ]]
export STRATUM_TOKEN="$admin"
api() { printf 'Authorization: Bearer %s\n' "$admin" | curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$1"; }
ctl() { STRATUM_CORE_TOKEN="$admin" /usr/bin/stratumctl "$@"; }
for _ in {1..40}; do if api /v1/groups >/dev/null 2>&1; then break; fi; sleep .25; done
api /v1/groups >/dev/null
for role in test pilot production control; do
  ctl group-create "d3-$role"
  ctl packages-set "d3-$role" stratum-rollout-fixture
  db="/var/lib/stratum-agent/d3-$role/device.sqlite"
  install -d -m 0700 -o stratum-agent -g stratum-agent "$(dirname "$db")"
  ctl invite "d3-$role" "d3-$role-pc" | runuser -u stratum-agent -- env -i PATH=/usr/bin:/bin STRATUM_CORE_URL="$STRATUM_CORE_URL" STRATUM_CORE_CA_CERT="$STRATUM_CORE_CA_CERT" STRATUM_CORE_AGENT_DB="$db" /usr/bin/stratum-core agent-enroll
done
cat > plan.json <<'PLAN'
{"versions":{"stratum-rollout-fixture":"1.0-alt1"},"test":{"group":"d3-test","devices":["d3-test-pc"]},"pilot":{"group":"d3-pilot","devices":["d3-pilot-pc"]},"production":{"group":"d3-production","devices":["d3-production-pc"]}}
PLAN
rollout() { python3 /opt/rollout.py --state "$tmp/state.json" "$@"; }
rollout init "$tmp/plan.json" --server "$STRATUM_CORE_URL" --ca-cert "$STRATUM_CORE_CA_CERT"
# Enrolled but never polled. Preflight must reject and create no task.
if rollout submit test --approve test > "$tmp/offline.log" 2>&1; then cat "$tmp/offline.log"; exit 1; fi
cat "$tmp/offline.log"
grep -Fq 'offline or missing heartbeat' "$tmp/offline.log"
api '/v1/tasks?group=d3-test' | jq -e 'length==0' >/dev/null
echo 'PASS: offline preflight created no task'
agent_once() {
  runuser -u stratum-agent -- env -i PATH=/usr/bin:/bin STRATUM_CORE_URL="$STRATUM_CORE_URL" STRATUM_CORE_CA_CERT="$STRATUM_CORE_CA_CERT" STRATUM_CORE_AGENT_DB=/var/lib/stratum-agent/d3-test/device.sqlite /usr/bin/stratum-core agent-once
}
agent_once
rollout submit test --approve test
agent_once
# Deliberately absent package.install grant; actual real agent reports failure.
api '/v1/tasks?group=d3-test' | jq -e 'length==1 and .[0].device=="d3-test-pc" and .[0].status=="failed" and .[0].attempt==1 and .[0].detail=="package.install is not granted"' >/dev/null
if rollout check test > "$tmp/canary.log" 2>&1; then cat "$tmp/canary.log"; exit 1; fi
cat "$tmp/canary.log"
grep -Fq 'failed' "$tmp/canary.log"
for role in pilot production; do
  if rollout submit "$role" --approve "$role" > "$tmp/$role.log" 2>&1; then cat "$tmp/$role.log"; exit 1; fi
  cat "$tmp/$role.log"
  grep -Fq 'test is not verified' "$tmp/$role.log"
done
for role in pilot production control; do api "/v1/tasks?group=d3-$role" | jq -e 'length==0' >/dev/null; done
api '/v1/events?group=d3-test' | jq -e 'any(.[]; .event=="task.failed")' >/dev/null
! rpm -q stratum-rollout-fixture
[[ ! -e /usr/share/stratum-rollout-fixture/marker ]]
echo 'PASS: actual denied canary blocks pilot and production; control has no task; audit recorded failure'
