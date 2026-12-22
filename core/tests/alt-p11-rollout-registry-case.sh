#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $1 == server && $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
trap 'printf "ROLLOUT_REGISTRY_FAIL=line-%s\n" "$LINENO" >&2' ERR
[[ $(ls /sys/class/net) == lo ]]
ip link set lo up
ip addr add 192.168.231.1/32 dev lo
install -m 0755 /opt/rollout-core /usr/local/bin/stratum-core
export STRATUM_CORE_URL=https://stratum-fleet.test:8092 STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
admin=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env)
export STRATUM_CORE_TOKEN="$admin"
tmp=$(mktemp -d /tmp/rollout-registry.XXXXXX);trap 'rm -rf "$tmp"' EXIT
api(){ printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$1" "${@:2}"; }
status(){ printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -sS --max-time 4 -H @- -o "$tmp/response" -w '%{http_code}' "$STRATUM_CORE_URL$1" "${@:2}"; }
ready(){ for _ in {1..100};do if api /v1/groups >/dev/null 2>&1;then return;fi;sleep .5;done;return 1; }
pg(){ runuser -u postgres -- psql -X --host=/run/stratum-pg --port=5432 --username=postgres --dbname=stratum -v ON_ERROR_STOP=1 "$@"; }
systemctl start stratum-server;ready
[[ $(status /v1/rollouts/new-plan) == 503 ]]
api /v1/groups > "$tmp/groups.before"
[[ $(pg -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 1 ]]
# Active server blocks the explicit migration, with v1 unchanged.
if pg -qf /opt/registry-schema/rollout-schema-apply.sql >"$tmp/running.log" 2>&1;then exit 1;fi
grep -Fq 'stop Stratum before upgrading its schema' "$tmp/running.log"
[[ $(pg -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 1 ]]
systemctl stop stratum-server
pg -qf /opt/registry-schema/rollout-schema-apply.sql
pg -qf /opt/registry-schema/rollout-schema-apply.sql
[[ $(pg -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 2 ]]
systemctl start stratum-server;ready
api /v1/groups | diff -u "$tmp/groups.before" -
echo 'PASS: v1 ordinary API preserved; online upgrade refused; offline explicit v2 upgrade replay safe'
for stage in test pilot production;do
  group="registry-$stage";stratumctl group-create "$group" >/dev/null
  stratumctl packages-set "$group" fixture >/dev/null
  jq -nc --arg id "$stage-pc" --arg group "$group" --arg token "$(openssl rand -hex 32)" '{id:$id,group:$group,token:$token}' >"$tmp/agent.json"
  api /v1/devices -H 'Content-Type: application/json' --data-binary @"$tmp/agent.json" >/dev/null
done
jq -nc '{id:"registry-fixture",plan:{name:"fixture",from_version:"1.0-alt1",version:"2.0-alt1",test:{group:"registry-test",targets:[{device_id:"test-pc",snapshot_id:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]},pilot:{group:"registry-pilot",targets:[{device_id:"pilot-pc",snapshot_id:"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]},production:{group:"registry-production",targets:[{device_id:"production-pc",snapshot_id:"cccccccccccccccccccccccccccccccc"}]}}}' > "$tmp/plan.json"
[[ $(status /v1/rollouts -H 'Content-Type: application/json' --data-binary @"$tmp/plan.json") == 201 ]]
cp "$tmp/response" "$tmp/created"
jq -e '.phase=="open" and .id=="registry-fixture"' "$tmp/created" >/dev/null
[[ $(status /v1/rollouts -H 'Content-Type: application/json' --data-binary @"$tmp/plan.json") == 200 ]]
diff -u "$tmp/created" "$tmp/response"
jq '.plan.version="3.0-alt1"' "$tmp/plan.json" > "$tmp/wrong"
[[ $(status /v1/rollouts -H 'Content-Type: application/json' --data-binary @"$tmp/wrong") == 409 ]]
api /v1/rollouts/registry-fixture/stop -H 'Content-Type: application/json' --data '{"reason":"fixture stop"}' > "$tmp/stopped"
jq -e '.phase=="stopped" and .reason=="fixture stop"' "$tmp/stopped" >/dev/null
systemctl restart stratum-server;ready
api /v1/rollouts/registry-fixture | diff -u "$tmp/stopped" -
api /v1/rollouts/registry-fixture/stop -H 'Content-Type: application/json' --data '{"reason":"must not replace"}' | diff -u "$tmp/stopped" -
for stage in test pilot production;do
  api "/v1/tasks?group=registry-$stage"|jq -e 'length==0' >/dev/null
  api "/v1/events?group=registry-$stage"|jq -e '[.[]|select(.event=="rollout.created" or .event=="rollout.stopped")]|length==2' >/dev/null
done
echo 'PASS: immutable rollout registration and permanent stop persisted across server restart; no tasks dispatched'
systemctl stop stratum-server
# Upgrade to v5 only with the server stopped; the current runtime role must
# still read the existing stopped plan and all previous ordinary APIs.
pg -qf /opt/registry-schema/rollout-stage-schema-apply.sql
pg -qf /opt/registry-schema/rollout-probe-schema-apply.sql
systemctl start stratum-server;ready
if pg -qf /opt/registry-schema/recovery-schema-apply.sql >"$tmp/running-v5.log" 2>&1;then exit 1;fi
grep -Fq 'stop Stratum before upgrading its schema' "$tmp/running-v5.log"
[[ $(pg -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 4 ]]
systemctl stop stratum-server
pg -qf /opt/registry-schema/recovery-schema-apply.sql
pg -qf /opt/registry-schema/recovery-schema-apply.sql
[[ $(pg -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 5 ]]
[[ $(pg -Atc "SELECT has_table_privilege('stratum_app','recovery_proofs','SELECT,INSERT') AND NOT has_table_privilege('stratum_app','recovery_proofs','UPDATE,DELETE')") == t ]]
systemctl start stratum-server;ready
api /v1/rollouts/registry-fixture | diff -u "$tmp/stopped" -
api /v1/rollouts/registry-fixture/recovery | jq -e '.phase=="stopped" and (.tasks|length==0)' >/dev/null
[[ $(pg -Atc 'SELECT count(*) FROM recovery_proofs') == 0 ]]
for stage in test pilot production;do api "/v1/tasks?group=registry-$stage"|jq -e 'length==0' >/dev/null;done
echo 'PASS: explicit v5 recovery schema refuses online upgrade, accepts stopped migration and preserves stopped plan; runtime role append-only, no tasks or proof'
key=$(printf 'ab%.0s' {1..32}); other=$(printf 'cd%.0s' {1..32})
jq -nc --arg key "$key" '{public_key:$key}' >"$tmp/recovery-key"
jq -nc --arg key "$other" '{public_key:$key}' >"$tmp/other-key"
[[ $(status /v1/devices/test-pc/recovery-key -X PUT -H 'Content-Type: application/json' --data-binary @"$tmp/recovery-key") == 201 ]]
cp "$tmp/response" "$tmp/registered-key"
[[ $(status /v1/devices/pilot-pc/recovery-key -X PUT -H 'Content-Type: application/json' --data-binary @"$tmp/recovery-key") == 409 ]]
[[ $(status /v1/devices/test-pc/recovery-key -X PUT -H 'Content-Type: application/json' --data-binary @"$tmp/other-key") == 409 ]]
systemctl restart stratum-server;ready
[[ $(status /v1/devices/test-pc/recovery-key -X PUT -H 'Content-Type: application/json' --data-binary @"$tmp/recovery-key") == 200 ]]
diff -u "$tmp/registered-key" "$tmp/response"
api /v1/rollouts/registry-fixture | diff -u "$tmp/stopped" -
[[ $(pg -Atc "SELECT count(*) FROM events WHERE event='recovery.key_registered'") == 1 ]]
[[ $(pg -Atc 'SELECT count(*) FROM recovery_challenges') == 0 ]]
[[ $(pg -Atc 'SELECT count(*) FROM recovery_proofs') == 0 ]]
for stage in test pilot production;do api "/v1/tasks?group=registry-$stage"|jq -e 'length==0' >/dev/null;done
echo 'PASS: recovery key admin registration, duplicate/rotation denied, persisted after restart, one audit and no task mutation'
systemctl stop stratum-server
