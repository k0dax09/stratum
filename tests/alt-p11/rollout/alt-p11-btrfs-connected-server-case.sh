#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $1 == server && $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE /|xargs) == '/dev/vda ext4' ]]
trap 'printf "BTRFS_CONNECTED_SERVER_FAIL=line-%s\n" "$LINENO" >&2' ERR
fixture=/opt/fleet-fixture
if [[ ! -d /sys/module/e1000 ]];then "$fixture/insmod" "$fixture/e1000.ko";fi
ip link set lo up
iface=$(ls /sys/class/net|grep -Fxv lo);[[ $(wc -l <<<"$iface") == 1 ]]
ip addr add 192.168.231.1/32 dev lo
ip link set "$iface" up;ip addr add 192.168.240.1/30 dev "$iface"
[[ -z $(ip route show default) ]]
install -m 0755 /opt/connected-core /usr/local/bin/stratum-core
export STRATUM_CORE_URL=https://stratum-fleet.test:8092 STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
admin=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env)
tmp=$(mktemp -d /tmp/stratum-connected-server.XXXXXX); trap 'rm -rf "$tmp"' EXIT
api(){ printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$1" "${@:2}"; }
status(){ printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -sS --max-time 4 -H @- -o "$tmp/response" -w '%{http_code}' "$STRATUM_CORE_URL$1" "${@:2}"; }
ready(){ for _ in {1..140};do if api /v1/groups >/dev/null 2>&1;then return;fi;sleep .5;done;return 1; }
pg(){ runuser -u postgres -- psql -X --host=/run/stratum-pg --port=5432 --username=postgres --dbname=stratum -v ON_ERROR_STOP=1 "$@"; }
if [[ $(</proc/cmdline) != *stratum_connected_restored=1* ]];then
  # Starting the normal server pulls in the private PostgreSQL service.
  systemctl start stratum-server;ready
  systemctl stop stratum-server
  for schema in rollout-schema-apply.sql rollout-stage-schema-apply.sql rollout-probe-schema-apply.sql recovery-schema-apply.sql;do pg -qf "/opt/registry-schema/$schema";done
  [[ $(pg -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 5 ]]
  started=$(date +%s);systemctl start stratum-server;ready
  sid=$(jq -er '.snapshot_id' /opt/connected-handoff.json);key=$(jq -er '.public_key' /opt/connected-handoff.json)
  [[ $sid =~ ^[0-9a-f]{32}$ && $key =~ ^[0-9a-f]{64}$ ]]
  jq -nc --arg key "$key" '{public_key:$key}' >"$tmp/key"
  [[ $(status /v1/devices/vm-test/recovery-key -X PUT -H 'Content-Type: application/json' --data-binary @"$tmp/key") == 201 ]]
  # No real device changes: test gate fails precisely the new task.applied
  # audit INSERT; the normal report transaction rolls back after real RPM apply.
  pg -qc "ALTER TABLE events ADD CONSTRAINT fixture_deny_connected_report CHECK(event<>'task.applied') NOT VALID"
  jq -nc --arg sid "$sid" '{id:"connected-btrfs",plan:{name:"stratum-rollout-fixture",from_version:"1.0-alt1",version:"2.0-alt1",test:{group:"fleet-test",targets:[{device_id:"vm-test",snapshot_id:$sid}]},pilot:{group:"fleet-pilot",targets:[{device_id:"vm-pilot",snapshot_id:"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]},production:{group:"fleet-production",targets:[{device_id:"vm-production",snapshot_id:"cccccccccccccccccccccccccccccccc"}]}}}' >"$tmp/plan"
  [[ $(status /v1/rollouts -H 'Content-Type: application/json' --data-binary @"$tmp/plan") == 201 ]]
  seen=0;for _ in {1..160};do if api '/v1/devices?group=fleet-test'|jq -e --argjson now "$started" 'length==1 and .[0].id=="vm-test" and (.[0].last_seen_at//0)>=$now' >/dev/null;then seen=1;break;fi;sleep .5;done;[[ $seen == 1 ]]
  api /v1/rollouts/connected-btrfs/stages/test/submit -H 'Content-Type: application/json' --data '{"approve":"test"}' >"$tmp/receipt"
  task=$(jq -er '.task_ids[0]' "$tmp/receipt");[[ $task =~ ^[0-9]+$ ]]
  failed=0; for _ in {1..180};do
     if journalctl -u stratum-server --no-pager -o cat | grep -F 'SQLSTATE 23514' >/dev/null &&
       [[ $(pg -Atc "SELECT status||':'||attempt FROM tasks WHERE id=$task") == leased:1 ]];then failed=1;break;fi
     sleep .5
  done; [[ $failed == 1 ]]
  api /v1/rollouts/connected-btrfs/stop -H 'Content-Type: application/json' --data '{"reason":"fixture lost report"}' |jq -e '.phase=="stopped"' >/dev/null
  jq -nc --argjson id "$task" '{task_id:$id}' >"$tmp/challenge"
  url=/v1/rollouts/connected-btrfs/recovery/challenges
  [[ $(status "$url" -H 'Content-Type: application/json' --data-binary @"$tmp/challenge") == 409 ]]
  pg -qc "ALTER TABLE events DROP CONSTRAINT fixture_deny_connected_report; UPDATE tasks SET lease_until=1 WHERE id=$task"
  [[ $(status "$url" -H 'Content-Type: application/json' --data-binary @"$tmp/challenge") == 201 ]]
  install -m 0600 "$tmp/response" /opt/connected-challenge.json
  jq -e --arg sid "$sid" --argjson id "$task" '.device=="vm-test" and .snapshot_id==$sid and .task_id==$id and .expires_at-.issued_at==300' /opt/connected-challenge.json >/dev/null
  # This ordinary queued job must remain blocked on the restored agent too.
  api /v1/tasks -H 'Content-Type: application/json' -H 'Idempotency-Key: connected-fence-check' --data '{"group":"fleet-test","action":{"type":"device_label","label":"blocked-after-restore"}}' >/dev/null
  echo 'PASS: server issued real snapshot-bound stage, report transaction rejected, stopped expired task and exact recovery challenge persisted'
else
  started=$(date +%s);systemctl start stratum-server;ready
  task=$(jq -er '.task_id' /opt/connected-challenge.json); nonce=$(jq -er '.nonce' /opt/connected-challenge.json)
  [[ $task =~ ^[0-9]+$ && $nonce =~ ^[0-9a-f]{64}$ ]]
  accepted=0;for _ in {1..200};do
    if [[ $(pg -Atc "SELECT count(*) FROM recovery_proofs WHERE nonce='$nonce'") == 1 ]];then accepted=1;break;fi;sleep .5
  done;[[ $accepted == 1 ]]
  pg -Atc "SELECT proof FROM recovery_proofs WHERE nonce='$nonce'" |jq -e --arg sid "$(jq -er .snapshot_id /opt/connected-challenge.json)" '.observation.version=="1.0-alt1" and .observation.rpm_verified and .observation.snapshot_uuid==$sid and .observation.restored_parent_uuid==$sid and (.observation.boot_id|length)==32' >/dev/null
  [[ $(pg -Atc "SELECT count(*) FROM events WHERE event='recovery.proof_verified' AND object='$task'") == 1 ]]
  seen=0;for _ in {1..80};do if api '/v1/devices?group=fleet-test'|jq -e --argjson now "$started" 'length==1 and .[0].id=="vm-test" and (.[0].last_seen_at//0)>=$now' >/dev/null;then seen=1;break;fi;sleep .5;done;[[ $seen == 1 ]]
  api /v1/rollouts/connected-btrfs/recovery |jq -e --argjson id "$task" '.phase=="stopped" and (.tasks|length)==1 and .tasks[0].task_id==$id and .tasks[0].disposition=="uncertain_fenced"' >/dev/null
  api '/v1/tasks?group=fleet-test' |jq -e '[.[]|select(.action.type=="device_label" and .action.label=="blocked-after-restore")]|length==1 and .[0].status=="queued" and .[0].attempt==0' >/dev/null
  echo 'PASS: real Btrfs recovery proof accepted with original vm-test identity and fresh heartbeat, later task still fenced'
  sleep 6
fi
systemctl stop stratum-server
