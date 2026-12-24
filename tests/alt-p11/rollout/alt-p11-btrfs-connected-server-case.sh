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
# e1000 may appear asynchronously after module insertion/udev. Never
# broaden the permitted network topology: wait for exactly one NIC.
iface=""
for _ in {1..80};do
  mapfile -t interfaces < <(ls /sys/class/net|grep -Fxv lo || :)
  (( ${#interfaces[@]} <= 1 )) || exit 1
  if (( ${#interfaces[@]} == 1 ));then iface=${interfaces[0]};break;fi
  sleep .2
done
[[ -n $iface ]] || { echo 'FAIL: private e1000 NIC did not enumerate' >&2;exit 1; }
ip addr add 192.168.231.1/32 dev lo
ip link set "$iface" up;ip addr add 192.168.240.1/30 dev "$iface"
[[ -z $(ip route show default) ]]
install -m 0755 /opt/connected-core /usr/local/bin/stratum-core
install -m 0755 /opt/connected-ctl /usr/local/bin/stratumctl
export STRATUM_CORE_URL=https://stratum-fleet.test:8092 STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
admin=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env)
tmp=$(mktemp -d /tmp/stratum-connected-server.XXXXXX); trap 'rm -rf "$tmp"' EXIT
api(){ printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$1" "${@:2}"; }
status(){ printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -sS --max-time 4 -H @- -o "$tmp/response" -w '%{http_code}' "$STRATUM_CORE_URL$1" "${@:2}"; }
ready(){ for _ in {1..140};do if api /v1/groups >/dev/null 2>&1;then return;fi;sleep .5;done;api /v1/groups >/dev/null;return 1; }
pg(){ runuser -u postgres -- psql -X --host=/run/stratum-pg --port=5432 --username=postgres --dbname=stratum -v ON_ERROR_STOP=1 "$@"; }
cmd=$(</proc/cmdline)
if [[ $cmd != *stratum_connected_restored=1* ]];then
  # Starting the normal server pulls in the private PostgreSQL service.
  systemctl start stratum-server;ready
  systemctl stop stratum-server
  # The synthetic fleet seed may already be at v2–v4. Apply only the
  # sequential missing migrations; the migration scripts reject downgrades.
  version=$(pg -Atc 'SELECT max(version) FROM stratum_schema_migrations')
  [[ $version =~ ^[1-5]$ ]]
  schemas=(rollout-schema-apply.sql rollout-stage-schema-apply.sql rollout-probe-schema-apply.sql recovery-schema-apply.sql recovery-health-schema-apply.sql)
  while (( version < 6 ));do
    pg -qf "/opt/registry-schema/${schemas[version-1]}"
    next=$(pg -Atc 'SELECT max(version) FROM stratum_schema_migrations')
    [[ $next == $((version+1)) ]];version=$next
  done
  [[ $(pg -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 6 ]]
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
  if [[ $cmd == *stratum_connected_health=1* ]];then
    health_nonce=$(jq -er '.nonce' /opt/connected-health-challenge.json)
    [[ $health_nonce =~ ^[0-9a-f]{64}$ ]]
    [[ $(pg -Atc "SELECT count(*) FROM recovery_health_challenges WHERE nonce='$health_nonce' AND recovery_nonce='$nonce'") == 1 ]]
    accepted=0;for _ in {1..220};do
      if [[ $(pg -Atc "SELECT count(*) FROM recovery_health_proofs WHERE nonce='$health_nonce'") == 1 ]];then accepted=1;break;fi;sleep .5
    done;[[ $accepted == 1 ]]
    pg -Atc "SELECT proof FROM recovery_proofs WHERE nonce='$nonce'" >"$tmp/prior.json"
    pg -Atc "SELECT proof FROM recovery_health_proofs WHERE nonce='$health_nonce'" >"$tmp/health.json"
    jq -e --slurpfile prior "$tmp/prior.json" --slurpfile challenge /opt/connected-health-challenge.json '
      .challenge==$challenge[0] and .observation.boot_id!=$prior[0].observation.boot_id
      and (.observation|del(.boot_id))==($prior[0].observation|del(.boot_id))
      and .observation.version=="1.0-alt1" and .observation.rpm_verified
    ' "$tmp/health.json" >/dev/null
    [[ $(pg -Atc "SELECT count(*) FROM events WHERE event='recovery.health_proof_verified' AND object='$task'") == 1 ]]
    [[ $(pg -Atc "SELECT count(*) FROM events WHERE event='recovery.health_challenge_issued' AND object='$task'") == 1 ]]
  fi
  accepted=0;for _ in {1..200};do
    if [[ $(pg -Atc "SELECT count(*) FROM recovery_proofs WHERE nonce='$nonce'") == 1 ]];then accepted=1;break;fi;sleep .5
  done;[[ $accepted == 1 ]]
  pg -Atc "SELECT proof FROM recovery_proofs WHERE nonce='$nonce'" |jq -e --arg sid "$(jq -er .snapshot_id /opt/connected-challenge.json)" '.observation.version=="1.0-alt1" and .observation.rpm_verified and .observation.snapshot_uuid==$sid and .observation.restored_parent_uuid==$sid and (.observation.boot_id|length)==32' >/dev/null
  [[ $(pg -Atc "SELECT count(*) FROM events WHERE event='recovery.proof_verified' AND object='$task'") == 1 ]]
  seen=0;for _ in {1..80};do if api '/v1/devices?group=fleet-test'|jq -e --argjson now "$started" 'length==1 and .[0].id=="vm-test" and (.[0].last_seen_at//0)>=$now' >/dev/null;then seen=1;break;fi;sleep .5;done;[[ $seen == 1 ]]
  api /v1/rollouts/connected-btrfs/recovery |jq -e --argjson id "$task" '.phase=="stopped" and (.tasks|length)==1 and .tasks[0].task_id==$id and .tasks[0].disposition=="uncertain_fenced"' >/dev/null
  api '/v1/tasks?group=fleet-test' |jq -e '[.[]|select(.action.type=="device_label" and .action.label=="blocked-after-restore")]|length==1 and .[0].status=="queued" and .[0].attempt==0' >/dev/null
  if [[ $cmd == *stratum_connected_health=1* ]];then
    [[ $(pg -Atc "SELECT status||':'||attempt FROM tasks WHERE id=$task") == leased:1 ]]
    echo 'PASS: PG18 accepted fresh health proof from same restored root on distinct boot, one durable receipt, original task and queued later work remain fenced'
  else
    echo 'PASS: real Btrfs recovery proof accepted with original vm-test identity and fresh heartbeat, later task still fenced'
    STRATUM_CORE_TOKEN="$admin" /usr/local/bin/stratumctl rollout-health-challenge connected-btrfs "$task" >"$tmp/health-challenge.json"
    restored_uuid=$(pg -Atc "SELECT proof FROM recovery_proofs WHERE nonce='$nonce'"|jq -er '.observation.restored_uuid')
    jq -e --arg nonce "$nonce" --arg uuid "$restored_uuid" --argjson task "$task" '
      .recovery_nonce==$nonce and .restored_uuid==$uuid and .task_id==$task and .attempt==1
      and .device=="vm-test" and .expires_at-.issued_at==120 and .nonce!=$nonce
      and (has("credential")|not)
    ' "$tmp/health-challenge.json" >/dev/null
    install -m 0600 "$tmp/health-challenge.json" /opt/connected-health-challenge.json
    [[ $(pg -Atc 'SELECT count(*) FROM recovery_health_proofs') == 0 ]]
    echo 'PASS: administrator stock CLI issued fresh V6 health challenge for exact accepted recovery proof, no fence change'
  fi
  sleep 6
fi
systemctl stop stratum-server
