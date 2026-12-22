#!/usr/bin/env bash
set -euo pipefail
umask 077
: "${STRATUM_PG_FIXTURE_DIR:?}"
work=$STRATUM_PG_FIXTURE_DIR
backend=${3:-postgres}
[[ $backend == postgres || $backend == sqlite || $backend == core-postgres ]]
server_bin=$1
trace=${STRATUM_PARITY_TRACE:-}
record() { if [[ -n $trace ]]; then printf '%s\n' "$1" >> "$trace"; fi; }
export PGPASSWORD=$STRATUM_PG_TEST_PASSWORD
psql() { "$STRATUM_PG_BINDIR/psql" -X -v ON_ERROR_STOP=1 --dbname=stratum_experiment "$@"; }
operator=$(openssl rand -hex 32); invite=$(openssl rand -hex 32); expired=$(openssl rand -hex 32); stranger=$(openssl rand -hex 32)
hash() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }
if [[ $backend == postgres ]]; then
psql -qf /opt/schema.sql
psql -q -v "op_hash=$(hash "$operator")" -v "invite_hash=$(hash "$invite")" -v "expired_hash=$(hash "$expired")" <<'SQL'
INSERT INTO groups VALUES ('lab'), ('control');
INSERT INTO identities VALUES (decode(:'op_hash','hex'),'lab-op','operator','lab');
INSERT INTO invitations(digest,device_id,group_id,expires_at)
VALUES (decode(:'invite_hash','hex'),'lab-pc','lab',floor(extract(epoch FROM clock_timestamp()))::bigint+300),
       (decode(:'expired_hash','hex'),'expired-pc','lab',floor(extract(epoch FROM clock_timestamp()))::bigint-1);
SQL
fi
cd "$work"
tls=$(mktemp -d /tmp/stratum-pg-tls.XXXXXX)
pushd "$tls" >/dev/null
openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj '/CN=Stratum test CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' \
  -keyout ca.key -out ca.pem 2>/dev/null
openssl req -new -newkey rsa:2048 -noenc -subj /CN=localhost \
  -addext subjectAltName=IP:127.0.0.1 -keyout server.key -out server.csr 2>/dev/null
openssl x509 -req -days 1 -copy_extensions copy -in server.csr -CA ca.pem \
  -CAkey ca.key -CAcreateserial -out server.pem 2>/dev/null
popd >/dev/null
cd "$tls"
export STRATUM_CORE_TLS_CERT="$tls/server.pem" STRATUM_CORE_TLS_KEY="$tls/server.key"
export STRATUM_CORE_URL=https://127.0.0.1:4986 STRATUM_CORE_CA_CERT="$tls/ca.pem"
admin=$(openssl rand -hex 32)
core_pg_env() {
  core_pg_vars=(STRATUM_CORE_BACKEND=postgres STRATUM_CORE_BIND=127.0.0.1:4986
    STRATUM_CORE_ADMIN_TOKEN="${1:-$admin}" STRATUM_CORE_DB="$work/no-fallback.sqlite"
    STRATUM_CORE_PG_SOCKET_DIR="$work/socket" STRATUM_CORE_PG_DATABASE=stratum_experiment
    STRATUM_CORE_PG_USER=stratum_experiment STRATUM_CORE_PG_PASSWORD="${2:-$STRATUM_PG_TEST_PASSWORD}")
}
core_pg() {
  core_pg_env "$@"
  env "${core_pg_vars[@]}" "$server_bin" server
}
rejected_start() {
  local message=$1;shift
  if "$@" >"$tls/startup.log" 2>&1; then
    echo 'FAIL: invalid PostgreSQL startup unexpectedly succeeded' >&2; return 1
  fi
  grep -Fq "$message" "$tls/startup.log"
  ! grep -q 'listening on' "$tls/startup.log"
  [[ ! -e "$work/no-fallback.sqlite" ]]
}
if [[ $backend == core-postgres ]]; then
  rejected_start 'STRATUM_CORE_PG_SOCKET_DIR is required' \
    env -u STRATUM_CORE_PG_SOCKET_DIR STRATUM_CORE_BACKEND=postgres STRATUM_CORE_BIND=127.0.0.1:4986 \
    STRATUM_CORE_ADMIN_TOKEN="$admin" STRATUM_CORE_DB="$work/no-fallback.sqlite" "$server_bin" server
  rejected_start 'PostgreSQL schema v1 is missing or incompatible' core_pg
  psql -qf /opt/schema.sql
  rejected_start 'PostgreSQL connection or authentication failed' core_pg "$admin" invalid-fixture-password
  echo 'PASS: missing configuration, schema and bad credentials refused before listen; no SQLite fallback'
fi
start_server() {
  if [[ $backend == sqlite ]]; then
    env -u STRATUM_PG_TEST_PASSWORD -u PGPASSWORD STRATUM_CORE_BIND=127.0.0.1:4986 \
      STRATUM_CORE_ADMIN_TOKEN="$admin" STRATUM_CORE_DB="$work/parity.sqlite" "$server_bin" server &
  elif [[ $backend == core-postgres ]]; then
    core_pg_env
    env "${core_pg_vars[@]}" "$server_bin" server &
  else
    "$server_bin" &
  fi
  server=$!
}
stop_server() { kill "$server" 2>/dev/null || true; wait "$server" || true; }
cleanup() { stop_server; rm -rf -- "$tls"; }
start_server
trap cleanup EXIT
http() {
  local token=$1 route=$2; shift 2
  printf 'Authorization: Bearer %s\n' "$token" |
    curl -q --noproxy '*' --cacert "$tls/ca.pem" -sS --max-time 5 -H @- \
      -o "$tls/response.json" -w '%{http_code}' "$STRATUM_CORE_URL$route" "$@"
}
wait_ready() {
  local token=$1 route=$2
  for _ in {1..40}; do
    if [[ $(http "$token" "$route" 2>/dev/null) == 200 ]]; then return; fi
    sleep .1
  done
  echo "FAIL: $backend server did not become ready" >&2
  return 1
}
post_json() { http "$1" "$2" -H 'Content-Type: application/json' -d "$3"; }
if [[ $backend != postgres ]]; then
  wait_ready "$admin" /v1/groups
  for group in lab control; do
    if [[ ${STRATUM_NORMAL_SERVER_PARITY:-} == 1 ]]; then
      STRATUM_CORE_TOKEN="$admin" /opt/stratumctl group-create "$group"
    else
      [[ $(post_json "$admin" /v1/groups "{\"id\":\"$group\"}") == 201 ]]
    fi
  done
  [[ $(post_json "$admin" /v1/operators "$(jq -cn --arg token "$operator" '{id:"lab-op",group:"lab",role:"operator",token:$token}')") == 201 ]]
  issue() {
    [[ $(post_json "$admin" /v1/invitations "$(jq -cn --arg device "$1" --argjson ttl "$2" '{device:$device,group:"lab",ttl_seconds:$ttl}')") == 201 ]] || return 1
    jq -er .token response.json
  }
  if [[ ${STRATUM_NORMAL_SERVER_PARITY:-} == 1 ]]; then
    invite=$(STRATUM_CORE_TOKEN="$admin" /opt/stratumctl invite lab lab-pc 300)
  else
    invite=$(issue lab-pc 300)
  fi
  expired=$(issue expired-pc 1)
  sleep 1.1
fi
wait_ready "$operator" '/v1/tasks?group=lab'
[[ $(http "$stranger" '/v1/tasks?group=lab') == 401 ]]
[[ $(http "$operator" '/v1/tasks?group=control') == 403 ]]
[[ $(http "$operator" '/v1/agent/claim' -X POST) == 403 ]]
agent_run() {
  env -u STRATUM_PG_TEST_PASSWORD -u PGPASSWORD -u STRATUM_CORE_TLS_KEY     -u STRATUM_CORE_AGENT_TOKEN STRATUM_CORE_AGENT_DB="$tls/$1" "${@:2}"
}
expect_enrollment_denied() {
  local token=$1 db=$2
  if printf '%s\n' "$token" | agent_run "$db" "$agent_bin" agent-enroll 2>"$tls/enroll-error"; then
    echo 'invalid invitation was accepted' >&2; exit 1
  fi
  grep -q 'enrollment rejected: 401' "$tls/enroll-error"
}
agent_bin=$2
expect_enrollment_denied "$stranger" wrong.sqlite
expect_enrollment_denied "$expired" expired.sqlite
printf '%s\n' "$invite" | agent_run native-agent.sqlite "$agent_bin" agent-enroll
expect_enrollment_denied "$invite" replay.sqlite
[[ $(http "$operator" '/v1/devices?group=lab') == 200 ]]
jq -e 'map(.id) == ["lab-pc"]' response.json >/dev/null
record 'enrollment=native; bad/expired/replay=401; devices=lab-pc; unknown=401; cross-group=403; operator-claim=403'
echo 'PASS: native TLS invitation enrolled; unknown, expired and replay with another key rejected'
if [[ $backend == postgres ]]; then
  bad='{"group":"lab","action":{"type":"package_list_install","packages":["bash"]}}'
  [[ $(http "$operator" /v1/tasks -H 'Content-Type: application/json' -H 'Idempotency-Key: forbidden' -d "$bad") == 422 ]]
fi
body='{"group":"lab","action":{"type":"package_check","package":"bash"}}'
[[ $(http "$operator" /v1/tasks -H 'Content-Type: application/json' -H 'Idempotency-Key: real-rpm' -d "$body") == 201 ]]
batch=$(cat response.json)
[[ $(http "$operator" /v1/tasks -H 'Content-Type: application/json' -H 'Idempotency-Key: real-rpm' -d "$body") == 200 ]]
[[ $(cat response.json) == "$batch" ]]
[[ $(http "$operator" /v1/tasks -H 'Content-Type: application/json' -H 'Idempotency-Key: real-rpm' -d "${body/bash/coreutils}") == 409 ]]
record 'dispatch=201; same-key/same-action=200,same-ids; same-key/changed-action=409'
[[ $(http "$operator" '/v1/tasks?group=lab') == 200 ]]
jq -e 'length==1 and .[0].status=="queued"' response.json >/dev/null
STRATUM_CORE_PACKAGE_GRANT=package.read agent_run native-agent.sqlite "$agent_bin" agent-once
expected=$(LC_ALL=C rpm -q --queryformat '%{EVR}\n' -- bash)
[[ $(http "$operator" '/v1/tasks?group=lab') == 200 ]]
jq -e --arg expected "$expected" '
  length==1 and .[0].status=="applied" and .[0].attempt==1 and
  (.[0].detail | fromjson | .package=="bash" and .installed==true and .version==$expected)
' response.json >/dev/null
[[ $(http "$operator" /v1/tasks -H 'Content-Type: application/json' -H 'Idempotency-Key: real-no-grant' -d "$body") == 201 ]]
(
  unset STRATUM_CORE_PACKAGE_GRANT
  agent_run native-agent.sqlite "$agent_bin" agent-once
)
[[ $(http "$operator" '/v1/tasks?group=lab&after=1') == 200 ]]
jq -e 'length==1 and .[0].status=="failed" and .[0].attempt==1 and .[0].detail=="package.read is not granted"' response.json >/dev/null
record "queue=queued,applied:1:bash=$expected,failed:1:no-package-read"
if [[ ${STRATUM_NORMAL_SERVER_PARITY:-} == 1 ]]; then
  STRATUM_CORE_TOKEN="$operator" /opt/stratumctl inventory lab real-inventory
  STRATUM_CORE_INVENTORY_GRANT=inventory.read agent_run native-agent.sqlite "$agent_bin" agent-once
  [[ $(http "$operator" '/v1/devices/lab-pc?group=lab') == 200 ]]
  jq -e '.last_inventory.distribution == "altlinux" and (.last_inventory | type=="object")' response.json >/dev/null
  record 'inventory=native ALT p11'
fi
if [[ -n $trace ]]; then
  stop_server
  if [[ $backend == core-postgres ]]; then
    rejected_start 'admin token is already assigned to an identity' core_pg "$operator"
  fi
  start_server
  wait_ready "$operator" '/v1/tasks?group=lab'
  if [[ ${STRATUM_NORMAL_SERVER_PARITY:-} == 1 ]]; then
    jq -e 'map([.status,.attempt]) == [["applied",1],["failed",1],["applied",1]]' response.json >/dev/null
  else
    jq -e 'map([.status,.attempt]) == [["applied",1],["failed",1]]' response.json >/dev/null
  fi
fi
if [[ $backend != postgres ]]; then
  [[ $(http "$operator" '/v1/events?group=lab') == 200 ]]
  audit=$(jq -er '[.[] | select(.event == "device.enrolled" or .event == "batch.dispatched" or (.event | startswith("task."))) | .event] | join(",")' response.json)
else
  audit=$(psql -Atc "SELECT string_agg(event, ',' ORDER BY id) FROM events")
fi
expected_audit='device.enrolled,batch.dispatched,task.leased,task.applied,batch.dispatched,task.leased,task.failed'
if [[ ${STRATUM_NORMAL_SERVER_PARITY:-} == 1 ]]; then expected_audit+=',batch.dispatched,task.leased,task.applied'; fi
[[ $audit == "$expected_audit" ]]
if [[ $backend == core-postgres ]]; then
  [[ $(psql -Atc "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name='stratum-core' AND datname=current_database()") == t ]]
  [[ $(http "$operator" '/v1/tasks?group=lab') == 500 ]]
  jq -e '. == {"error":"internal error"}' response.json >/dev/null
  [[ ! -e "$work/no-fallback.sqlite" ]]
  echo 'PASS: active PostgreSQL connection loss fails closed without SQLite fallback'
fi
record "audit=$audit"
printf 'PASS: %s scoped HTTPS dispatch/replay, real ALT RPM bash=%s, no-grant failure and persisted audit\n' "$backend" "$expected"
if [[ -n $trace ]]; then exit 0; fi

# Package dispatch above remains a one-device fixture. Read parity uses
# synthetic inventory and auxiliary devices only after that workflow.
viewer=$(openssl rand -hex 32)
agent_reader=$(openssl rand -hex 32)
psql -q -v "viewer_hash=$(hash "$viewer")" -v "reader_hash=$(hash "$agent_reader")" <<'SQL'
INSERT INTO devices(id,group_id) VALUES ('z-empty','lab'),('a-parity','lab'),('control-pc','control');
INSERT INTO identities VALUES (decode(:'viewer_hash','hex'),'lab-view','viewer','lab'),
  (decode(:'reader_hash','hex'),'z-empty','agent','lab');
INSERT INTO batches(actor,request_key,group_id,action) VALUES
  ('seed','inventory-old','lab','{"type":"inventory"}'),('seed','inventory-latest','lab','{"type":"inventory"}'),
  ('seed','inventory-failed','lab','{"type":"inventory"}'),('seed','os','lab','{"type":"os_release"}'),
  ('seed','control','control','{"type":"inventory"}'),('seed','invalid','lab','{"type":"inventory"}');
INSERT INTO tasks(batch_id,device_id,status,detail)
SELECT id,'a-parity',CASE WHEN request_key='inventory-failed' THEN 'failed' ELSE 'applied' END,
  CASE request_key WHEN 'inventory-old' THEN '{"fixture":"old"}'
  WHEN 'inventory-latest' THEN '{"fixture":"latest"}'
  WHEN 'os' THEN 'synthetic ALT'
  ELSE '{"fixture":"ignored"}' END
FROM batches WHERE actor='seed' AND request_key NOT IN ('control','invalid') ORDER BY id;
INSERT INTO tasks(batch_id,device_id,status,detail)
SELECT id,'a-parity','applied','{"fixture":"wrong group"}' FROM batches WHERE request_key='control';
SQL
assert_status() {
  local expected=$1; shift
  local actual
  actual=$(http "$@")
  [[ "$actual" == "$expected" ]] || {
    printf 'FAIL: GET %s expected %s, received %s\n' "$2" "$expected" "$actual" >&2
    return 1
  }
}
assert_status 200 "$viewer" /v1/groups
jq -e '. == ["lab"]' response.json >/dev/null
assert_status 401 "$stranger" /v1/groups
assert_status 403 "$agent_reader" /v1/groups
assert_status 200 "$operator" /v1/groups
jq -e '. == ["lab"]' response.json >/dev/null
assert_status 200 "$viewer" '/v1/devices?group=lab'
jq -e 'map(.id) == ["a-parity","lab-pc","z-empty"] and .[0].last_seen_at == null and (.[1].last_seen_at | type) == "number"' response.json >/dev/null
assert_status 403 "$viewer" '/v1/devices?group=control'
assert_status 403 "$agent_reader" '/v1/devices?group=lab'
assert_status 403 "$viewer" '/v1/devices/bad.id?group=control'
assert_status 400 "$viewer" '/v1/devices/bad.id?group=lab'
assert_status 404 "$viewer" '/v1/devices/control-pc?group=lab'
assert_status 200 "$viewer" '/v1/devices/z-empty?group=lab'
jq -e '. == {"id":"z-empty","group":"lab","last_seen_at":null,"last_known_os":null,"last_inventory":null}' response.json >/dev/null
assert_status 200 "$viewer" '/v1/devices/a-parity?group=lab'
jq -e '.last_inventory == {"fixture":"latest"} and .last_known_os == "synthetic ALT"' response.json >/dev/null
psql -q -c "INSERT INTO tasks(batch_id,device_id,status,detail)
  SELECT id,'a-parity','applied','invalid JSON' FROM batches WHERE request_key='invalid'"
assert_status 200 "$viewer" '/v1/devices/a-parity?group=lab'
jq -e 'has("last_inventory") and .last_inventory == null and .last_known_os == "synthetic ALT"' response.json >/dev/null
echo 'PASS: scoped PostgreSQL HTTPS reads; sort, null, authorization, and latest applied synthetic inventory'
