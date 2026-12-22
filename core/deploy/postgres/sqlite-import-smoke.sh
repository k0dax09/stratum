# Sourced only after schema-smoke.sh creates its private offline cluster.
sqlite_import_smoke() {
  local import_database=stratum_import
  local import_mode=$1
  pg "$pgbin/createdb" --maintenance-db=postgres stratum_import
  import_pg() { pg "$pgbin/psql" -X -v ON_ERROR_STOP=1 --dbname="$import_database" "$@"; }
  import_pg -qf "$here/schema-apply.sql"
  touch "$work/.sqlite-import-fixture"
  local fixture_args=()
  if [[ $import_mode != --sqlite-import ]]; then fixture_args=(--credentials); fi
  /opt/sqlite-import-fixture "$work" "${fixture_args[@]}" > "$work/import.sql"
  # Fail inside the transaction after rows were inserted. No target rows survive.
  cp -- "$work/import.sql" "$work/import-invalid.sql"
  sed -i "/^COMMIT;/i INSERT INTO devices(id,group_id) VALUES ('bad-fixture','missing-group');" "$work/import-invalid.sql"
  expect_failure 'violates foreign key constraint' import_pg -qf "$work/import-invalid.sql"
  [[ $(import_pg -Atc 'SELECT (SELECT count(*) FROM groups), (SELECT count(*) FROM tasks), (SELECT count(*) FROM events), (SELECT count(*) FROM identities), (SELECT count(*) FROM invitations), (SELECT count(*) FROM revoked_agent_keys), (SELECT count(*) FROM key_reissue_invitations)') == '0|0|0|0|0|0|0' ]]
  if [[ $import_mode != --sqlite-import ]]; then
    local migration_admin
    migration_admin=$(openssl rand -hex 32)
    run_migration() {
      STRATUM_CORE_PG_SOCKET_DIR="$work/socket" STRATUM_CORE_PG_USER=stratum_smoke \
        STRATUM_CORE_PG_DATABASE="$import_database" STRATUM_CORE_PG_PASSWORD="$pg_password" \
        STRATUM_CORE_ADMIN_TOKEN="${migration_admin}" /opt/stratum-core migrate-sqlite "$@"
    }
    /opt/stratum-core migrate-sqlite "$work/source.sqlite"
    [[ $(import_pg -Atc "SELECT count(*) FROM identities") == 0 ]]
    import_pg -qc "ALTER TABLE events ADD CONSTRAINT cli_import_rollback CHECK (event <> 'task.applied')"
    expect_failure 'PostgreSQL import or row validation failed; rolled back' run_migration --apply "$work/source.sqlite"
    [[ $(import_pg -Atc "SELECT (SELECT count(*) FROM groups),(SELECT count(*) FROM tasks),(SELECT count(*) FROM identities),(SELECT count(*) FROM invitations)") == '0|0|0|0' ]]
    import_pg -qc 'ALTER TABLE events DROP CONSTRAINT cli_import_rollback'
    local previous_admin=$migration_admin
    migration_admin=$(<"$work/operator.key")
    expect_failure 'configured admin token is already reserved in the snapshot' run_migration --apply "$work/source.sqlite"
    migration_admin=$previous_admin
    run_migration --apply "$work/source.sqlite"
    expect_failure 'target is occupied' run_migration --apply "$work/source.sqlite"
    sqlite_import_credentials "$migration_admin"
    return
  fi
  import_pg -qf "$work/import.sql"
  [[ $(import_pg -Atc "SELECT id,actor,event,object,attempt,at FROM events") == '40|agent/pc|task.applied|30|1|12345' ]]
  [[ $(import_pg -Atc "INSERT INTO batches(actor,request_key,group_id,action) VALUES ('operator/lab','new','other','{}') RETURNING id") == $'11\nINSERT 0 1' ]]
  [[ $(import_pg -Atc "INSERT INTO tasks(batch_id,device_id) VALUES (11,'off') RETURNING id") == $'51\nINSERT 0 1' ]]
  [[ $(import_pg -Atc "INSERT INTO events(group_id,actor,event,object) VALUES ('other','fixture','test','51') RETURNING id") == $'41\nINSERT 0 1' ]]
  expect_failure 'target is occupied' import_pg -qf "$work/import.sql"
  echo 'PASS: synthetic SQLite→PostgreSQL data, full selected-row equality, audit, sequence continuity, atomic rollback, occupied target refusal'
}

sqlite_import_credentials() {
  local source_sha lease_case tls admin operator expected
  source_sha=$(sha256sum "$work/source.sqlite")
  lease_case=$(mktemp -d "$STRATUM_PG_SMOKE_TMP/stratum-lease.XXXXXX")
  touch "$lease_case/.sqlite-import-fixture"
  if /opt/sqlite-import-fixture "$lease_case" --lease-rejection >"$lease_case/plan" 2>"$lease_case/error"; then
    rm -rf -- "$lease_case"
    echo 'FAIL: source with a live lease was accepted' >&2; return 1
  fi
  local rejected=0
  if [[ ! -s "$lease_case/plan" ]] && grep -q 'live leases not supported' "$lease_case/error"; then rejected=1; fi
  rm -rf -- "$lease_case"
  [[ $rejected == 1 ]]

  [[ $(import_pg -Atc "SELECT (SELECT count(*) FROM identities),(SELECT count(*) FROM revoked_agent_keys),(SELECT count(*) FROM invitations WHERE redeemed_digest IS NOT NULL),(SELECT count(*) FROM key_reissue_invitations WHERE superseded=1)") == '3|1|1|1' ]]
  tls=$(mktemp -d /tmp/stratum-import-tls.XXXXXX)
  import_tls_dir=$tls
  openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj '/CN=Stratum migration fixture CA' \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' \
    -keyout "$tls/ca.key" -out "$tls/ca.pem" 2>/dev/null
  openssl req -new -newkey rsa:2048 -noenc -subj /CN=localhost \
    -addext subjectAltName=IP:127.0.0.1 -keyout "$tls/server.key" -out "$tls/server.csr" 2>/dev/null
  openssl x509 -req -days 1 -copy_extensions copy -in "$tls/server.csr" -CA "$tls/ca.pem" \
    -CAkey "$tls/ca.key" -CAcreateserial -out "$tls/server.pem" 2>/dev/null
  export STRATUM_CORE_URL=https://127.0.0.1:4987 STRATUM_CORE_CA_CERT="$tls/ca.pem"
  admin=$1
  operator=$(<"$work/operator.key")
  start_import_server() {
    STRATUM_CORE_BACKEND=postgres STRATUM_CORE_BIND=127.0.0.1:4987 \
      STRATUM_CORE_DB="$work/no-fallback.sqlite" STRATUM_CORE_ADMIN_TOKEN="$admin" \
      STRATUM_CORE_PG_SOCKET_DIR="$work/socket" STRATUM_CORE_PG_USER=stratum_smoke \
      STRATUM_CORE_PG_DATABASE="$import_database" STRATUM_CORE_PG_PASSWORD="$pg_password" \
      STRATUM_CORE_TLS_CERT="$tls/server.pem" STRATUM_CORE_TLS_KEY="$tls/server.key" /opt/stratum-core server &
    import_server_pid=$!
  }
  stop_import_server() {
    kill "$import_server_pid"
    wait "$import_server_pid" || true
    import_server_pid=
  }
  migrate_http() {
    local bearer=$1 path=$2; shift 2
    printf 'Authorization: Bearer %s\n' "$bearer" |
      curl -q --noproxy '*' --cacert "$tls/ca.pem" -sS --max-time 5 -H @- \
        -o "$tls/http.json" -w '%{http_code}' "$STRATUM_CORE_URL$path" "$@"
  }
  wait_import_server() {
    local code=000
    for _ in {1..40}; do
      code=$(migrate_http "$operator" /v1/groups 2>"$work/curl-error") || true
      if [[ $code == 200 ]]; then return; fi
      sleep .1
    done
    printf 'FAIL: migrated server did not become ready (HTTP %s)\n' "$code" >&2
    if [[ -s "$work/curl-error" ]]; then cat "$work/curl-error" >&2; fi
    return 1
  }
  migrated_agent() {
    env -u STRATUM_CORE_AGENT_TOKEN STRATUM_CORE_AGENT_DB="$work/$1-agent.sqlite" \
      STRATUM_CORE_PACKAGE_GRANT=package.read /opt/stratum-core "${@:2}"
  }

  start_import_server
  wait_import_server
  expect_failure 'target has a running Stratum server' run_migration --apply "$work/source.sqlite"
  jq -e '. == ["lab"]' "$tls/http.json" >/dev/null
  [[ $(migrate_http "$operator" '/v1/tasks?group=other') == 403 ]]
  [[ $(migrate_http "$operator" '/v1/tasks?group=lab') == 200 ]]
  jq -e '. | length==1 and .[0].id==30 and .[0].batch_id==10 and .[0].status=="applied"' "$tls/http.json" >/dev/null

  if migrated_agent revoked agent-once >"$work/revoked.log" 2>&1; then
    echo 'FAIL: migrated revoked key was accepted' >&2; return 1
  fi
  grep -q '401' "$work/revoked.log"
  STRATUM_CORE_TOKEN="$operator" /opt/stratumctl package-check lab after-import bash
  migrated_agent active agent-once
  expected=$(LC_ALL=C rpm -q --queryformat '%{EVR}\n' -- bash)
  [[ $(migrate_http "$operator" '/v1/tasks?group=lab&after=30&device=pc') == 200 ]]
  jq -e --arg expected "$expected" '. | length==1 and .[0].id==51 and .[0].batch_id==11 and .[0].status=="applied" and (.[0].detail|fromjson|.version==$expected)' "$tls/http.json" >/dev/null

  # The active device above used its existing local enrollment database,
  # without calling enrollment. Direct HTTP retry below tests invitation state.
  jq -R '{token:.}' <"$work/active.key" >"$tls/replay.json"
  [[ $(migrate_http "$(<"$work/consumed.key")" '/v1/agent/enroll' -H 'Content-Type: application/json' --data-binary @"$tls/replay.json") == 200 ]]
  jq -R '{token:.}' <"$work/operator.key" >"$tls/replay.json"
  [[ $(migrate_http "$(<"$work/consumed.key")" '/v1/agent/enroll' -H 'Content-Type: application/json' --data-binary @"$tls/replay.json") == 401 ]]
  [[ $(migrate_http "$(<"$work/superseded.key")" '/v1/agent/enroll' -H 'Content-Type: application/json' --data-binary @"$tls/replay.json") == 401 ]]
  migrated_agent pending agent-enroll <"$work/pending.key"

  stop_import_server
  start_import_server
  wait_import_server
  [[ $(migrate_http "$operator" '/v1/events?group=lab') == 200 ]]
  jq -e '
      map([.id,.event,.object]) ==
      [[40,"task.applied","30"],[41,"batch.dispatched","11"],
       [42,"task.leased","51"],[43,"task.applied","51"],
       [44,"device.enrolled","pending-pc"]]
    ' "$tls/http.json" >/dev/null
  [[ $(migrate_http "$operator" '/v1/devices?group=lab') == 200 ]]
  jq -e 'map(.id) == ["pc","pending-pc","revoked-pc"]' "$tls/http.json" >/dev/null
  [[ $(sha256sum "$work/source.sqlite") == "$source_sha" && ! -e "$work/no-fallback.sqlite" ]]
  stop_import_server
  if [[ $import_mode == --sqlite-import-restore ]]; then
    sqlite_import_restore
  fi
  printf 'PASS: synthetic credential cutover on normal PG18 server; existing agent without re-enrollment, Bash %s, scoped/revoked keys, invitation state, IDs and audit after restart; active lease refused\n' "$expected"
}

# Run after the source server has shut down, against a separate destination DB.
sqlite_import_restore() {
  local archive="$work/stratum-migrated.dump"
  local source_db="$import_database" restore_db=stratum_restored
  wrong_password_dump() {
    local pg_password=invalid-disposable-password
    pg "$pgbin/pg_dump" --format=custom --dbname="$source_db" --file="$work/rejected.dump"
  }
  expect_failure 'password authentication failed' wrong_password_dump
  pg "$pgbin/pg_dump" --format=custom --no-owner --no-privileges \
    --dbname="$source_db" --file="$archive"
  [[ -s $archive && $(stat -c %a "$archive") == 600 ]]
  pg "$pgbin/createdb" --maintenance-db=postgres "$restore_db"
  pg "$pgbin/pg_restore" --exit-on-error --single-transaction --no-owner --no-privileges \
    --dbname="$restore_db" "$archive"

  import_database="$restore_db"
  [[ $(import_pg -Atc "SELECT version FROM stratum_schema_migrations") == 1 ]]
  [[ $(import_pg -Atc "SELECT (SELECT count(*) FROM identities),(SELECT count(*) FROM revoked_agent_keys),(SELECT count(*) FROM events), (SELECT count(*) FROM tasks)") == '4|1|5|3' ]]
  start_import_server
  wait_import_server
  [[ $(migrate_http "$operator" '/v1/tasks?group=lab&device=pc') == 200 ]]
  jq -e 'map([.id,.batch_id,.status]) == [[30,10,"applied"],[51,11,"applied"]]' "$tls/http.json" >/dev/null
  [[ $(migrate_http "$operator" '/v1/events?group=lab') == 200 ]]
  jq -e 'map([.id,.event]) == [[40,"task.applied"],[41,"batch.dispatched"],[42,"task.leased"],[43,"task.applied"],[44,"device.enrolled"]]' "$tls/http.json" >/dev/null
  if migrated_agent revoked agent-once >"$work/restored-revoked.log" 2>&1; then
    echo 'FAIL: restored revoked key was accepted' >&2; return 1
  fi
  grep -q '401' "$work/restored-revoked.log"
  STRATUM_CORE_TOKEN="$operator" /opt/stratumctl package-check lab after-restore bash
  migrated_agent active agent-once
  [[ $(migrate_http "$operator" '/v1/tasks?group=lab&device=pc&after=51') == 200 ]]
  jq -e --arg expected "$expected" '
      length==1 and .[0].id==53 and .[0].batch_id==12 and .[0].status=="applied" and
      (.[0].detail|fromjson|.version==$expected)
    ' "$tls/http.json" >/dev/null
  [[ $(migrate_http "$operator" '/v1/events?group=lab&after=44') == 200 ]]
  jq -e 'map([.id,.event,.object]) == [[45,"batch.dispatched","12"],[46,"task.leased","53"],[47,"task.applied","53"]]' "$tls/http.json" >/dev/null
  stop_import_server
  [[ $(pg "$pgbin/psql" -X -At --dbname="$source_db" -c 'SELECT max(id) FROM events') == 44 ]]
  [[ ! -e "$work/no-fallback.sqlite" ]]
  echo 'PASS: authenticated PG18 dump and separate restore; old state, sequence continuation, revoked denial and stock read-only agent recovered'
}
