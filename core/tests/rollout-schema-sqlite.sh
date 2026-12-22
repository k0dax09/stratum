#!/usr/bin/env bash
set -euo pipefail
umask 077
core=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
work=$(mktemp -d "${STRATUM_SQLITE_TEST_TMP:?}/rollout-sqlite.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
db="$work/server.sqlite"
sql(){ sqlite3 -bail "$db" "$@"; }
sql < "$core/src/schema.sql" >/dev/null
sql "INSERT INTO groups(id) VALUES ('old'); INSERT INTO devices(id,group_id) VALUES ('old-pc','old');"
sql < "$core/deploy/rollout-schema-sqlite.sql"
sql < "$core/deploy/rollout-schema-sqlite.sql"
[[ $(sql 'PRAGMA user_version') == 2 && $(sql 'SELECT id FROM devices') == old-pc ]]
sql "INSERT INTO rollout_plans(id,plan) VALUES ('example','{}');"
if sql "UPDATE rollout_plans SET phase='stopped' WHERE id='example'" >"$work/bad.log" 2>&1; then exit 1; fi
[[ $(sql "SELECT phase FROM rollout_plans WHERE id='example'") == open ]]
sql "UPDATE rollout_plans SET phase='stopped',reason='test',stopped_at=unixepoch() WHERE id='example';"
[[ $(sql "SELECT phase||':'||reason FROM rollout_plans") == stopped:test ]]
sql 'PRAGMA user_version=3'
if sql < "$core/deploy/rollout-schema-sqlite.sql" >"$work/bad.log" 2>&1; then exit 1; fi
[[ $(sql 'PRAGMA user_version') == 3 && $(sql 'SELECT count(*) FROM rollout_plans') == 1 ]]
echo 'PASS: SQLite explicit v2 migration, preservation, replay, stop constraints, future rejection'
