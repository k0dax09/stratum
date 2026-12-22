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
if [[ ${1:-} == --stage || ${1:-} == --probe ]];then
  sql < "$core/deploy/rollout-stage-schema-sqlite.sql"
  sql < "$core/deploy/rollout-stage-schema-sqlite.sql"
  [[ $(sql 'PRAGMA user_version') == 3 && $(sql 'SELECT id FROM rollout_plans') == example ]]
  sql "INSERT INTO batches(id,actor,request_key,group_id,action) VALUES (10,'admin','stage','old','{}');"
  sql "INSERT INTO rollout_stages(rollout_id,stage,batch_id) VALUES ('example','test',10);"
  if sql "INSERT INTO rollout_stages(rollout_id,stage,batch_id) VALUES ('example','pilot',10);" >"$work/bad.log" 2>&1;then exit 1;fi
  [[ $(sql 'SELECT count(*) FROM rollout_stages') == 1 ]]
  echo 'PASS: explicit SQLite v3 stage linkage, v2 data preserved'
  if [[ ${1:-} == --probe ]];then
    sql < "$core/deploy/rollout-probe-schema-sqlite.sql"
    sql < "$core/deploy/rollout-probe-schema-sqlite.sql"
    [[ $(sql 'PRAGMA user_version') == 4 && $(sql 'SELECT count(*) FROM rollout_stages') == 1 ]]
    sql "INSERT INTO batches(id,actor,request_key,group_id,action) VALUES (11,'admin','probe1','old','{}'),(12,'admin','probe2','old','{}');"
    sql "INSERT INTO rollout_probes(rollout_id,target_stage,prior_stage,batch_id) VALUES ('example','pilot','test',11),('example','pilot','test',12);"
    if sql "INSERT INTO rollout_probes(rollout_id,target_stage,prior_stage,batch_id) VALUES ('example','production','test',11);" >"$work/bad.log" 2>&1;then exit 1;fi
    [[ $(sql 'SELECT count(*) FROM rollout_probes') == 2 ]]
    echo 'PASS: explicit SQLite v4 append-only probe links, v3 data preserved'
  fi
  exit 0
fi
sql 'PRAGMA user_version=3'
if sql < "$core/deploy/rollout-schema-sqlite.sql" >"$work/bad.log" 2>&1; then exit 1; fi
[[ $(sql 'PRAGMA user_version') == 3 && $(sql 'SELECT count(*) FROM rollout_plans') == 1 ]]
echo 'PASS: SQLite explicit v2 migration, preservation, replay, stop constraints, future rejection'
