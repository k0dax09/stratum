#!/usr/bin/env bash
set -euo pipefail
umask 077
core=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
work=$(mktemp -d "${STRATUM_SQLITE_TEST_TMP:?}/rollout-sqlite.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
db="$work/server.sqlite"
sql(){ sqlite3 -bail "$db" "$@"; }
sql < "$core/src/db/schema.sql" >/dev/null
sql "INSERT INTO groups(id) VALUES ('old'); INSERT INTO devices(id,group_id) VALUES ('old-pc','old');"
sql < "$core/deploy/rollout-schema-sqlite.sql"
sql < "$core/deploy/rollout-schema-sqlite.sql"
[[ $(sql 'PRAGMA user_version') == 2 && $(sql 'SELECT id FROM devices') == old-pc ]]
sql "INSERT INTO rollout_plans(id,plan) VALUES ('example','{}');"
if sql "UPDATE rollout_plans SET phase='stopped' WHERE id='example'" >"$work/bad.log" 2>&1; then exit 1; fi
[[ $(sql "SELECT phase FROM rollout_plans WHERE id='example'") == open ]]
sql "UPDATE rollout_plans SET phase='stopped',reason='test',stopped_at=unixepoch() WHERE id='example';"
[[ $(sql "SELECT phase||':'||reason FROM rollout_plans") == stopped:test ]]
if [[ ${1:-} == --stage || ${1:-} == --probe || ${1:-} == --recovery || ${1:-} == --health ]];then
  sql < "$core/deploy/rollout-stage-schema-sqlite.sql"
  sql < "$core/deploy/rollout-stage-schema-sqlite.sql"
  [[ $(sql 'PRAGMA user_version') == 3 && $(sql 'SELECT id FROM rollout_plans') == example ]]
  sql "INSERT INTO batches(id,actor,request_key,group_id,action) VALUES (10,'admin','stage','old','{}');"
  sql "INSERT INTO rollout_stages(rollout_id,stage,batch_id) VALUES ('example','test',10);"
  if sql "INSERT INTO rollout_stages(rollout_id,stage,batch_id) VALUES ('example','pilot',10);" >"$work/bad.log" 2>&1;then exit 1;fi
  [[ $(sql 'SELECT count(*) FROM rollout_stages') == 1 ]]
  echo 'PASS: explicit SQLite v3 stage linkage, v2 data preserved'
  if [[ ${1:-} == --probe || ${1:-} == --recovery || ${1:-} == --health ]];then
    sql < "$core/deploy/rollout-probe-schema-sqlite.sql"
    sql < "$core/deploy/rollout-probe-schema-sqlite.sql"
    [[ $(sql 'PRAGMA user_version') == 4 && $(sql 'SELECT count(*) FROM rollout_stages') == 1 ]]
    sql "INSERT INTO batches(id,actor,request_key,group_id,action) VALUES (11,'admin','probe1','old','{}'),(12,'admin','probe2','old','{}');"
    sql "INSERT INTO rollout_probes(rollout_id,target_stage,prior_stage,batch_id) VALUES ('example','pilot','test',11),('example','pilot','test',12);"
    if sql "INSERT INTO rollout_probes(rollout_id,target_stage,prior_stage,batch_id) VALUES ('example','production','test',11);" >"$work/bad.log" 2>&1;then exit 1;fi
    [[ $(sql 'SELECT count(*) FROM rollout_probes') == 2 ]]
    echo 'PASS: explicit SQLite v4 append-only probe links, v3 data preserved'
    if [[ ${1:-} == --recovery || ${1:-} == --health ]];then
      sql 'CREATE TABLE recovery_provider_keys(device_id TEXT);'
      if sql < "$core/deploy/recovery-schema-sqlite.sql" >"$work/bad.log" 2>&1;then exit 1;fi
      [[ $(sql 'PRAGMA user_version') == 4 ]]
      sql 'DROP TABLE recovery_provider_keys;'
      sql < "$core/deploy/recovery-schema-sqlite.sql"
      sql < "$core/deploy/recovery-schema-sqlite.sql"
      [[ $(sql 'PRAGMA user_version') == 5 && $(sql 'SELECT count(*) FROM rollout_probes') == 2 ]]
      key=$(printf 'ab%.0s' {1..32}); nonce=$(printf 'cd%.0s' {1..32}); nonce2=$(printf 'ef%.0s' {1..32})
      sql "PRAGMA foreign_keys=ON; INSERT INTO tasks(id,batch_id,device_id,status,attempt) VALUES (20,10,'old-pc','leased',1); INSERT INTO recovery_provider_keys(device_id,public_key,registered_at) VALUES ('old-pc','$key',1);"
      if sql "PRAGMA foreign_keys=ON; INSERT INTO recovery_provider_keys VALUES ('old-pc','$key',2);" >"$work/bad.log" 2>&1;then exit 1;fi
      if sql "PRAGMA foreign_keys=ON; INSERT INTO recovery_challenges VALUES ('$nonce',20,1,'old-pc','example','{}',1,302);" >"$work/bad.log" 2>&1;then exit 1;fi
      sql "PRAGMA foreign_keys=ON; INSERT INTO recovery_challenges VALUES ('$nonce',20,1,'old-pc','example','{}',1,301),('$nonce2',20,1,'old-pc','example','{}',1,301);"
      if sql "PRAGMA foreign_keys=ON; INSERT INTO recovery_proofs VALUES ('$nonce',20,2,'{}',2);" >"$work/bad.log" 2>&1;then exit 1;fi
      sql "PRAGMA foreign_keys=ON; INSERT INTO recovery_proofs VALUES ('$nonce',20,1,'{}',2);"
      if sql "PRAGMA foreign_keys=ON; INSERT INTO recovery_proofs VALUES ('$nonce2',20,1,'{}',2);" >"$work/bad.log" 2>&1;then exit 1;fi
      [[ $(sql 'SELECT count(*) FROM recovery_proofs') == 1 && $(sql 'SELECT status FROM tasks WHERE id=20') == leased ]]
      if sql < "$core/deploy/rollout-probe-schema-sqlite.sql" >"$work/bad.log" 2>&1;then exit 1;fi
      [[ $(sql 'PRAGMA user_version') == 5 ]]
      if [[ ${1:-} == --health ]];then
        health="$core/deploy/recovery-health-schema-sqlite.sql"
        sql 'CREATE TABLE recovery_health_challenges(nonce TEXT);'
        if sql < "$health" >"$work/bad.log" 2>&1;then exit 1;fi
        [[ $(sql 'PRAGMA user_version') == 5 ]]
        sql 'DROP TABLE recovery_health_challenges;'
        sql < "$health"
        sql < "$health"
        [[ $(sql 'PRAGMA user_version') == 6 && $(sql 'SELECT count(*) FROM recovery_proofs') == 1 ]]
        hnonce=$(printf '12%.0s' {1..32})
        hnonce2=$(printf '34%.0s' {1..32})
        # Parent nonce without an accepted v5 proof, mismatched accepted timestamp,
        # same nonce, and a duration exceeding 120 seconds must fail.
        for bad in "'$hnonce','$nonce2',2,'{}',2,122" "'$hnonce','$nonce',3,'{}',3,123" "'$nonce','$nonce',2,'{}',2,122" "'$hnonce','$nonce',2,'{}',1,121" "'$hnonce','$nonce',2,'{}',2,123"; do
          if sql "PRAGMA foreign_keys=ON; INSERT INTO recovery_health_challenges VALUES ($bad);" >"$work/bad.log" 2>&1;then exit 1;fi
        done
        sql "PRAGMA foreign_keys=ON; INSERT INTO recovery_health_challenges VALUES ('$hnonce','$nonce',2,'{}',2,122);"
        for bad in "'$hnonce2',2,122,'{}',3" "'$hnonce',3,122,'{}',3" "'$hnonce',2,122,'{}',1" "'$hnonce',2,122,'{}',123";do
          if sql "PRAGMA foreign_keys=ON; INSERT INTO recovery_health_proofs VALUES ($bad);" >"$work/bad.log" 2>&1;then exit 1;fi
        done
        sql "PRAGMA foreign_keys=ON; INSERT INTO recovery_health_proofs VALUES ('$hnonce',2,122,'{}',122);"
        if sql "PRAGMA foreign_keys=ON; INSERT INTO recovery_health_proofs VALUES ('$hnonce',2,122,'{}',122);" >"$work/bad.log" 2>&1;then exit 1;fi
        [[ $(sql 'SELECT count(*) FROM recovery_health_proofs') == 1 && $(sql 'SELECT status FROM tasks WHERE id=20') == leased ]]
        if sql < "$core/deploy/recovery-schema-sqlite.sql" >"$work/bad.log" 2>&1;then exit 1;fi
        [[ $(sql 'PRAGMA user_version') == 6 ]]
        sql 'DROP TABLE recovery_health_proofs;'
        if sql < "$health" >"$work/bad.log" 2>&1;then exit 1;fi
        [[ $(sql 'PRAGMA user_version') == 6 ]]
        echo 'PASS: explicit SQLite v6 health storage constraints, replay refusal, no task mutation'
        exit 0
      fi
      sql 'DROP TABLE recovery_proofs;'
      if sql < "$core/deploy/recovery-schema-sqlite.sql" >"$work/bad.log" 2>&1;then exit 1;fi
      [[ $(sql 'PRAGMA user_version') == 5 ]]
      echo 'PASS: SQLite v5 explicit migration, durable one-use proof relation, no task mutation'
    fi
  fi
  exit 0
fi
sql 'PRAGMA user_version=3'
if sql < "$core/deploy/rollout-schema-sqlite.sql" >"$work/bad.log" 2>&1; then exit 1; fi
[[ $(sql 'PRAGMA user_version') == 3 && $(sql 'SELECT count(*) FROM rollout_plans') == 1 ]]
echo 'PASS: SQLite explicit v2 migration, preservation, replay, stop constraints, future rejection'
