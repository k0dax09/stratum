#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID != 0 && $1 == --isolated-alt-p11 && -d /work ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../deploy/postgres" && pwd -P)
pgbin=$(dirname "$(command -v initdb)")
work=$(mktemp -d /work/rollout-pg.XXXXXX)
trap 'if [[ -e $work/data/postmaster.pid ]];then "$pgbin/pg_ctl" -D "$work/data" -m fast -w stop >/dev/null;fi;rm -rf -- "$work"' EXIT
mkdir -m 700 "$work/socket"
export PGHOST="$work/socket" PGPORT=5432 PGUSER=rollout_owner PGDATABASE=postgres LC_ALL=C
"$pgbin/initdb" --no-instructions --auth-local=trust --auth-host=reject --username="$PGUSER" --locale=C -D "$work/data" >/dev/null
printf "listen_addresses = ''\nunix_socket_directories = '%s'\nunix_socket_permissions = 0700\n" "$work/socket" >> "$work/data/postgresql.conf"
"$pgbin/pg_ctl" -D "$work/data" -l "$work/postgres.log" -w start >/dev/null
psql(){ "$pgbin/psql" -X -v ON_ERROR_STOP=1 "$@"; }
psql -qf "$here/0001_server.sql"
psql -qc "INSERT INTO groups(id) VALUES ('old');INSERT INTO devices(id,group_id) VALUES ('old-pc','old');CREATE ROLE stratum_app NOLOGIN;"
psql -qf "$here/rollout-schema-apply.sql"
psql -qf "$here/rollout-schema-apply.sql"
[[ $(psql -Atc "SELECT string_agg(version::text, ',' ORDER BY version) FROM stratum_schema_migrations") == 1,2 ]]
[[ $(psql -Atc 'SELECT id FROM devices') == old-pc ]]
[[ $(psql -Atc "SELECT has_table_privilege('stratum_app','rollout_plans','SELECT,INSERT,UPDATE')") == t ]]
psql -qc "INSERT INTO rollout_plans(id,plan) VALUES ('example','{}')"
if psql -qc "UPDATE rollout_plans SET phase='stopped' WHERE id='example'" >"$work/bad.log" 2>&1;then exit 1;fi
[[ $(psql -Atc 'SELECT phase FROM rollout_plans') == open ]]
psql -qc "UPDATE rollout_plans SET phase='stopped',reason='test',stopped_at=1 WHERE id='example'"
[[ $(psql -Atc "SELECT phase||':'||reason FROM rollout_plans") == stopped:test ]]
if [[ ${2:-} == --stage || ${2:-} == --probe || ${2:-} == --recovery || ${2:-} == --health ]];then
  psql -qf "$here/rollout-stage-schema-apply.sql"
  psql -qf "$here/rollout-stage-schema-apply.sql"
  [[ $(psql -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 3 && $(psql -Atc 'SELECT id FROM rollout_plans') == example ]]
  psql -qc "INSERT INTO batches(actor,request_key,group_id,action) VALUES ('admin','stage','old','{}'); INSERT INTO rollout_stages(rollout_id,stage,batch_id) SELECT 'example','test',id FROM batches WHERE request_key='stage';"
  if psql -qc "INSERT INTO rollout_stages(rollout_id,stage,batch_id) SELECT 'example','pilot',id FROM batches WHERE request_key='stage';" >"$work/bad.log" 2>&1;then exit 1;fi
  [[ $(psql -Atc 'SELECT count(*) FROM rollout_stages') == 1 ]]
  echo 'PASS: explicit PG18 v3 stage linkage, v2 data preserved'
  if [[ ${2:-} == --probe || ${2:-} == --recovery || ${2:-} == --health ]];then
    psql -qf "$here/rollout-probe-schema-apply.sql"
    psql -qf "$here/rollout-probe-schema-apply.sql"
    [[ $(psql -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 4 && $(psql -Atc 'SELECT count(*) FROM rollout_stages') == 1 ]]
    psql -qc "INSERT INTO batches(actor,request_key,group_id,action) VALUES ('admin','probe1','old','{}'),('admin','probe2','old','{}'); INSERT INTO rollout_probes(rollout_id,target_stage,prior_stage,batch_id) SELECT 'example','pilot','test',id FROM batches WHERE request_key LIKE 'probe%';"
    if psql -qc "INSERT INTO rollout_probes(rollout_id,target_stage,prior_stage,batch_id) SELECT 'example','production','test',id FROM batches WHERE request_key='probe1'" >"$work/bad.log" 2>&1;then exit 1;fi
    [[ $(psql -Atc 'SELECT count(*) FROM rollout_probes') == 2 ]]
    echo 'PASS: explicit PG18 v4 append-only probe links, v3 data preserved'
    if [[ ${2:-} == --recovery || ${2:-} == --health ]];then
      psql -qc 'CREATE TABLE recovery_provider_keys(device_id TEXT);'
      if psql -qf "$here/recovery-schema-apply.sql" >"$work/bad.log" 2>&1;then exit 1;fi
      [[ $(psql -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 4 ]]
      psql -qc 'DROP TABLE recovery_provider_keys;'
      psql -qf "$here/recovery-schema-apply.sql"
      psql -qf "$here/recovery-schema-apply.sql"
      [[ $(psql -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 5 && $(psql -Atc 'SELECT count(*) FROM rollout_probes') == 2 ]]
      key=$(printf 'ab%.0s' {1..32}); nonce=$(printf 'cd%.0s' {1..32}); nonce2=$(printf 'ef%.0s' {1..32})
      psql -qc "INSERT INTO tasks(id,batch_id,device_id,status,attempt) OVERRIDING SYSTEM VALUE SELECT 20,id,'old-pc','leased',1 FROM batches WHERE request_key='stage'; INSERT INTO recovery_provider_keys VALUES ('old-pc','$key',1);"
      if psql -qc "INSERT INTO recovery_provider_keys VALUES ('old-pc','$key',2);" >"$work/bad.log" 2>&1;then exit 1;fi
      if psql -qc "INSERT INTO recovery_challenges VALUES ('$nonce',20,1,'old-pc','example','{}',1,302);" >"$work/bad.log" 2>&1;then exit 1;fi
      psql -qc "INSERT INTO recovery_challenges VALUES ('$nonce',20,1,'old-pc','example','{}',1,301),('$nonce2',20,1,'old-pc','example','{}',1,301);"
      if psql -qc "INSERT INTO recovery_proofs VALUES ('$nonce',20,2,'{}',2);" >"$work/bad.log" 2>&1;then exit 1;fi
      psql -qc "INSERT INTO recovery_proofs VALUES ('$nonce',20,1,'{}',2);"
      if psql -qc "INSERT INTO recovery_proofs VALUES ('$nonce2',20,1,'{}',2);" >"$work/bad.log" 2>&1;then exit 1;fi
      [[ $(psql -Atc 'SELECT count(*) FROM recovery_proofs') == 1 && $(psql -Atc 'SELECT status FROM tasks WHERE id=20') == leased ]]
      [[ $(psql -Atc "SELECT has_table_privilege('stratum_app','recovery_proofs','SELECT,INSERT') AND NOT has_table_privilege('stratum_app','recovery_proofs','UPDATE,DELETE')") == t ]]
      if psql -qf "$here/rollout-probe-schema-apply.sql" >"$work/bad.log" 2>&1;then exit 1;fi
      [[ $(psql -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 5 ]]
      if [[ ${2:-} == --health ]];then
        health="$here/recovery-health-schema-apply.sql"
        psql -qc 'CREATE TABLE recovery_health_challenges(nonce TEXT);'
        if psql -qf "$health" >"$work/bad.log" 2>&1;then exit 1;fi
        [[ $(psql -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 5 ]]
        psql -qc 'DROP TABLE recovery_health_challenges;'
        # A real DB session with the server's application name blocks migration.
        PGAPPNAME=stratum-core psql -qc 'SELECT pg_sleep(60)' >"$work/session.log" 2>&1 &
        session=$!
        for _ in {1..50};do
          if [[ $(psql -Atc "SELECT count(*) FROM pg_stat_activity WHERE application_name='stratum-core'") == 1 ]];then break;fi
          sleep .1
        done
        [[ $(psql -Atc "SELECT count(*) FROM pg_stat_activity WHERE application_name='stratum-core'") == 1 ]]
        if psql -qf "$health" >"$work/bad.log" 2>&1;then exit 1;fi
        [[ $(psql -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 5 ]]
        psql -qc "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name='stratum-core'"
        wait "$session" || :
        psql -qf "$health"
        psql -qf "$health"
        [[ $(psql -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 6 && $(psql -Atc 'SELECT count(*) FROM recovery_proofs') == 1 ]]
        for table in recovery_health_challenges recovery_health_proofs;do
          [[ $(psql -Atc "SELECT has_table_privilege('stratum_app','$table','SELECT,INSERT') AND NOT has_table_privilege('stratum_app','$table','UPDATE,DELETE')") == t ]]
        done
        hnonce=$(printf '12%.0s' {1..32})
        hnonce2=$(printf '34%.0s' {1..32})
        for bad in "'$hnonce','$nonce2',2,'{}',2,122" "'$hnonce','$nonce',3,'{}',3,123" "'$nonce','$nonce',2,'{}',2,122" "'$hnonce','$nonce',2,'{}',1,121" "'$hnonce','$nonce',2,'{}',2,123";do
          if psql -qc "INSERT INTO recovery_health_challenges VALUES ($bad);" >"$work/bad.log" 2>&1;then exit 1;fi
        done
        psql -qc "INSERT INTO recovery_health_challenges VALUES ('$hnonce','$nonce',2,'{}',2,122);"
        for bad in "'$hnonce2',2,122,'{}',3" "'$hnonce',3,122,'{}',3" "'$hnonce',2,122,'{}',1" "'$hnonce',2,122,'{}',123";do
          if psql -qc "INSERT INTO recovery_health_proofs VALUES ($bad);" >"$work/bad.log" 2>&1;then exit 1;fi
        done
        psql -qc "INSERT INTO recovery_health_proofs VALUES ('$hnonce',2,122,'{}',122);"
        if psql -qc "INSERT INTO recovery_health_proofs VALUES ('$hnonce',2,122,'{}',122);" >"$work/bad.log" 2>&1;then exit 1;fi
        [[ $(psql -Atc 'SELECT count(*) FROM recovery_health_proofs') == 1 && $(psql -Atc 'SELECT status FROM tasks WHERE id=20') == leased ]]
        if psql -qf "$here/recovery-schema-apply.sql" >"$work/bad.log" 2>&1;then exit 1;fi
        [[ $(psql -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 6 ]]
        psql -qc 'DROP TABLE recovery_health_proofs;'
        if psql -qf "$health" >"$work/bad.log" 2>&1;then exit 1;fi
        [[ $(psql -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 6 ]]
        echo 'PASS: PG18 v6 explicit stopped-server migration, durable health constraints, replay refusal, runtime grant, no task mutation'
        exit 0
      fi
      psql -qc 'DROP TABLE recovery_proofs;'
      if psql -qf "$here/recovery-schema-apply.sql" >"$work/bad.log" 2>&1;then exit 1;fi
      [[ $(psql -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 5 ]]
      echo 'PASS: PG18 v5 explicit migration, durable one-use proof relation, no task mutation'
    fi
  fi
  exit 0
fi
psql -qc 'INSERT INTO stratum_schema_migrations VALUES (3)'
if psql -qf "$here/rollout-schema-apply.sql" >"$work/bad.log" 2>&1;then exit 1;fi
[[ $(psql -Atc "SELECT count(*) FROM rollout_plans") == 1 ]]
echo 'PASS: native ALT PostgreSQL explicit v2, preservation, replay, constraints, runtime grant, future rejection'
