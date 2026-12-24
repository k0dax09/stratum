#!/usr/bin/env bash
# Native PG18 V7 regression in an isolated disposable VM, never on the host.
set -euo pipefail
umask 077
[[ $EUID == 611 && $(cat /proc/1/comm) == systemd && -w /work && ! -L /work ]]
grep -qw 'stratum_service_pg_fixture=1' /proc/cmdline
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
[[ $(ls /sys/class/net) == lo ]]
echo "STRATUM_SERVICE_PG_QEMU_ENV=ALT-p11:$(uname -r):ext4:systemd"
rpm -q postgresql18-server
here=/src/deploy/postgres
pgbin=$(dirname -- "$(command -v initdb)")
work=$(mktemp -d /work/service-operations-pg.XXXXXX)
finish() {
  if [[ -e $work/data/postmaster.pid ]]; then "$pgbin/pg_ctl" -D "$work/data" -m fast -w stop >/dev/null; fi
  rm -rf -- "$work"
}
trap finish EXIT
mkdir -m 700 "$work/socket" "$work/home"
touch "$work/stratum-experiment.fixture"
export STRATUM_PG_FIXTURE_DIR="$work" STRATUM_PG_BINDIR="$pgbin"
export HOME="$work/home" LC_ALL=C PGHOST="$work/socket" PGPORT=5432 PGUSER=stratum_experiment
unset PGDATABASE PGHOSTADDR PGSERVICE PGSERVICEFILE PGPASSFILE PGPASSWORD
export STRATUM_PG_TEST_PASSWORD
STRATUM_PG_TEST_PASSWORD=$(openssl rand -hex 32)
printf '%s\n' "$STRATUM_PG_TEST_PASSWORD" > "$work/pwfile"
"$pgbin/initdb" --no-instructions --auth-local=scram-sha-256 --auth-host=reject \
  --username="$PGUSER" --pwfile="$work/pwfile" --locale=C -D "$work/data" >/dev/null
rm -- "$work/pwfile"
printf "listen_addresses = ''\nunix_socket_directories = '%s'\nunix_socket_permissions = 0700\n" "$work/socket" >> "$work/data/postgresql.conf"
"$pgbin/pg_ctl" -D "$work/data" -l "$work/postgres.log" -w start >/dev/null
if PGPASSWORD=invalid-fixture-password "$pgbin/psql" -X --dbname=postgres -c 'SELECT 1' >/dev/null 2>&1; then
  echo 'fixture unexpectedly accepted a wrong password' >&2
  exit 1
fi
psql(){ PGPASSWORD=$STRATUM_PG_TEST_PASSWORD "$pgbin/psql" -X -v ON_ERROR_STOP=1 "$@"; }
psql --dbname=postgres -qc 'CREATE ROLE stratum_app NOLOGIN;'
psql --dbname=postgres -qc 'CREATE DATABASE stratum_experiment;'
psql --dbname=postgres -qc 'CREATE DATABASE service_migration_test;'
startup(){
  psql -qf - <<'SQL'
BEGIN READ ONLY;
SET LOCAL search_path=pg_catalog,public;
SET LOCAL stratum.schema_target TO '7';
\ir /src/deploy/postgres/schema-check.sql
\ir /src/deploy/postgres/rollout-schema-check.sql
COMMIT;
SQL
}
export PGDATABASE=service_migration_test
for migration in 0001_server rollout-schema-apply rollout-stage-schema-apply rollout-probe-schema-apply recovery-schema-apply recovery-health-schema-apply; do
  psql -qf "$here/$migration.sql"
done
[[ $(psql -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 6 ]]
(
  export PGDATABASE=service_migration_test
  psql -qc "INSERT INTO groups VALUES('v6-seed'); CREATE TABLE service_operation_epochs(id TEXT);"
  if psql -qf "$here/service-operations-schema-apply.sql" >"$work/invalid" 2>&1; then exit 1; fi
  grep -q 'registry is unversioned' "$work/invalid"
  [[ $(psql -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 6 ]]
  psql -qc 'DROP TABLE service_operation_epochs;'
  PGAPPNAME=stratum-core psql -qc 'SELECT pg_sleep(25)' >"$work/session" 2>&1 &
  session=$!
  for _ in {1..50}; do
    if [[ $(psql -Atc "SELECT count(*) FROM pg_stat_activity WHERE application_name='stratum-core'") == 1 ]]; then break; fi
    sleep .1
  done
  if psql -qf "$here/service-operations-schema-apply.sql" >"$work/invalid" 2>&1; then exit 1; fi
  grep -q 'stop Stratum' "$work/invalid"
  psql -qc "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name='stratum-core'"
  wait "$session" || :
  psql -qf "$here/service-operations-schema-apply.sql"
  psql -qf "$here/service-operations-schema-apply.sql"
  startup
  if psql -qf "$here/recovery-health-schema-apply.sql" >"$work/invalid" 2>&1; then exit 1; fi
  grep -q 'newer than supported 6' "$work/invalid"
  [[ $(psql -Atc "SELECT max(version)=7 AND EXISTS(SELECT FROM groups WHERE id='v6-seed') FROM stratum_schema_migrations") == t ]]
  [[ $(psql -Atc "SELECT has_table_privilege('stratum_app','service_operations','SELECT,INSERT')
      AND NOT has_table_privilege('stratum_app','service_operations','UPDATE,DELETE')
      AND has_column_privilege('stratum_app','service_operation_epochs','closed_at','UPDATE')
      AND NOT has_column_privilege('stratum_app','service_operation_epochs','id','UPDATE')") == t ]]
  psql -qf - <<'SQL'
INSERT INTO service_operation_epochs VALUES (repeat('1',32),0,NULL);
INSERT INTO groups VALUES('g');
INSERT INTO devices(id,group_id) VALUES('d','g');
INSERT INTO identities(digest,id,role,group_id) VALUES(decode(repeat('aa',32),'hex'),'d','agent','g');
INSERT INTO service_operations VALUES (repeat('2',32),repeat('1',32),'d','g',decode(repeat('aa',32),'hex'),'{}',0);
DO $test$
BEGIN
    BEGIN
        INSERT INTO service_operation_epochs VALUES(repeat('3',32),0,NULL);
        RAISE EXCEPTION 'two active epochs accepted';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    BEGIN
        INSERT INTO service_operation_issues VALUES(repeat('2',32),4,125);
        RAISE EXCEPTION 'oversized issue window accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;
    INSERT INTO service_operation_issues VALUES(repeat('2',32),4,124);
    BEGIN
        INSERT INTO service_operation_results VALUES(repeat('2',32),4,123,5,'applied','{}');
        RAISE EXCEPTION 'wrong issue binding accepted';
    EXCEPTION WHEN foreign_key_violation THEN NULL; END;
    BEGIN
        INSERT INTO service_operation_results VALUES(repeat('2',32),4,124,124,'applied','{}');
        RAISE EXCEPTION 'late applied result accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;
    INSERT INTO service_operation_results VALUES(repeat('2',32),4,124,124,'uncertain','{}');
END
$test$;
SQL
  psql -qc 'DROP INDEX service_operation_one_active_epoch; CREATE UNIQUE INDEX service_operation_one_active_epoch ON service_operation_epochs((1)) WHERE closed_at IS NOT NULL;'
  if startup >"$work/invalid" 2>&1; then exit 1; fi
  grep -q 'invalid epoch or issue key' "$work/invalid"
)
echo 'PASS: PG18 V7 explicit migration, constraints, read-only startup validation and preserved v6 data'
export PGDATABASE=stratum_experiment
export STRATUM_CORE_PG_SOCKET_DIR="$PGHOST" STRATUM_CORE_PG_DATABASE="$PGDATABASE"
export STRATUM_CORE_PG_USER="$PGUSER" STRATUM_CORE_PG_PASSWORD="$STRATUM_PG_TEST_PASSWORD"
/opt/service-operations-pg-test --ignored --nocapture service_operations_v7_postgres_native

if grep -qw 'stratum_service_pg_transport=1' /proc/cmdline; then
  # Preserve the storage-test database for this guest run, but bootstrap
  # HTTPS independently in the empty database name expected by the test stand.
  psql --dbname=postgres -qc 'ALTER DATABASE stratum_experiment RENAME TO service_storage_finished;'
  psql --dbname=postgres -qc 'CREATE DATABASE stratum_experiment;'
  [[ $(psql -Atc "SELECT to_regclass('public.stratum_schema_migrations') IS NULL") == t ]]
  TMPDIR="$work" PYTHONDONTWRITEBYTECODE=1 \
    python3 /src/tests/integration/service-operations-api.py --native-postgres-transport
fi
