#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ ${1:-} == --isolated-alt-p11 && ( $# == 1 || ( $# == 2 && ( $2 == --sqlite-import || $2 == --sqlite-import-credentials || $2 == --sqlite-import-restore ) ) ) && $EUID != 0 ]] ||
  { echo 'usage: bash schema-smoke.sh --isolated-alt-p11 [--sqlite-import|--sqlite-import-credentials|--sqlite-import-restore] (unprivileged disposable guest only)' >&2; exit 2; }
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release ||
  { echo 'requires a disposable ALT p11 guest' >&2; exit 2; }
: "${STRATUM_PG_SMOKE_TMP:?Set to an existing short private scratch mount inside the guest}"
[[ $STRATUM_PG_SMOKE_TMP == /* && -d $STRATUM_PG_SMOKE_TMP ]] ||
  { echo 'expected absolute existing guest scratch directory' >&2; exit 2; }
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
pgbin=${STRATUM_PG_BINDIR:-$(pg_config --bindir)}
[[ $pgbin == /* ]]
for bin in initdb pg_ctl createdb psql; do
  [[ -x $pgbin/$bin ]] || { printf 'Missing guest PostgreSQL tool: %s\n' "$bin" >&2; exit 2; }
done
work=$(mktemp -d "$STRATUM_PG_SMOKE_TMP/stratum-pg.XXXXXX")
clean() {
  if [[ -n ${import_server_pid:-} ]]; then
    kill "$import_server_pid" 2>/dev/null || true
    wait "$import_server_pid" || true
  fi
  if [[ -n ${import_tls_dir:-} ]]; then rm -rf -- "$import_tls_dir"; fi
  if [[ -e $work/data/postmaster.pid ]]; then
    pg "$pgbin/pg_ctl" -D "$work/data" -m fast -w stop >/dev/null || return
  fi
  rm -rf -- "$work"
}
trap clean EXIT
[[ $work != *"'"* && $work != *[[:space:]]* && ${#work} -le 70 ]] ||
  { echo 'scratch path too long or unsafe for a Unix socket' >&2; exit 2; }
mkdir "$work/socket" "$work/home"
pg() { env -i PATH=/usr/bin:/bin HOME="$work/home" PGHOST="$work/socket" PGPORT=5432 PGUSER=stratum_smoke PGPASSWORD="${pg_password:-}" LC_ALL=C "$@"; }
if [[ ${2:-} == --sqlite-import-credentials || ${2:-} == --sqlite-import-restore ]]; then
  pg_password=$(openssl rand -hex 32)
  printf '%s\n' "$pg_password" >"$work/pwfile"
  pg "$pgbin/initdb" --no-instructions --auth-local=scram-sha-256 --auth-host=reject \
    --username=stratum_smoke --pwfile="$work/pwfile" --locale=C -D "$work/data" >/dev/null
  rm -- "$work/pwfile"
else
  pg "$pgbin/initdb" --no-instructions --auth-local=trust --auth-host=reject --username=stratum_smoke --locale=C -D "$work/data" >/dev/null
fi
cat >> "$work/data/postgresql.conf" <<CONF
listen_addresses = ''
unix_socket_directories = '$work/socket'
unix_socket_permissions = 0700
log_min_error_statement = panic
CONF
pg "$pgbin/pg_ctl" -D "$work/data" -l "$work/postgres.log" -w start >/dev/null
pg "$pgbin/createdb" --maintenance-db=postgres stratum_smoke
psql() { pg "$pgbin/psql" -X -v ON_ERROR_STOP=1 --dbname=stratum_smoke "$@"; }
psql -c "SELECT current_setting('server_version') AS pg, current_setting('listen_addresses') AS tcp_listeners;"
[[ $(psql -Atc "SHOW listen_addresses") == '' ]]
sed '1,2d;$d' "$here/0001_server.sql" | cmp - "$here/0001_body.sql"
psql -f "$here/0001_server.sql"
if psql -f "$here/0001_server.sql" >"$work/reapply.log" 2>&1; then
  echo 'schema migration unexpectedly reapplied' >&2
  exit 1
fi
psql -f "$here/smoke.sql"
printf '%s\n' 'PASS: PostgreSQL schema v1, private Unix socket, uniqueness/FK/status checks, transaction rollback'

# Existing direct v1 must be accepted without replay, and the version script
# must create a fresh v1 without any prior bootstrap.
psql -qf "$here/schema-apply.sql"
pg "$pgbin/createdb" --maintenance-db=postgres stratum_fresh
fresh() { pg "$pgbin/psql" -X -v ON_ERROR_STOP=1 --dbname=stratum_fresh "$@"; }
fresh -qf "$here/schema-apply.sql"
fresh -qf "$here/schema-apply.sql"
[[ $(fresh -Atc 'SELECT version FROM stratum_schema_migrations') == 1 ]]
expect_failure() {
  local message=$1; shift
  if "$@" >"$work/expected-failure.log" 2>&1; then
    printf 'unexpected success: %s\n' "$message" >&2
    exit 1
  fi
  grep -F "$message" "$work/expected-failure.log"
}
fresh -qc 'INSERT INTO stratum_schema_migrations VALUES (2)'
expect_failure 'newer than supported' fresh -qf "$here/schema-apply.sql"
fresh -qc 'UPDATE stratum_schema_migrations SET version=3 WHERE version=2'
expect_failure 'unknown or inconsistent' fresh -qf "$here/schema-apply.sql"
fresh -qc 'DELETE FROM stratum_schema_migrations WHERE version=3; ALTER TABLE tasks RENAME TO missing_tasks'
expect_failure 'required table tasks is missing' fresh -qf "$here/schema-apply.sql"
fresh -qc 'ALTER TABLE missing_tasks RENAME TO tasks'
fresh -qc 'DROP TABLE stratum_schema_migrations'
expect_failure 'unversioned but public is not empty' fresh -qf "$here/schema-apply.sql"

# Rehearse an upgrade using a private copy, never a deployable v2 schema.
cp -- "$here"/schema-{apply,check,target,upgrade}.sql "$here/0001_body.sql" "$work/"
sed -i 's/target 1/target 2/' "$work/schema-target.sql"
cat > "$work/schema-upgrade.sql" <<'SQL'
CREATE TABLE migration_test_v2 (marker text NOT NULL);
INSERT INTO migration_test_v2 VALUES ('synthetic');
INSERT INTO stratum_schema_migrations VALUES (2);
SELECT 1/0;
SQL
expect_failure 'division by zero' psql -qf "$work/schema-apply.sql"
[[ $(psql -Atc "SELECT version, to_regclass('public.migration_test_v2') IS NULL FROM stratum_schema_migrations") == '1|t' ]]
sed -i '$d' "$work/schema-upgrade.sql"
psql -qf "$work/schema-apply.sql"
psql -qf "$work/schema-apply.sql"
[[ $(psql -Atc "SELECT string_agg(version::text, ',' ORDER BY version) FROM stratum_schema_migrations") == '1,2' ]]
[[ $(psql -Atc 'SELECT marker FROM migration_test_v2') == synthetic ]]
printf '%s\n' 'PASS: versioned fresh/reused v1, fail-closed version checks, atomic test-only v2 rollback and retry'
if [[ ${2:-} == --sqlite-import || ${2:-} == --sqlite-import-credentials || ${2:-} == --sqlite-import-restore ]]; then
  source "$here/sqlite-import-smoke.sh"
  sqlite_import_smoke "$2"
fi
