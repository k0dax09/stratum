#!/usr/bin/env bash
# Run only inside an offline disposable ALT p11 PostgreSQL 18 guest.
set -euo pipefail
umask 077
[[ ( $# == 1 || ( $# == 2 && ( $2 == --invitation || $2 == --read-storage || $2 == --rollout-health ) ) || ( $# == 3 && ( $2 == --http || $2 == --parity || $2 == --core-parity ) && $3 == /* && -x $3 ) ) && $1 == /* && -x $1 && $EUID != 0 ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ -d /work && -w /work && ! -L /work ]]
if [[ -z ${STRATUM_PG_BINDIR:-} ]]; then
  pgbin=$(dirname -- "$(command -v initdb)")
else
  pgbin=$STRATUM_PG_BINDIR
fi
[[ $pgbin == /* && -x $pgbin/initdb && -x $pgbin/pg_ctl && -x $pgbin/createdb && -x $pgbin/psql ]]
work=$(mktemp -d /work/stratum-rust-pg.XXXXXX)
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
  --username=stratum_experiment --pwfile="$work/pwfile" --locale=C -D "$work/data" >/dev/null
rm -- "$work/pwfile"
cat >> "$work/data/postgresql.conf" <<CONF
listen_addresses = ''
unix_socket_directories = '$work/socket'
unix_socket_permissions = 0700
CONF
"$pgbin/pg_ctl" -D "$work/data" -l "$work/postgres.log" -w start >/dev/null
if PGPASSWORD=invalid-fixture-password "$pgbin/psql" -X --dbname=postgres -c 'SELECT 1' >/dev/null 2>&1; then
  echo 'fixture unexpectedly accepted a wrong password' >&2
  exit 1
fi
PGPASSWORD=$STRATUM_PG_TEST_PASSWORD "$pgbin/createdb" --maintenance-db=postgres stratum_experiment
if [[ ${2:-} == --core-parity ]]; then
  export STRATUM_NORMAL_SERVER_PARITY=1
  STRATUM_PARITY_TRACE="$work/postgres.trace" bash /opt/http-smoke.sh "$1" "$3" core-postgres
  STRATUM_PARITY_TRACE="$work/sqlite.trace" bash /opt/http-smoke.sh "$1" "$3" sqlite
  diff -u "$work/sqlite.trace" "$work/postgres.trace"
  cat "$work/sqlite.trace"
  echo 'PASS: normal stratum-core server SQLite / PG18 HTTPS parity (stock CLI and agent)'
  exit
fi
if [[ ${2:-} == --parity ]]; then
  STRATUM_PARITY_TRACE="$work/postgres.trace" bash /opt/http-smoke.sh "$1" "$3" postgres
  STRATUM_PARITY_TRACE="$work/sqlite.trace" bash /opt/http-smoke.sh "$3" "$3" sqlite
  diff -u "$work/sqlite.trace" "$work/postgres.trace"
  cat "$work/sqlite.trace"
  echo 'PASS: SQLite / PostgreSQL 18 shared HTTPS contract'
  exit
fi
if [[ ${2:-} == --http ]]; then
  bash /opt/http-smoke.sh "$1" "$3"
  exit
fi
if [[ ${2:-} == --rollout-health ]]; then
  [[ $1 == /opt/stratum-core && -x /opt/stratumctl ]]
  python3 /src/tests/integration/rollout-api.py --native-postgres-transport
  exit
fi
if [[ ${2:-} == --read-storage ]]; then
  "$1" --ignored --nocapture postgres_production_reads_match_sqlite_contract
  exit
fi
if [[ ${2:-} == --invitation ]]; then
  "$1" --ignored --nocapture redeemed_invitation_retries_only_for_same_active_key
else
  "$1" --ignored --nocapture real_postgres_queue_lifecycle_survives_restart
fi
