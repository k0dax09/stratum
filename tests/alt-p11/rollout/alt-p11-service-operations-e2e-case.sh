#!/usr/bin/env bash
# Execute only at boot of the offline disposable lab guest.
set -Eeuo pipefail
umask 077
trap 'printf "STRATUM_SERVICE_E2E_FAIL=line-%s\n" "$LINENO" >&2' ERR
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -qw 'stratum_service_e2e_fixture=1' /proc/cmdline
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
[[ $(ls /sys/class/net) == lo && -z $(ip route show default) ]]
echo "STRATUM_SERVICE_E2E_QEMU_ENV=ALT-p11:$(uname -r):ext4:no-nic"
rpm -q postgresql18-server
[[ $(id -u stratum-test) == 611 ]]
! getent passwd 613
# The exported seed omits this synthetic user's TCB shadow file; only
# change its exact passwd UID in the already verified disposable guest.
account=$(mktemp /etc/stratum-fixture-passwd.XXXXXX)
awk -F: 'BEGIN{OFS=":"} $1=="stratum-test" && $3=="611" {$3=613;n++} {print} END{exit n!=1}' /etc/passwd >"$account"
chmod --reference=/etc/passwd "$account"
chown --reference=/etc/passwd "$account"
mv -- "$account" /etc/passwd
[[ $(id -u stratum-test) == 613 ]]
install -d -o stratum-test -g stratum-test -m 0700 /work
chown -- stratum-test:stratum-test /work
profile=1
prepare=--prepare-only
if grep -qw 'stratum_service_lease_signed_fixture=1' /proc/cmdline; then
  profile=2
  prepare=--prepare-signed
fi
/opt/stratum-service-helper-case "$prepare"
[[ $(id -u service-fixture-agent) == 611 && $(id -u service-fixture-other) == 612 ]]
pgbin=$(dirname -- "$(command -v initdb)")
work=$(mktemp -d /run/stratum-service-e2e.XXXXXX)
chmod 0711 "$work"
pg="$work/pg"
install -d -o stratum-test -g stratum-test -m 0700 "$pg" "$pg/socket"
finish() {
  if [[ -e $pg/data/postmaster.pid ]]; then
    runuser -u stratum-test -- "$pgbin/pg_ctl" -D "$pg/data" -m fast -w stop >/dev/null || :
  fi
  rm -rf -- "$work"
}
trap finish EXIT
password=$(openssl rand -hex 32)
printf '%s\n' "$password" >"$pg/pwfile"
chown stratum-test:stratum-test "$pg/pwfile"
runuser -u stratum-test -- "$pgbin/initdb" --no-instructions --auth-local=scram-sha-256 --auth-host=reject \
  --username=stratum_experiment --pwfile="$pg/pwfile" --locale=C -D "$pg/data" >/dev/null
rm "$pg/pwfile"
printf "listen_addresses = ''\nunix_socket_directories = '%s'\nunix_socket_permissions = 0700\n" "$pg/socket" >> "$pg/data/postgresql.conf"
runuser -u stratum-test -- "$pgbin/pg_ctl" -D "$pg/data" -l "$pg/postgres.log" -w start >/dev/null
psql(){ runuser -u stratum-test -- env PGPASSWORD="$password" "$pgbin/psql" -X -v ON_ERROR_STOP=1 \
    --host="$pg/socket" --username=stratum_experiment --dbname=postgres "$@"; }
for migration in 0001_server rollout-schema-apply rollout-stage-schema-apply rollout-probe-schema-apply recovery-schema-apply recovery-health-schema-apply service-operations-schema-apply; do
  psql -qf "/src/deploy/postgres/$migration.sql"
done
[[ $(psql -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 7 ]]
# postgres_local accepts a valid name; use the freshly migrated database.
STRATUM_CORE_PG_SOCKET_DIR="$pg/socket" STRATUM_CORE_PG_DATABASE=postgres \
  STRATUM_CORE_PG_USER=stratum_experiment STRATUM_CORE_PG_PASSWORD="$password" \
  PYTHONDONTWRITEBYTECODE=1 python3 /opt/stratum-service-operations-e2e.py "$work" "$profile"
[[ $(psql -Atc 'SELECT count(*) FROM tasks') == 0 ]]
echo 'PASS: real Stratum service operation end-to-end; ALT p11, PG18, stock CLI and enrolled agent, zero ordinary tasks'

if [[ $profile == 2 ]]; then
  echo 'PASS: signed profile2 native ALT service lease acceptance; no ordinary tasks'
fi
