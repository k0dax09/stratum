#!/usr/bin/env bash
# Configuration contract only: private native ALT PG18.7 instance, no systemd.
set -Eeuo pipefail
trap 'printf "compact profile fixture failed at line %s\n" "$LINENO" >&2' ERR
umask 077
[[ $# == 1 && $1 == --isolated-alt-p11 && $EUID != 0 && -d /work && -w /work && ! -L /work ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(ls /sys/class/net) == lo ]]
[[ $(postgres --version) == 'postgres (PostgreSQL) 18.'* ]]
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
work=$(mktemp -d /work/compact-profile.XXXXXX)
finish() {
  if [[ -e $work/data/postmaster.pid ]]; then pg_ctl -D "$work/data" -m fast -w stop >/dev/null; fi
  rm -rf -- "$work"
}
trap finish EXIT
mkdir -m700 "$work/socket" "$work/home"
export HOME="$work/home" LC_ALL=C PGHOST="$work/socket" PGPORT=5432 PGUSER=postgres PGDATABASE=postgres
unset PGHOSTADDR PGSERVICE PGSERVICEFILE PGPASSFILE PGPASSWORD PGOPTIONS
export PGPASSWORD=$(openssl rand -hex 32)
printf '%s\n' "$PGPASSWORD" > "$work/pwfile"
initdb --no-instructions --auth-local=scram-sha-256 --auth-host=reject --username=postgres --pwfile="$work/pwfile" --locale=C --encoding=UTF8 -D "$work/data" >/dev/null
rm "$work/pwfile"
# Explicit small fixture control, not the native package's oversized defaults,
# and not a measured resource comparison. Test exact restoring of these values.
cat >> "$work/data/postgresql.conf" <<CONF
listen_addresses = ''
unix_socket_directories = '$work/socket'
unix_socket_permissions = 0700
shared_buffers = '128MB'
max_connections = 100
work_mem = '4MB'
maintenance_work_mem = '64MB'
CONF
profile="$work/compact-profile.conf"
cp "$here/compact-profile.conf" "$profile"
chmod 644 "$profile"
cp "$work/data/postgresql.conf" "$work/base.conf"
start() { pg_ctl -D "$work/data" -l "$work/postgres.log" -w start >/dev/null; }
stop() { pg_ctl -D "$work/data" -m fast -w stop >/dev/null; }
pg() { psql -X -At -v ON_ERROR_STOP=1 "$@"; }
check_compact() { pg -q -v compact_profile_path="$profile" -f "$here/compact-profile-check.sql"; }
settings() { pg -c "SELECT string_agg(name||'='||setting,',' ORDER BY name) FROM pg_settings WHERE name IN('shared_buffers','max_connections','work_mem','maintenance_work_mem','fsync','synchronous_commit','full_page_writes','autovacuum')"; }
start
baseline=$(settings)
printf "fixture baseline: %s\n" "$baseline"
[[ $baseline == 'autovacuum=on,fsync=on,full_page_writes=on,maintenance_work_mem=65536,max_connections=100,shared_buffers=16384,synchronous_commit=on,work_mem=4096' ]]
pg -q -c 'CREATE TABLE sentinel(id int PRIMARY KEY); INSERT INTO sentinel VALUES(42);'
if check_compact >"$work/reject" 2>&1; then exit 1; fi
grep -q 'compact profile setting/source mismatch' "$work/reject"
stop
printf "\ninclude = '%s'\n" "$profile" >> "$work/data/postgresql.conf"
printf "pre-start values: %s,%s,%s,%s\n" "$(postgres -D "$work/data" -C shared_buffers)" "$(postgres -D "$work/data" -C max_connections)" "$(postgres -D "$work/data" -C work_mem)" "$(postgres -D "$work/data" -C maintenance_work_mem)"
[[ $(postgres -D "$work/data" -C shared_buffers) == 4096 && $(postgres -D "$work/data" -C max_connections) == 20 && $(postgres -D "$work/data" -C work_mem) == 2048 && $(postgres -D "$work/data" -C maintenance_work_mem) == 32768 ]]
start
check_compact
[[ $(settings) == 'autovacuum=on,fsync=on,full_page_writes=on,maintenance_work_mem=32768,max_connections=20,shared_buffers=4096,synchronous_commit=on,work_mem=2048' ]]
[[ $(pg -c 'SELECT id FROM sentinel') == 42 ]]
stop
# Override source/value and then verify explicit proof rejects it.
printf "work_mem = '3MB'\n" >> "$work/data/postgresql.conf"
start
if check_compact >"$work/reject" 2>&1; then exit 1; fi
grep -q 'compact profile setting/source mismatch: work_mem' "$work/reject"
stop
cp "$work/base.conf" "$work/data/postgresql.conf"
printf "\ninclude = '%s'\n" "$profile" >> "$work/data/postgresql.conf"
# Strict include: missing file is not a silent fallback.
mv "$profile" "$work/saved.conf"
if postgres -D "$work/data" -C shared_buffers >"$work/reject" 2>&1; then exit 1; fi
# Explicit operator rollback by atomically restoring a comment-only include;
# preserve database and check original settings, then restore compact.
printf '# compact profile deactivated explicitly\n' > "$work/replacement"
mv -T "$work/replacement" "$profile"
start
[[ $(settings) == "$baseline" && $(pg -c 'SELECT id FROM sentinel') == 42 ]]
stop
mv -T "$work/saved.conf" "$profile"
start
check_compact
[[ $(pg -c 'SELECT id FROM sentinel') == 42 ]]
printf 'PASS: compact exact active settings/source, unchanged durability, override rejected, strict include, explicit rollback/reapply preserving data\n'
