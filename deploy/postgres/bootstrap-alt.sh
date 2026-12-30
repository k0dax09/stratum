#!/usr/bin/env bash
# Initialize a DEDICATED fresh ALT p11 PostgreSQL 18 cluster for Stratum.
# Never run this on an existing PostgreSQL cluster or SQLite installation.
set -euo pipefail
umask 077
[[ ($# == 1 || ($# == 2 && $2 == --pg-profile=compact)) && $1 == --fresh-local-alt-p11 && $EUID == 0 ]] ||
  { echo 'usage: bootstrap-alt.sh --fresh-local-alt-p11 [--pg-profile=compact] (root, dedicated fresh ALT p11 server only)' >&2; exit 2; }
compact=false
if [[ $# == 2 ]]; then compact=true; fi
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
rpm -q postgresql18-server >/dev/null
for tool in initdb psql postgres systemctl runuser openssl flock; do command -v "$tool" >/dev/null; done
id stratum-server >/dev/null
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
config=/etc/stratum/server.env
data=/var/lib/pgsql/data
profile=/etc/stratum/postgres-compact.conf
dropin=/etc/systemd/system/postgresql.service.d/stratum-local.conf
server_dropin=/etc/systemd/system/stratum-server.service.d/stratum-postgres.conf
die() { printf '%s\n' "$1" >&2; exit 1; }
# Verify the complete packaged fresh schema set before touching local services.
schema_files=()
for name in fresh-schema 0001_body 0002_rollout_body 0003_rollout_stages_body 0004_rollout_probes_body 0005_recovery_body 0006_recovery_health_body 0007_service_operations_body schema-check rollout-schema-check; do
  path="$here/$name.sql"
  [[ -f $path && ! -L $path && -r $path ]] || die 'Incomplete fresh PostgreSQL schema bundle; nothing changed.'
  schema_files+=("$path")
done
if [[ -L $config || ! -f $config || $(stat -c '%u:%a' "$config") != 0:600 ]] ||
   ! cmp -s "$config" "$here/../server.env.example"; then
  die 'Expected the unmodified root-only fresh server template; existing installs must migrate explicitly.'
fi
[[ -d $data && ! -L $data && $(realpath -e "$data") == "$data" ]] ||
  die 'Refusing to change a nonstandard PostgreSQL data directory.'
# Serialize explicit Stratum bootstraps without adding a file to empty PGDATA.
exec {bootstrap_lock}<"$data"
flock -n "$bootstrap_lock" || die 'Another Stratum bootstrap holds the fresh PostgreSQL directory.'
entry=$(find "$data" -mindepth 1 -maxdepth 1 -print -quit) || die 'Cannot inspect PostgreSQL data directory.'
[[ -z $entry ]] || die 'Refusing to change an existing PostgreSQL data directory.'
grep -Fxq 'PGDATA="/var/lib/pgsql/data"' /etc/sysconfig/postgresql &&
grep -Fxq 'PGPORT="5432"' /etc/sysconfig/postgresql ||
  die 'Expected the default vendor PostgreSQL service layout.'
if systemctl is-active --quiet postgresql || systemctl is-active --quiet stratum-server; then
  die 'Stop services; this bootstrap only accepts a fresh dedicated installation.'
fi
for path in "$dropin" "$server_dropin" /etc/stratum/tls /etc/stratum/ca.pem; do
  [[ ! -e $path && ! -L $path ]] || die 'Refusing to overwrite pre-existing service or TLS configuration.'
done
[[ ! -L /var/lib/stratum-server &&
   -z $(find /var/lib/stratum-server -mindepth 1 -maxdepth 1 -print -quit) ]] ||
  die 'Refusing to initialize over existing Stratum server state.'

if $compact; then
  # Compact is deliberately narrower than the old default installer: only the
  # unmodified vendor service, protected local directory and absent own profile.
  [[ -d /etc/stratum && ! -L /etc/stratum && $(realpath -e /etc/stratum) == /etc/stratum &&
     $(stat -c '%u:%a' /etc/stratum) == 0:755 ]] || die 'Compact profile requires protected /etc/stratum.'
  [[ ! -e $profile && ! -L $profile ]] || die 'Compact profile already exists; inspect existing configuration.'
  [[ -d /var/lib/stratum-server && ! -L /var/lib/stratum-server && $(stat -c '%u' "$data") == "$(id -u postgres)" ]] ||
    die 'Compact profile requires the prepared Stratum state and dedicated postgres-owned data directory.'
  [[ -d /etc/systemd/system && ! -L /etc/systemd/system && $(realpath -e /etc/systemd/system) == /etc/systemd/system &&
     $(stat -c '%u:%a' /etc/systemd/system) == 0:755 ]] || die 'Compact profile requires protected systemd configuration.'
  for path in "$(dirname "$dropin")" "$(dirname "$server_dropin")"; do
    [[ ! -e $path && ! -L $path ]] || die 'Compact profile refuses pre-existing systemd drop-in directories.'
  done
  [[ ! -L /etc/sysconfig/postgresql && $(stat -c '%u' /etc/sysconfig/postgresql) == 0 &&
     $(grep -Ec '^PGDATA=' /etc/sysconfig/postgresql) == 1 &&
     $(grep -Ec '^PGPORT=' /etc/sysconfig/postgresql) == 1 ]] || die 'Compact profile requires the unambiguous vendor sysconfig.'
  fragment=$(systemctl show -p FragmentPath --value postgresql.service)
  [[ $fragment == /usr/lib/systemd/system/postgresql.service || $fragment == /lib/systemd/system/postgresql.service ]] ||
    die 'Compact profile refuses a custom PostgreSQL service.'
  [[ -z $(systemctl show -p DropInPaths --value postgresql.service) ]] || die 'Compact profile refuses existing PostgreSQL service overrides.'
  # Verify packaged bytes, not just the pathname. RPM on the verified ALT
  # package records MD5 file digests; this checks vendor-file modifications,
  # not publisher authenticity (which remains the package manager's job).
  vendor_unchanged() {
    local file digest observed
    file=$(realpath -e -- "$1") || return 1
    [[ $(rpm -qf --queryformat '%{NAME}' "$file") == postgresql* ]] || return 1
    [[ $(stat -c %u "$file") == 0 ]] || return 1
    digest=$(rpm -qf --queryformat '[%{FILENAMES}\t%{FILEDIGESTS}\n]' "$file" |
      awk -F '\t' -v path="$file" '$1==path {print $2}') || return 1
    case ${#digest} in
      32) observed=$(md5sum -- "$file") || return 1 ;;
      64) observed=$(sha256sum -- "$file") || return 1 ;;
      *) return 1 ;;
    esac
    [[ ${observed%% *} == "$digest" ]]
  }
  vendor_unchanged "$fragment" && vendor_unchanged /etc/sysconfig/postgresql ||
    die 'Compact profile refuses locally modified vendor PostgreSQL service/sysconfig.'
  for path in "$here/compact-profile.conf" "$here/compact-profile-check.sql"; do
    [[ -f $path && ! -L $path && -r $path ]] || die 'Compact profile payload missing; nothing changed.'
  done
fi

tmp=$(mktemp -d /etc/stratum/.fresh.XXXXXX)
compact_start_attempted=false
finish() {
  result=$?
  trap - EXIT
  if $compact_start_attempted && (( result != 0 )); then
    systemctl stop postgresql || echo 'Could not stop the newly initialized PostgreSQL service; inspect locally.' >&2
    echo 'Compact setup failed; partial dedicated cluster retained for operator recovery. Do not rerun bootstrap.' >&2
  fi
  rm -rf -- "$tmp"
  exit "$result"
}
trap finish EXIT
as_pg() { runuser -u postgres -- env -i PATH=/usr/bin:/bin HOME=/var/lib/pgsql "$@"; }
pg() { as_pg psql -X --host=/run/stratum-pg --port=5432 --username=postgres -v ON_ERROR_STOP=1 "$@"; }

# Give the server service access to the local socket without granting it the
# database OS user's identity or a PostgreSQL owner/superuser role.
install -d -m 0755 "$(dirname "$dropin")" "$(dirname "$server_dropin")"
cat >"$dropin" <<'UNIT'
[Service]
RuntimeDirectory=stratum-pg
RuntimeDirectoryMode=0755
SupplementaryGroups=stratum-server
UNIT
cat >"$server_dropin" <<'UNIT'
[Unit]
Requires=postgresql.service
After=postgresql.service
UNIT
as_pg initdb --no-instructions --locale=C --encoding=UTF8 --auth-local=peer --auth-host=reject -D "$data" >/dev/null
cat >>"$data/postgresql.conf" <<'CONF'
listen_addresses = ''
unix_socket_directories = '/run/stratum-pg'
unix_socket_group = 'stratum-server'
unix_socket_permissions = 0770
password_encryption = 'scram-sha-256'
log_statement = 'none'
log_min_error_statement = 'panic'
log_parameter_max_length = 0
log_parameter_max_length_on_error = 0
CONF
cat >"$data/pg_hba.conf" <<'HBA'
local all postgres peer
local stratum stratum_app scram-sha-256
local all all reject
host all all 0.0.0.0/0 reject
host all all ::/0 reject
HBA
if $compact; then
  # Atomic no-clobber hardlink into the same protected filesystem. Root owns
  # the non-secret profile; postgres can read, the application cannot modify.
  install -m 0644 -o root -g root "$here/compact-profile.conf" "$tmp/compact-profile.conf"
  ln -T -- "$tmp/compact-profile.conf" "$profile" || die 'Refusing to overwrite compact profile.'
  [[ $(stat -c '%u:%a' "$profile") == 0:644 ]] || die 'Unexpected compact profile ownership/mode.'
  printf "\ninclude = '/etc/stratum/postgres-compact.conf'\n" >>"$data/postgresql.conf"
  [[ $(as_pg postgres -D "$data" -C shared_buffers) == 4096 &&
     $(as_pg postgres -D "$data" -C max_connections) == 20 &&
     $(as_pg postgres -D "$data" -C work_mem) == 2048 &&
     $(as_pg postgres -D "$data" -C maintenance_work_mem) == 32768 ]] || die 'Compact configuration failed pre-start validation.'
  chmod 0711 "$tmp"
  install -m 0644 "$here/compact-profile-check.sql" "$tmp/compact-profile-check.sql"
fi
systemctl daemon-reload
if $compact; then
  if systemctl is-active --quiet postgresql; then die 'Unexpected running PostgreSQL; refusing startup.'; fi
  compact_start_attempted=true
fi
systemctl start postgresql
if $compact; then
  pg --dbname=postgres -v compact_profile_path="$profile" -f "$tmp/compact-profile-check.sql"
fi
pg --dbname=postgres <<'SQL'
CREATE ROLE stratum_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE DATABASE stratum WITH OWNER postgres TEMPLATE template0;
REVOKE ALL ON DATABASE stratum FROM PUBLIC;
GRANT CONNECT ON DATABASE stratum TO stratum_app;
SQL
password=$(openssl rand -hex 32)
# psql hashes the password for SCRAM before sending the ALTER ROLE statement.
printf '%s\n%s\n' "$password" "$password" | pg --dbname=postgres -c '\password stratum_app'
# psql's \ir needs a readable bundle path; stage only exact public SQL files.
# The fresh-only runner installs v1 through v7 and grants in one transaction.
install -d -m 0755 "$tmp/schema"
chmod 0711 "$tmp"
install -m 0644 "${schema_files[@]}" "$tmp/schema/"
pg --dbname=stratum -f "$tmp/schema/fresh-schema.sql"
openssl req -x509 -newkey rsa:2048 -noenc -days 365 -subj '/CN=Stratum local CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' \
  -keyout "$tmp/ca.key" -out "$tmp/ca.pem" 2>/dev/null
openssl req -new -newkey rsa:2048 -noenc -subj /CN=localhost \
  -addext 'subjectAltName=IP:127.0.0.1,DNS:localhost' -keyout "$tmp/server.key" -out "$tmp/server.csr" 2>/dev/null
openssl x509 -req -days 365 -copy_extensions copy -in "$tmp/server.csr" -CA "$tmp/ca.pem" \
  -CAkey "$tmp/ca.key" -CAcreateserial -out "$tmp/server.pem" 2>/dev/null
install -d -m 0750 -o root -g stratum-server /etc/stratum/tls
install -m 0644 -o root -g stratum-server "$tmp/server.pem" /etc/stratum/tls/server.pem
install -m 0640 -o root -g stratum-server "$tmp/server.key" /etc/stratum/tls/server.key
install -m 0644 "$tmp/ca.pem" /etc/stratum/ca.pem
admin=$(openssl rand -hex 32)
while IFS= read -r line; do
  case "$line" in
    STRATUM_CORE_ADMIN_TOKEN=) printf 'STRATUM_CORE_ADMIN_TOKEN=%s\n' "$admin";;
    STRATUM_CORE_PG_PASSWORD=) printf 'STRATUM_CORE_PG_PASSWORD=%s\n' "$password";;
    *) printf '%s\n' "$line";;
  esac
done <"$config" >"$tmp/server.env"
chmod 0600 "$tmp/server.env"
mv -T "$tmp/server.env" "$config"
systemctl enable postgresql
printf '%s\n' 'Fresh local PostgreSQL 18 profile ready. Enable stratum-server after reviewing the configuration.'
