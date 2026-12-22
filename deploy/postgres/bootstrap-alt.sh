#!/usr/bin/env bash
# Initialize a DEDICATED fresh ALT p11 PostgreSQL 18 cluster for Stratum.
# Never run this on an existing PostgreSQL cluster or SQLite installation.
set -euo pipefail
umask 077
[[ $# == 1 && $1 == --fresh-local-alt-p11 && $EUID == 0 ]] ||
  { echo 'usage: bootstrap-alt.sh --fresh-local-alt-p11 (root, dedicated fresh ALT p11 server only)' >&2; exit 2; }
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
rpm -q postgresql18-server >/dev/null
for tool in initdb psql systemctl runuser openssl; do command -v "$tool" >/dev/null; done
id stratum-server >/dev/null
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
config=/etc/stratum/server.env
data=/var/lib/pgsql/data
dropin=/etc/systemd/system/postgresql.service.d/stratum-local.conf
server_dropin=/etc/systemd/system/stratum-server.service.d/stratum-postgres.conf
die() { printf '%s\n' "$1" >&2; exit 1; }
if [[ -L $config || ! -f $config || $(stat -c '%u:%a' "$config") != 0:600 ]] ||
   ! cmp -s "$config" "$here/../server.env.example"; then
  die 'Expected the unmodified root-only fresh server template; existing installs must migrate explicitly.'
fi
[[ -d $data && ! -L $data && $(realpath -e "$data") == "$data" &&
   -z $(find "$data" -mindepth 1 -maxdepth 1 -print -quit) ]] ||
  die 'Refusing to change an existing or nonstandard PostgreSQL data directory.'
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

tmp=$(mktemp -d /etc/stratum/.fresh.XXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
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
systemctl daemon-reload
systemctl start postgresql
pg --dbname=postgres <<'SQL'
CREATE ROLE stratum_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE DATABASE stratum WITH OWNER postgres TEMPLATE template0;
REVOKE ALL ON DATABASE stratum FROM PUBLIC;
GRANT CONNECT ON DATABASE stratum TO stratum_app;
SQL
password=$(openssl rand -hex 32)
# psql hashes the password for SCRAM before sending the ALTER ROLE statement.
printf '%s\n%s\n' "$password" "$password" | pg --dbname=postgres -c '\password stratum_app'
pg --dbname=stratum -c 'REVOKE CREATE ON SCHEMA public FROM PUBLIC;'
# psql's \ir needs a readable bundle path; archive schema files are public SQL,
# staged here without credentials behind a short-lived, traversable directory.
install -d -m 0755 "$tmp/schema"
chmod 0711 "$tmp"
install -m 0644 "$here"/{0001_body,schema-apply,schema-check,schema-target,schema-upgrade}.sql "$tmp/schema/"
pg --dbname=stratum -f "$tmp/schema/schema-apply.sql"
pg --dbname=stratum <<'SQL'
GRANT USAGE ON SCHEMA public TO stratum_app;
GRANT SELECT ON stratum_schema_migrations TO stratum_app;
GRANT SELECT, INSERT ON groups, identities, revoked_agent_keys, batches, events TO stratum_app;
GRANT SELECT, INSERT, UPDATE ON devices, invitations, key_reissue_invitations, tasks TO stratum_app;
GRANT SELECT, INSERT, DELETE ON group_packages TO stratum_app;
GRANT USAGE, SELECT ON batches_id_seq, tasks_id_seq, events_id_seq TO stratum_app;
SQL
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
