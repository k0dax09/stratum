#!/usr/bin/env bash
# Executed only as root inside the disposable disk-backed install VM.
set -euo pipefail
umask 077
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
[[ $(ls /sys/class/net) == lo ]]
[[ -z $(find /var/lib/pgsql/data -mindepth 1 -maxdepth 1 -print -quit) ]]
[[ ! -e /etc/stratum/server.env ]]
echo "STRATUM_PG_FRESH_ENV=ALT-p11:$(uname -r):ext4:systemd"
rpm -q postgresql18-server
temp=$(mktemp -d /tmp/stratum-fresh.XXXXXX)
trap 'rm -rf "$temp"' EXIT
tar -xzf /opt/stratum-release.tar.gz -C "$temp"
cd "$temp"/stratum-linux-*
bash install.sh server
grep -Fxq 'STRATUM_CORE_BACKEND=postgres' /etc/stratum/server.env
profile_args=()
if grep -qw 'stratum_pg_compact=1' /proc/cmdline; then profile_args=(--pg-profile=compact); fi
bash postgres/bootstrap-alt.sh --fresh-local-alt-p11 "${profile_args[@]}"
if (( ${#profile_args[@]} )); then
  [[ $(stat -c '%U:%a' /etc/stratum/postgres-compact.conf) == root:644 ]]
  [[ $(runuser -u postgres -- psql -X -At --host=/run/stratum-pg --username=postgres --dbname=postgres -c "SELECT count(*) FROM pg_settings WHERE sourcefile='/etc/stratum/postgres-compact.conf' AND name IN('shared_buffers','max_connections','work_mem','maintenance_work_mem')") == 4 ]]
  echo 'PASS: installed compact PostgreSQL profile'
else
  [[ ! -e /etc/stratum/postgres-compact.conf ]]
fi
bash install.sh agent
systemctl enable --now stratum-server
for service in postgresql stratum-server; do systemctl is-active --quiet "$service"; done
[[ $(stat -c '%a:%U' /etc/stratum/server.env) == 600:root ]]
[[ $(stat -c '%a:%G' /etc/stratum/tls/server.key) == 640:stratum-server ]]
[[ $(stat -c '%a:%G' /run/stratum-pg/.s.PGSQL.5432) == 770:stratum-server ]]
[[ ! -e /var/lib/stratum-server/server.sqlite ]]
psql_admin() {
  runuser -u postgres -- psql -X -At --host=/run/stratum-pg --username=postgres --dbname=stratum "$@"
}
[[ $(psql_admin -c "SHOW listen_addresses") == '' ]]
[[ $(psql_admin -c "SELECT rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls FROM pg_roles WHERE rolname='stratum_app'") == 'f|f|f|f|f' ]]
[[ $(psql_admin -c "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname='stratum'") == postgres ]]
[[ $(psql_admin -c "SELECT array_agg(version ORDER BY version) FROM stratum_schema_migrations") == '{1,2,3,4,5,6,7}' ]]
[[ $(psql_admin -c "SELECT has_table_privilege('stratum_app','service_operations','SELECT') AND has_table_privilege('stratum_app','service_operations','INSERT') AND NOT has_table_privilege('stratum_app','service_operations','UPDATE,DELETE') AND has_column_privilege('stratum_app','service_operation_epochs','closed_at','UPDATE') AND NOT has_column_privilege('stratum_app','service_operation_epochs','id','UPDATE')") == t ]]
pg_password=$(sed -n 's/^STRATUM_CORE_PG_PASSWORD=//p' /etc/stratum/server.env)
if PGPASSWORD="$pg_password" psql -X -v ON_ERROR_STOP=1 --host=/run/stratum-pg --username=stratum_app --dbname=stratum \
  -c 'BEGIN; CREATE TABLE forbidden_fixture (id integer); ROLLBACK;' >"$temp/ddl-rejected" 2>&1; then
  echo 'FAIL: runtime database role could create a table' >&2; exit 1
fi
grep -q 'permission denied' "$temp/ddl-rejected"
unset pg_password
echo 'PASS: Unix socket only, protected settings and non-owner runtime PostgreSQL identity'

# Upgrade path must preserve configured credentials and existing SQLite files.
before=$(sha256sum /etc/stratum/server.env)
bash install.sh server
[[ $(sha256sum /etc/stratum/server.env) == "$before" ]]
if bash postgres/bootstrap-alt.sh --fresh-local-alt-p11 >"$temp/bootstrap-again" 2>&1; then
  echo 'FAIL: fresh bootstrap ran on an existing profile' >&2; exit 1
fi
mkdir -p "$temp/legacy"/{etc/stratum,var/lib/stratum-server}
printf '%s\n' 'STRATUM_CORE_BACKEND=sqlite' >"$temp/legacy/etc/stratum/server.env"
printf '%s\n' 'synthetic legacy state marker' >"$temp/legacy/var/lib/stratum-server/server.sqlite"
legacy_before=$(sha256sum "$temp/legacy/etc/stratum/server.env" "$temp/legacy/var/lib/stratum-server/server.sqlite")
DESTDIR="$temp/legacy" bash install.sh server
[[ $(sha256sum "$temp/legacy/etc/stratum/server.env" "$temp/legacy/var/lib/stratum-server/server.sqlite") == "$legacy_before" ]]
mkdir -p "$temp/unconfigured"/var/lib/stratum-server
touch "$temp/unconfigured/var/lib/stratum-server/server.sqlite"
if DESTDIR="$temp/unconfigured" bash install.sh server >"$temp/unsafe-promote" 2>&1; then
  echo 'FAIL: existing state without configuration was treated as fresh' >&2; exit 1
fi
[[ ! -e "$temp/unconfigured/etc/stratum/server.env" ]]
echo 'PASS: SQLite upgrade preserves existing state/settings; ambiguous old install refuses'

export STRATUM_CORE_URL=https://127.0.0.1:8092 STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
token=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env)
ctl() { STRATUM_CORE_TOKEN="$token" /usr/local/bin/stratumctl "$@"; }
api() {
  printf 'Authorization: Bearer %s\n' "$token" | curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$1"
}
for _ in {1..40}; do
  if api /v1/groups >/dev/null 2>&1; then break; fi
  sleep .25
done
ctl group-create pilot
ctl invite pilot vm-pc | runuser -u stratum-agent -- env -i PATH=/usr/bin:/bin \
  STRATUM_CORE_URL="$STRATUM_CORE_URL" STRATUM_CORE_CA_CERT="$STRATUM_CORE_CA_CERT" \
  STRATUM_CORE_AGENT_DB=/var/lib/stratum-agent/device.sqlite /usr/local/bin/stratum-core agent-enroll
cat >/etc/stratum/agent.env <<'AGENT'
STRATUM_CORE_URL=https://127.0.0.1:8092
STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
STRATUM_CORE_INVENTORY_GRANT=inventory.read
STRATUM_CORE_PACKAGE_GRANT=package.read
AGENT
chmod 0600 /etc/stratum/agent.env
ctl package-check pilot read-bash bash
ctl inventory pilot read-inventory
systemctl enable --now stratum-agent
expected=$(LC_ALL=C rpm -q --queryformat '%{EVR}\n' -- bash)
for _ in {1..50}; do
  if api '/v1/tasks?group=pilot' | jq -e --arg v "$expected" '
    length == 2 and all(.[]; .status=="applied") and (.[0].detail|fromjson|.version==$v) and
    (.[1].detail|fromjson|.distribution=="altlinux")
  ' >/dev/null; then break; fi
  sleep .3
done
api '/v1/tasks?group=pilot' | jq -e --arg v "$expected" '
  length == 2 and all(.[]; .status=="applied") and (.[0].detail|fromjson|.version==$v) and
  (.[1].detail|fromjson|.distribution=="altlinux")
' >/dev/null
api '/v1/events?group=pilot' | jq -e 'any(.[]; .event=="device.enrolled") and ([.[]|select(.event=="task.applied")]|length==2)' >/dev/null
systemctl restart stratum-server
for _ in {1..40}; do
  if api '/v1/tasks?group=pilot' | jq -e 'length==2' >/dev/null 2>&1; then break; fi
  sleep .25
done
api '/v1/tasks?group=pilot' | jq -e 'length==2 and all(.[]; .status=="applied")' >/dev/null
for service in postgresql stratum-server stratum-agent; do systemctl is-active --quiet "$service"; done
[[ ! -e /var/lib/stratum-server/server.sqlite && -s /var/lib/stratum-agent/device.sqlite ]]
printf 'PASS: fresh PostgreSQL server service and read-only agent; Bash %s, inventory, audit and server restart\n' "$expected"
