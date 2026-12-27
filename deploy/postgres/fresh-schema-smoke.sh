#!/usr/bin/env bash
# Unprivileged, offline ALT PG18 contract for the actual fresh-only SQL runner.
# Not a systemd/archive installation test. No host PostgreSQL connection.
set -euo pipefail
umask 077
[[ ($# == 1 || ($# == 2 && $2 == --native-core)) && $1 == --isolated-alt-p11 && $EUID != 0 && -d /work && -w /work && ! -L /work ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(ls /sys/class/net) == lo ]]
[[ $(postgres --version) == 'postgres (PostgreSQL) 18.'* ]]
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
work=$(mktemp -d /work/fresh-schema7.XXXXXX)
server_pid=
finish() {
    if [[ -n $server_pid ]]; then kill "$server_pid" 2>/dev/null || :; wait "$server_pid" || :; fi
    if [[ -e $work/data/postmaster.pid ]]; then pg_ctl -D "$work/data" -m fast -w stop >/dev/null; fi
    rm -rf -- "$work"
}
trap finish EXIT
mkdir -m 700 "$work/socket" "$work/home"
export HOME="$work/home" LC_ALL=C PGHOST="$work/socket" PGPORT=5432 PGUSER=postgres
unset PGDATABASE PGHOSTADDR PGSERVICE PGSERVICEFILE PGPASSFILE PGPASSWORD PGOPTIONS
owner_password=$(openssl rand -hex 32)
app_password=$(openssl rand -hex 32)
printf '%s\n' "$owner_password" > "$work/pwfile"
initdb --no-instructions --auth-local=scram-sha-256 --auth-host=reject --username=postgres --pwfile="$work/pwfile" --locale=C --encoding=UTF8 -D "$work/data" >/dev/null
rm -- "$work/pwfile"
# Test-only memory setting; not an installer default change.
printf "listen_addresses = ''\nunix_socket_directories = '%s'\nunix_socket_permissions = 0700\nshared_buffers = '32MB'\nmax_connections = 20\n" "$work/socket" >> "$work/data/postgresql.conf"
pg_ctl -D "$work/data" -l "$work/postgres.log" -w start >/dev/null
pg() { PGPASSWORD="$owner_password" psql -d stratum -X -At -v ON_ERROR_STOP=1 "$@"; }
app() { PGUSER=stratum_app PGPASSWORD="$app_password" psql -d stratum -X -At -v ON_ERROR_STOP=1 "$@"; }
PGPASSWORD="$owner_password" psql -d postgres -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE stratum_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE DATABASE stratum OWNER postgres TEMPLATE template0;
CREATE DATABASE occupied OWNER postgres TEMPLATE template0;
CREATE DATABASE failing OWNER postgres TEMPLATE template0;
REVOKE ALL ON DATABASE stratum FROM PUBLIC;
GRANT CONNECT ON DATABASE stratum TO stratum_app;
SQL
printf '%s\n%s\n' "$app_password" "$app_password" | pg -q -c '\password stratum_app'
pg -q -f "$here/fresh-schema.sql"
[[ $(app -c 'SELECT array_agg(version ORDER BY version) FROM stratum_schema_migrations') == '{1,2,3,4,5,6,7}' ]]
# Real application role runs the same startup validators as the core does.
app -q <<SQL
BEGIN READ ONLY;
SET LOCAL search_path=pg_catalog,public;
SET LOCAL stratum.schema_target TO '7';
\ir $here/schema-check.sql
\ir $here/rollout-schema-check.sql
COMMIT;
SQL
[[ $(app -c "SELECT NOT has_schema_privilege(current_user,'public','CREATE') AND NOT has_database_privilege(current_user,current_database(),'CREATE,TEMP')") == t ]]
[[ $(pg -c "SELECT bool_and(pg_get_userbyid(relowner)='postgres') FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind IN('r','S')") == t ]]
[[ $(app -c "SELECT bool_and(has_table_privilege(current_user,tab,'SELECT') AND has_table_privilege(current_user,tab,'INSERT') AND NOT has_table_privilege(current_user,tab,'DELETE,TRUNCATE,TRIGGER,REFERENCES')) FROM unnest(ARRAY['rollout_plans','rollout_stages','rollout_probes','recovery_provider_keys','recovery_challenges','recovery_proofs','recovery_health_challenges','recovery_health_proofs','service_operation_epochs','service_operations','service_operation_issues','service_operation_results']) tab") == t ]]
[[ $(app -c "SELECT has_column_privilege(current_user,'service_operation_epochs','closed_at','UPDATE') AND NOT has_column_privilege(current_user,'service_operation_epochs','id','UPDATE') AND NOT has_table_privilege(current_user,'service_operations','UPDATE') AND NOT has_table_privilege(current_user,'recovery_proofs','UPDATE') AND NOT has_table_privilege(current_user,'stratum_schema_migrations','INSERT,UPDATE,DELETE') AND has_column_privilege(current_user,'rollout_plans','phase','UPDATE') AND NOT has_column_privilege(current_user,'rollout_plans','plan','UPDATE')") == t ]]
# Exercise allowed V7 epoch writes as actual limited role; no service operation executes.
app -q -c "INSERT INTO service_operation_epochs(id,started_at) VALUES(repeat('a',32),1); UPDATE service_operation_epochs SET closed_at=2 WHERE id=repeat('a',32); INSERT INTO service_operation_epochs(id,started_at) VALUES(repeat('b',32),3);"
[[ $(app -c 'SELECT count(*) FROM service_operation_epochs WHERE closed_at IS NULL') == 1 ]]
for sql in "CREATE TABLE unauthorized(id int)" "UPDATE service_operation_epochs SET id=repeat('c',32)" "DELETE FROM service_operation_epochs" "INSERT INTO stratum_schema_migrations VALUES(8)" "ALTER TABLE service_operations ADD COLUMN unauthorized int"; do
    if app -q -c "$sql" >"$work/denied" 2>&1; then echo 'FAIL: unexpected app privilege' >&2; exit 1; fi
    grep -Eq 'permission denied|must be owner' "$work/denied"
done
# Refuse populated versioned and unversioned schemas; never alter existing data.
if pg -q -f "$here/fresh-schema.sql" >"$work/refused" 2>&1; then exit 1; fi
grep -q 'fresh schema requires empty public schema' "$work/refused"
[[ $(app -c 'SELECT count(*) FROM service_operation_epochs') == 2 ]]
pg -d occupied -q -c 'CREATE TABLE sentinel(id int); INSERT INTO sentinel VALUES(42);'
if pg -d occupied -q -f "$here/fresh-schema.sql" >"$work/refused" 2>&1; then exit 1; fi
grep -q 'fresh schema requires empty public schema' "$work/refused"
[[ $(pg -d occupied -c 'SELECT id FROM sentinel') == 42 ]]
[[ $(pg -d occupied -c "SELECT to_regclass('public.stratum_schema_migrations') IS NULL") == t ]]
# Simulate failure at final migration in private copied SQL, prove the one
# transaction includes all previous DDL, ledger and grants (no partial schema).
mkdir "$work/broken"
cp "$here"/{fresh-schema,0001_body,0002_rollout_body,0003_rollout_stages_body,0004_rollout_probes_body,0005_recovery_body,0006_recovery_health_body,0007_service_operations_body,schema-check,rollout-schema-check}.sql "$work/broken/"
printf '\nSELECT 1/0;\n' >> "$work/broken/0007_service_operations_body.sql"
if pg -d failing -q -f "$work/broken/fresh-schema.sql" >"$work/refused" 2>&1; then exit 1; fi
grep -q 'division by zero' "$work/refused"
[[ $(pg -d failing -c "SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace") == 0 ]]
pg -d failing -q -f "$here/fresh-schema.sql"
[[ $(pg -d failing -c 'SELECT array_agg(version ORDER BY version) FROM stratum_schema_migrations') == '{1,2,3,4,5,6,7}' ]]
printf 'PASS: PG18 fresh schema 1..7, least-privilege app, validators, epoch writes, replay/occupied refusal, atomic rollback and clean retry\n' 

# Optional exact already-built native stock executable: prove the feature stays
# disabled by default, then explicit TLS opt-in activates V7 epoch under the
# restricted app role. No command or service execution is requested.
if [[ ${2:-} == --native-core ]]; then
    [[ -x /opt/stratum-core ]]
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Fresh schema fixture CA' \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' \
        -keyout "$work/ca.key" -out "$work/ca.pem" > /dev/null 2>&1
    openssl req -new -newkey rsa:2048 -nodes -subj /CN=localhost \
        -addext 'subjectAltName=IP:127.0.0.1' -keyout "$work/server.key" -out "$work/server.csr" > /dev/null 2>&1
    openssl x509 -req -days 1 -copy_extensions copy -in "$work/server.csr" -CA "$work/ca.pem" \
        -CAkey "$work/ca.key" -CAcreateserial -out "$work/server.pem" > /dev/null 2>&1
    port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
    admin=$(openssl rand -hex 32)
    printf 'Authorization: Bearer %s\n' "$admin" > "$work/admin.header"
    request() {
        python3 - "$work" "$port" "$1" "$2" <<'PYTHON'
import pathlib,ssl,sys,urllib.request,urllib.error
work=pathlib.Path(sys.argv[1]); port,method,path=sys.argv[2:]
context=ssl.create_default_context(cafile=str(work/"ca.pem"))
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
header=(work/"admin.header").read_text().strip().split(": ",1)[1]
request=urllib.request.Request(f"https://127.0.0.1:{port}{path}",method=method,headers={"Authorization":header},data=b"" if method=="POST" else None)
try:
    with opener.open(request,timeout=4) as response:
        status,body=response.status,response.read()
except urllib.error.HTTPError as error:
    status,body=error.code,error.read()
(work/"reply").write_bytes(body)
print(status)
PYTHON
    }
    start_core() {
        env -i PATH=/usr/bin:/bin HOME="$work/home" TMPDIR="$work" LANG=C.UTF-8 \
         STRATUM_CORE_BACKEND=postgres STRATUM_CORE_DB="$work/forbidden.sqlite" \
         STRATUM_CORE_BIND="127.0.0.1:$port" STRATUM_CORE_ADMIN_TOKEN="$admin" \
         STRATUM_CORE_PG_SOCKET_DIR="$work/socket" STRATUM_CORE_PG_DATABASE=stratum \
         STRATUM_CORE_PG_USER=stratum_app STRATUM_CORE_PG_PASSWORD="$app_password" \
         STRATUM_CORE_TLS_CERT="$work/server.pem" STRATUM_CORE_TLS_KEY="$work/server.key" \
         "$@" /opt/stratum-core server >"$work/core.log" 2>&1 &
        server_pid=$!
        for _ in {1..40}; do
            if [[ $(request GET /v1/groups 2>/dev/null) == 200 ]]; then return; fi
            kill -0 "$server_pid"
            sleep .1
        done
        echo 'native core failed to serve PostgreSQL fixture' >&2; request GET /v1/groups >&2 || :; exit 1
    }
    stop_core() { kill "$server_pid"; wait "$server_pid" || :; server_pid=; }
    start_core
    [[ $(request POST /v1/service-operations/epoch) == 503 ]]
    stop_core
    start_core STRATUM_CORE_SERVICE_OPERATIONS_EXPERIMENT=1
    [[ $(request POST /v1/service-operations/epoch) == 200 ]]
    epoch=$(python3 -c 'import json,re,sys; v=json.load(open(sys.argv[1]))["epoch"]; assert re.fullmatch("[0-9a-f]{32}",v); print(v)' "$work/reply")
    [[ $(app -c 'SELECT id FROM service_operation_epochs WHERE closed_at IS NULL') == "$epoch" ]]
    stop_core
    [[ ! -e $work/forbidden.sqlite ]]
    printf 'PASS: actual native TLS core, default V7 operation disabled (503), explicit opt-in epoch (200), no SQLite fallback\n'
fi
