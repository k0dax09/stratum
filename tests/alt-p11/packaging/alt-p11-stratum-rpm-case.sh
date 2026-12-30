#!/usr/bin/env bash
# Executed only as root inside the disposable no-NIC disk-backed RPM VM.
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
[[ $(ls /sys/class/net) == lo && ! -e /etc/stratum/server.env ]]
echo "STRATUM_RPM_QEMU_ENV=ALT-p11:$(uname -r):ext4:systemd"
rpm --version
tmp=$(mktemp -d /tmp/stratum-rpm-test.XXXXXX)
legacy_pid=
cleanup() {
  if [[ -n $legacy_pid ]]; then kill "$legacy_pid" 2>/dev/null || true; wait "$legacy_pid" || true; fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'printf "RPM_CASE_FAIL=line-%s\n" "$LINENO" >&2' ERR
repo=/opt/stratum-repo
(
  cd -- "$repo"
  sha256sum -c --strict SHA256SUMS
)
printf 'rpm-dir file://%s x86_64 classic\n' "$repo" > "$tmp/sources.list"
mkdir -p "$tmp"/{source-parts,lists/partial,cache/archives/partial}
apt() {
  apt-get -o "Dir::Etc::SourceList=$tmp/sources.list" \
    -o "Dir::Etc::SourceParts=$tmp/source-parts" \
    -o "Dir::State::Lists=$tmp/lists" \
    -o "Dir::Cache=$tmp/cache" "$@"
}
packages="$repo/x86_64/RPMS.classic"
for pkg in "$packages"/stratum-0.1.0-{alt1,alt2}.x86_64.rpm; do
  rpm -K "$pkg"
  [[ -z $(rpm -qp --scripts "$pkg") ]]
  rpm -qpl "$pkg" | grep -Fx '/usr/share/stratum/first-run-check.py' >/dev/null
  if rpm -qpl "$pkg" | grep -Eq '^/(etc/stratum|var/lib/stratum-)'; then exit 1; fi
done
apt update
apt -y --no-remove install stratum=0.1.0-alt1
[[ $(rpm -q stratum) == stratum-0.1.0-alt1.x86_64 ]]
[[ -f /usr/share/stratum/first-run-check.py && $(stat -c %a /usr/share/stratum/first-run-check.py) == 644 ]]
[[ ! -e /etc/stratum/server.env && ! -e /var/lib/stratum-server/server.sqlite ]]
for service in stratum-server stratum-agent postgresql; do
  if systemctl is-active --quiet "$service"; then exit 1; fi
done
echo 'PASS: APT-RPM installed candidate with no config or service startup'

install -d -m 0700 /etc/stratum /var/lib/stratum-server /var/lib/stratum-agent
token=$(openssl rand -hex 32)
printf 'STRATUM_CORE_BACKEND=sqlite\nSTRATUM_CORE_ADMIN_TOKEN=%s\n' "$token" >/etc/stratum/server.env
printf '%s\n' 'STRATUM_CORE_URL=https://legacy.invalid:8092' >/etc/stratum/agent.env
openssl rand -hex 32 >/etc/stratum/operator.key
legacy_http() {
  printf 'Authorization: Bearer %s\n' "$token" | curl -q --noproxy '*' -fsS --max-time 4 -H @- "http://127.0.0.1:8093$1" "${@:2}"
}
start_legacy() {
  STRATUM_CORE_DB=/var/lib/stratum-server/server.sqlite STRATUM_CORE_BIND=127.0.0.1:8093 \
    STRATUM_CORE_ADMIN_TOKEN="$token" /usr/bin/stratum-core server &
  legacy_pid=$!
  for _ in {1..40}; do
    if legacy_http /v1/groups >/dev/null 2>&1; then return; fi
    sleep .2
  done
  return 1
}
stop_legacy() { kill "$legacy_pid"; wait "$legacy_pid" || true; legacy_pid=; }
start_legacy
legacy_http /v1/groups -H 'Content-Type: application/json' --data '{"id":"before-rpm-upgrade"}' >/dev/null
stop_legacy
fingerprints() {
  sha256sum /etc/stratum/{server.env,agent.env,operator.key} /var/lib/stratum-server/server.sqlite
  stat -c '%a:%u:%g' /etc/stratum/{server.env,agent.env,operator.key} /var/lib/stratum-server/server.sqlite
}
legacy_before=$(fingerprints)
apt -y --no-remove install stratum=0.1.0-alt2
[[ $(rpm -q stratum) == stratum-0.1.0-alt2.x86_64 ]]
[[ $(fingerprints) == "$legacy_before" ]]
for service in stratum-server stratum-agent postgresql; do
  if systemctl is-active --quiet "$service"; then exit 1; fi
done
rpm -V stratum
[[ -f /usr/share/stratum/first-run-check.py && $(stat -c %a /usr/share/stratum/first-run-check.py) == 644 ]]
start_legacy
legacy_http /v1/groups | jq -e '. == ["before-rpm-upgrade"]' >/dev/null
stop_legacy
echo 'PASS: APT-RPM installed and upgraded Stratum from the local repository'
echo 'PASS: APT-RPM upgrade preserved real SQLite, config, private token and permissions without service startup'

# Only this synthetic old profile is moved, within this disposable guest.
mkdir "$tmp/legacy"
mv /etc/stratum /var/lib/stratum-server /var/lib/stratum-agent "$tmp/legacy/"
/usr/sbin/stratum-prepare server
/usr/sbin/stratum-prepare agent
grep -Fxq 'STRATUM_CORE_BACKEND=postgres' /etc/stratum/server.env
bash /usr/share/stratum/postgres/bootstrap-alt.sh --fresh-local-alt-p11
[[ $(runuser -u postgres -- psql -X -At --host=/run/stratum-pg --username=postgres --dbname=stratum -c 'SELECT array_agg(version ORDER BY version) FROM stratum_schema_migrations') == '{1,2,3,4,5,6,7}' ]]
systemctl enable --now stratum-server
systemctl is-active --quiet stratum-server
export STRATUM_CORE_URL=https://127.0.0.1:8092 STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
token=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env)
ctl() { STRATUM_CORE_TOKEN="$token" /usr/bin/stratumctl "$@"; }
api() {
  printf 'Authorization: Bearer %s\n' "$token" |
    curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$1"
}
for _ in {1..40}; do
  if api /v1/groups >/dev/null 2>&1; then break; fi
  sleep .25
done
ctl group-create rpm-pilot
ctl invite rpm-pilot rpm-guest | runuser -u stratum-agent -- env -i PATH=/usr/bin:/bin \
  STRATUM_CORE_URL="$STRATUM_CORE_URL" STRATUM_CORE_CA_CERT="$STRATUM_CORE_CA_CERT" \
  STRATUM_CORE_AGENT_DB=/var/lib/stratum-agent/device.sqlite /usr/bin/stratum-core agent-enroll
cat >/etc/stratum/agent.env <<'AGENT'
STRATUM_CORE_URL=https://127.0.0.1:8092
STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
STRATUM_CORE_PACKAGE_GRANT=package.read
AGENT
chmod 0600 /etc/stratum/agent.env
ctl package-check rpm-pilot read-bash bash
systemctl start stratum-agent
expected=$(LC_ALL=C rpm -q --queryformat '%{EVR}\n' -- bash)
for _ in {1..50}; do
  if api '/v1/tasks?group=rpm-pilot' | jq -e --arg v "$expected" '
    length==1 and .[0].status=="applied" and (.[0].detail|fromjson|.version==$v)
  ' >/dev/null; then break; fi
  sleep .4
done
api '/v1/tasks?group=rpm-pilot' | jq -e --arg v "$expected" '
  length==1 and .[0].status=="applied" and .[0].attempt==1 and (.[0].detail|fromjson|.version==$v)
' >/dev/null
api '/v1/events?group=rpm-pilot' | jq -e 'any(.[]; .event=="device.enrolled") and any(.[]; .event=="task.applied")' >/dev/null
[[ ! -e /var/lib/stratum-server/server.sqlite && -s /var/lib/stratum-agent/device.sqlite ]]
printf 'PASS: RPM stock services, explicit PostgreSQL setup, CLI enrollment and read-only Bash %s\n' "$expected"
