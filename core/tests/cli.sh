#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
ctl="$repo/core/bin/stratumctl"
if [[ ${1:-} == --alt-p11-packages ]]; then
  source "$repo/core/tests/alt-p11-packages.inc"
  if [[ -v STRATUM_ALT_PODMAN_STORE ]]; then alt_container_preflight; else alt_package_preflight; fi
fi
export STRATUM_CORE_BIN=${STRATUM_CORE_TEST_BINARY:-"$repo/core/target/debug/stratum-core"}
work=$(mktemp -d)
trap 'if [[ -n ${server_pid:-} ]]; then kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi; rm -rf -- "$work"' EXIT

port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
export STRATUM_CORE_URL="https://127.0.0.1:$port"
export STRATUM_CORE_CA_CERT="$work/tls.pem"
export STRATUM_CORE_TOKEN
STRATUM_CORE_TOKEN=$(openssl rand -hex 32)
server_cert=$STRATUM_CORE_CA_CERT
if [[ ${1:-} == --alt-p11-packages ]]; then
  server_cert="$work/server.pem"
  openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj "/CN=Stratum A1 test CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
    -keyout "$work/ca-key.pem" -out "$STRATUM_CORE_CA_CERT" 2>"$work/cert.log"
  openssl req -new -newkey rsa:2048 -noenc -subj "/CN=localhost" \
    -addext "subjectAltName=IP:127.0.0.1,IP:169.254.1.2" \
    -keyout "$work/key.pem" -out "$work/server.csr" 2>>"$work/cert.log"
  openssl x509 -req -days 1 -copy_extensions copy -in "$work/server.csr" \
    -CA "$STRATUM_CORE_CA_CERT" -CAkey "$work/ca-key.pem" -CAcreateserial \
    -out "$server_cert" 2>>"$work/cert.log"
else
openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj '/CN=localhost' \
  -addext 'basicConstraints=critical,CA:FALSE' \
  -addext 'subjectAltName=IP:127.0.0.1,IP:169.254.1.2' -keyout "$work/key.pem" \
  -out "$STRATUM_CORE_CA_CERT" 2>"$work/cert.log" || { cat "$work/cert.log" >&2; exit 1; }
fi
STRATUM_CORE_BIND="127.0.0.1:$port" STRATUM_CORE_DB="$work/server.sqlite" \
  STRATUM_CORE_ADMIN_TOKEN="$STRATUM_CORE_TOKEN" STRATUM_CORE_TLS_CERT="$server_cert" \
  STRATUM_CORE_TLS_KEY="$work/key.pem" "$STRATUM_CORE_BIN" server &
server_pid=$!

for _ in {1..50}; do
  if "$ctl" groups >/dev/null 2>&1; then break; fi
  sleep 0.1
done
"$ctl" group-create classroom
"$ctl" group-create other

join_device() {
  if [[ ${1:-} == classroom && ${alt_container_mode:-} == 1 ]]; then
    mkdir -m 700 "$work/$2"
    "$ctl" invite "$1" "$2" | alt_agent "$2" agent-enroll
    return
  fi
  "$ctl" invite "$1" "$2" |
    STRATUM_CORE_AGENT_DB="$work/$2.sqlite" "$ctl" enroll
}
run_device() {
  if [[ ${alt_container_mode:-} == 1 ]]; then alt_agent "$1" agent-once; return; fi
  env -u STRATUM_CORE_TOKEN -u STRATUM_CORE_AGENT_TOKEN \
    STRATUM_CORE_AGENT_DB="$work/$1.sqlite" "$STRATUM_CORE_BIN" agent-once
}
join_device classroom pc-01
join_device classroom pc-02
if [[ ${1:-} == --alt-p11-packages ]]; then
  alt_package_scenario
  exit 0
fi
if [[ ${1:-} == --packages-read-only ]]; then
  export STRATUM_CORE_PACKAGE_GRANT=package.read
  "$ctl" packages-set classroom bash coreutils
  "$ctl" packages-check classroom packages-01
  run_device pc-01
  run_device pc-02
  "$ctl" package-results classroom | tee "$work/results"
  for device in pc-01 pc-02; do
    for package in bash coreutils; do
      grep -Eq "$device +package_list_check +applied +$package +установлен " "$work/results"
    done
  done
  exit 0
fi
join_device other check-01

"$ctl" label classroom demo-01 ready
run_device pc-01
run_device check-01
"$ctl" device classroom pc-02 | tee "$work/before"
grep -Eq '^2 +device_label +queued' "$work/before"
if grep -q pc-01 "$work/before"; then exit 1; fi

run_device pc-02
"$ctl" device classroom pc-02 | tee "$work/after"
grep -Eq '^2 +device_label +applied +ready' "$work/after"
"$ctl" tasks classroom | tee "$work/tasks"
grep -Eq '^1 +pc-01 +device_label +applied +ready' "$work/tasks"
test "$("$ctl" tasks other)" = 'No tasks'
if "$ctl" device classroom check-01 >/dev/null 2>&1; then exit 1; fi

for step in {2..7}; do
  "$ctl" label classroom "demo-0$step" ready >/dev/null
done
"$ctl" device classroom pc-02 >"$work/recent"
test "$(grep -c 'device_label' "$work/recent")" = 5
grep -Eq '^14 +device_label +queued' "$work/recent"
if grep -Eq '^2 +device_label' "$work/recent"; then exit 1; fi
grep -q 'нет отчёта os_release' "$work/recent"

python3 - "$work" <<'PY'
import sqlite3
import sys
from pathlib import Path

work = Path(sys.argv[1])
for device in ("pc-01", "pc-02"):
    with sqlite3.connect(f"file:{work / f'{device}.sqlite'}?mode=ro", uri=True) as db:
        assert db.execute("SELECT label FROM device_label").fetchall() == [("ready",)]
with sqlite3.connect(f"file:{work / 'check-01.sqlite'}?mode=ro", uri=True) as db:
    assert not db.execute("SELECT 1 FROM sqlite_master WHERE name = 'device_label'").fetchall()
PY

for _ in {1..5}; do run_device pc-01; run_device pc-02; done
run_device pc-01
run_device pc-02
export STRATUM_CORE_INVENTORY_GRANT=inventory.read
export STRATUM_CORE_PACKAGE_GRANT=package.read
"$ctl" inventory classroom inventory-01
run_device pc-01
"$ctl" device classroom pc-01 | tee "$work/inventory"
grep -E '^(Дистрибутив и версия:|Процессор:|Установлено памяти:|Корневой раздел:)' "$work/inventory"
run_device pc-02
"$ctl" packages-set classroom bash stratum-package-does-not-exist
test "$("$ctl" packages classroom)" = $'bash\nstratum-package-does-not-exist'
test "$("$ctl" packages other)" = 'Список пуст'
"$ctl" packages-check classroom packages-01
run_device pc-01
run_device pc-02
"$ctl" tasks classroom |
  grep -E 'pc-01 +package_list_check +applied.*"installed":true.*"installed":false'
"$ctl" packages-install classroom install-without-grant
run_device pc-01
"$ctl" tasks classroom |
  grep -E 'pc-01 +package_list_install +failed +package.install is not granted'
STRATUM_CORE_PACKAGE_INSTALL_GRANT=package.install STRATUM_CORE_PACKAGE_INSTALL_ALLOWLIST=bash run_device pc-02
"$ctl" tasks classroom |
  grep -E 'pc-02 +package_list_install +failed +package is outside the local install allowlist'

printf '%s\n' 'Проверено: CLI зарегистрировал устройства через HTTPS, выдал задание только выбранной группе и показал обе стадии доставки.'
