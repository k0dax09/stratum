#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
cd -- "$repo"
mode=${1:-all}
case "$mode" in all|devices|queue|packages) ;; *) echo "usage: bash core/tests/live-demo.sh [all|devices|queue|packages]" >&2; exit 2;; esac
ctl="$repo/core/bin/stratumctl"
if [[ -x .stratum-demo-build/target/debug/stratum-core ]]; then
  binary="$repo/.stratum-demo-build/target/debug/stratum-core"
  build_note='Локальная сборка .stratum-demo-build'
else
  binary="$repo/core/target/debug/stratum-core"
  build_note='Ранее собранный core/target/debug/stratum-core; новые аппаратные поля не подтверждены'
fi
[[ -x $binary ]] || { echo 'Нет собранного stratum-core' >&2; exit 1; }
work=$(mktemp -d "$repo/docs/defense/.live-XXXXXX")
cleanup() {
  if [[ -n ${server_pid:-} ]]; then kill "$server_pid" 2>/dev/null || :; wait "$server_pid" 2>/dev/null || :; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
port=$(( 24000 + RANDOM % 24000 ))
export STRATUM_CORE_URL="https://127.0.0.1:$port"
export STRATUM_CORE_CA_CERT="$work/ca.pem"
export STRATUM_CORE_TOKEN STRATUM_CORE_BIN="$binary"
STRATUM_CORE_TOKEN=$(openssl rand -hex 32)
openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj "/CN=Stratum demo CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$work/ca.key" -out "$STRATUM_CORE_CA_CERT" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -noenc -subj "/CN=localhost" \
  -keyout "$work/key.pem" -out "$work/server.csr" >/dev/null 2>&1
printf "%s\n" "subjectAltName=IP:127.0.0.1" "basicConstraints=critical,CA:FALSE" \
  "keyUsage=critical,digitalSignature,keyEncipherment" "extendedKeyUsage=serverAuth" >"$work/leaf.ext"
openssl x509 -req -in "$work/server.csr" -CA "$STRATUM_CORE_CA_CERT" -CAkey "$work/ca.key" \
  -set_serial 2 -days 1 -extfile "$work/leaf.ext" -out "$work/server.pem" >/dev/null 2>&1
STRATUM_CORE_BIND="127.0.0.1:$port" STRATUM_CORE_DB="$work/server.sqlite" \
  STRATUM_CORE_ADMIN_TOKEN="$STRATUM_CORE_TOKEN" STRATUM_CORE_TLS_CERT="$work/server.pem" \
  STRATUM_CORE_TLS_KEY="$work/key.pem" "$binary" server >/dev/null 2>&1 &
server_pid=$!
ready=0
for _ in {1..60}; do
  if "$ctl" groups >/dev/null 2>&1; then ready=1; break; fi
  kill -0 "$server_pid" 2>/dev/null || break
  sleep 0.10
done
(( ready )) || { echo 'Локальный HTTPS-сервер не запустился' >&2; exit 1; }
run_agent() {
  env -u STRATUM_CORE_TOKEN -u STRATUM_CORE_AGENT_TOKEN -u STRATUM_CORE_ADMIN_TOKEN \
    -u STRATUM_CORE_PACKAGE_INSTALL_GRANT STRATUM_CORE_AGENT_DB="$work/$1.sqlite" \
    STRATUM_CORE_INVENTORY_GRANT=inventory.read STRATUM_CORE_PACKAGE_GRANT=package.read \
    "$binary" agent-once >/dev/null 2>&1
}
for group in classroom control; do "$ctl" group-create "$group" >/dev/null; done
for target in classroom:test-a classroom:test-b control:test-c; do
  "$ctl" invite "${target%:*}" "${target#*:}" |
    STRATUM_CORE_AGENT_DB="$work/${target#*:}.sqlite" "$ctl" enroll >/dev/null 2>&1 || { echo "Регистрация ${target#*:} не удалась" >&2; exit 1; }
done
printf '%s\n' 'Stratum: живой локальный HTTPS-стенд' "$build_note" \
  'Три тестовых агента на одном ПК; отдельных школьных компьютеров нет.'
run_agent test-c

if [[ $mode == all || $mode == queue ]]; then
  printf '\n%s\n' '$ stratumctl label classroom demo-queue ready'
  "$ctl" label classroom demo-queue ready
  run_agent test-a
  printf '\n%s\n' '$ stratumctl tasks classroom  # второй агент ещё не запущен'
  before=$("$ctl" tasks classroom)
  printf '%s\n' "$before"
  grep -Eq 'test-a[[:space:]]+device_label[[:space:]]+applied' <<<"$before"
  grep -Eq 'test-b[[:space:]]+device_label[[:space:]]+queued' <<<"$before"
  run_agent test-b
  printf '\n%s\n' '$ stratumctl tasks classroom  # второй агент запустился; запрос не повторяли'
  after=$("$ctl" tasks classroom)
  printf '%s\n' "$after"
  grep -Eq 'test-b[[:space:]]+device_label[[:space:]]+applied' <<<"$after"
  printf '\n%s\n' '$ stratumctl tasks control'
  control=$("$ctl" tasks control)
  printf '%s\n' "$control"
  [[ $control == 'No tasks' ]]
fi

if [[ $mode == all || $mode == devices ]]; then
  printf '\n%s\n' '$ stratumctl devices classroom'
  run_agent test-a
  run_agent test-b
  "$ctl" devices classroom
  "$ctl" inventory classroom demo-inventory >/dev/null
  run_agent test-a
  run_agent test-b
  printf '\n%s\n' '$ stratumctl device classroom test-a'
  # Show a privacy-minimized card: omit names of peripherals/adapters and CPU details.
  "$ctl" device classroom test-a | grep -E '^(Устройство:|Группа:|Последняя связь:|Дистрибутив и версия:|Инвентаризация:|Архитектура:)$|^(Устройство:|Группа:|Последняя связь:|Дистрибутив и версия:|Инвентаризация:|Архитектура:) '
fi

if [[ $mode == all || $mode == packages ]]; then
  printf '\n%s\n' '$ stratumctl package-check classroom demo-package bash'
  "$ctl" package-check classroom demo-package bash
  run_agent test-a
  run_agent test-b
  printf '\n%s\n' '$ stratumctl package-results classroom  # чтение локальной базы пакетов'
  packages=$("$ctl" package-results classroom)
  printf '%s\n' "$packages"
  grep -Eq 'test-a[[:space:]]+package_check[[:space:]]+applied' <<<"$packages"
  grep -Eq 'test-b[[:space:]]+package_check[[:space:]]+applied' <<<"$packages"
  grep -q 'установлен' <<<"$packages"
fi
