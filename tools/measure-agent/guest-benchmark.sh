#!/bin/bash
set -euo pipefail
set +x
umask 077
[[ $# == 1 ]] || { echo "usage: bash guest-benchmark.sh CORE_DIR" >&2; exit 2; }
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release ||
  { echo "requires an isolated ALT p11 guest" >&2; exit 2; }
[[ $(id -u) != 0 ]] || { echo "run as an unprivileged guest user" >&2; exit 2; }
base=$(cd -- "$1" && pwd)
measure=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/measure_agent.py
ctl="$base/bin/stratumctl"
bin="$base/target/debug/stratum-core"
export STRATUM_CORE_BIN="$bin"
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
export STRATUM_CORE_URL="https://127.0.0.1:$port"
w=$(mktemp -d)
cleanup() {
  local rc=$? pid
  for pid in "${meter_pid:-}" "${agent_pid:-}" "${server_pid:-}"; do
    if [[ -n $pid ]]; then
      kill "$pid" 2>/dev/null || :
      wait "$pid" 2>/dev/null || :
    fi
  done
  rm -rf -- "$w"
  printf 'STRATUM_A3_EXIT=%s\n' "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
export STRATUM_CORE_CA_CERT="$w/ca.pem"
export STRATUM_CORE_TOKEN=$(openssl rand -hex 32)
openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj '/CN=Stratum A3 CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' \
  -keyout "$w/ca-key.pem" -out "$STRATUM_CORE_CA_CERT" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -noenc -subj '/CN=localhost' \
  -addext 'subjectAltName=IP:127.0.0.1' -keyout "$w/key.pem" -out "$w/server.csr" >/dev/null 2>&1
openssl x509 -req -days 1 -copy_extensions copy -in "$w/server.csr" -CA "$STRATUM_CORE_CA_CERT" \
  -CAkey "$w/ca-key.pem" -CAcreateserial -out "$w/server.pem" >/dev/null 2>&1
STRATUM_CORE_BIND="127.0.0.1:$port" STRATUM_CORE_DB="$w/server.sqlite" \
  STRATUM_CORE_ADMIN_TOKEN="$STRATUM_CORE_TOKEN" STRATUM_CORE_TLS_CERT="$w/server.pem" \
  STRATUM_CORE_TLS_KEY="$w/key.pem" "$bin" server >"$w/server.log" 2>&1 &
server_pid=$!
ready=0
for i in {1..60}; do if "$ctl" groups >/dev/null 2>&1; then ready=1; break; fi; sleep .1; done
[[ $ready == 1 ]]
"$ctl" group-create bench >/dev/null
export STRATUM_CORE_AGENT_DB="$w/agent.sqlite"
"$ctl" invite bench bench-agent | "$ctl" enroll >/dev/null
env -u STRATUM_CORE_TOKEN -u STRATUM_CORE_AGENT_TOKEN -u STRATUM_CORE_PACKAGE_INSTALL_GRANT STRATUM_CORE_PACKAGE_GRANT=package.read "$bin" agent-run >"$w/agent.log" 2>&1 &
agent_pid=$!
sleep 7
"$ctl" devices bench | grep -E 'bench-agent.*T.*Z' >/dev/null
printf '%s\n' 'A3_READY: one connected agent; HTTPS on guest loopback; baseline assumes default 3s poll'
offset=0
for phase in idle_poll poll_with_jobs; do
  for run in 1 2 3; do
    python3 "$measure" "$agent_pid" --seconds 60 >"$w/measurement" &
    meter_pid=$!
    applied=0
    if [[ $phase == poll_with_jobs ]]; then
      for j in 1 2 3 4 5 6; do
        sleep 8
        "$ctl" package-check bench "a3-run-$run-$j" bash >/dev/null
      done
    fi
    wait "$meter_pid"
    unset meter_pid
    if [[ $phase == poll_with_jobs ]]; then
      applied=$("$ctl" tasks bench "$offset" | grep -Ec 'bench-agent[[:space:]]+package_check[[:space:]]+applied' || :)
      [[ $applied == 6 ]]
      offset=$((offset + 6))
    fi
    printf 'os=ALT-p11 phase=%s run=%s applied=%s %s\n' "$phase" "$run" "$applied" "$(cat "$w/measurement")"
  done
done
