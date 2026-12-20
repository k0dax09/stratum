#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
bin=${STRATUM_CORE_TEST_BINARY:-"$repo/core/target/debug/stratum-core"}
source_dir="$repo/core/modules/os-release"
work=$(mktemp -d)
trap 'if [[ -n ${server_pid:-} ]]; then kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi; rm -rf "$work"' EXIT

port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
export STRATUM_CORE_URL="http://127.0.0.1:$port"
admin=$(openssl rand -hex 32)
device_a=$(openssl rand -hex 32)
device_b=$(openssl rand -hex 32)
STRATUM_CORE_BIND="127.0.0.1:$port" STRATUM_CORE_DB="$work/server.sqlite" \
  STRATUM_CORE_ADMIN_TOKEN="$admin" "$bin" server &
server_pid=$!

api() {
  local path=$1
  shift
  curl --noproxy '*' -fsS -H "Authorization: Bearer $admin" \
    -H 'Content-Type: application/json' "$STRATUM_CORE_URL/v1/$path" "$@"
}
for _ in {1..50}; do
  if api groups >/dev/null 2>&1; then break; fi
  sleep 0.1
done
api groups -d '{"id":"module-a"}' >/dev/null
api groups -d '{"id":"module-b"}' >/dev/null
api devices -d "$(jq -nc --arg token "$device_a" '{id:"test-a",group:"module-a",token:$token}')" >/dev/null
api devices -d "$(jq -nc --arg token "$device_b" '{id:"test-b",group:"module-b",token:$token}')" >/dev/null

module_dir="$work/os-release"
mkdir "$module_dir"
cp "$source_dir/manifest.json" "$module_dir/"
if [[ -n ${STRATUM_CORE_TEST_MODULE:-} ]]; then
  install -m 0755 "$STRATUM_CORE_TEST_MODULE" "$module_dir/module"
else
  cc -std=c17 -O2 -Wall -Wextra -Werror -static "$source_dir/module.c" -o "$module_dir/module"
fi

dispatch() {
  api tasks -H "Idempotency-Key: $1" \
    -d '{"group":"module-a","action":{"type":"os_release"}}' >/dev/null
}
run_a() {
  STRATUM_CORE_AGENT_DB="$work/agent-a.sqlite" STRATUM_CORE_AGENT_TOKEN="$device_a" \
    STRATUM_CORE_OS_RELEASE_MODULE_DIR="$module_dir" STRATUM_CORE_OS_RELEASE_GRANT="$1" \
    "$bin" agent-once
}

dispatch denied
run_a ''
api 'tasks?group=module-a' | jq -e '.[0] | .status == "failed" and .detail == "os_release.read is not granted"' >/dev/null
dispatch unsupported-manifest
printf '%s\n' '{"id":"os_release","protocol":2,"permissions":["os_release.read"]}' > "$module_dir/manifest.json"
run_a os_release.read
api 'tasks?group=module-a' | jq -e '.[1].status == "failed"' >/dev/null
cp "$source_dir/manifest.json" "$module_dir/manifest.json"
dispatch granted
STRATUM_CORE_AGENT_DB="$work/agent-b.sqlite" STRATUM_CORE_AGENT_TOKEN="$device_b" "$bin" agent-once
test ! -e "$work/agent-b.sqlite"
api 'tasks?group=module-b' | jq -e 'length == 0' >/dev/null
run_a os_release.read

os_release=/etc/os-release
if [[ ! -r $os_release ]]; then os_release=/usr/lib/os-release; fi
expected=$( (unset ID VERSION_ID; source "$os_release"; printf '%s%s' "$ID" "${VERSION_ID:+ $VERSION_ID}"))
api 'tasks?group=module-a' | jq -e --arg expected "$expected" \
  'length == 3 and (.[2] | .device == "test-a" and .status == "applied" and .detail == $expected)' >/dev/null

# Substitute a local diagnostic worker to assert the process sees only its granted input.
cat > "$work/probe.c" <<'EOF'
#include <arpa/inet.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#define main relay_observation
#include "module.c"
#undef main

int main(void)
{
    if (access("/etc/os-release", F_OK) == 0 || getenv("STRATUM_CORE_AGENT_TOKEN")) {
        return 2;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0) {
        struct sockaddr_in host = {
            .sin_family = AF_INET,
            .sin_port = htons(STRATUM_TEST_PORT),
            .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        };
        int connected = connect(fd, (struct sockaddr *)&host, sizeof host);
        close(fd);
        if (connected == 0) {
            return 3;
        }
    }
    return relay_observation();
}
EOF
cc -std=c17 -O2 -Wall -Wextra -Werror -static -I "$source_dir" \
  -DSTRATUM_TEST_PORT="$port" "$work/probe.c" -o "$module_dir/module"
dispatch sandbox
run_a os_release.read
api 'tasks?group=module-a' | jq -e --arg expected "$expected" \
  '.[3] | .device == "test-a" and .status == "applied" and .detail == $expected' >/dev/null

printf '%s\n' 'os_release: local grant, manifest version, group scope, output and sandbox verified'
