#!/usr/bin/env bash
set -euo pipefail
(( EUID != 0 && UID != 0 ))
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
fixtures=$(realpath -e -- "${1:?specify directory containing static reply fixtures}")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export STRATUM_CORE_BIN="${STRATUM_CORE_TEST_BINARY:-"$repo/core/target/debug/stratum-core"}"
export STRATUM_MODULE_DIR="$work" STRATUM_TRUSTED_MODULES=fixture
mkdir "$work/fixture"
printf '%s\n' '{"id":"fixture","protocol":1,"schema":"ping","permissions":[]}' > "$work/fixture/manifest.json"
invoke() {
  install -m 755 "$fixtures/$1" "$work/fixture/module"
  timeout 12 "$repo/core/bin/stratumctl" module-check fixture
}
if ! positive=$(invoke ok); then
  printf "%s\n" "Positive control failed; testing the same unprivileged sandbox with visible diagnostics" >&2
  for f in /proc/sys/user/max_user_namespaces /proc/sys/kernel/unprivileged_userns_clone; do
    if [[ -r $f ]]; then printf "%s=%s\n" "$f" "$(<"$f")" >&2; fi
  done
  /usr/bin/bwrap --unshare-all --unshare-user --disable-userns --cap-drop ALL --die-with-parent \
    --as-pid-1 --new-session --clearenv --ro-bind "$fixtures/ok" /module \
    --remount-ro / --chdir / -- /module </dev/null >&2 || true
  exit 1
fi
[[ "$positive" == '{"id":"fixture","protocol":1,"schema":"ping","payload":"pong"}' ]]
printf 'PASS: expected pong\n'
expect_rejection() {
  local output status=0
  output=$(invoke "$1" 2>&1) || status=$?
  if [[ $status != 1 || "$output" != *"$2"* ]]; then
    printf 'FAIL: %s: status=%s output=%s\n' "$1" "$status" "$output" >&2
    return 1
  fi
  printf 'PASS: %s rejected (%s)\n' "$1" "$2"
}
expect_rejection wrong-payload 'unexpected module response'
expect_rejection wrong-protocol 'unexpected module response'
expect_rejection malformed 'invalid module output'
expect_rejection oversized 'module output exceeds size limit'
expect_rejection flood 'module output exceeds size limit'
expect_rejection slow 'module timed out'
