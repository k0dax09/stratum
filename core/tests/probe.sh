#!/usr/bin/env bash
set -euo pipefail
(( EUID != 0 && UID != 0 )) || exit 1
cd "$(dirname "$0")/.."
export STRATUM_CORE_BIN="$PWD/target/debug/stratum-core"
export STRATUM_MODULE_DIR="$PWD/target/trusted"
export STRATUM_TRUSTED_MODULES=probe
dir="$STRATUM_MODULE_DIR/probe"
mkdir -p "$dir"
cp modules/probe/manifest.json "$dir/"
cp target/x86_64-unknown-linux-gnu/debug/examples/probe "$dir/module"
request='{"id":"probe","protocol":1,"schema":"ping","payload":"ping"}'
reply=$(bin/stratumctl module-check probe)
echo "$reply"
[[ $reply == "$(python3 -I modules/probe/probe.py <<<"$request")" ]]
for invalid in "${request/probe/other}" "${request/:1/:2}" "${request/ping/other}" "$request$(printf '%512s' '')"; do
  if "$dir/module" <<<"$invalid" 2>/dev/null; then exit 1; fi
  if python3 -I modules/probe/probe.py <<<"$invalid" 2>/dev/null; then exit 1; fi
done
