#!/usr/bin/env bash
# Disposable staging only: installing a separate agent must not replace the combined server.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: standalone-agent-staging.sh /absolute/install.sh' >&2; exit 2; }
installer=$(realpath -e -- "$1")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
work=$(realpath -e -- "$work")
printf '#!/bin/sh\n# server fixture\nexit 0\n' > "$work/core"
printf '#!/bin/sh\n# lean agent fixture\nexit 0\n' > "$work/agent"
chmod 755 "$work/core" "$work/agent"
root="$work/root"; mkdir "$root"
DESTDIR="$root" STRATUM_INSTALL_BINARY="$work/core" bash "$installer" server
DESTDIR="$root" STRATUM_INSTALL_BINARY="$work/core" bash "$installer" agent
printf 'STRATUM_CORE_URL=https://lab.example:8092\n' > "$root/etc/stratum/agent.env"
mkdir -p "$root/var/lib/stratum-agent"
printf 'existing identity\n' > "$root/var/lib/stratum-agent/device.sqlite"
cp "$root/etc/systemd/system/stratum-server.service" "$work/server.service"
cp "$root/etc/stratum/server.env" "$work/server.env"
cp "$root/etc/systemd/system/stratum-agent.service" "$work/original-agent.service"
cp "$root/etc/stratum/agent.env" "$work/agent.env"
DESTDIR="$root" STRATUM_INSTALL_BINARY="$work/agent" bash "$installer" agent --standalone-agent
cmp "$work/core" "$root/usr/local/bin/stratum-core"
cmp "$work/agent" "$root/usr/local/bin/stratum-agent"
cmp "$work/server.service" "$root/etc/systemd/system/stratum-server.service"
cmp "$work/server.env" "$root/etc/stratum/server.env"
cmp "$work/agent.env" "$root/etc/stratum/agent.env"
[[ $(stat -c %a "$root/etc/stratum/agent.env") == 600 ]]
grep -Fx 'existing identity' "$root/var/lib/stratum-agent/device.sqlite"
sed 's|^ExecStart=/usr/local/bin/stratum-core agent-run$|ExecStart=/usr/local/bin/stratum-agent agent-run|' "$work/original-agent.service" | cmp - "$root/etc/systemd/system/stratum-agent.service"
# Explicitly revert to the old unit by reinstalling the combined agent.
DESTDIR="$root" STRATUM_INSTALL_BINARY="$work/core" bash "$installer" agent
cmp "$work/original-agent.service" "$root/etc/systemd/system/stratum-agent.service"
cmp "$work/agent.env" "$root/etc/stratum/agent.env"
# A server must never accept the standalone option.
if DESTDIR="$root" STRATUM_INSTALL_BINARY="$work/agent" bash "$installer" server --standalone-agent; then
  echo 'FAIL: accepted standalone server' >&2; exit 1
fi
cmp "$work/core" "$root/usr/local/bin/stratum-core"
# Reject standalone destination symlinks before anything is replaced.
rm -- "$root/usr/local/bin/stratum-agent"
ln -s "$work/core" "$root/usr/local/bin/stratum-agent"
if DESTDIR="$root" STRATUM_INSTALL_BINARY="$work/agent" bash "$installer" agent --standalone-agent; then
  echo 'FAIL: accepted standalone symlink' >&2; exit 1
fi
[[ -L $root/usr/local/bin/stratum-agent ]]
cmp "$work/original-agent.service" "$root/etc/systemd/system/stratum-agent.service"
echo 'PASS: standalone agent staging preserves server, state, grants and rollback; rejects unsafe paths'
