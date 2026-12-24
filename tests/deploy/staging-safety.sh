#!/usr/bin/env bash
# All symlink targets are disposable siblings, never real system directories.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: staging-safety.sh /absolute/install.sh' >&2; exit 2; }
installer=$(realpath -e -- "$1")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
work=$(realpath -e -- "$work")
printf '#!/bin/sh\nexit 0\n' > "$work/fake-core"
chmod 755 "$work/fake-core"
export STRATUM_INSTALL_BINARY="$work/fake-core"
failures=0
reject() {
  local label=$1 staging=$2 sibling=$3 role=${4:-server}
  if DESTDIR="$staging" bash "$installer" "$role" > "$work/$label.log" 2>&1; then
    echo "FAIL $label: unsafe path accepted" >&2
    failures=$((failures+1))
  fi
  if [[ $(find "$sibling" -mindepth 1 -printf '%P\n' | LC_ALL=C sort) != marker || $(cat "$sibling/marker") != untouched ]]; then
    echo "FAIL $label: path outside staging changed" >&2
    failures=$((failures+1))
  fi
  if [[ -e $staging/usr/local/bin/stratum-core ]]; then
    echo "FAIL $label: binary installed before unsafe path rejection" >&2
    failures=$((failures+1))
  fi
}
for relative in etc etc/stratum etc/systemd etc/systemd/system usr usr/local usr/local/bin var var/lib; do
  label=${relative//\//-}
  root="$work/$label/root"; outside="$work/$label/sibling"
  mkdir -p "$root/$(dirname "$relative")" "$outside"
  printf 'untouched\n' > "$outside/marker"
  ln -s "$outside" "$root/$relative"
  reject "$label" "$root" "$outside"
done
# Existing file destinations must not hide a symlink, even if the link is dangling.
for relative in etc/stratum/server.env etc/systemd/system/stratum-server.service usr/local/bin/stratumctl usr/local/bin/stratum-core; do
  label=${relative//\//-}
  root="$work/$label/root"; outside="$work/$label/sibling"
  mkdir -p "$root/$(dirname "$relative")" "$outside"
  printf 'untouched\n' > "$outside/marker"
  ln -s "$outside/missing" "$root/$relative"
  reject "$label" "$root" "$outside"
  [[ -L $root/$relative ]] || { echo "FAIL $label: symlink replaced" >&2; failures=$((failures+1)); }
done
root="$work/root-alias"; outside="$work/alias-target"
mkdir "$outside"; printf 'untouched\n' > "$outside/marker"; ln -s "$outside" "$root"
reject root-alias "$root" "$outside"
# The agent role has its own config destination and uses the same boundary.
root="$work/agent/root"; outside="$work/agent/sibling"
mkdir -p "$root/etc/stratum" "$outside"; printf 'untouched\n' > "$outside/marker"
ln -s "$outside/missing" "$root/etc/stratum/agent.env"
reject agent-config "$root" "$outside" agent
# Wrong-kind paths are rejected before any writes as well.
root="$work/wrong-kind/root"; outside="$work/wrong-kind/sibling"
mkdir -p "$root/etc" "$outside"; printf 'untouched\n' > "$outside/marker"
: > "$root/etc/stratum"
reject directory-is-file "$root" "$outside"
# Clean staging and repeat install must remain usable, preserving config.
root="$work/clean"; mkdir "$root"
DESTDIR="$root" bash "$installer" server
DESTDIR="$root" bash "$installer" agent
printf 'STRATUM_CORE_BACKEND=sqlite\n' > "$root/etc/stratum/server.env"
DESTDIR="$root" bash "$installer" server
grep -Fx 'STRATUM_CORE_BACKEND=sqlite' "$root/etc/stratum/server.env" >/dev/null
[[ $(stat -c %a "$root/etc/stratum/server.env") == 600 ]]
[[ -x $root/usr/local/bin/stratum-core ]]
if (( failures )); then printf 'FAIL staging safety: %s assertions\n' "$failures" >&2; exit 1; fi
printf 'PASS: staging rejects directory/file symlinks before writes; clean install/reinstall preserved\n'
