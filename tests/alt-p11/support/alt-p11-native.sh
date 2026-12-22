#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P)
store=$(realpath -e -- "${STRATUM_ALT_PODMAN_STORE:?specify project-local Podman store}")
cache=$(realpath -e -- "${1:?specify existing project-local Cargo cache}")
[[ $store == "$repo"/core/target/* && -d $cache/registry ]]
(( EUID != 0 ))
out=$(mktemp -d "$repo/core/target/alt-p11-native.XXXXXX")
mkdir "$out"/{cargo,tmp}
cp -a "$cache/registry" "$out/cargo/"
export TMPDIR="$store/tmp" XDG_RUNTIME_DIR="$store/xdg" XDG_CONFIG_HOME="$store/cfg"
podman --root "$store/root" --runroot "$store/run" --storage-driver=vfs run \
  --rm --pull=never --network=none --userns=keep-id --user "$(id -u):$(id -g)" \
  --cap-drop=all --security-opt=no-new-privileges -v "$repo/core:/src:ro" \
  -v "$out:/build:rw" -w /src -e CARGO_HOME=/build/cargo -e CARGO_TARGET_DIR=/build/target \
  -e HOME=/build -e TMPDIR=/build/tmp localhost/stratum-a2-build bash -ec '
    grep -E "^(ID|VERSION_ID|ALT_BRANCH_ID)=" /etc/os-release
    rpm -q rustc rust-cargo
    rustc --version
    cargo --version
    cargo build --locked --offline
    cargo test --locked --offline --workspace
  ' | tee "$out/build.log"
printf 'ALT native binary: %s\n' "$out/target/debug/stratum-core"
