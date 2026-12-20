#!/usr/bin/env bash
set -euo pipefail

deploy=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
core=$(dirname -- "$deploy")
target="$core/target"
if (( $# > 1 )) || [[ $# == 1 && $1 != --offline ]]; then
  printf 'Usage: %s [--offline]\n' "$0" >&2
  exit 2
fi
if [[ $(uname -s) != Linux ]]; then
  printf 'Build the Stratum distribution on Linux\n' >&2
  exit 1
fi
cargo build --manifest-path "$core/Cargo.toml" --target-dir "$target" --locked --release -p stratum-core "$@"

archive="stratum-linux-$(uname -m)"
out="$target/dist"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
install -d "$stage/$archive" "$out"
install -m 0755 "$target/release/stratum-core" "$deploy/install.sh" "$stage/$archive/"
install -m 0644 "$deploy"/*.service "$deploy"/*.env.example "$core/README.md" "$stage/$archive/"
install -m 0644 "$core/../LICENSE" "$stage/$archive/LICENSE"
tar -czf "$out/$archive.tar.gz" -C "$stage" "$archive"
(
  cd -- "$out"
  sha256sum "$archive.tar.gz" > "$archive.tar.gz.sha256"
)
printf 'Archive: %s\n' "$out/$archive.tar.gz"
