#!/usr/bin/env bash
set -euo pipefail

deploy=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")" && pwd -P)
repo=$(dirname -- "$deploy")
core="$repo/core"
target="${CARGO_TARGET_DIR:-$core/target}"
if (( $# > 1 )) || [[ $# == 1 && $1 != --offline ]]; then
  printf 'Usage: %s [--offline]\n' "$0" >&2
  exit 2
fi
if [[ $(uname -s) != Linux ]]; then
  printf 'Build the Stratum distribution on Linux\n' >&2
  exit 1
fi
cargo build --manifest-path "$core/Cargo.toml" --target-dir "$target" --locked --release -p stratum-core --features postgres-storage "$@"

archive="stratum-linux-$(uname -m)"
out="$target/dist"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
install -d "$stage/$archive" "$out"
install -m 0755 "$target/release/stratum-core" "$deploy/install.sh" "$repo/cli/stratumctl" "$stage/$archive/"
install -m 0644 "$deploy"/*.service "$deploy"/*.env.example "$deploy/rollout-schema-sqlite.sql" "$deploy/rollout-stage-schema-sqlite.sql" "$deploy/rollout-probe-schema-sqlite.sql" "$deploy/recovery-schema-sqlite.sql" "$core/README.md" "$stage/$archive/"
install -m 0644 "$core/../LICENSE" "$stage/$archive/LICENSE"
install -m 0644 "$repo/sdk/LICENSE" "$stage/$archive/LICENSE-SDK-APACHE-2.0"
install -m 0644 "$core/../docs/LICENSE" "$stage/$archive/LICENSE-DOCS-CC-BY-SA-4.0"
install -m 0644 "$core/../LICENSES.md" "$stage/$archive/LICENSES.md"
install -d "$stage/$archive/postgres"
install -m 0755 "$deploy/postgres/bootstrap-alt.sh" "$stage/$archive/postgres/"
install -m 0644 "$deploy/postgres"/{0001_body,schema-apply,schema-check,schema-target,schema-upgrade,0002_rollout_body,rollout-schema-apply,rollout-schema-check,0003_rollout_stages_body,rollout-stage-schema-apply,0004_rollout_probes_body,rollout-probe-schema-apply,0005_recovery_body,recovery-schema-apply}.sql "$stage/$archive/postgres/"
tar -czf "$out/$archive.tar.gz" -C "$stage" "$archive"
(
  cd -- "$out"
  sha256sum "$archive.tar.gz" > "$archive.tar.gz.sha256"
)
printf 'Archive: %s\n' "$out/$archive.tar.gz"
