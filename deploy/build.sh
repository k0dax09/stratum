#!/usr/bin/env bash
set -euo pipefail

deploy=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")" && pwd -P)
repo=$(dirname -- "$deploy")
core="$repo/core"
target="${CARGO_TARGET_DIR:-$core/target}"
agent_only=false
offline=()
for arg in "$@"; do
  case $arg in
    --agent-only) if $agent_only; then exit 2; fi; agent_only=true ;;
    --offline) if (( ${#offline[@]} )); then exit 2; fi; offline=(--offline) ;;
    *) printf 'Usage: %s [--offline] [--agent-only]\n' "$0" >&2; exit 2 ;;
  esac
done
if [[ $(uname -s) != Linux ]]; then
  printf 'Build the Stratum distribution on Linux\n' >&2
  exit 1
fi
# Normalize archive metadata independently of filesystem mtimes and uid/gid.
# A caller can supply the source timestamp; zero is the deterministic default.
epoch=${SOURCE_DATE_EPOCH:-0}
if [[ ! $epoch =~ ^[0-9]{1,10}$ ]]; then
  printf 'SOURCE_DATE_EPOCH must be a non-negative Unix timestamp (up to 10 digits)\n' >&2
  exit 2
fi
if $agent_only; then
  archive="stratum-agent-linux-$(uname -m)"
else
  archive="stratum-linux-$(uname -m)"
fi
out="$target/dist"
final="$out/$archive.tar.gz"
final_sum="$final.sha256"
check_outputs() {
  if [[ -L $out || ( -e $out && ! -d $out ) ]]; then
    printf 'Unsafe release output directory: %s\n' "$out" >&2
    return 1
  fi
  local path
  for path in "$final" "$final_sum"; do
    if [[ -L $path || ( -e $path && ! -f $path ) ]]; then
      printf 'Unsafe release output file: %s\n' "$path" >&2
      return 1
    fi
  done
}
check_outputs
if $agent_only; then
  cargo build --manifest-path "$core/Cargo.toml" --target-dir "$target" --locked --profile release-compact -p stratum-core --features agent-binary --bin stratum-agent "${offline[@]}"
else
  cargo build --manifest-path "$core/Cargo.toml" --target-dir "$target" --locked --release -p stratum-core --features postgres-storage "${offline[@]}"
fi

stage=$(mktemp -d)
partial=
partial_sum=
cleanup() {
  rm -rf -- "$stage"
  if [[ -n $partial ]]; then rm -f -- "$partial"; fi
  if [[ -n $partial_sum ]]; then rm -f -- "$partial_sum"; fi
}
trap cleanup EXIT
install -d "$stage/$archive" "$out"
check_outputs
install -m 0755 "$repo/tools/first-run-check.py" "$stage/$archive/"
if $agent_only; then
  install -m 0755 "$target/release-compact/stratum-agent" "$deploy/install.sh" "$stage/$archive/"
  install -m 0644 "$deploy/stratum-agent.service" "$deploy/agent.env.example" "$stage/$archive/"
  install -m 0644 "$deploy/agent-archive.md" "$stage/$archive/README.md"
else
  install -m 0755 "$target/release/stratum-core" "$deploy/install.sh" "$repo/cli/stratumctl" "$stage/$archive/"
  install -m 0644 "$deploy"/*.service "$deploy"/*.env.example "$deploy/rollout-schema-sqlite.sql" "$deploy/rollout-stage-schema-sqlite.sql" "$deploy/rollout-probe-schema-sqlite.sql" "$deploy/recovery-schema-sqlite.sql" "$deploy/recovery-health-schema-sqlite.sql" "$deploy/service-operations-schema-sqlite.sql" "$core/README.md" "$stage/$archive/"
fi
install -m 0644 "$core/../LICENSE" "$stage/$archive/LICENSE"
install -m 0644 "$repo/sdk/LICENSE" "$stage/$archive/LICENSE-SDK-APACHE-2.0"
install -m 0644 "$core/../docs/LICENSE" "$stage/$archive/LICENSE-DOCS-CC-BY-SA-4.0"
install -m 0644 "$core/../LICENSES.md" "$stage/$archive/LICENSES.md"
# Source-based inventory for this locked host build; not a binary linkage audit.
if $agent_only; then
  python3 "$repo/tools/dependency_inventory.py" --agent-only --output "$stage/$archive/THIRD-PARTY" "${offline[@]}"
else
  python3 "$repo/tools/dependency_inventory.py" --output "$stage/$archive/THIRD-PARTY" "${offline[@]}"
  install -d "$stage/$archive/postgres"
  install -m 0755 "$deploy/postgres/bootstrap-alt.sh" "$stage/$archive/postgres/"
  install -m 0644 "$deploy/postgres/compact-profile.conf" "$stage/$archive/postgres/"
  install -m 0644 "$deploy/postgres"/{compact-profile-check,fresh-schema,0001_body,schema-apply,schema-check,schema-target,schema-upgrade,0002_rollout_body,rollout-schema-apply,rollout-schema-check,0003_rollout_stages_body,rollout-stage-schema-apply,0004_rollout_probes_body,rollout-probe-schema-apply,0005_recovery_body,recovery-schema-apply,0006_recovery_health_body,recovery-health-schema-apply,0007_service_operations_body,service-operations-schema-apply}.sql "$stage/$archive/postgres/"
fi
# Complete both artifacts in the destination filesystem before replacing
# the preceding successful pair. Pipeline or checksum errors leave it intact.
partial=$(mktemp -- "$out/.$archive.XXXXXXXX")
partial_sum=$(mktemp -- "$out/.$archive.checksum.XXXXXXXX")
tar --format=gnu --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
  -cf - -C "$stage" "$archive" | gzip -n > "$partial"
checksum=$(sha256sum < "$partial")
digest=${checksum%% *}
if [[ ! $digest =~ ^[0-9a-f]{64}$ ]]; then
  printf 'Invalid archive checksum output\n' >&2
  exit 1
fi
printf '%s  %s\n' "$digest" "$archive.tar.gz" > "$partial_sum"
chmod 0644 "$partial" "$partial_sum"
check_outputs
# Two final renames are not a single transaction; consumers verify the digest.
mv -T -- "$partial" "$final"
partial=
mv -T -- "$partial_sum" "$final_sum"
partial_sum=
printf 'Archive: %s\n' "$final"
