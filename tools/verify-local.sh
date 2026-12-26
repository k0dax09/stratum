#!/usr/bin/env bash
# Deterministic local verification. No dependency installs or registry uploads.
set -euo pipefail
live=false
release=false
docs_build=false
sdk_starters=false
usage() {
  cat <<'HELP'
Usage: tools/verify-local.sh [--live] [--release] [--docs-build] [--sdk-starters]
Runs locked offline Rust, SDK, CLI, rollout, measurement and documentation
checks with existing toolchains. Logs and an explicit PASS/FAIL summary are
kept under core/target/verify.*. No dependency installation or publication.
  --live        Disposable localhost HTTPS server/agent scenario (no host changes)
  --release     Optimized local archive and protected DESTDIR staging checks
                With --live, also test the exact installed release and five static modules
  --docs-build  Build documentation with the already installed VitePress
  --sdk-starters Build and sign all generated SDK starters using offline tools
HELP
}
for arg in "$@"; do
  case "$arg" in
    --live) live=true ;;
    --release) release=true ;;
    --docs-build) docs_build=true ;;
    --sdk-starters) sdk_starters=true ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'Unknown option: %s\n' "$arg" >&2; usage >&2; exit 2 ;;
  esac
done
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/.." && pwd -P)
cd "$repo"
if (( EUID == 0 )); then printf 'Run verification as an unprivileged developer.\n' >&2; exit 2; fi
for command in cargo python go lua jq openssl sha256sum tar gzip; do
  command -v "$command" >/dev/null || { printf 'Missing tool: %s\n' "$command" >&2; exit 2; }
done
if ! go version | grep -q '^go version go'; then printf 'Go toolchain is not available.\n' >&2; exit 2; fi
if ! lua -v 2>&1 | grep -q 'Lua 5\.4'; then printf 'Lua 5.4 is required for script fixtures.\n' >&2; exit 2; fi
if ! python -c 'import sys, setuptools, wheel, jsonschema; assert sys.version_info >= (3,11)' >/dev/null 2>&1; then
  printf 'Python 3.11+ and preinstalled build/check tools are required: sdk/python/build-requirements.txt, tools/doc-requirements.txt\n' >&2
  exit 2
fi
if $docs_build && [[ ! -x docs/node_modules/.bin/vitepress ]]; then
  printf 'VitePress dependencies are not installed in docs/node_modules.\n' >&2; exit 2
fi
# Never inherit credentials or real device endpoints from the developer's shell.
while IFS= read -r name; do
  if [[ $name == STRATUM_* ]]; then unset "$name"; fi
done < <(compgen -e)
export CARGO_TARGET_DIR="$repo/core/target" CARGO_NET_OFFLINE=true
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
export PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
export NO_PROXY='*' no_proxy='*'
mkdir -p "$CARGO_TARGET_DIR"
logs=$(mktemp -d "$CARGO_TARGET_DIR/verify.XXXXXXXX")
printf 'stage\tstatus\texit\n' > "$logs/summary.tsv"
printf 'Verification logs: %s\n' "$logs"
run_stage() {
  local stage=$1 rc
  shift
  if "$@" > "$logs/$stage.log" 2>&1; then
    printf '%s\tPASS\t0\n' "$stage" >> "$logs/summary.tsv"
    printf 'PASS %s\n' "$stage"
  else
    rc=$?
    printf '%s\tFAIL\t%s\n' "$stage" "$rc" >> "$logs/summary.tsv"
    printf 'FAIL %s (exit %s): %s/%s.log\n' "$stage" "$rc" "$logs" "$stage" >&2
    tail -40 "$logs/$stage.log" >&2
    exit "$rc"
  fi
}
manifest=core/Cargo.toml
run_stage workspace python tests/check_workspace.py
run_stage layout python tests/check_layout.py
run_stage layout-regressions python tests/test_check_layout.py
run_stage rustfmt cargo fmt --manifest-path "$manifest" --all -- --check
run_stage rust-default cargo test --manifest-path "$manifest" --workspace --locked --offline
run_stage rust-postgres-feature cargo test --manifest-path "$manifest" --workspace --locked --offline --features postgres-storage
run_stage clippy-default cargo clippy --manifest-path "$manifest" --workspace --all-targets --locked --offline -- -D warnings
run_stage clippy-postgres-feature cargo clippy --manifest-path "$manifest" --workspace --all-targets --locked --offline --features postgres-storage -- -D warnings
run_stage service-helper-fmt cargo fmt --manifest-path core/tests/service-helper-experiment/Cargo.toml --check
run_stage service-helper-tests cargo test --manifest-path core/tests/service-helper-experiment/Cargo.toml --locked --offline
run_stage service-helper-clippy cargo clippy --manifest-path core/tests/service-helper-experiment/Cargo.toml --locked --offline --all-targets -- -D warnings
run_stage recovery-fixture cargo test --manifest-path "$manifest" --locked --offline --example recovery-health-fixture
run_stage module-fixture cargo test --manifest-path "$manifest" --locked --offline --example module-bundle-fixture
run_stage module-fixture-build cargo build --manifest-path "$manifest" --locked --offline --example module-bundle-fixture
run_stage python-codecs python -m unittest discover -s sdk/python -p 'test_*.py' -v
run_go_sdk() { (cd "$repo/sdk/go" && go "$@"); }
run_stage go-codecs run_go_sdk test ./...
run_stage go-vet run_go_sdk vet ./...
run_stage cli-core-build cargo build --manifest-path "$manifest" --locked --offline -p stratum-core
run_stage signed-sdk env STRATUM_TEST_BUNDLE_FIXTURE="$CARGO_TARGET_DIR/debug/examples/module-bundle-fixture" \
  python -m unittest discover -s sdk -p 'test_*.py' -v
run_stage registry-builder-https env STRATUM_CORE_BIN="$CARGO_TARGET_DIR/debug/stratum-core" cargo test --manifest-path "$manifest" --locked --offline registry_builder_static_tree_is_accepted_over_https -- --ignored --nocapture
run_stage python-wheel bash tests/sdk/python-wheel.sh "$repo/sdk"
run_stage rust-crate bash tests/sdk/rust-crate.sh "$repo"
run_stage go-source bash tests/sdk/go-source.sh "$repo/sdk"
if $sdk_starters; then
  run_stage sdk-starters python tests/sdk/scaffold-build.py
fi
for test in tests/cli/*.sh; do
  run_stage "cli-$(basename "$test" .sh)" bash "$test"
done
run_stage rollout-client python -m unittest discover -s core -p test_rollout.py -v
run_stage measurement python -m unittest discover -s tools/measure-agent -p 'test_*.py' -v
run_stage fleet-help python tools/measure-agent/fleet-local.py --help
run_stage fleet-compare-help python tools/measure-agent/fleet_compare.py --help
run_stage first-run-check python tools/test_first_run_check.py
run_stage staging-safety bash tests/deploy/staging-safety.sh "$repo/deploy/install.sh"
run_stage archive-reproducibility bash tests/deploy/reproducible-archive.sh "$repo/deploy/build.sh"
run_stage docs-links python tools/check-docs.py
run_stage docs-tests python tools/test_check_docs.py
run_stage policy-observation-query python tests/integration/policy-observation-query.py
run_stage api-generated python tools/generate-module-api.py --check
run_stage api-contract python tools/check-module-api.py --require-jsonschema
run_stage admin-api-generated python tools/generate-admin-api.py --check
run_stage admin-api-contract python tools/check-admin-api.py --require-jsonschema
run_stage rollout-api-generated python tools/generate-rollout-api.py --check
run_stage rollout-api-contract python tools/check-rollout-api.py --require-jsonschema
run_stage service-api-generated python tools/generate-service-api.py --check
run_stage api-route-coverage python tools/check-api-coverage.py
run_stage candidate-preflight python -m unittest discover -s tests/alt-p11/support -p 'test_candidate*.py' -v
run_stage api-diff-tests python -m unittest discover -s tools -p test_api_diff.py -v
run_stage api-diff-self python tools/api_diff.py docs/public/api docs/public/api --strict
run_stage dependency-inventory-tests python -m unittest discover -s tools -p test_dependency_inventory.py -v
run_stage trust-review-rust env STRATUM_TEST_TRUST_REVIEW=1 cargo test --manifest-path "$manifest" --locked --offline -p stratum-core agent_preflight_checks_installed_and_removed_exact_releases_under_candidate_policy -- --nocapture
run_stage trust-review-tests env STRATUM_TEST_TRUST_REVIEW_LOG="$logs/trust-review-rust.log" python tools/test_trust_review.py
if $live; then
  run_stage local-core-build cargo build --manifest-path "$manifest" --locked --offline --features postgres-storage -p stratum-core
  run_stage local-module-package-inspect python tests/integration/module-package-inspect.py
  run_stage local-tls-identity python tests/integration/tls-identity.py
  run_stage local-assignment-size python tests/integration/assignment-size.py
  run_stage local-agent-db-boundary python tests/integration/agent-db-boundary.py
  run_stage local-agent-credential-concurrency python tests/integration/agent-credential-concurrency.py
  run_stage local-sqlite-snapshot python tests/integration/sqlite-snapshot-check.py
  run_stage local-https python tests/integration/module-observations.py
  run_stage local-update-candidates python tests/integration/module-update-candidates.py
  run_stage local-module-transition-plan python tests/integration/module-transition-plan.py
  run_stage local-agent-reconnect python tests/integration/agent-reconnect.py
  run_stage local-sqlite-restore-stage python tests/integration/sqlite-restore-stage.py
  run_stage local-alpha-restore-rehearsal python tests/integration/alpha-demo.py --expect-blocked --restore-rehearsal
  run_stage local-admin-api python tests/integration/admin-api.py
  run_stage local-rollout-api python tests/integration/rollout-api.py
  run_stage local-service-api python tests/integration/service-operations-api.py
  run_stage local-reconciliation python tests/integration/reconciliation-fences.py
  run_stage local-support-export python tests/integration/support-export.py
  run_stage local-service-lease python tests/integration/service-lease-api.py
  run_stage local-artifact-retry python tests/integration/artifact-retry.py
  run_stage local-artifact-capacity python tests/integration/artifact-capacity.py
fi
if $release; then
  run_stage release-build bash deploy/build.sh --offline
  run_stage release-staging bash -euo pipefail -c '
    repo=$1; target=$2; private=$3
    archive=stratum-linux-$(uname -m)
    mkdir "$private/release" "$private/staged-root"
    (cd "$target/dist"; sha256sum -c "$archive.tar.gz.sha256"; tar -xzf "$archive.tar.gz" -C "$private/release")
    extracted="$private/release/$archive"
    cmp "$repo/tools/first-run-check.py" "$extracted/first-run-check.py"
    cmp "$repo/LICENSE" "$extracted/LICENSE"
    cmp "$repo/sdk/LICENSE" "$extracted/LICENSE-SDK-APACHE-2.0"
    cmp "$repo/docs/LICENSE" "$extracted/LICENSE-DOCS-CC-BY-SA-4.0"
    python "$repo/tools/dependency_inventory.py" --verify "$extracted/THIRD-PARTY"
    jq -er .cargo_lock_sha256 "$extracted/THIRD-PARTY/DEPENDENCIES.json" | grep -Fx "$(sha256sum "$repo/Cargo.lock" | cut -d " " -f1)"
    export DESTDIR="$private/staged-root"
    bash "$extracted/install.sh" server
    bash "$extracted/install.sh" agent
    grep -Fx STRATUM_CORE_BACKEND=postgres "$DESTDIR/etc/stratum/server.env"
    cp "$extracted/server.sqlite.env.example" "$DESTDIR/etc/stratum/server.env"
    bash "$extracted/install.sh" server
    cmp "$extracted/server.sqlite.env.example" "$DESTDIR/etc/stratum/server.env"
    test "$(stat -c %a "$DESTDIR/etc/stratum/server.env")" = 600
    test -x "$DESTDIR/usr/local/bin/stratum-core"
    bash "$repo/tests/deploy/staging-safety.sh" "$extracted/install.sh"
  ' _ "$repo" "$CARGO_TARGET_DIR" "$logs"
  if $live; then
    run_stage release-module-build env RUSTFLAGS='-C target-feature=+crt-static' \
      cargo build --locked --offline --release --target x86_64-unknown-linux-gnu \
        -p stratum-capacity-report -p stratum-service-health \
        -p stratum-package-checklist -p stratum-maintenance-readiness -p stratum-alt-platform-report
    run_stage release-live bash tests/deploy/installed-release.sh \
      "$logs/release/stratum-linux-$(uname -m)" "$logs/staged-root" \
      "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release"
  fi
fi
if $docs_build; then
  run_stage docs-build env DOCS_BASE=/stratum/ ./docs/node_modules/.bin/vitepress build docs
  run_stage docs-api-copy cmp docs/public/api/modules-draft.openapi.json docs/.vitepress/dist/api/modules-draft.openapi.json
  run_stage docs-admin-api-copy cmp docs/public/api/admin-draft.openapi.json docs/.vitepress/dist/api/admin-draft.openapi.json
  run_stage docs-service-api-copy cmp docs/public/api/service-operations-draft.openapi.json docs/.vitepress/dist/api/service-operations-draft.openapi.json
  run_stage docs-rollout-api-copy cmp docs/public/api/rollout-draft.openapi.json docs/.vitepress/dist/api/rollout-draft.openapi.json
fi
printf 'PASS local verification; summary: %s/summary.tsv\n' "$logs"
