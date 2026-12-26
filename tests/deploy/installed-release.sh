#!/usr/bin/env bash
# Shared exact installed-candidate acceptance for CI and local --live --release.
# All network fixtures are disposable localhost HTTPS; no host installation.
set -euo pipefail
if [[ $# != 3 ]]; then
  printf 'Usage: %s EXTRACTED_ARCHIVE STAGED_ROOT STATIC_MODULE_DIR\n' "$0" >&2
  exit 2
fi
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../.." && pwd -P)
extracted=$(realpath -e -- "$1")
stage=$(realpath -e -- "$2")
modules=$(realpath -e -- "$3")
if [[ ! -d $extracted || ! -d $stage || ! -d $modules || $stage == / || $extracted == "$stage" ]]; then
  printf 'Expected separate extracted and private staged candidate directories.\n' >&2
  exit 2
fi
if (( EUID == 0 )); then
  printf 'Run as an unprivileged developer.\n' >&2
  exit 2
fi
# Do not let a fixture accidentally select an existing debug binary or user endpoint.
while IFS= read -r name; do
  if [[ $name == STRATUM_* ]]; then unset "$name"; fi
done < <(compgen -e)
export NO_PROXY='*' no_proxy='*' PYTHONDONTWRITEBYTECODE=1
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
installed="$stage/usr/local/bin/stratum-core"
installed_cli="$stage/usr/local/bin/stratumctl"
for path in "$installed" "$installed_cli" "$extracted/stratum-core" "$extracted/stratumctl"; do
  if [[ ! -f $path || ! -x $path || -L $path ]]; then
    printf 'Missing independent executable: %s\n' "$path" >&2
    exit 2
  fi
done
cmp "$installed" "$extracted/stratum-core"
cmp "$installed_cli" "$extracted/stratumctl"
for module in capacity-report service-health package-checklist maintenance-readiness alt-platform-report; do
  artifact="$modules/stratum-$module"
  if [[ ! -f $artifact || ! -x $artifact || -L $artifact ]]; then
    printf 'Missing static module fixture: %s\n' "$artifact" >&2
    exit 2
  fi
done
cd "$repo"
# Negative argument regression: a bad explicit path must fail before a fixture starts.
missing=$(mktemp -d)
trap 'rmdir -- "$missing"' EXIT
expect_usage_error() {
  local rc
  if "$@"; then
    printf 'Unexpected success with missing candidate path.\n' >&2
    return 1
  else
    rc=$?
    [[ $rc == 2 ]]
  fi
}
expect_usage_error python3 tests/integration/agent-reconnect.py --binary "$missing/core" --report-retry-only
expect_usage_error python3 tests/integration/module-registry-search.py --binary "$installed" --cli "$missing/cli"
expect_usage_error python3 tests/integration/artifact-retry.py --binary "$missing/core"
python3 tests/integration/admin-api.py --binary "$installed"
python3 tests/integration/assignment-size.py --binary "$installed"
python3 tests/integration/agent-reconnect.py --binary "$installed" --report-retry-only
python3 tests/integration/artifact-retry.py --binary "$installed"
python3 tests/integration/module-registry-search.py --binary "$installed" --cli "$installed_cli"
python3 tests/integration/module-report-summary.py --cli "$installed_cli"
python3 tests/integration/capacity-module.py --core-bin "$installed" --artifact "$modules/stratum-capacity-report"
python3 tests/integration/service-health-module.py --core-bin "$installed" --artifact "$modules/stratum-service-health"
python3 tests/integration/package-checklist-module.py --core-bin "$installed" --artifact "$modules/stratum-package-checklist"
python3 tests/integration/maintenance-readiness-module.py --core-bin "$installed" --artifact "$modules/stratum-maintenance-readiness"
python3 tests/integration/alt-platform-module.py --core-bin "$installed" --artifact "$modules/stratum-alt-platform-report"
printf 'PASS: exact installed candidate bytes, HTTPS contracts and five signed static report modules.\n'
