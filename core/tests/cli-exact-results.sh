#!/usr/bin/env bash
# Test rendering only; no real HTTP or TLS, no package changes.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cat > "$work/curl" <<'CURL'
#!/usr/bin/env bash
cat >/dev/null
cat <<'JSON'
[{"id":1,"device":"pc-01","status":"failed","action":{"type":"package_list_install_exact","packages":[{"name":"fixture","version":"1.0-alt1"}]},"detail":"package.install is not granted"},{"id":2,"device":"pc-02","status":"queued","action":{"type":"package_list_install_exact","packages":[{"name":"fixture","version":"1.0-alt1"}]},"detail":null},{"id":3,"device":"pc-03","status":"applied","action":{"type":"package_list_install_exact","packages":[{"name":"fixture","version":"1.0-alt1"}]},"detail":"[{\"package\":\"fixture\",\"installed\":true,\"version\":\"1.0-alt1\"}]"},{"id":4,"device":"pc-04","status":"applied","action":{"type":"package_update_exact","update":{"name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1","snapshot_id":"11111111111111111111111111111111"}},"detail":"[{\"package\": \"fixture\", \"installed\": true, \"version\": \"2.0-alt1\"}]"}]
JSON
CURL
chmod 755 "$work/curl"
PATH="$work:$PATH" STRATUM_CORE_URL=http://127.0.0.1:1 STRATUM_CORE_TOKEN=$(printf 'a%.0s' {1..64}) "$repo/core/bin/stratumctl" package-results classroom | tee "$work/results"
grep -Eq 'pc-01[[:space:]]+package_list_install_exact[[:space:]]+failed.*package.install is not granted' "$work/results"
grep -Eq 'pc-02[[:space:]]+package_list_install_exact[[:space:]]+queued' "$work/results"
grep -Eq 'pc-03[[:space:]]+package_list_install_exact[[:space:]]+applied.*fixture.*1.0-alt1' "$work/results"
grep -Eq 'pc-04[[:space:]]+package_update_exact[[:space:]]+applied.*fixture.*2.0-alt1' "$work/results"
