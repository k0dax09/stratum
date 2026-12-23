#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d "$repo/core/target/cli-import.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
export REQUESTS="$work/requests" STRATUM_CORE_URL=https://localhost:8443 STRATUM_CORE_TOKEN
printf -v STRATUM_CORE_TOKEN '%064d' 1
bundle="$work/author staging/custom-module/1.0.0"; mkdir -p "$bundle"
head -c 65536 /dev/zero > "$bundle/module"
export MODULE_DIGEST=$(sha256sum "$bundle/module" | cut -d' ' -f1)
jq -nc --arg sha "$MODULE_DIGEST" '{release:{id:"custom-module",version:"1.0.0",sha256:$sha},signature:"fixture"}' > "$bundle/release.json"
cat > "$work/curl" <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ -z ${STRATUM_CORE_TOKEN+x} ]]
url=; data=; auth=
while (($#)); do case "$1" in
  https://*) url=$1;;
  --header) case "$2" in @*) auth=${2#@};; esac; shift;;
  --data-binary) data=$2; shift;;
esac; shift; done
if [[ $url == 'https://localhost:8443/v1/modules/trust-status?group=lab' ]]; then
  [[ $auth == - && -z $data ]]
  read -r header
  [[ $header == 'Authorization: Bearer '* ]]
  printf '%s\n' "$url" >> "$REQUESTS"
  printf '%s\n' '{"group":"lab","items":[{"id":"pc","status":"not_reported"}]}'
  exit 0
fi
if [[ $url == https://localhost:8443/v1/modules/trust-history ]]; then
  [[ $auth == - && -z $data ]]
  read -r header
  [[ $header == 'Authorization: Bearer '* ]]
  printf '%s\n' "$url" >> "$REQUESTS"
  printf '%s\n' '{"revision":1,"items":[{"reason":"approved change"}]}'
  exit 0
fi
if [[ $url == https://localhost:8443/v1/modules/revoked ]]; then
  [[ $auth == - && -z $data ]]
  read -r header
  [[ $header == 'Authorization: Bearer '* ]]
  printf '%s\n' "$url" >> "$REQUESTS"
  printf '%s\n' '{"items":[{"id":"archived-probe","version":"1.0.0"}]}'
  exit 0
fi
if [[ $url == https://localhost:8443/v1/modules/admissions ]]; then
  [[ $auth == - && -z $data ]]
  read -r header
  [[ $header == 'Authorization: Bearer '* ]]
  printf '%s\n' "$url" >> "$REQUESTS"
  printf '%s\n' '{"items":[{"id":"custom-module","version":"1.0.0","source":"https_admin"}]}'
  exit 0
fi
[[ $url == https://localhost:8443/v1/modules/import && $data == @- && -n $auth && $auth != - ]]
read -r header < "$auth"
[[ $header == 'Authorization: Bearer '* ]]
jq -e --arg sha "$MODULE_DIGEST" 'keys==["artifact_base64","signed_release"] and .signed_release.release.sha256==$sha and (.artifact_base64|length)==87384' >/dev/null
printf '%s\n' "$url" >> "$REQUESTS"
printf '%s\n' '{"status":"imported","id":"custom-module","version":"1.0.0"}'
MOCK
chmod 755 "$work/curl"
cli(){ PATH="$work:$PATH" "$repo/cli/stratumctl" "$@"; }
cli module-import "$bundle" | jq -e '.status=="imported"' >/dev/null
[[ $(wc -l < "$REQUESTS") == 1 ]]
if STRATUM_CORE_URL=http://127.0.0.1:8443 cli module-import "$bundle" >/dev/null 2>&1; then exit 1; fi
printf wrong > "$bundle/module"
if cli module-import "$bundle" >/dev/null 2>&1; then exit 1; fi
[[ $(wc -l < "$REQUESTS") == 1 ]]
cli module-admissions | jq -e '.items[0].source=="https_admin" and .items[0].id=="custom-module"' >/dev/null
[[ $(wc -l < "$REQUESTS") == 2 ]]
cli module-revoked | jq -e '.items[0].id=="archived-probe"' >/dev/null
[[ $(wc -l < "$REQUESTS") == 3 ]]
cli module-trust-history | jq -e '.revision==1 and .items[0].reason=="approved change"' >/dev/null
[[ $(wc -l < "$REQUESTS") == 4 ]]
cli module-trust-status lab | jq -e '.group=="lab" and .items[0].status=="not_reported"' >/dev/null
[[ $(wc -l < "$REQUESTS") == 5 ]]
if cli module-trust-status 'lab&group=other' >/dev/null 2>&1; then exit 1; fi
if cli module-trust-status >/dev/null 2>&1; then exit 1; fi
[[ $(wc -l < "$REQUESTS") == 5 ]]
printf '%s\n' 'PASS: HTTPS CLI import, receipts, revocation, trust history and scoped policy status; rejects invalid arguments'
