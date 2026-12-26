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
if [[ $url == https://localhost:8443/v1/modules/admission-errors ]]; then
  [[ $auth == - && -z $data ]]
  read -r header
  [[ $header == 'Authorization: Bearer '* ]]
  printf '%s\n' "$url" >> "$REQUESTS"
  printf '%s\n' '{"schema":1,"sequence":1,"dropped":0,"items":[{"kind":"rejected"}]}'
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
if [[ -n ${EXPECTED_PACKAGE:-} ]];then
  cat >"$REQUESTS.payload"
  cmp -s "$EXPECTED_PACKAGE" "$REQUESTS.payload"
  jq -e --arg sha "$MODULE_DIGEST" 'keys==["artifact_base64","signed_release"] and .signed_release.release.sha256==$sha and (.artifact_base64|length)==87384' "$REQUESTS.payload" >/dev/null
else
  jq -e --arg sha "$MODULE_DIGEST" 'keys==["artifact_base64","signed_release"] and .signed_release.release.sha256==$sha and (.artifact_base64|length)==87384' >/dev/null
fi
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
cli module-admission-errors | jq -e '.sequence==1 and .items[0].kind=="rejected"' >/dev/null
[[ $(wc -l < "$REQUESTS") == 6 ]]
if cli module-admission-errors extra >/dev/null 2>&1; then exit 1; fi
if STRATUM_CORE_URL=http://127.0.0.1:8443 cli module-admission-errors >/dev/null 2>&1; then exit 1; fi
[[ $(wc -l < "$REQUESTS") == 6 ]]
printf '%s\n' 'PASS: HTTPS CLI import, receipts, revocation, trust history and scoped policy status; rejects invalid arguments'

# Real SDK package; local stock Rust validation, mock HTTP only.
export STRATUM_CORE_BIN="${STRATUM_CORE_BIN:-${CARGO_TARGET_DIR:-$repo/core/target}/debug/stratum-core}"
[[ -x $STRATUM_CORE_BIN ]]
python3 - "$repo" "$work" <<'PY'
import pathlib,sys
repo,work=map(pathlib.Path,sys.argv[1:])
sys.path.insert(0,str(repo/"sdk"))
from test_pack_release import elf
(work/"fixture-elf").write_bytes(elf().ljust(65536,b"\0"))
PY
openssl genpkey -algorithm Ed25519 -out "$work/publisher.pem"
package="$work/custom module.stratummod"
python3 "$repo/sdk/pack_release.py" --artifact "$work/fixture-elf" --key "$work/publisher.pem" --id custom-module --version 1.0.0 --publisher lab --author Lab --license MIT --schema ping --package "$package" >/dev/null
MODULE_DIGEST=$(sha256sum "$work/fixture-elf"|cut -d' ' -f1)
EXPECTED_PACKAGE="$package" cli module-import "$package" | jq -e '.status=="imported"' >/dev/null
[[ $(wc -l < "$REQUESTS") == 7 ]]
python3 - "$package" "$work" <<'PY'
import copy,json,pathlib,sys
package,work=map(pathlib.Path,sys.argv[1:])
original=json.loads(package.read_bytes())
def invalid(name,change):
    v=copy.deepcopy(original)
    change(v)
    (work/(name+".stratummod")).write_text(json.dumps(v))
invalid("extra",lambda v:v.update(extra=1))
invalid("metadata",lambda v:v["signed_release"]["release"].update(title="not signed v1"))
invalid("signature",lambda v:v["signed_release"].update(signature="AB"*64))
invalid("digest",lambda v:v["signed_release"]["release"].update(sha256="ff"*32))
invalid("size",lambda v:v["signed_release"]["release"].update(size=128))
invalid("base64",lambda v:v.update(artifact_base64=v["artifact_base64"][:-1]))
invalid("badpad",lambda v:v.update(artifact_base64=v["artifact_base64"][:-2]+"AA"))
(work/"duplicate.stratummod").write_bytes(b'{"artifact_base64":"",'+package.read_bytes().lstrip()[1:])
PY
ln -s -- "$package" "$work/link.stratummod"
mkdir "$work/real-parent";cp -- "$package" "$work/real-parent/contained.stratummod"
ln -s -- "$work/real-parent" "$work/parent-link"
truncate -s $((12*1024*1024+1)) "$work/oversized.stratummod"
mkfifo "$work/fifo.stratummod"
if timeout 4 env PATH="$work:$PATH" "$repo/cli/stratumctl" module-import "$work/fifo.stratummod" >/dev/null 2>&1;then exit 1;else [[ $? != 124 ]];fi
for bad in extra metadata signature digest size base64 badpad duplicate link oversized parent-link/contained;do
  if cli module-import "$work/$bad.stratummod" >/dev/null 2>&1;then exit 1;fi
done
if STRATUM_CORE_URL=http://127.0.0.1:8443 cli module-import "$package" >/dev/null 2>&1;then exit 1;fi
[[ $(wc -l < "$REQUESTS") == 7 ]]
printf '%s\n' 'PASS: portable .stratummod CLI exact validated envelope, strict shape, digest, size, base64, symlink, duplicate and HTTP refusals'

# Registry CLI routes: exact selector, read-only list, explicit refresh; no
# request when malformed or HTTP. Actual TLS registry transport is Rust-tested.
: > "$REQUESTS"
cat > "$work/curl" <<'REGISTRY_MOCK'
#!/usr/bin/env bash
set -euo pipefail
[[ -z ${STRATUM_CORE_TOKEN+x} ]]
url=; method=GET; body=; auth=
while (($#)); do
  case "$1" in
    https://*) url=$1 ;;
    --request) method=$2; shift ;;
    --header) [[ $2 != @- ]] || auth=-; shift ;;
    --data) method=POST; body=$2; shift ;;
    --max-time) shift ;;
  esac
  shift
done
[[ $auth == - ]]
read -r header
[[ $header == 'Authorization: Bearer '* ]]
case "$url" in
  https://localhost:8443/v1/module-registry/releases)
    [[ $method == GET && -z $body ]]; printf '%s\n' '{"status":"fresh","sequence":7,"releases":[]}' ;;
  'https://localhost:8443/v1/module-registry/releases?q=package%20%26%20tools&publisher=lab&id=probe')
    [[ $method == GET && -z $body ]]; printf '%s\n' '{"status":"fresh","sequence":7,"releases":[{"id":"probe"}]}' ;;
  https://localhost:8443/v1/module-registry/refresh)
    [[ $method == POST && -z $body ]]; printf '%s\n' '{"status":"fresh","sequence":7,"releases":[]}' ;;
  https://localhost:8443/v1/module-registry/import-preview)
    [[ $method == POST ]]
    jq -e --arg sha "$MODULE_DIGEST" 'keys==["id","package_sha256","sequence","version"] and .sequence==7 and .id=="probe" and .version=="1.0.0" and .package_sha256==$sha' <<<"$body" >/dev/null
    printf '%s\n' '{"sequence":7,"catalog_status":"absent","publisher_policy":"identity_allowed","package_verification":"not_checked"}' ;;
  https://localhost:8443/v1/module-registry/import)
    [[ $method == POST ]]
    jq -e --arg sha "$MODULE_DIGEST" 'keys==["id","package_sha256","sequence","version"] and .sequence==7 and .id=="probe" and .version=="1.0.0" and .package_sha256==$sha' <<<"$body" >/dev/null
    printf '%s\n' '{"status":"imported","id":"probe","version":"1.0.0"}' ;;
  *) exit 1 ;;
esac
printf '%s\n' "$url" >> "$REQUESTS"
REGISTRY_MOCK
chmod 755 "$work/curl"
cli module-registry-list | jq -e '.sequence==7' >/dev/null
cli module-registry-search --query 'package & tools' --publisher lab --id probe | jq -e '.sequence==7 and .releases[0].id=="probe"' >/dev/null
for bad in 'module-registry-search' 'module-registry-search --id' 'module-registry-search --publisher lab --publisher other' 'module-registry-search --schema ping' 'module-registry-search --group lab'; do
  if cli $bad >/dev/null 2>&1;then exit 1;fi
done

cli module-registry-refresh | jq -e '.status=="fresh"' >/dev/null
cli module-registry-import-preview 7 probe 1.0.0 "$MODULE_DIGEST" | jq -e '.catalog_status=="absent" and .package_verification=="not_checked"' >/dev/null
cli module-registry-import 7 probe 1.0.0 "$MODULE_DIGEST" | jq -e '.status=="imported"' >/dev/null
for seq in 0 -1 01 9007199254740992 1e3; do
  if cli module-registry-import "$seq" probe 1.0.0 "$MODULE_DIGEST" >/dev/null 2>&1;then exit 1;fi
  if cli module-registry-import-preview "$seq" probe 1.0.0 "$MODULE_DIGEST" >/dev/null 2>&1;then exit 1;fi
done
if cli module-registry-import 7 'invalid/path' 1.0.0 "$MODULE_DIGEST" >/dev/null 2>&1;then exit 1;fi
if STRATUM_CORE_URL=http://127.0.0.1:8443 cli module-registry-refresh >/dev/null 2>&1;then exit 1;fi
if STRATUM_CORE_URL=http://127.0.0.1:8443 cli module-registry-search --id probe >/dev/null 2>&1;then exit 1;fi
if STRATUM_CORE_URL=http://127.0.0.1:8443 cli module-registry-import-preview 7 probe 1.0.0 "$MODULE_DIGEST" >/dev/null 2>&1;then exit 1;fi
[[ $(wc -l < "$REQUESTS") == 5 ]]
printf '%s\n' 'PASS: registry CLI exact HTTPS list/search/refresh/preview/import selector and invalid request refusal'
