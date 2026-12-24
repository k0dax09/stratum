#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d "$repo/core/target/cli-module.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
export REQUESTS="$work/requests" STRATUM_CORE_URL=https://127.0.0.1:8092 STRATUM_CORE_TOKEN
printf -v STRATUM_CORE_TOKEN '%064d' 1
export MODULE_DIGEST=$(printf 'ab%.0s' {1..32})
cat >"$work/curl" <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ -z ${STRATUM_CORE_TOKEN+x} ]]
read -r header
[[ $header == 'Authorization: Bearer '* ]]
url="";payload="";key=""
while (($#));do case "$1" in
   https://*|http://*) url=$1;;
   --data) payload=$2;shift;;
   'Idempotency-Key: '*) key=${1#Idempotency-Key: };;
  esac;shift;done
printf '%s\n' "$url" >>"$REQUESTS"
case "$url" in
  'https://127.0.0.1:8092/v1/modules?q=package%20%26%20tools&publisher=lab&schema=package_assess')
    jq -nc --arg sha "$MODULE_DIGEST" '{items:[{id:"package-assess",version:"1.0.0",sha256:$sha}]}';;
  */v1/modules) jq -nc --arg sha "$MODULE_DIGEST" '{items:[{id:"package-assess",version:"1.0.0",sha256:$sha}]}';;
  */v1/devices\?group=lab) printf '%s' '[{"id":"pc-a"},{"id":"pc-b"}]';;
  */v1/tasks\?group=lab\&batch_id=42) printf '%s' '[{"id":51,"batch_id":42},{"id":52,"batch_id":42}]';;
  */v1/modules/install)
    [[ $key == test-install ]]
    jq -e --arg sha "$MODULE_DIGEST" '.=={group:"lab",id:"package-assess",version:"1.0.0",sha256:$sha,expected_devices:["pc-a","pc-b"]}' <<<"$payload" >/dev/null
    printf '%s' '{"batch_id":42,"task_ids":[51,52]}';;
  *) exit 99;;
esac
MOCK
chmod 755 "$work/curl"
cli(){ PATH="$work:$PATH" "$repo/core/bin/stratumctl" "$@"; }
cli modules | jq -e '.items[0].id=="package-assess"' >/dev/null
cli module-install lab test-install package-assess 1.0.0 | jq -e '.batch_id==42 and .task_ids==[51,52]' >/dev/null
cli module-results lab 42 | jq -e 'length==2' >/dev/null
[[ $(wc -l <"$REQUESTS") == 5 ]]
for bad in 'module-install lab key ../bad 1.0.0' 'module-install lab key okay ../bad' 'module-install lab key okay 1.0.0 wrong';do
  read -ra args <<<"$bad";if cli "${args[@]}" >/dev/null 2>&1;then exit 1;fi
done
[[ $(wc -l <"$REQUESTS") == 5 ]]
cli module-search --query 'package & tools' --publisher lab --schema package_assess | jq -e '.items[0].id=="package-assess"' >/dev/null
[[ $(wc -l <"$REQUESTS") == 6 ]]
for bad in 'module-search' 'module-search --publisher' 'module-search --publisher lab --publisher other' 'module-search --schema unknown' 'module-search --group lab'; do
  read -ra args <<<"$bad";if cli "${args[@]}" >/dev/null 2>&1;then exit 1;fi
done
[[ $(wc -l <"$REQUESTS") == 6 ]]
if STRATUM_CORE_URL=http://127.0.0.1:8092 cli modules >/dev/null 2>&1;then exit 1;fi
[[ $(wc -l <"$REQUESTS") == 6 ]]
printf '%s\n' 'PASS: CLI common module catalog API, signed metadata search, exact digest, roster and idempotency'
