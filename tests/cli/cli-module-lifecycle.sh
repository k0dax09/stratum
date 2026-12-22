#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d "$repo/core/target/cli-lifecycle.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
export STRATUM_CORE_URL=http://127.0.0.1:8092 STRATUM_CORE_TOKEN REQUESTS="$work/requests"
printf -v STRATUM_CORE_TOKEN '%064d' 1
export OLD_SHA=$(printf 'ab%.0s' {1..32}) NEW_SHA=$(printf 'cd%.0s' {1..32})
cat >"$work/curl" <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ -z ${STRATUM_CORE_TOKEN+x} ]];read -r header;[[ $header == 'Authorization: Bearer '* ]]
url="";payload="";key=""
while (($#));do case "$1" in
  http://*) url=$1;; --data) payload=$2;shift;; 'Idempotency-Key: '*) key=${1#Idempotency-Key: };; esac;shift;done
printf '%s\n' "$url" >>"$REQUESTS"
case "$url" in
  */v1/modules) jq -nc --arg old "$OLD_SHA" --arg new "$NEW_SHA" '{items:[{id:"probe",version:"1.0.0",sha256:$old,schema:"ping"},{id:"probe",version:"2.0.0",sha256:$new,schema:"ping"},{id:"health-report",version:"1.0.0",sha256:$old,schema:"read_report"}]}';;
  */v1/scripts) jq -nc --arg sha "$OLD_SHA" '{items:[{id:"probe",version:"1.0.0",sha256:$sha,schema:"ping"}]}';;
  */v1/devices\?group=lab) printf '[{"id":"pc-a"}]';;
  */v1/tasks\?group=lab\&batch_id=42) printf '[{"id":51,"batch_id":42}]';;
  */v1/modules/replace)
    jq -e --arg old "$OLD_SHA" --arg new "$NEW_SHA" --arg key "$key" '.=={group:"lab",id:"probe",version:"2.0.0",sha256:$new,previous:{version:"1.0.0",sha256:$old},restore:($key=="restore"),expected_devices:["pc-a"]}' <<<"$payload" >/dev/null
    printf '{"batch_id":42,"task_ids":[51]}';;
  */v1/modules/remove)
    [[ $key == remove ]];jq -e --arg old "$OLD_SHA" '.=={group:"lab",id:"probe",previous:{version:"1.0.0",sha256:$old},expected_devices:["pc-a"]}' <<<"$payload" >/dev/null
    printf '{"batch_id":42,"task_ids":[51]}';;
  */v1/modules/status)
    [[ $key == status ]];jq -e '.=={group:"lab",id:"probe",expected_devices:["pc-a"]}' <<<"$payload" >/dev/null
    printf '{"batch_id":42,"task_ids":[51]}';;
  */v1/modules/invoke|*/v1/scripts/run)
    if [[ $key == report ]];then
      jq -e --arg old "$OLD_SHA" '.=={group:"lab",id:"health-report",version:"1.0.0",sha256:$old,expected_devices:["pc-a"],input:{kind:"read_report",inventory:true,os_release:false,packages:["bash"]}}' <<<"$payload" >/dev/null
    else
      [[ $key == run ]];jq -e --arg old "$OLD_SHA" '.=={group:"lab",id:"probe",version:"1.0.0",sha256:$old,expected_devices:["pc-a"],input:{kind:"ping"}}' <<<"$payload" >/dev/null
    fi
    printf '{"batch_id":42,"task_ids":[51]}';;
  *) exit 99;;
esac
MOCK
chmod 755 "$work/curl"
cli(){ PATH="$work:$PATH" bash "$repo/core/bin/stratumctl" "$@"; }
cli module-update lab update probe 1.0.0 "$OLD_SHA" 2.0.0 "$NEW_SHA" | jq -e '.batch_id==42' >/dev/null
cli module-restore lab restore probe 1.0.0 "$OLD_SHA" 2.0.0 "$NEW_SHA" | jq -e '.batch_id==42' >/dev/null
cli module-remove lab remove probe 1.0.0 "$OLD_SHA" | jq -e '.batch_id==42' >/dev/null
cli module-status lab status probe | jq -e '.batch_id==42' >/dev/null
cli module-invoke lab run probe 1.0.0 "$OLD_SHA" | jq -e '.batch_id==42' >/dev/null
cli script-run lab run probe 1.0.0 "$OLD_SHA" | jq -e '.batch_id==42' >/dev/null
cli module-report lab report health-report 1.0.0 "$OLD_SHA" --inventory --package bash | jq -e '.batch_id==42' >/dev/null
cli script-results lab 42 | jq -e 'length==1' >/dev/null
before=$(wc -l <"$REQUESTS")
if cli module-update lab bad probe 1.0.0 bad 2.0.0 "$NEW_SHA" >/dev/null 2>&1;then exit 1;fi
[[ $(wc -l <"$REQUESTS") == "$before" ]]
if cli script-run lab bad probe 1.0.0 "$NEW_SHA" >/dev/null 2>&1;then exit 1;fi
[[ $(wc -l <"$REQUESTS") == $((before+1)) ]]
printf '%s\n' 'PASS: module lifecycle, exact invocation, and separate script CLI request contracts'
