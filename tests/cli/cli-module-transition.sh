#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d "$repo/core/target/cli-transition.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
export STRATUM_CORE_URL=https://127.0.0.1:8092 STRATUM_CORE_TOKEN
printf -v STRATUM_CORE_TOKEN '%064d' 1
export OLD_SHA=$(printf 'ab%.0s' {1..32}) NEW_SHA=$(printf 'cd%.0s' {1..32})
export REQUESTS="$work/requests.jsonl" OVERVIEW="$work/overview.json"
: >"$REQUESTS"
cat >"$work/curl" <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ -z ${STRATUM_CORE_TOKEN+x} ]];read -r header;[[ $header == 'Authorization: Bearer '* ]]
url="";payload="";key=""
while (($#));do case "$1" in
  https://*|http://*) url=$1;; --data) payload=$2;shift;; 'Idempotency-Key: '*) key=${1#Idempotency-Key: };; esac;shift;done
jq -nc --arg url "$url" --arg key "$key" --arg payload "$payload" '{url:$url,key:$key,payload:($payload|if length==0 then null else fromjson end)}' >>"$REQUESTS"
case "$url" in
  */v1/modules/update-overview\?group=lab\&id=probe)
    [[ -z $payload && -z $key ]]
    if [[ ${OVERVIEW_HTTP_FAIL:-0} == 1 ]]; then
      printf '%s' '{"error":"group update overview exceeds 64 devices"}'; exit 22
    fi
    cat "$OVERVIEW";;
  */v1/modules)
    jq -nc --arg old "$OLD_SHA" --arg new "$NEW_SHA" '{items:[{id:"probe",version:"1.0.0",sha256:$old,schema:"ping"},{id:"probe",version:"2.0.0",sha256:$new,schema:"ping"}]}';;
  */v1/devices\?group=lab|*/v1/devices\?group=--expect-device) printf '[{"id":"pc-a"},{"id":"pc-b"},{"id":"pc-new"}]';;
  */v1/modules/install|*/v1/modules/replace|*/v1/modules/remove)
    [[ -n $key ]]; printf '{"batch_id":42,"task_ids":[51,52]}';;
  *) exit 99;;
esac
MOCK
chmod 755 "$work/curl"
cli(){ PATH="$work:$PATH" "$repo/cli/stratumctl" "$@"; }
overview(){
  # Mimic all 11 status counts in the existing overview contract.
  jq --arg old "$OLD_SHA" --arg new "$NEW_SHA" --arg mode "$1" -n '
    def item($device;$status;$state;$ver;$sha):
      {device:$device,status:$status,last_seen_at:100,
       latest_task:(if $status=="unobserved" then null else {id:8,status:(if $status=="stale" then "queued" else "applied" end)} end),
       observation:(if $status=="unobserved" then null else {task_id:8,received_at:100,source:"module_status",state:$state,version:$ver,sha256:$sha} end),
       installed:null,excluded_uncomparable:0,excluded_policy:0,candidate_count:0,highest_candidate:null};
    (if $mode=="ready" then [item("pc-b";"current_release_unverified";"installed";"1.0.0";$old),item("pc-a";"candidates";"installed";"1.0.0";$old)]
     elif $mode=="removed" then [item("pc-a";"removed";"removed";"1.0.0";$old)]
     elif $mode=="mixed" then [item("pc-a";"stale";"installed";"1.0.0";$old),
       item("pc-b";"unobserved";null;null;null),item("pc-c";"invalid_report";"invalid_report";null;null),
       item("pc-d";"missing";"missing";null;null),item("pc-e";"removed";"removed";"1.0.0";$old),
       item("pc-f";"no_comparable_later";"installed";"2.0.0";$new),item("pc-g";"candidates";"installed";"1.0.0";$old)]
     elif $mode=="empty" then []
     else error("unknown fixture") end) as $items |
    {group:"lab",module:"probe",catalog_scope:"local_verified_catalog_only",observed_at:100,roster_limit:64,items:$items,
     counts:(["unobserved","missing","removed","invalid_report","stale","current_release_unverified","publisher_mismatch","unsupported_version","candidates","no_comparable_later","no_later_local_release"] |
       map(. as $status | {key:$status,value:([$items[]|select(.status==$status)]|length)}) | from_entries)}' >"$OVERVIEW"
}
overview ready
cli module-transition-plan lab probe installed 1.0.0 "$OLD_SHA" |
  jq -e '.status=="ready_at_receipt_snapshot" and .expected_devices==["pc-a","pc-b"] and .local_grants=="not_checked" and .target_compatibility=="not_checked" and ([.items[].reason]|all(.=="receipt_matched"))' >/dev/null
[[ $(wc -l <"$REQUESTS") == 1 ]]
overview removed
cli module-transition-plan lab probe removed 1.0.0 "$OLD_SHA" | jq -e '.expected_devices==["pc-a"] and .status=="ready_at_receipt_snapshot"' >/dev/null
overview mixed
if cli module-transition-plan lab probe installed 1.0.0 "$OLD_SHA" >"$work/blocked"; then exit 1; fi
jq -e '.status=="not_ready" and .expected_devices==null and ([.items[].reason]==["stale","unobserved","invalid_report","missing","state_mismatch","pin_mismatch","receipt_matched"])' "$work/blocked" >/dev/null
overview empty
if cli module-transition-plan lab probe installed 1.0.0 "$OLD_SHA" >"$work/blocked"; then exit 1; fi
jq -e '.status=="empty_group" and .expected_devices==null and .items==[]' "$work/blocked" >/dev/null
if OVERVIEW_HTTP_FAIL=1 cli module-transition-plan lab probe installed 1.0.0 "$OLD_SHA" >"$work/over"; then exit 1; fi
jq -e '.error=="group update overview exceeds 64 devices"' "$work/over" >/dev/null
for change in '.group="other"' '.module="other"' '.items[1].device=.items[0].device' '.counts.candidates=4' '.items[0].observation=null' '.items[0].status="unknown_future"' '.items[0].status=["current_release_unverified"] | .counts.current_release_unverified=0' 'del(.items[0].latest_task.id,.items[0].observation.task_id,.items[0].observation.source)' '.items[0].observation.source=["module_status"]' '.items[0].latest_task.id=0'; do
  overview ready
  jq "$change" "$OVERVIEW" >"$work/change"; mv "$work/change" "$OVERVIEW"
  if cli module-transition-plan lab probe installed 1.0.0 "$OLD_SHA" >/dev/null 2>&1; then exit 1; fi
done
[[ $(jq -s 'map(select(.key!="" or .payload!=null))|length' "$REQUESTS") == 0 ]]
before=$(wc -l <"$REQUESTS")
for state in live current absent; do
  if cli module-transition-plan lab probe "$state" 1.0.0 "$OLD_SHA" >/dev/null 2>&1;then exit 1;fi
done
if cli module-transition-plan lab os-release installed 1.0.0 "$OLD_SHA" >/dev/null 2>&1;then exit 1;fi
if STRATUM_CORE_URL=http://127.0.0.1:8092 cli module-transition-plan lab probe installed 1.0.0 "$OLD_SHA" >/dev/null 2>&1;then exit 1;fi
[[ $(wc -l <"$REQUESTS") == "$before" ]]

# Exactly the reviewed two-member group is sent unchanged, no GET roster.
: >"$REQUESTS"
flags=(--expect-device pc-b --expect-device pc-a)
cli module-install lab install probe 1.0.0 "$OLD_SHA" "${flags[@]}" >/dev/null
cli module-update lab update probe 1.0.0 "$OLD_SHA" 2.0.0 "$NEW_SHA" "${flags[@]}" >/dev/null
cli module-restore lab restore probe 1.0.0 "$OLD_SHA" 1.0.0 "$OLD_SHA" "${flags[@]}" >/dev/null
cli module-remove lab remove probe 1.0.0 "$OLD_SHA" "${flags[@]}" >/dev/null
cli module-remove lab remove probe 1.0.0 "$OLD_SHA" --expect-device pc-a --expect-device pc-b >/dev/null
jq -se '(map(select(.url|contains("/v1/devices")))|length)==0 and
       (map(select(.payload!=null))|length)==5 and
       (map(select(.payload!=null)|.payload.expected_devices)|all(.==["pc-a","pc-b"])) and
       (map(select(.key=="remove"))|length==2 and .[0]==.[1])' "$REQUESTS" >/dev/null
before=$(wc -l <"$REQUESTS")
for invalid in '--expect-device pc-a --expect-device pc-a' '--expect-device' '--expect-device bad/id' '--expect-device pc-a --other pc-b'; do
  read -ra args <<<"$invalid"
  if cli module-remove lab bad probe 1.0.0 "$OLD_SHA" "${args[@]}" >/dev/null 2>&1;then exit 1;fi
done
many=()
for n in $(seq 1 65);do many+=(--expect-device "pc-$n");done
if cli module-remove lab bad probe 1.0.0 "$OLD_SHA" "${many[@]}" >/dev/null 2>&1;then exit 1;fi
if cli module-install lab bad probe 1.0.0 --expect-device pc-a >/dev/null 2>&1;then exit 1;fi
[[ $(wc -l <"$REQUESTS") == "$before" ]]
# Device identifiers may start with '-' under the server contract. They
# must remain literal jq positional values, never become jq options.
: >"$REQUESTS"
cli module-remove lab dash probe 1.0.0 "$OLD_SHA" --expect-device -x --expect-device --foo >/dev/null
jq -se 'length==1 and .[0].payload.expected_devices==["--foo","-x"]' "$REQUESTS" >/dev/null
# The old positional ID grammar permits the literal flag name. Only suffix
# positions may introduce a new flag; preserve these legacy positional IDs.
: >"$REQUESTS"
cli module-remove --expect-device request probe 1.0.0 "$OLD_SHA" >/dev/null
cli module-remove lab --expect-device probe 1.0.0 "$OLD_SHA" >/dev/null
cli module-remove lab request --expect-device 1.0.0 "$OLD_SHA" >/dev/null
cli module-update lab --expect-device probe 1.0.0 "$OLD_SHA" 2.0.0 "$NEW_SHA" >/dev/null
cli module-install lab --expect-device probe 1.0.0 "$OLD_SHA" >/dev/null
cli module-remove lab request probe 1.0.0 "$OLD_SHA" --expect-device --expect-device >/dev/null
jq -se '
  (map(select(.payload!=null))) as $writes |
  $writes[0].payload.group=="--expect-device" and
  $writes[1].key=="--expect-device" and $writes[2].payload.id=="--expect-device" and
  $writes[3].key=="--expect-device" and $writes[4].key=="--expect-device" and
  $writes[5].payload.expected_devices==["--expect-device"]' "$REQUESTS" >/dev/null
echo 'PASS exact reviewed lifecycle receipt plan, no POST, explicit normalized roster and same-key retry; malformed/empty/oversize/changed not silently accepted'
