#!/usr/bin/env bash
# CLI request contract; network is deliberately unavailable.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d "$repo/core/target/cli-rollout.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
export REQUESTS="$work/requests" STRATUM_CORE_URL=http://127.0.0.1:8092 STRATUM_CORE_TOKEN
printf -v STRATUM_CORE_TOKEN '%064d' 1
cat >"$work/curl" <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ -z ${STRATUM_CORE_TOKEN+x} ]]
read -r header
[[ $header == 'Authorization: Bearer '* ]]
if [[ $* == *"/v1/rollouts/plan-a/recovery/health-challenges"* ]]; then
  [[ "$*" == *'--data {"task_id":9007199254740993}'* ]]
  printf '%s\n' health >>"$REQUESTS"
  printf '%s' '{"task_id":9007199254740993,"nonce":"test"}'
  exit 0
fi
for arg; do
  [[ $arg != --data* && $arg != --request && $arg != -X ]]
done
endpoint=${!#}
printf '%s\n' "$endpoint" >>"$REQUESTS"
case "$endpoint" in
  */v1/rollouts) printf '%s' '{"items":[{"id":"plan-a","phase":"stopped"}],"next":{"before_at":123,"before_id":"plan-a"}}';;
  */v1/rollouts\?before_at=123\&before_id=plan-a) printf '%s' '{"items":[],"next":null}';;
  */v1/rollouts/plan-a) printf '%s' '{"id":"plan-a","phase":"stopped"}';;
  */v1/rollouts/plan-a/recovery) printf '%s' '{"id":"plan-a","tasks":[{"task_id":42,"disposition":"uncertain_fenced"}]}';;
  */v1/rollouts/plan-a/recovery/proofs/42) printf '%s' '{"receipt":{"task_id":42,"fence_cleared":false},"restored_version":"1.0-alt1"}';;
  */v1/rollouts/plan-a/recovery/proofs/43) printf '%s' '{"error":"not found"}'; exit 22;;
  *) exit 99;;
esac
MOCK
chmod 755 "$work/curl"
cli(){ PATH="$work:$PATH" "$repo/core/bin/stratumctl" "$@"; }
cli rollouts | jq -e '.items[0].id=="plan-a" and .next.before_at==123' >/dev/null
cli rollouts 123 plan-a | jq -e '.items==[] and .next==null' >/dev/null
cli rollout plan-a | jq -e '.phase=="stopped"' >/dev/null
cli rollout-recovery plan-a | jq -e '.tasks[0].disposition=="uncertain_fenced"' >/dev/null
cli rollout-proof plan-a 42 | jq -e '.receipt.task_id==42 and .receipt.fence_cleared==false' >/dev/null
if cli rollout-proof plan-a 43 >"$work/failed" 2>&1; then exit 1; fi
[[ $(wc -l <"$REQUESTS") == 6 ]]
for bad in 'rollouts 123' 'rollouts -1 plan-a' 'rollouts 123 ../plan' 'rollout ../plan-a' 'rollout-recovery plan-a extra' 'rollout-proof plan-a 0' 'rollout-proof plan-a 42/stop';do
  read -ra args <<<"$bad"
  if cli "${args[@]}" >"$work/failed" 2>&1;then exit 1;fi
done
[[ $(wc -l <"$REQUESTS") == 6 ]]
[[ $(cli rollout-health-challenge plan-a 9007199254740993) == '{"task_id":9007199254740993,"nonce":"test"}' ]]
for bad in 'rollout-health-challenge plan-a 0' 'rollout-health-challenge ../plan-a 42' 'rollout-health-challenge plan-a 42/stop';do
  read -ra args <<<"$bad"
  if cli "${args[@]}" >"$work/failed" 2>&1;then exit 1;fi
done
[[ $(wc -l <"$REQUESTS") == 7 ]]
printf '%s\n' 'PASS: rollout views, stable cursor, proof fence, experimental health challenge exact i64, HTTP failure and invalid arguments'
