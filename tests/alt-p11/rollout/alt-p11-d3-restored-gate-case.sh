#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
role=${1:?};[[ $role == server || $role == test ]]
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
trap 'printf "D3_RESTORED_GATE_FAIL=%s:line-%s\n" "$role" "$LINENO" >&2' ERR
fixture=/opt/fleet-fixture
if [[ ! -d /sys/module/e1000 ]];then "$fixture/insmod" "$fixture/e1000.ko";fi
ip link set lo up
iface=$(ls /sys/class/net|grep -Fxv lo);[[ $(wc -l <<<"$iface") == 1 ]]
ip link set "$iface" up
if [[ $role == server ]];then ip addr add 192.168.231.1/32 dev lo;ip addr add 192.168.240.1/30 dev "$iface";else ip addr add 192.168.240.2/30 dev "$iface";ip route add 192.168.231.1/32 via 192.168.240.1 dev "$iface";fi
[[ -z $(ip route show default) ]]
export STRATUM_CORE_URL=https://stratum-fleet.test:8092 STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
install -m 0755 /opt/d3-update-core /usr/local/bin/stratum-core
if [[ $role == server ]];then
  started=$(date +%s);systemctl start stratum-server
  admin=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env);export STRATUM_TOKEN="$admin"
  api(){ printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$1";}
  ready=0;for _ in {1..180};do if api '/v1/devices?group=fleet-test' 2>/dev/null|jq -e --argjson t "$started" 'length==1 and .[0].id=="vm-test" and .[0].last_seen_at >= $t' >/dev/null;then ready=1;break;fi;sleep .5;done;[[ $ready == 1 ]]
  tmp=$(mktemp -d /tmp/stratum-restored-gate.XXXXXX);trap 'rm -rf -- "$tmp"' EXIT
  sid=$(cat /opt/d3-snapshot-id);[[ $sid =~ ^[a-f0-9]{32}$ ]]
  # Reconstruct the previous verified receipt from real PostgreSQL task rows in this copied test server.
  history=$(api '/v1/tasks?group=fleet-test'|jq -ce --arg id "$sid" '[.[]|select(.action.type=="package_update_exact" and .action.update.snapshot_id==$id and .status=="applied")] | if length==1 then .[0] else error("expected actual applied update") end')
  [[ $(jq -r '.detail|fromjson|.[0].version' <<<"$history") == 2.0-alt1 ]]
  receipt=$(jq -c '{batch_id,task_ids:[.id]}' <<<"$history")
  jq -nc --arg id "$sid" --arg ca "$STRATUM_CORE_CA_CERT" --arg url "$STRATUM_CORE_URL" --argjson receipt "$receipt" '{plan:{versions:{"stratum-rollout-fixture":"2.0-alt1"},from_versions:{"stratum-rollout-fixture":"1.0-alt1"},snapshots:{test:$id,pilot:"22222222222222222222222222222222",production:"33333333333333333333333333333333"},test:{group:"fleet-test",devices:["vm-test"]},pilot:{group:"fleet-pilot",devices:["vm-pilot"]},production:{group:"fleet-production",devices:["vm-production"]}},server:$url,ca:$ca,exact_update:true,stages:{test:{verified:true,receipt:$receipt}}}' > "$tmp/state.json"
  rollout(){ python3 /opt/d3-fresh-rollout.py --state "$tmp/state.json" "$@"; }
  denied=0;for _ in {1..100};do
    if rollout submit pilot --approve pilot > "$tmp/next.log" 2>&1;then cat "$tmp/next.log";exit 1;fi
    if grep -Fq 'version not confirmed' "$tmp/next.log";then denied=1;break;fi
    grep -Eq ': queued|: leased' "$tmp/next.log" || { cat "$tmp/next.log";exit 1; }
    sleep .5
  done
  cat "$tmp/next.log";[[ $denied == 1 ]]
  probe=$(jq -er '.fresh_probes.pilot.test.receipt.task_ids[0]' "$tmp/state.json")
  api '/v1/tasks?group=fleet-test'|jq -e --argjson probe "$probe" 'any(.[];.id==$probe and .action.type=="package_list_check" and .status=="applied" and (.detail|fromjson|.[0].version=="1.0-alt1"))' >/dev/null
  for stage in pilot production control;do api "/v1/tasks?group=fleet-$stage"|jq -e 'all(.[];.action.type!="package_update_exact")' >/dev/null;done
  echo 'PASS: previous applied audit was 2.0; fresh observation on restored real agent was 1.0; pilot blocked'
  rollout invalidate --reason 'manual snapshot restoration fixture'
  if rollout submit pilot --approve pilot > "$tmp/frozen.log" 2>&1;then cat "$tmp/frozen.log";exit 1;fi
  grep -Fq 'invalidated' "$tmp/frozen.log"
  echo 'PASS: explicit invalidation freezes local rollout; no subsequent update dispatched'
  sleep 3;systemctl stop stratum-server
else
  [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-1.0-alt1.noarch ]]
  grep -Fxq STRATUM_D3_FIXTURE_V1 /usr/share/stratum-rollout-fixture/marker
  # This restored agent has read-only package grant; no update permission is added.
  ready=0;for _ in {1..150};do if [[ $(curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -s --max-time 2 -o /dev/null -w '%{http_code}' "$STRATUM_CORE_URL/v1/groups") == 401 ]];then ready=1;break;fi;sleep .5;done;[[ $ready == 1 ]]
  systemctl start stratum-agent
  [[ $(systemctl show stratum-agent -p User --value) == stratum-agent ]]
  misses=0;ended=0;for _ in {1..180};do if curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -s --max-time 2 -o /dev/null "$STRATUM_CORE_URL/v1/groups";then misses=0;else misses=$((misses+1));fi;if ((misses>=5));then ended=1;break;fi;sleep 1;done;[[ $ended == 1 ]]
  [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-1.0-alt1.noarch ]]
  grep -Fxq STRATUM_D3_FIXTURE_V1 /usr/share/stratum-rollout-fixture/marker
  echo 'PASS: restored separate guest retained 1.0 during read-only verification'
  systemctl stop stratum-agent
fi
