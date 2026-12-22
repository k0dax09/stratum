#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
role=${1:?};roles=(test pilot control)
[[ $role == server || $role == test || $role == pilot || $role == control ]]
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
trap 'printf "D3_GROUP_UPDATE_FAIL=%s:line-%s\n" "$role" "$LINENO" >&2' ERR
fixture=/opt/fleet-fixture
if [[ ! -d /sys/module/e1000 ]];then "$fixture/insmod" "$fixture/e1000.ko";fi
ip link set lo up
if [[ $role == server ]];then
  ip addr add 192.168.231.1/32 dev lo
  # Keep point-to-point links down until the offline batch is cancelled and persisted.
else
  idx=;for i in 0 1 2;do [[ ${roles[i]} == "$role" ]]&&idx=$i||:;done;[[ -n $idx ]]
  iface=$(ls /sys/class/net|grep -Fxv lo);[[ $(wc -l <<<"$iface") == 1 ]];ip link set "$iface" up;ip addr add "192.168.$((240+idx)).2/30" dev "$iface";ip route add 192.168.231.1/32 via "192.168.$((240+idx)).1" dev "$iface"
fi
[[ -z $(ip route show default) ]]
export STRATUM_CORE_URL=https://stratum-fleet.test:8092 STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
install -m 0755 /opt/d3-update-core /usr/local/bin/stratum-core
if [[ $role == server ]];then install -m 0755 /opt/d3-cancel-ctl /usr/local/bin/stratumctl;fi
if [[ $role == server ]];then
  started=$(date +%s);systemctl start stratum-server
  admin=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env);export STRATUM_TOKEN="$admin" STRATUM_CORE_TOKEN="$admin"
  api(){ printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$1" "${@:2}"; }
  ready=0;for _ in {1..120};do if api /v1/groups >/dev/null 2>&1;then ready=1;break;fi;sleep .5;done;[[ $ready == 1 ]]
  if [[ -d /opt/registry-schema ]];then
    systemctl stop stratum-server
    for schema in rollout-schema-apply.sql rollout-stage-schema-apply.sql;do
      runuser -u postgres -- psql -X --host=/run/stratum-pg --port=5432 --username=postgres --dbname=stratum -v ON_ERROR_STOP=1 -qf "/opt/registry-schema/$schema"
    done
    systemctl start stratum-server
    ready=0;for _ in {1..100};do if api /v1/groups >/dev/null 2>&1;then ready=1;break;fi;sleep .5;done;[[ $ready == 1 ]]
  fi
  stratumctl group-create multi-update >/dev/null
  stratumctl packages-set multi-update stratum-rollout-fixture >/dev/null
  tmp=$(mktemp -d /tmp/stratum-group-update.XXXXXX);trap 'rm -rf -- "$tmp"' EXIT
  for name in test pilot;do
    jq -R --arg id "multi-$name" '{id:$id,group:"multi-update",token:.}' "/opt/group-$name.key" > "$tmp/register.json"
    api /v1/devices -H 'Content-Type: application/json' --data-binary @"$tmp/register.json" >/dev/null
  done
  test_sid=$(jq -er '."multi-test"' /opt/d3-snapshot-ids.json)
  pilot_sid=$(jq -er '."multi-pilot"' /opt/d3-snapshot-ids.json)
  [[ $test_sid != "$pilot_sid" ]]
  jq -nc --arg a "$test_sid" --arg b "$pilot_sid" '{group:"multi-update",expected_devices:["multi-test","multi-pilot"],action:{type:"package_update_group_exact",update:{name:"stratum-rollout-fixture",from_version:"1.0-alt1",version:"2.0-alt1",targets:[{device_id:"multi-test",snapshot_id:$a},{device_id:"multi-pilot",snapshot_id:$b}]}}}' > "$tmp/cancel.json"
  receipt=$(api /v1/tasks -H 'Content-Type: application/json' -H 'Idempotency-Key: d3-cancel' --data-binary @"$tmp/cancel.json")
  cancelled_batch=$(jq -er '.batch_id' <<<"$receipt")
  # Both stock agents are physically disconnected; neither can receive this batch.
  api '/v1/devices?group=multi-update' | jq -e 'length==2 and all(.[];.last_seen_at==null)' >/dev/null
  stratumctl batch-cancel multi-update "$cancelled_batch" | jq -e --argjson receipt "$receipt" '.==$receipt' >/dev/null
  systemctl restart stratum-server
  ready=0;for _ in {1..100};do if api /v1/groups >/dev/null 2>&1;then ready=1;break;fi;sleep .5;done;[[ $ready == 1 ]]
  stratumctl batch-cancel multi-update "$cancelled_batch" | jq -e --argjson receipt "$receipt" '.==$receipt' >/dev/null
  api /v1/tasks -H 'Content-Type: application/json' -H 'Idempotency-Key: d3-cancel' --data-binary @"$tmp/cancel.json" | jq -e --argjson receipt "$receipt" '.==$receipt' >/dev/null
  api '/v1/tasks?group=multi-update' | jq -e --argjson b "$cancelled_batch" '[.[]|select(.batch_id==$b)]|length==2 and all(.[];.status=="failed" and .attempt==0 and .detail=="cancelled before first claim")' >/dev/null
  api '/v1/events?group=multi-update' | jq -e --arg b "$cancelled_batch" '[.[]|select(.event=="batch.cancelled" and .object==$b)]|length==1' >/dev/null
  echo 'PASS: offline group cancelled atomically; persisted across server restart and replay'
  for i in 0 1 2;do mac=$(printf '52:54:00:44:00:%02x' "$((i+1))");iface=$(for p in /sys/class/net/*;do [[ $(cat "$p/address") == "$mac" ]]&&basename "$p"||:;done);[[ -n $iface ]];ip link set "$iface" up;ip addr add "192.168.$((240+i)).1/30" dev "$iface";done
  ready=0;for _ in {1..160};do
    if api '/v1/devices?group=multi-update' | jq -e --argjson t "$started" 'length==2 and all(.[];.last_seen_at >= $t)' >/dev/null && api '/v1/devices?group=fleet-control' | jq -e --argjson t "$started" 'length==1 and .[0].last_seen_at >= $t' >/dev/null;then ready=1;break;fi;sleep .5
  done;[[ $ready == 1 ]]

  jq -nc --arg a "$pilot_sid" --arg b "$test_sid" '{group:"multi-update",expected_devices:["multi-test","multi-pilot"],action:{type:"package_update_group_exact",update:{name:"stratum-rollout-fixture",from_version:"1.0-alt1",version:"2.0-alt1",targets:[{device_id:"multi-test",snapshot_id:$a},{device_id:"multi-pilot",snapshot_id:$b}]}}}' > "$tmp/swapped.json"
  receipt=$(api /v1/tasks -H 'Content-Type: application/json' -H 'Idempotency-Key: d3-swapped' --data-binary @"$tmp/swapped.json")
  bad_batch=$(jq -er '.batch_id' <<<"$receipt")
  rejected=0;for _ in {1..160};do
    if api '/v1/tasks?group=multi-update'|jq -e --argjson b "$bad_batch" '[.[]|select(.batch_id==$b)]|length==2 and all(.[];.status=="failed" and (.detail|fromjson|.[0].error=="exact package helper denied operation"))' >/dev/null 2>&1;then rejected=1;break;fi;sleep .5
  done;[[ $rejected == 1 ]]
  echo 'PASS: swapped per-device snapshot receipts denied on both agents'
  stratumctl packages-check multi-update d3-after-swapped >/dev/null
  old=0;for _ in {1..160};do
    if api '/v1/tasks?group=multi-update'|jq -e '[.[]|select(.action.type=="package_list_check")]|length==2 and all(.[];.status=="applied" and (.detail|fromjson|.[0].version=="1.0-alt1"))' >/dev/null 2>&1;then old=1;break;fi;sleep .5
  done;[[ $old == 1 ]]
  echo 'PASS: both RPMs remained at 1.0 after cancelled and wrong receipts'
  # No operation can revoke a task that has already been issued (including completed tasks).
  late=$(printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -sS --max-time 4 -H @- -X POST -o "$tmp/late.json" -w '%{http_code}' "$STRATUM_CORE_URL/v1/batches/$bad_batch/cancel?group=multi-update")
  [[ $late == 409 ]]
  echo 'PASS: cancellation of an issued batch refused'

  if [[ -d /opt/registry-schema ]];then
    jq -nc --arg a "$test_sid" --arg b "$pilot_sid" '{id:"server-stage",plan:{name:"stratum-rollout-fixture",from_version:"1.0-alt1",version:"2.0-alt1",test:{group:"multi-update",targets:[{device_id:"multi-test",snapshot_id:$a},{device_id:"multi-pilot",snapshot_id:$b}]},pilot:{group:"fleet-pilot",targets:[{device_id:"vm-pilot",snapshot_id:"dddddddddddddddddddddddddddddddd"}]},production:{group:"fleet-production",targets:[{device_id:"vm-production",snapshot_id:"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}]}}}' > "$tmp/server-plan.json"
    api /v1/rollouts -H 'Content-Type: application/json' --data-binary @"$tmp/server-plan.json" | jq -e '.phase=="open"' >/dev/null
    receipt=$(api /v1/rollouts/server-stage/stages/test/submit -H 'Content-Type: application/json' --data '{"approve":"test"}')
    api /v1/rollouts/server-stage/stages/test/submit -H 'Content-Type: application/json' --data '{"approve":"test"}' | jq -e --argjson receipt "$receipt" '.==$receipt' >/dev/null
    good_batch=$(jq -er '.batch_id' <<<"$receipt")
    verified=0;for _ in {1..160};do
      if api '/v1/tasks?group=multi-update' | jq -e --argjson b "$good_batch" '[.[]|select(.batch_id==$b)]|length==2 and all(.[];.status=="applied")' >/dev/null;then verified=1;break;fi;sleep .5
    done;[[ $verified == 1 ]]
    api /v1/rollouts/server-stage/stop -H 'Content-Type: application/json' --data '{"reason":"end of lab"}' | jq -e '.phase=="stopped"' >/dev/null
    systemctl restart stratum-server
    ready=0;for _ in {1..100};do if api /v1/groups >/dev/null 2>&1;then ready=1;break;fi;sleep .5;done;[[ $ready == 1 ]]
    api /v1/rollouts/server-stage/stages/test | jq -e --argjson receipt "$receipt" '.==$receipt' >/dev/null
    api /v1/rollouts/server-stage | jq -e '.phase=="stopped" and .reason=="end of lab"' >/dev/null
    api /v1/rollouts/server-stage/recovery | jq -e --arg a "$test_sid" --arg b "$pilot_sid" '.phase=="stopped" and (.tasks|length)==2 and all(.tasks[];.stage=="test" and .disposition=="reported_applied" and .from_version=="1.0-alt1" and .version=="2.0-alt1") and any(.tasks[];.device=="multi-test" and .snapshot_id==$a) and any(.tasks[];.device=="multi-pilot" and .snapshot_id==$b)' >/dev/null
    echo 'PASS: recovery view retains exact per-device receipt and reported disposition'

    for stage in test pilot production;do
      late=$(printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -sS --max-time 4 -H @- -H 'Content-Type: application/json' -d "{\"approve\":\"$stage\"}" -o "$tmp/late.json" -w '%{http_code}' "$STRATUM_CORE_URL/v1/rollouts/server-stage/stages/$stage/submit")
      [[ $late == 409 ]]
    done
    echo 'PASS: server-owned stage receipt and terminal stop persisted'
  else
  jq -nc --slurpfile snapshots /opt/d3-snapshot-ids.json '{versions:{"stratum-rollout-fixture":"2.0-alt1"},from_versions:{"stratum-rollout-fixture":"1.0-alt1"},snapshots:{test:$snapshots[0],pilot:"dddddddddddddddddddddddddddddddd",production:"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"},test:{group:"multi-update",devices:["multi-test","multi-pilot"]},pilot:{group:"fleet-pilot",devices:["vm-pilot"]},production:{group:"fleet-production",devices:["vm-production"]}}' > "$tmp/plan.json"
  rollout(){ python3 /opt/d3-update-rollout.py --state "$tmp/state.json" "$@"; }
  rollout init "$tmp/plan.json" --server "$STRATUM_CORE_URL" --ca-cert "$STRATUM_CORE_CA_CERT" --update
  if rollout submit pilot --approve pilot > "$tmp/early.log" 2>&1;then exit 1;fi
  grep -Fq 'test is not verified' "$tmp/early.log"
  rollout submit test --approve test
  rollout submit test --approve test
  verified=0;for _ in {1..160};do
    if rollout check test > "$tmp/check.log" 2>&1;then verified=1;break;fi
    if grep -Fq ': failed' "$tmp/check.log";then break;fi;sleep .5
  done;cat "$tmp/check.log";[[ $verified == 1 ]]
  good_batch=$(jq -er '.stages.test.receipt.batch_id' "$tmp/state.json")
  fi
  api '/v1/tasks?group=multi-update'|jq -e --argjson b "$good_batch" --arg t "$test_sid" --arg p "$pilot_sid" '[.[]|select(.batch_id==$b)]|length==2 and all(.[];.action.type=="package_update_exact" and .status=="applied" and .attempt==1 and (.detail|fromjson|.[0].version=="2.0-alt1")) and any(.[];.device=="multi-test" and .action.update.snapshot_id==$t) and any(.[];.device=="multi-pilot" and .action.update.snapshot_id==$p)' >/dev/null
  api '/v1/tasks?group=multi-update'|jq -e '[.[]|select(.action.type=="package_update_exact")]|length==6' >/dev/null
  for next in pilot production;do api "/v1/tasks?group=fleet-$next"|jq -e 'all(.[];.action.type!="package_update_exact")' >/dev/null;done
  api '/v1/tasks?group=fleet-control'|jq -e 'length==0' >/dev/null
  echo 'PASS: atomic group update verified each distinct snapshot receipt; duplicate dispatch idempotent; later groups and control untouched'
  sleep 3;systemctl stop stratum-server
else
  root=/var/lib/stratum-package-helper-experiment
  if [[ $role != control ]];then
    sed -i '/^STRATUM_CORE_AGENT_TOKEN=/d' /etc/stratum/agent.env
    printf '%s\n' "STRATUM_CORE_AGENT_TOKEN=$(cat /opt/group-agent.key)" >> /etc/stratum/agent.env
    [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-1.0-alt1.noarch && $(blockdev --getro /dev/vdb) == 1 ]]
    install -d -m 0700 /mnt/d3-provider;mount -o ro,noload /dev/vdb /mnt/d3-provider;trap 'umount /mnt/d3-provider 2>/dev/null||:' EXIT
    findmnt -n -o OPTIONS /mnt/d3-provider|grep -Eq '(^|,)ro(,|$)'
    fp=$(cat /opt/d3-update-fingerprint);[[ $fp =~ ^[A-Fa-f0-9]{40}$ ]]
    install -m 0755 /opt/d3-updated-helper /opt/d3-package-helper
    install -m 0600 /opt/d3-update-rpm "$root/stratum-rollout-fixture-2.0-alt1.noarch.rpm"
    mv "$root/trust" "$root/trust-v1";mv "$root/verify" "$root/verify-v1"
    install -d -m 0700 "$root/trust" "$root/verify";gpg --homedir "$root/trust" --batch --import /opt/d3-update-public
    [[ $(gpg --homedir "$root/trust" --batch --with-colons --fingerprint|awk -F: '$1=="fpr"{print $10;exit}') == "$fp" ]]
    rpm --dbpath "$root/verify" --initdb;rpm --dbpath "$root/verify" --import /opt/d3-update-public;rpm --import /opt/d3-update-public
    install -m 0600 /mnt/d3-provider/update.tsv "$root/update.tsv";install -m 0600 /mnt/d3-provider/snapshot.tsv "$root/snapshot.tsv"
    printf '%s\n' 'STRATUM_CORE_PACKAGE_UPDATE_GRANT=package.update' 'STRATUM_CORE_PACKAGE_UPDATE_ALLOWLIST=stratum-rollout-fixture' >>/etc/stratum/agent.env
    systemctl start stratum-package-helper-experiment.socket
  else
    ! rpm -q stratum-rollout-fixture;[[ ! -b /dev/vdb ]]
  fi
  ready=0;for _ in {1..180};do if [[ $(curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -s --max-time 2 -o /dev/null -w '%{http_code}' "$STRATUM_CORE_URL/v1/groups") == 401 ]];then ready=1;break;fi;sleep .5;done;[[ $ready == 1 ]]
  sleep 3;for _ in {1..10};do systemctl reset-failed stratum-agent||:;systemctl start stratum-agent||:;sleep 3;systemctl is-active --quiet stratum-agent&&break;done;systemctl is-active --quiet stratum-agent
  [[ $(systemctl show stratum-agent -p User --value) == stratum-agent ]];pid=$(systemctl show stratum-agent -p MainPID --value);[[ $(awk '/^Uid:/{print $2}' "/proc/$pid/status") == $(id -u stratum-agent) && $(id -u stratum-agent) != 0 ]]
  misses=0;ended=0;for _ in {1..300};do if curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -s --max-time 2 -o /dev/null "$STRATUM_CORE_URL/v1/groups";then misses=0;else misses=$((misses+1));fi;if ((misses>=5));then ended=1;break;fi;sleep 1;done;[[ $ended == 1 ]]
  if [[ $role == control ]];then ! rpm -q stratum-rollout-fixture;[[ ! -e /usr/share/stratum-rollout-fixture/marker ]];echo 'PASS: update control guest unchanged';else [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-2.0-alt1.noarch ]];grep -Fxq STRATUM_D3_FIXTURE_V2 /usr/share/stratum-rollout-fixture/marker;echo "PASS: separate $role guest updated to 2.0 as nonroot agent";systemctl stop stratum-package-helper-experiment.socket;fi
  systemctl stop stratum-agent
fi
