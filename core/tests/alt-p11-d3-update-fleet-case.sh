#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
role=${1:?};roles=(test pilot production control)
[[ $role == server || $role == test || $role == pilot || $role == production || $role == control ]]
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
trap 'printf "D3_UPDATE_FLEET_FAIL=%s:line-%s\n" "$role" "$LINENO" >&2' ERR
fixture=/opt/fleet-fixture
if [[ ! -d /sys/module/e1000 ]];then "$fixture/insmod" "$fixture/e1000.ko";fi
ip link set lo up
if [[ $role == server ]];then
  ip addr add 192.168.231.1/32 dev lo
  for i in 0 1 2 3;do mac=$(printf '52:54:00:44:00:%02x' "$((i+1))");iface=$(for p in /sys/class/net/*;do [[ $(cat "$p/address") == "$mac" ]]&&basename "$p"||:;done);[[ -n $iface ]];ip link set "$iface" up;ip addr add "192.168.$((240+i)).1/30" dev "$iface";done
else
  idx=;for i in 0 1 2 3;do [[ ${roles[i]} == "$role" ]]&&idx=$i||:;done;[[ -n $idx ]]
  iface=$(ls /sys/class/net|grep -Fxv lo);[[ $(wc -l <<<"$iface") == 1 ]];ip link set "$iface" up;ip addr add "192.168.$((240+idx)).2/30" dev "$iface";ip route add 192.168.231.1/32 via "192.168.$((240+idx)).1" dev "$iface"
fi
[[ -z $(ip route show default) ]]
export STRATUM_CORE_URL=https://stratum-fleet.test:8092 STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
install -m 0755 /opt/d3-update-core /usr/local/bin/stratum-core
if [[ $role == server ]];then
  started=$(date +%s);systemctl start stratum-server
  admin=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env); export STRATUM_TOKEN="$admin"
  api(){ printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$1";}
  for _ in {1..220};do ready=1;for stage in "${roles[@]}";do if ! api "/v1/devices?group=fleet-$stage" 2>/dev/null|jq -e --argjson t "$started" --arg id "vm-$stage" 'length==1 and .[0].id==$id and .[0].last_seen_at >= $t' >/dev/null;then ready=0;fi;done;[[ $ready == 1 ]]&&break;sleep .5;done;[[ $ready == 1 ]]
  tmp=$(mktemp -d /tmp/stratum-update-fleet.XXXXXX);trap 'rm -rf -- "$tmp"' EXIT
  jq -nc --slurpfile snapshots /opt/d3-snapshot-ids.json '{versions:{"stratum-rollout-fixture":"2.0-alt1"},from_versions:{"stratum-rollout-fixture":"1.0-alt1"},snapshots:$snapshots[0],test:{group:"fleet-test",devices:["vm-test"]},pilot:{group:"fleet-pilot",devices:["vm-pilot"]},production:{group:"fleet-production",devices:["vm-production"]}}' > "$tmp/plan.json"
  rollout(){ python3 /opt/d3-update-rollout.py --state "$tmp/state.json" "$@"; }
  rollout init "$tmp/plan.json" --server "$STRATUM_CORE_URL" --ca-cert "$STRATUM_CORE_CA_CERT" --update
  for stage in test pilot production;do
    submitted=0;for _ in {1..160};do
      if rollout submit "$stage" --approve "$stage" > "$tmp/submit.log" 2>&1;then submitted=1;break;fi
      if ! grep -Eq ': queued|: leased|fresh verification expired' "$tmp/submit.log";then cat "$tmp/submit.log";exit 1;fi;sleep .5
    done
    cat "$tmp/submit.log";[[ $submitted == 1 ]]
    verified=0;for _ in {1..160};do if rollout check "$stage" > "$tmp/check.log" 2>&1;then verified=1;break;fi;if grep -Fq ': failed' "$tmp/check.log";then break;fi;sleep .5;done
    cat "$tmp/check.log";[[ $verified == 1 ]]
    sid=$(jq -er --arg s "$stage" '.[$s]' /opt/d3-snapshot-ids.json)
    api "/v1/tasks?group=fleet-$stage"|jq -e --arg id "$sid" --arg dev "vm-$stage" '[.[]|select(.action.type=="package_update_exact")] | length==1 and .[0].device==$dev and .[0].action.update.snapshot_id==$id and .[0].status=="applied" and .[0].attempt==1 and (.[0].detail|fromjson|.[0].version=="2.0-alt1")' >/dev/null
    case $stage in test) for next in pilot production;do api "/v1/tasks?group=fleet-$next"|jq -e 'all(.[];.action.type!="package_update_exact")' >/dev/null;done;;pilot) api '/v1/tasks?group=fleet-production'|jq -e 'all(.[];.action.type!="package_update_exact")' >/dev/null;;esac
    echo "PASS: exact signed update verified on $stage with its own snapshot receipt"
  done
  api '/v1/tasks?group=fleet-test'|jq -e '[.[]|select(.action.type=="package_list_check" and .status=="applied" and (.detail|fromjson|.[0].version=="2.0-alt1"))]|length>=2' >/dev/null
  api '/v1/tasks?group=fleet-pilot'|jq -e '[.[]|select(.action.type=="package_list_check" and .status=="applied" and (.detail|fromjson|.[0].version=="2.0-alt1"))]|length>=1' >/dev/null
  api '/v1/tasks?group=fleet-control'|jq -e 'length==0' >/dev/null
  echo 'PASS: full update rollout has fresh verification of previous guests; control no tasks'
  sleep 4;systemctl stop stratum-server
else
  root=/var/lib/stratum-package-helper-experiment
  if [[ $role != control ]];then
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
  systemctl start stratum-agent
  [[ $(systemctl show stratum-agent -p User --value) == stratum-agent ]];pid=$(systemctl show stratum-agent -p MainPID --value);[[ $(awk '/^Uid:/{print $2}' "/proc/$pid/status") == $(id -u stratum-agent) && $(id -u stratum-agent) != 0 ]]
  misses=0;ended=0;for _ in {1..300};do if curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -s --max-time 2 -o /dev/null "$STRATUM_CORE_URL/v1/groups";then misses=0;else misses=$((misses+1));fi;if ((misses>=5));then ended=1;break;fi;sleep 1;done;[[ $ended == 1 ]]
  if [[ $role == control ]];then ! rpm -q stratum-rollout-fixture;[[ ! -e /usr/share/stratum-rollout-fixture/marker ]];echo 'PASS: update control guest unchanged';else [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-2.0-alt1.noarch ]];grep -Fxq STRATUM_D3_FIXTURE_V2 /usr/share/stratum-rollout-fixture/marker;echo "PASS: separate $role guest updated to 2.0 as nonroot agent";systemctl stop stratum-package-helper-experiment.socket;fi
  systemctl stop stratum-agent
fi
