#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
role=${1:?}; [[ $role == server || $role == test ]]
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
trap 'printf "D3_UPDATE_WIRE_FAIL=%s:line-%s\n" "$role" "$LINENO" >&2' ERR
mode=$(sed -n 's/.*stratum_d3_wire_mode=\([^ ]*\).*/\1/p' /proc/cmdline)
if [[ $mode == restore ]]; then
  [[ $role == test && $(ls /sys/class/net) == lo && ! -b /dev/vdb ]]
  [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-1.0-alt1.noarch ]]
  grep -Fxq STRATUM_D3_FIXTURE_V1 /usr/share/stratum-rollout-fixture/marker
  [[ ! -e /var/lib/stratum-package-helper-experiment/snapshot.tsv ]]
  echo 'PASS: restored separate agent disk has old RPM; no update receipt'
  exit 0
fi
[[ $mode == apply ]]
fixture=/opt/fleet-fixture
if [[ ! -d /sys/module/e1000 ]]; then "$fixture/insmod" "$fixture/e1000.ko"; fi
ip link set lo up
iface=$(ls /sys/class/net | grep -Fxv lo)
[[ $(wc -l <<<"$iface") == 1 ]]
ip link set "$iface" up
if [[ $role == server ]]; then
  ip addr add 192.168.231.1/32 dev lo
  ip addr add 192.168.240.1/30 dev "$iface"
else
  ip addr add 192.168.240.2/30 dev "$iface"
  ip route add 192.168.231.1/32 via 192.168.240.1 dev "$iface"
fi
[[ -z $(ip route show default) ]]
export STRATUM_CORE_URL=https://stratum-fleet.test:8092 STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
install -m 0755 /opt/d3-update-core /usr/local/bin/stratum-core
if [[ $role == server ]]; then
  sid=$(cat /opt/d3-snapshot-id); [[ $sid =~ ^[a-f0-9]{32}$ ]]
  started=$(date +%s)
  systemctl start stratum-server
  admin=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env)
  export STRATUM_TOKEN="$admin"
  api() { printf 'Authorization: Bearer %s\n' "$admin" | curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$1" "${@:2}"; }
  ready=0; for _ in {1..180}; do
    if api '/v1/devices?group=fleet-test' 2>/dev/null | jq -e --argjson t "$started" 'length==1 and .[0].id=="vm-test" and .[0].last_seen_at >= $t' >/dev/null; then ready=1;break;fi; sleep .5
  done
  [[ $ready == 1 ]]
  tmp=$(mktemp -d /tmp/stratum-update-wire.XXXXXX); trap 'rm -rf -- "$tmp"' EXIT
  wrong=00000000000000000000000000000000
  [[ $wrong != "$sid" ]]
  bad=$(jq -nc --arg id "$wrong" '{group:"fleet-test",expected_devices:["vm-test"],action:{type:"package_update_exact",update:{name:"stratum-rollout-fixture",from_version:"1.0-alt1",version:"2.0-alt1",snapshot_id:$id}}}')
  receipt=$(api /v1/tasks -H 'Content-Type: application/json' -H 'Idempotency-Key: d3-update-wrong-receipt' --data "$bad")
  tid=$(jq -er '.task_ids[0]' <<<"$receipt")
  failed=0; for _ in {1..100}; do
    if api '/v1/tasks?group=fleet-test' | jq -e --argjson tid "$tid" 'any(.[]; .id==$tid and .status=="failed" and (.detail|fromjson|.[0].error=="exact package helper denied operation"))' >/dev/null; then failed=1;break;fi; sleep .5
  done
  [[ $failed == 1 ]]
  echo 'PASS: real agent rejected update with wrong snapshot ID via API'
  jq -nc --arg id "$sid" '{versions:{"stratum-rollout-fixture":"2.0-alt1"},from_versions:{"stratum-rollout-fixture":"1.0-alt1"},snapshots:{test:$id,pilot:"22222222222222222222222222222222",production:"33333333333333333333333333333333"},test:{group:"fleet-test",devices:["vm-test"]},pilot:{group:"fleet-pilot",devices:["vm-pilot"]},production:{group:"fleet-production",devices:["vm-production"]}}' > "$tmp/plan.json"
  rollout(){ python3 /opt/d3-update-rollout.py --state "$tmp/state.json" "$@"; }
  rollout init "$tmp/plan.json" --server "$STRATUM_CORE_URL" --ca-cert "$STRATUM_CORE_CA_CERT" --update
  rollout submit test --approve test
  verified=0; for _ in {1..120}; do
    if rollout check test > "$tmp/check.log" 2>&1; then verified=1;break;fi
    if grep -Fq ': failed' "$tmp/check.log";then break;fi;sleep .5
  done
  cat "$tmp/check.log";[[ $verified == 1 ]]
  api '/v1/tasks?group=fleet-test' | jq -e --arg id "$sid" 'any(.[]; .action.type=="package_update_exact" and .action.update.snapshot_id==$id and .status=="applied" and .attempt==1 and (.detail|fromjson|.[0].installed and .[0].version=="2.0-alt1"))' >/dev/null
  for stage in pilot production control; do api "/v1/tasks?group=fleet-$stage" | jq -e 'all(.[]; .action.type!="package_update_exact")' >/dev/null; done
  api '/v1/events?group=fleet-test' | jq -e 'any(.[]; .event=="task.failed") and any(.[]; .event=="task.applied")' >/dev/null
  echo 'PASS: PostgreSQL API and rollout --update confirmed exact 2.0 on test stage only'
  sleep 3;systemctl stop stratum-server
else
  [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-1.0-alt1.noarch ]]
  [[ $(blockdev --getro /dev/vdb) == 1 ]]
  install -d -m 0700 /mnt/d3-provider; mount -o ro,noload /dev/vdb /mnt/d3-provider
  trap 'umount /mnt/d3-provider 2>/dev/null || true' EXIT
  findmnt -n -o OPTIONS /mnt/d3-provider | grep -Eq '(^|,)ro(,|$)'
  root=/var/lib/stratum-package-helper-experiment
  fp=$(cat /opt/d3-update-fingerprint);[[ $fp =~ ^[a-fA-F0-9]{40}$ ]]
  install -m 0755 /opt/d3-updated-helper /opt/d3-package-helper
  install -m 0600 /opt/d3-update-rpm "$root/stratum-rollout-fixture-2.0-alt1.noarch.rpm"
  mv "$root/trust" "$root/trust-v1"; mv "$root/verify" "$root/verify-v1"
  install -d -m 0700 "$root/trust" "$root/verify"
  gpg --homedir "$root/trust" --batch --import /opt/d3-update-public
  [[ $(gpg --homedir "$root/trust" --batch --with-colons --fingerprint | awk -F: '$1=="fpr"{print $10;exit}') == "$fp" ]]
  rpm --dbpath "$root/verify" --initdb; rpm --dbpath "$root/verify" --import /opt/d3-update-public; rpm --import /opt/d3-update-public
  install -m 0600 /mnt/d3-provider/update.tsv "$root/update.tsv"
  install -m 0600 /mnt/d3-provider/snapshot.tsv "$root/snapshot.tsv"
  printf '%s\n' 'STRATUM_CORE_PACKAGE_UPDATE_GRANT=package.update' 'STRATUM_CORE_PACKAGE_UPDATE_ALLOWLIST=stratum-rollout-fixture' >> /etc/stratum/agent.env
  systemctl start stratum-package-helper-experiment.socket
  ready=0;for _ in {1..150}; do if [[ $(curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -s --max-time 2 -o /dev/null -w '%{http_code}' "$STRATUM_CORE_URL/v1/groups") == 401 ]];then ready=1;break;fi;sleep .5;done;[[ $ready == 1 ]]
  systemctl start stratum-agent
  [[ $(systemctl show stratum-agent -p User --value) == stratum-agent ]]
  pid=$(systemctl show stratum-agent -p MainPID --value);[[ $(awk '/^Uid:/{print $2}' "/proc/$pid/status") == $(id -u stratum-agent) && $(id -u stratum-agent) != 0 ]]
  misses=0;ended=0;for _ in {1..180};do if curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -s --max-time 2 -o /dev/null "$STRATUM_CORE_URL/v1/groups";then misses=0;else misses=$((misses+1));fi;if ((misses>=5));then ended=1;break;fi;sleep 1;done;[[ $ended == 1 ]]
  [[ $(rpm -q stratum-rollout-fixture) == stratum-rollout-fixture-2.0-alt1.noarch ]]
  grep -Fxq STRATUM_D3_FIXTURE_V2 /usr/share/stratum-rollout-fixture/marker
  echo 'PASS: separate nonroot stock agent upgraded signed RPM 1.0 to 2.0 through helper'
  systemctl stop stratum-agent stratum-package-helper-experiment.socket
fi
