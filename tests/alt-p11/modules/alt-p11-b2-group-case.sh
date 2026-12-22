#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
role=${1:?};[[ $role == server || $role == test || $role == control ]]
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE /|xargs) == '/dev/vda ext4' ]]
trap 'printf "B2_GROUP_FAIL=%s:line-%s\n" "$role" "$LINENO" >&2' ERR
if [[ ! -d /sys/module/e1000 ]];then /opt/fleet-fixture/insmod /opt/fleet-fixture/e1000.ko;fi
ip link set lo up
if [[ $role == server ]];then
  ip addr add 192.168.231.1/32 dev lo
  for idx in 0 3;do
    mac=$(printf '52:54:00:44:00:%02x' "$((idx+1))")
    iface=$(for p in /sys/class/net/*;do [[ $(cat "$p/address") == "$mac" ]]&&basename "$p"||:;done)
    [[ -n $iface ]];ip link set "$iface" up;ip addr add "192.168.$((240+idx)).1/30" dev "$iface"
  done
else
  idx=0;[[ $role == test ]]||idx=3
  iface=$(ls /sys/class/net|grep -Fxv lo);[[ $(wc -l <<<"$iface") == 1 ]]
  ip link set "$iface" up;ip addr add "192.168.$((240+idx)).2/30" dev "$iface";ip route add 192.168.231.1/32 via "192.168.$((240+idx)).1" dev "$iface"
fi
[[ -z $(ip route show default) ]]
export STRATUM_CORE_URL=https://stratum-fleet.test:8092 STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
install -m 0755 /opt/b2-core /usr/local/bin/stratum-core
install -m 0755 /opt/b2-ctl /usr/local/bin/stratumctl
if [[ $role == server ]];then
  started=$(date +%s);systemctl start stratum-server
  admin=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env);export STRATUM_CORE_TOKEN="$admin"
  api(){ printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$1" "${@:2}"; }
  ready=0;for _ in {1..120};do if api /v1/groups >/dev/null 2>&1;then ready=1;break;fi;sleep .5;done;[[ $ready == 1 ]]
  stratumctl group-create b2-assess >/dev/null
  tmp=$(mktemp -d);trap 'rm -rf -- "$tmp"' EXIT
  for name in test control;do
    jq -R --arg id "b2-$name" '{id:$id,group:"b2-assess",token:.}' "/opt/b2-$name.key" > "$tmp/register.json"
    api /v1/devices -H 'Content-Type: application/json' --data-binary @"$tmp/register.json" >/dev/null
  done
  ready=0;for _ in {1..160};do
    if api '/v1/devices?group=b2-assess'|jq -e --argjson t "$started" 'length==2 and all(.[];.last_seen_at >= $t)' >/dev/null;then ready=1;break;fi;sleep .5
  done;[[ $ready == 1 ]]
  version=$(rpm -q --qf '%{VERSION}-%{RELEASE}' bash)
  for spec in "bash|$version|match" 'bash|0-stratum-test|mismatch' 'stratum-b2-absent-fixture|1-alt1|missing';do
    IFS='|' read -r pkg wanted verdict <<<"$spec"
    stratumctl package-assess b2-assess "b2-$verdict" "$pkg" "$wanted" >/dev/null
    complete=0;for _ in {1..160};do
      if api '/v1/tasks?group=b2-assess'|jq -e --arg pkg "$pkg" --arg wanted "$wanted" --arg verdict "$verdict" '[.[]|select(.action.type=="package_assess" and .action.package==$pkg and .action.desired_version==$wanted)]|length==2 and any(.[];.device=="b2-test" and .status=="applied" and .attempt==1 and (.detail|fromjson|.verdict==$verdict and .package==$pkg and .desired_version==$wanted)) and any(.[];.device=="b2-control" and .status=="failed" and .attempt==1 and .detail=="module is not trusted")' >/dev/null 2>&1;then complete=1;break;fi;sleep .5
    done
    [[ $complete == 1 ]];echo "PASS: grouped package_assess $verdict; other agent denied by local trust"
  done
  api '/v1/tasks?group=fleet-control'|jq -e 'length==0' >/dev/null
  stratumctl package-results b2-assess > "$tmp/report"
  grep -Fq 'совпадает' "$tmp/report";grep -Fq 'не совпадает' "$tmp/report";grep -Fq 'не установлен' "$tmp/report";grep -Fq 'module is not trusted' "$tmp/report"
  echo 'PASS: CLI group assessment report displays mixed per-device verdicts'
  sleep 3;systemctl stop stratum-server
else
  ! systemctl is-active --quiet stratum-package-helper-experiment.socket
  before=$(rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n'|sort|sha256sum)
  sed -i '/^STRATUM_CORE_AGENT_TOKEN=/d;/^STRATUM_CORE_PACKAGE_\(INSTALL\|UPDATE\)_/d;/^STRATUM_MODULE_DIR=/d;/^STRATUM_TRUSTED_MODULES=/d' /etc/stratum/agent.env
  printf '%s\n' "STRATUM_CORE_AGENT_TOKEN=$(cat /opt/b2-agent.key)" 'STRATUM_MODULE_DIR=/opt/b2-modules' >> /etc/stratum/agent.env
  install -d -m 0755 /opt/b2-modules/package-assess
  install -m 0755 /opt/b2-module /opt/b2-modules/package-assess/module
  install -m 0644 /opt/b2-manifest /opt/b2-modules/package-assess/manifest.json
  if [[ $role == test ]];then echo 'STRATUM_TRUSTED_MODULES=package-assess' >>/etc/stratum/agent.env;fi
  chmod 0600 /etc/stratum/agent.env
  ready=0;for _ in {1..120};do
    if [[ $(curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -s --max-time 2 -o /dev/null -w '%{http_code}' "$STRATUM_CORE_URL/v1/groups") == 401 ]];then ready=1;break;fi;sleep .5
  done;[[ $ready == 1 ]];sleep 3
  for _ in {1..10};do systemctl reset-failed stratum-agent||:;systemctl start stratum-agent||:;sleep 3;systemctl is-active --quiet stratum-agent&&break;done
  systemctl is-active --quiet stratum-agent
  pid=$(systemctl show stratum-agent -p MainPID --value);[[ $(awk '/^Uid:/{print $2}' "/proc/$pid/status") == "$(id -u stratum-agent)" && $(id -u stratum-agent) != 0 ]]
  echo "B2_AGENT_ACTIVE=$role:nonroot"
  misses=0;ended=0;for _ in {1..220};do
    if curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -s --max-time 2 -o /dev/null "$STRATUM_CORE_URL/v1/groups";then misses=0;else misses=$((misses+1));fi
    if ((misses>=5));then ended=1;break;fi;sleep 1
  done;[[ $ended == 1 ]]
  [[ $(rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n'|sort|sha256sum) == "$before" ]]
  echo "PASS: $role package state unchanged";systemctl stop stratum-agent
fi
