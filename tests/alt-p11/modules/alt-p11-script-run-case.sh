#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
role=${1:?};[[ $role == server || $role == test || $role == control ]]
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE /|xargs) == '/dev/vda ext4' ]]
trap 'printf "SCRIPT_RUN_FAIL=%s:line-%s\n" "$role" "$LINENO" >&2' ERR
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
install -m 0755 /opt/module-core /usr/local/bin/stratum-core
install -m 0755 /opt/module-ctl /usr/local/bin/stratumctl
publisher=$(cat /opt/module-publisher)
if [[ $role == server ]];then
  install -d -m0755 /opt/script-catalog
  tar --no-same-owner -xf /opt/script-catalog.tar -C /opt/script-catalog
  chmod -R a+rX,go-w /opt/script-catalog
  printf '%s\n' 'STRATUM_CORE_SCRIPT_CATALOG_DIR=/opt/script-catalog' >>/etc/stratum/server.env
  if [[ -f /opt/script-publishers.json ]];then printf '%s\n' 'STRATUM_CORE_SCRIPT_TRUST_FILE=/opt/script-publishers.json' >>/etc/stratum/server.env;else printf '%s\n' 'STRATUM_CORE_SCRIPT_PUBLISHER=stratum-lab' "STRATUM_CORE_SCRIPT_PUBLISHER_KEY=$publisher" >>/etc/stratum/server.env;fi
  systemctl start stratum-server
  admin=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env);export STRATUM_CORE_TOKEN="$admin"
  api(){ printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$1" "${@:2}"; }
  wait_api(){ for _ in {1..120};do if api /v1/groups >/dev/null 2>&1;then return;fi;sleep .5;done;return 1; }
  wait_api
  stratumctl group-create module-lab >/dev/null
  tmp=$(mktemp -d);trap 'rm -rf -- "$tmp"' EXIT
  for name in test control;do
    jq -R --arg id "module-$name" '{id:$id,group:"module-lab",token:.}' "/opt/module-$name.key" > "$tmp/register.json"
    api /v1/devices -H 'Content-Type: application/json' --data-binary @"$tmp/register.json" >/dev/null
  done
  catalog=$(stratumctl scripts);jq -e '.items|length==2 and any(.[];.engine=="bash") and any(.[];.engine=="lua54")' <<<"$catalog" >/dev/null
  bash_sha=$(jq -er '.items[]|select(.id=="probe")|.sha256' <<<"$catalog");lua_sha=$(jq -er '.items[]|select(.id=="assess")|.sha256' <<<"$catalog")
  if stratumctl script-run module-lab too-early probe 1.0.0 "$bash_sha" >"$tmp/too-early" 2>&1;then exit 1;fi
  stratumctl inventory module-lab caps >/dev/null
  ready=0;for _ in {1..180};do
    if api '/v1/tasks?group=module-lab'|jq -e '[.[]|select(.action.type=="inventory")]|length==2 and all(.[];.status=="applied" and (.detail|fromjson|.script_run_protocol)==1 and (.detail|fromjson|.script_engines)==["bash","lua54"])' >/dev/null 2>&1;then ready=1;break;fi;sleep .5
  done;[[ $ready == 1 ]]
  sleep 4
  first=$(api '/v1/devices?group=module-lab'|jq -er '.[]|select(.id=="module-test")|.last_seen_at');sleep 4;second=$(api '/v1/devices?group=module-lab'|jq -er '.[]|select(.id=="module-test")|.last_seen_at');[[ $first == "$second" ]]
  stratumctl script-run module-lab run-first probe 1.0.0 "$bash_sha" >"$tmp/run"
  stratumctl script-run module-lab run-first probe 1.0.0 "$bash_sha" | diff -u "$tmp/run" -
  batch=$(jq -er '.batch_id' "$tmp/run")
  ready=0;for _ in {1..18};do
    if stratumctl script-results module-lab "$batch"|jq -e 'length==2 and any(.[];.device=="module-test" and .status=="queued") and any(.[];.device=="module-control" and .status=="failed" and .detail=="script.run is not granted")' >/dev/null 2>&1;then ready=1;break;fi;sleep .5
  done;[[ $ready == 1 ]];echo 'PASS: script remained queued for offline agent and other agent denied grant'
  ready=0;for _ in {1..180};do
    if stratumctl script-results module-lab "$batch"|jq -e --arg sha "$bash_sha" 'length==2 and any(.[];.device=="module-test" and .status=="applied" and .attempt==1 and (.detail|fromjson|.script=="probe" and .sha256==$sha and .result.reply.payload=="pong")) and any(.[];.device=="module-control" and .status=="failed")' >/dev/null 2>&1;then ready=1;break;fi;sleep .5
  done;[[ $ready == 1 ]]||{ stratumctl script-results module-lab "$batch";exit 1;};echo 'PASS: signed Bash script ran via CLI on reconnect'
  version=$(rpm -q --qf '%{VERSION}-%{RELEASE}' bash)
  stratumctl script-assess module-lab assess-rpm assess 1.0.0 "$lua_sha" bash "$version" >"$tmp/assess"
  batch=$(jq -er '.batch_id' "$tmp/assess")
  ready=0;for _ in {1..180};do
    if stratumctl script-results module-lab "$batch"|jq -e --arg sha "$lua_sha" --arg ver "$version" 'length==2 and any(.[];.device=="module-test" and .status=="applied" and (.detail|fromjson|.script=="assess" and .sha256==$sha and .result.verdict=="match" and .result.desired_version==$ver)) and any(.[];.device=="module-control" and .status=="failed")' >/dev/null 2>&1;then ready=1;break;fi;sleep .5
  done;[[ $ready == 1 ]]||{ stratumctl script-results module-lab "$batch";exit 1;};echo 'PASS: signed Lua script assessed actual Bash RPM'
  sleep 3;systemctl stop stratum-server
else
  before=$(rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n'|sort|sha256sum)
  ! systemctl is-active --quiet stratum-package-helper-experiment.socket
  sed -i '/^STRATUM_CORE_AGENT_TOKEN=/d;/^STRATUM_CORE_PACKAGE_\(INSTALL\|UPDATE\)_/d;/^STRATUM_MODULE_DIR=/d;/^STRATUM_TRUSTED_MODULES=/d;/^STRATUM_CORE_PACKAGE_GRANT=/d;/^STRATUM_CORE_INVENTORY_GRANT=/d' /etc/stratum/agent.env
  install -d -o stratum-agent -g stratum-agent -m0700 /var/lib/stratum-agent /var/lib/stratum-agent/script-scratch
  install -d -m0755 /opt/stratum/runtimes
  tar --no-same-owner -xf /opt/script-runtimes.tar -C /opt/stratum/runtimes
  chmod -R go-w /opt/stratum/runtimes
  printf '%s\n' "STRATUM_CORE_AGENT_TOKEN=$(cat /opt/module-agent.key)" 'STRATUM_CORE_INVENTORY_GRANT=inventory.read' 'STRATUM_CORE_PACKAGE_GRANT=package.read' 'STRATUM_SCRIPT_SCRATCH_DIR=/var/lib/stratum-agent/script-scratch' 'STRATUM_CORE_SCRIPT_RUN_ALLOWLIST=probe,assess' 'STRATUM_MODULE_RUNTIME_ROOT=/opt/stratum/runtimes' >>/etc/stratum/agent.env
  if [[ -f /opt/script-publishers.json ]];then printf '%s\n' 'STRATUM_SCRIPT_TRUST_FILE=/opt/script-publishers.json' >>/etc/stratum/agent.env;else printf '%s\n' 'STRATUM_SCRIPT_PUBLISHER=stratum-lab' "STRATUM_SCRIPT_PUBLISHER_KEY=$publisher" >>/etc/stratum/agent.env;fi
  if [[ $role == test ]];then printf '%s\n' 'STRATUM_CORE_SCRIPT_RUN_GRANT=script.run' >>/etc/stratum/agent.env;fi
  chmod 0600 /etc/stratum/agent.env
  [[ ! -e /opt/script-catalog.tar ]]
  ready=0;for _ in {1..120};do
    if [[ $(curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -s --max-time 2 -o /dev/null -w '%{http_code}' "$STRATUM_CORE_URL/v1/groups") == 401 ]];then ready=1;break;fi;sleep .5
  done;[[ $ready == 1 ]];sleep 3
  started=$(date +%s)
  for _ in {1..10};do systemctl reset-failed stratum-agent||:;systemctl start stratum-agent||:;sleep 3;systemctl is-active --quiet stratum-agent&&break;done
  systemctl is-active --quiet stratum-agent
  pid=$(systemctl show stratum-agent -p MainPID --value);[[ $(awk '/^Uid:/{print $2}' "/proc/$pid/status") == "$(id -u stratum-agent)" && $(id -u stratum-agent) != 0 ]]
  if [[ $role == test ]];then
    ready=0;for _ in {1..150};do
      if journalctl -u stratum-agent --since "@$started" -o cat --no-pager | grep -Eq '^task [0-9]+ applied, attempt 1$';then ready=1;break;fi;sleep .3
    done;[[ $ready == 1 ]]
    systemctl stop stratum-agent;echo 'PASS: test agent intentionally offline after capability inventory'
    sleep 25
    systemctl start stratum-agent
  fi
  misses=0;ended=0;for _ in {1..280};do
    if curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -s --max-time 2 -o /dev/null "$STRATUM_CORE_URL/v1/groups";then misses=0;else misses=$((misses+1));fi
    if ((misses>=5));then ended=1;break;fi;sleep 1
  done;[[ $ended == 1 ]]
  [[ $(rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n'|sort|sha256sum) == "$before" ]]
  [[ -z $(find /var/lib/stratum-agent/script-scratch -mindepth 1 -print -quit) && ! -e /var/lib/stratum-agent/modules/probe && ! -e /var/lib/stratum-agent/modules/assess ]]
  if [[ $role == test ]];then
    echo 'PASS: authorized script agent retained no script/module files and RPM database unchanged'
  else
    echo 'PASS: forbidden script agent retained no script/module files and RPM database unchanged'
  fi
  systemctl stop stratum-agent
fi
