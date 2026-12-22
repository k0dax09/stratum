#!/usr/bin/env bash
# Guest-only A3 measurement: separate PostgreSQL server and read-only stock agent.
set -Eeuo pipefail
umask 077
role=${1:?}; [[ $role == server || $role == control ]]
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
trap 'printf "A3_RELEASE_FAIL=%s:line-%s\n" "$role" "$LINENO" >&2' ERR
start=$(sed -n 's/.*stratum_a3_start=\([^ ]*\).*/\1/p' /proc/cmdline)
[[ $start =~ ^[0-9]{10}$ ]]
now=$(date +%s); ((start > now && start-now < 180))
if [[ ! -d /sys/module/e1000 ]];then /opt/fleet-fixture/insmod /opt/fleet-fixture/e1000.ko;fi
ip link set lo up
iface=$(ls /sys/class/net|grep -Fxv lo); [[ $(wc -l <<<"$iface") == 1 ]]
ip link set "$iface" up
if [[ $role == server ]];then
  ip addr add 192.168.231.1/32 dev lo
  ip addr add 192.168.243.1/30 dev "$iface"
else
  ip addr add 192.168.243.2/30 dev "$iface"
  ip route add 192.168.231.1/32 via 192.168.243.1 dev "$iface"
fi
[[ -z $(ip route show default) ]]
install -m 0755 /opt/a3-release-core /usr/local/bin/stratum-core
export STRATUM_CORE_URL=https://stratum-fleet.test:8092 STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
wait_at(){ python3 - "$1" <<'PY'
import sys,time
delay=float(sys.argv[1])-time.time()
if delay < -2: raise SystemExit("measurement phase started too late")
if delay > 0: time.sleep(delay)
PY
}
# udev may rename eth0 after the early boot setup. Exactly one non-loopback
# NIC is attached, so read its stable per-interface counters from procfs.
link_counters(){ awk '$1 ~ /:$/ && $1 != "lo:" {n++;rx=$2;tx=$10} END {if(n!=1||rx!~/^[0-9]+$/||tx!~/^[0-9]+$/)exit 1;print rx,tx}' /proc/net/dev; }
if [[ $role == server ]];then
  started=$(date +%s); systemctl start stratum-server
  admin=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env)
  export STRATUM_CORE_TOKEN="$admin"
  api(){ printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$1"; }
  ready=0
  for _ in {1..100};do
    if api '/v1/devices?group=fleet-control' 2>/dev/null | jq -e --argjson t "$started" 'length==1 and .[0].id=="vm-control" and .[0].last_seen_at >= $t' >/dev/null;then ready=1;break;fi
    sleep .5
  done
  [[ $ready == 1 && $(date +%s) -lt $((start-8)) ]]
  api '/v1/tasks?group=fleet-control'|jq -e 'length==0' >/dev/null
  echo 'A3_RELEASE_READY: control agent online; no jobs in idle phase'
  wait_at "$((start+191))"
  api '/v1/tasks?group=fleet-control'|jq -e 'length==0' >/dev/null
  echo 'A3_SERVER_IDLE: applied=0'
  for run in 1 2 3;do
    window=$((start+195+(run-1)*65))
    for j in 1 2 3 4 5 6;do
      wait_at "$((window+3+(j-1)*8))"
      /usr/local/bin/stratumctl package-check fleet-control "a3-release-$run-$j" bash >/dev/null
    done
    wait_at "$((window+55))"
    api '/v1/tasks?group=fleet-control'|jq -e --argjson expected "$((6*run))" 'length==$expected and all(.[];.device=="vm-control" and .status=="applied" and .attempt==1 and .action.type=="package_check" and (.detail|fromjson|.installed==true))' >/dev/null
    echo "A3_SERVER_LOAD: run=$run applied=6"
  done
  wait_at "$((start+395))"
  systemctl stop stratum-server
else
  # Explicitly disable both write grants in this copied fixture.
  sed -i '/^STRATUM_CORE_PACKAGE_\(INSTALL\|UPDATE\)_/d' /etc/stratum/agent.env
  ! systemctl is-active --quiet stratum-package-helper-experiment.socket
  ready=0
  for _ in {1..100};do
    if [[ $(curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -s --max-time 2 -o /dev/null -w '%{http_code}' "$STRATUM_CORE_URL/v1/groups") == 401 ]];then ready=1;break;fi
    sleep .5
  done
  [[ $ready == 1 ]]
  systemctl start stratum-agent
  pid=$(systemctl show stratum-agent -p MainPID --value)
  [[ $(systemctl show stratum-agent -p User --value) == stratum-agent && $(awk '/^Uid:/{print $2}' "/proc/$pid/status") == "$(id -u stratum-agent)" ]]
  [[ $(date +%s) -lt $((start-8)) ]]
  link_counters >/dev/null
  ip -br link
  echo "A3_RELEASE_AGENT: nonroot; pid=$pid kernel=$(uname -r) binary_sha256=$(sha256sum /usr/local/bin/stratum-core|cut -d' ' -f1)"
  for i in 0 1 2 3 4 5;do
    phase=idle_poll;run=$((i+1));if ((i>=3));then phase=poll_with_jobs;run=$((i-2));fi
    wait_at "$((start+i*65))"
    read -r rx tx < <(link_counters)
    result=$(python3 /opt/a3-measure-agent.py "$pid" --seconds 60)
    [[ $(systemctl show stratum-agent -p MainPID --value) == "$pid" ]]
    read -r rxend txend < <(link_counters)
    ((rxend>=rx && txend>=tx))
    peak=$(awk '/^VmHWM:/{print $2}' "/proc/$pid/status");[[ $peak =~ ^[0-9]+$ ]]
    printf 'A3_MEASURE: phase=%s run=%s %s lifetime_peak_rss_kib=%s rx_bytes=%s tx_bytes=%s\n' "$phase" "$run" "$result" "$peak" "$((rxend-rx))" "$((txend-tx))"
  done
  systemctl stop stratum-agent
fi
