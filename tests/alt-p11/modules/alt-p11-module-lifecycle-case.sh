#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
role=${1:?};[[ $role == server || $role == test || $role == control ]]
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE /|xargs) == '/dev/vda ext4' ]]
rc_marker=0
if grep -qw 'stratum_rc_module_fixture=1' /proc/cmdline;then rc_marker=1;fi
if [[ -f /opt/rc.stratummod ]];then [[ $rc_marker == 1 && $role == server ]];fi
trap 'printf "MODULE_LIFECYCLE_FAIL=%s:line-%s\n" "$role" "$LINENO" >&2' ERR
if [[ ! -d /sys/module/e1000 ]];then /opt/fleet-fixture/insmod /opt/fleet-fixture/e1000.ko;fi
ip link set lo up
if [[ $role == server ]];then
  if (( rc_marker ));then [[ $(ls /sys/class/net|grep -Fxv lo|wc -l) == 2 ]];fi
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
publisher=$(cat /opt/module-publisher);digest=$(cat /opt/module-sha256)
if [[ $role == server ]];then
  catalog_base=/opt/module-catalog
  rc_package=0
  if [[ -f /opt/rc.stratummod ]]; then
    rc_package=1
    [[ -f /opt/tampered.stratummod && ! -f /opt/module-publishers.json ]]
    catalog_base=/var/lib/stratum-server/module-catalog
    install -d -o stratum-server -g stratum-server -m0700 /var/lib/stratum-server "$catalog_base"
  else
    root="$catalog_base/package-assess/1.0.0"
    install -d -m 0755 "$root"
    install -m 0644 /opt/module-artifact "$root/module"
    install -m 0644 /opt/module-release.json "$root/release.json"
  fi
  next="$catalog_base/package-assess/2.0.0";install -d -m0755 "$next"
  install -m0644 /opt/module-v2 "$next/module";install -m0644 /opt/module-v2.json "$next/release.json"
  next_sha=$(jq -er '.release.sha256' /opt/module-v2.json)
  probe="$catalog_base/probe/1.0.0";install -d -m0755 "$probe"
  install -m0644 /opt/module-rust "$probe/module";install -m0644 /opt/module-rust.json "$probe/release.json"
  probe_sha=$(jq -er '.release.sha256' /opt/module-rust.json)
  catalog_count=3
  if [[ -f /opt/report-v1 ]];then
    for v in 1 2 3 4;do dir="$catalog_base/health-report/$v.0.0";install -d -m0755 "$dir";install -m0644 "/opt/report-v$v" "$dir/module";install -m0644 "/opt/report-v$v.json" "$dir/release.json";done
    catalog_count=7
  fi
  printf '%s\n' "STRATUM_CORE_MODULE_CATALOG_DIR=$catalog_base" >>/etc/stratum/server.env
  if (( rc_package )); then
    chown -R stratum-server:stratum-server "$catalog_base"
    audit=/var/lib/stratum-server/admission-errors.json
    runuser -u stratum-server -- /usr/local/bin/stratum-core catalog-admission-audit-init "$audit"
    printf '%s\n' 'STRATUM_CORE_MODULE_IMPORT=1' "STRATUM_CORE_MODULE_IMPORT_AUDIT_FILE=$audit" >>/etc/stratum/server.env
  fi
  if [[ -f /opt/module-publishers.json ]];then
    printf '%s\n' 'STRATUM_CORE_MODULE_TRUST_FILE=/opt/module-publishers.json' >>/etc/stratum/server.env
  else
    printf '%s\n' 'STRATUM_CORE_MODULE_PUBLISHER=stratum-lab' "STRATUM_CORE_MODULE_PUBLISHER_KEY=$publisher" >>/etc/stratum/server.env
  fi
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
  if (( rc_package )); then
    # Scope is the server guest only. Reject before any task or valid import.
    if stratumctl module-import /opt/tampered.stratummod >"$tmp/tampered" 2>&1; then exit 1; fi
    stratumctl modules | jq -e 'all(.items[]; .id!="package-assess" or .version!="1.0.0")' >/dev/null
    stratumctl module-admission-errors | jq -e '.sequence==1 and .items[-1].kind=="rejected"' >/dev/null
    stratumctl module-import /opt/rc.stratummod | jq -e --arg sha "$digest" '.status=="imported" and .sha256==$sha' >/dev/null
    stratumctl module-import /opt/rc.stratummod | jq -e '.status=="already_present"' >/dev/null
    stratumctl module-admissions | jq -e --arg sha "$digest" '.items|length==1 and .[0].sha256==$sha and .[0].source=="https_admin"' >/dev/null
    [[ $(api '/v1/tasks?group=module-lab' | jq -er length) == 0 ]]
    echo 'PASS: signed single-file module imported over HTTPS; tampered signature rejected; exact admission'
  fi
  stratumctl modules|jq -e --arg sha "$digest" --argjson count "$catalog_count" '.items|length==$count and any(.[];.id=="package-assess" and .version=="1.0.0" and .sha256==$sha)' >/dev/null
  if stratumctl module-install module-lab too-early package-assess 1.0.0 "$digest" >"$tmp/too-early" 2>&1;then exit 1;fi
  stratumctl inventory module-lab caps >/dev/null
  ready=0;for _ in {1..180};do
    if api '/v1/tasks?group=module-lab'|jq -e '[.[]|select(.action.type=="inventory")]|length==2 and all(.[];.status=="applied" and (.detail|fromjson|.module_install_protocol)==1)' >/dev/null 2>&1;then ready=1;break;fi;sleep .5
  done;[[ $ready == 1 ]]
  # The test guest stops its daemon after the inventory report and waits 25s.
  sleep 4
  first=$(api '/v1/devices?group=module-lab'|jq -er '.[]|select(.id=="module-test")|.last_seen_at')
  sleep 4
  second=$(api '/v1/devices?group=module-lab'|jq -er '.[]|select(.id=="module-test")|.last_seen_at')
  [[ $first == "$second" ]]
  stratumctl module-install module-lab module-first package-assess 1.0.0 "$digest" >"$tmp/install"
  stratumctl module-install module-lab module-first package-assess 1.0.0 "$digest" | diff -u "$tmp/install" -
  batch=$(jq -er '.batch_id' "$tmp/install")
  ready=0;for _ in {1..18};do
    if api '/v1/tasks?group=module-lab'|jq -e --argjson batch "$batch" '[.[]|select(.batch_id==$batch)]|length==2 and any(.[];.device=="module-test" and .status=="queued" and .attempt==0) and any(.[];.device=="module-control" and .status=="failed" and .detail=="module.install is not granted")' >/dev/null 2>&1;then ready=1;break;fi;sleep .5
  done;[[ $ready == 1 ]];echo 'PASS: module remained queued for offline agent and other agent denied local grant'
  ready=0;for _ in {1..180};do
    if api '/v1/tasks?group=module-lab'|jq -e --argjson batch "$batch" --arg sha "$digest" '[.[]|select(.batch_id==$batch)]|length==2 and any(.[];.device=="module-test" and .status=="applied" and .attempt==1 and (.detail|fromjson|.module=="package-assess" and .version=="1.0.0" and .sha256==$sha and .installed==true)) and any(.[];.device=="module-control" and .status=="failed")' >/dev/null 2>&1;then ready=1;break;fi;sleep .5
  done;[[ $ready == 1 ]];echo 'PASS: signed module installed via CLI on reconnect; exact digest reported'
  stratumctl module-results module-lab "$batch" | jq -e --arg sha "$digest" 'length==2 and any(.[];.device=="module-test" and .status=="applied" and (.detail|fromjson|.sha256==$sha)) and any(.[];.device=="module-control" and .status=="failed")' >/dev/null

  version=$(rpm -q --qf '%{VERSION}-%{RELEASE}' bash)
  stratumctl package-assess module-lab installed-assessment bash "$version" >/dev/null
  ready=0;for _ in {1..180};do
    if api '/v1/tasks?group=module-lab'|jq -e --arg ver "$version" '[.[]|select(.action.type=="package_assess")]|length==2 and any(.[];.device=="module-test" and .status=="applied" and (.detail|fromjson|.verdict=="match" and .desired_version==$ver)) and any(.[];.device=="module-control" and .status=="failed")' >/dev/null 2>&1;then ready=1;break;fi;sleep .5
  done;[[ $ready == 1 ]];echo 'PASS: stock installed module executed inside Bubblewrap for actual Bash RPM verification'
  # Every receipt is fetched by the exact batch, not last task history.
  wait_batch(){
    local bid=$1 test_status=$2 ctrl_status=$3
    for _ in {1..180};do
      if stratumctl module-results module-lab "$bid" | jq -e --arg t "$test_status" --arg c "$ctrl_status" 'length==2 and any(.[];.device=="module-test" and .status==$t) and any(.[];.device=="module-control" and .status==$c)' > /dev/null 2>&1;then return;fi
      sleep .5
    done
    stratumctl module-results module-lab "$bid";return 1
  }
  batch_of(){ jq -er '.batch_id'; }
  batch_of_text(){ sed -n -E 's/^Batch ([0-9]+) accepted.*/\1/p'|grep -xE '[1-9][0-9]*'; }
  missing=$(stratumctl module-status module-lab probe-missing probe|batch_of);wait_batch "$missing" applied failed
  stratumctl module-results module-lab "$missing"|jq -e 'any(.[];.device=="module-test" and (.detail|fromjson|.state=="missing" and .release==null))' >/dev/null
  probe_install=$(stratumctl module-install module-lab rust-install probe 1.0.0 "$probe_sha"|batch_of);wait_batch "$probe_install" applied failed
  probe_status=$(stratumctl module-status module-lab probe-present probe|batch_of);wait_batch "$probe_status" applied failed
  stratumctl module-results module-lab "$probe_status"|jq -e --arg sha "$probe_sha" 'any(.[];.device=="module-test" and (.detail|fromjson|.state=="installed" and .release.release.sha256==$sha))' >/dev/null
  probe_run=$(stratumctl module-invoke module-lab rust-probe probe 1.0.0 "$probe_sha"|batch_of);wait_batch "$probe_run" applied failed
  stratumctl module-results module-lab "$probe_run"|jq -e --arg sha "$probe_sha" 'any(.[];.device=="module-test" and (.detail|fromjson|.current.sha256==$sha and .result.reply.payload=="pong"))' >/dev/null
  echo 'PASS: signed Rust SDK probe installed and invoked'
  bad_sha=$(printf '%064d' 1)
  bad=$(stratumctl module-update module-lab bad-pin package-assess 1.0.0 "$bad_sha" 2.0.0 "$next_sha"|batch_of)
  wait_batch "$bad" failed failed
  stratumctl module-results module-lab "$bad"|jq -e 'any(.[];.device=="module-test" and .detail=="installed module differs from expected previous pin")' >/dev/null
  updated=$(stratumctl module-update module-lab update-1 package-assess 1.0.0 "$digest" 2.0.0 "$next_sha"|batch_of)
  wait_batch "$updated" applied failed
  stratumctl module-results module-lab "$updated"|jq -e --arg old "$digest" --arg new "$next_sha" 'any(.[];.device=="module-test" and (.detail|fromjson|.previous.sha256==$old and .current.sha256==$new and .result=="updated"))' >/dev/null
  assess=$(stratumctl package-assess module-lab python-assess bash "$version"|batch_of_text);wait_batch "$assess" applied failed
  stratumctl module-results module-lab "$assess"|jq -e 'any(.[];.device=="module-test" and (.detail|fromjson|.verdict=="match"))' >/dev/null
  stale=$(stratumctl module-assess module-lab stale-invoke package-assess 1.0.0 "$digest" bash "$version"|batch_of);wait_batch "$stale" failed failed
  current=$(stratumctl module-assess module-lab exact-invoke package-assess 2.0.0 "$next_sha" bash "$version"|batch_of);wait_batch "$current" applied failed
  stratumctl module-results module-lab "$current"|jq -e --arg sha "$next_sha" 'any(.[];.device=="module-test" and (.detail|fromjson|.current.sha256==$sha and .result.verdict=="match"))' >/dev/null
  rollback=$(stratumctl module-update module-lab rollback-1 package-assess 2.0.0 "$next_sha" 1.0.0 "$digest"|batch_of);wait_batch "$rollback" applied failed
  stratumctl module-results module-lab "$rollback"|jq -e --arg old "$digest" --arg new "$next_sha" 'any(.[];.device=="module-test" and (.detail|fromjson|.previous.sha256==$new and .current.sha256==$old))' >/dev/null
  echo 'PASS: exact update from static to Python and rollback'
  removed=$(stratumctl module-remove module-lab remove-1 package-assess 1.0.0 "$digest"|batch_of);wait_batch "$removed" applied failed
  removed_status=$(stratumctl module-status module-lab removed-state package-assess|batch_of);wait_batch "$removed_status" applied failed
  stratumctl module-results module-lab "$removed_status"|jq -e --arg sha "$digest" 'any(.[];.device=="module-test" and (.detail|fromjson|.state=="removed" and .release.release.sha256==$sha))' >/dev/null
  denied=$(stratumctl package-assess module-lab removed-assess bash "$version"|batch_of_text);wait_batch "$denied" failed failed
  restored=$(stratumctl module-restore module-lab restore-1 package-assess 1.0.0 "$digest" 1.0.0 "$digest"|batch_of);wait_batch "$restored" applied failed
  stratumctl module-results module-lab "$restored"|jq -e --arg sha "$digest" 'any(.[];.device=="module-test" and (.detail|fromjson|.previous.sha256==$sha and .current.sha256==$sha and .restore))' >/dev/null
  assess=$(stratumctl package-assess module-lab restored-assess bash "$version"|batch_of_text);wait_batch "$assess" applied failed
  restored_status=$(stratumctl module-status module-lab restored-state package-assess|batch_of);wait_batch "$restored_status" applied failed
  stratumctl module-results module-lab "$restored_status"|jq -e --arg sha "$digest" 'any(.[];.device=="module-test" and (.detail|fromjson|.state=="installed" and .release.release.sha256==$sha))' >/dev/null
  echo 'PASS: module status reported removed and restored state'
  echo 'PASS: module removal denied execution until explicit restoration'
  if [[ -f /opt/report-v1 ]];then
    report1=$(jq -er '.release.sha256' /opt/report-v1.json);report2=$(jq -er '.release.sha256' /opt/report-v2.json);report3=$(jq -er '.release.sha256' /opt/report-v3.json)
    installed=$(stratumctl module-install module-lab report-install health-report 1.0.0 "$report1"|batch_of);wait_batch "$installed" applied failed
    denied=$(stratumctl module-report module-lab report-denied health-report 1.0.0 "$report1" --os-release|batch_of);wait_batch "$denied" failed failed
    stratumctl module-results module-lab "$denied"|jq -e 'any(.[];.device=="module-test" and .detail=="module requested a capability outside the local policy")' >/dev/null
    check_report(){
      local version=$1 sha=$2 batch
      batch=$(stratumctl module-report module-lab "report-${version//./-}" health-report "$version" "$sha" --inventory --package bash|batch_of);wait_batch "$batch" applied failed
      stratumctl module-results module-lab "$batch"|jq -e --arg sha "$sha" 'any(.[];.device=="module-test" and (.detail|fromjson|.current.sha256==$sha and .result.report.status=="ok" and (.result.report.metrics|any(.[];.name=="packages_installed" and .value==1)) and (.result.report.metrics|any(.[];.name=="logical_cpus" and .value==1))))' >/dev/null
    }
    check_report 1.0.0 "$report1"
    updated=$(stratumctl module-update module-lab report-go health-report 1.0.0 "$report1" 2.0.0 "$report2"|batch_of);wait_batch "$updated" applied failed
    check_report 2.0.0 "$report2"
    updated=$(stratumctl module-update module-lab report-rust health-report 2.0.0 "$report2" 3.0.0 "$report3"|batch_of);wait_batch "$updated" applied failed
    check_report 3.0.0 "$report3"
    echo 'PASS: Python, Go and Rust read-report modules received only explicitly permitted observations'
    report4=$(jq -er '.release.sha256' /opt/report-v4.json)
    updated=$(stratumctl module-update module-lab report-service-release health-report 3.0.0 "$report3" 4.0.0 "$report4"|batch_of);wait_batch "$updated" applied failed
    check_service=$(stratumctl module-report module-lab report-service health-report 4.0.0 "$report4" --service stratum-agent.service|batch_of);wait_batch "$check_service" applied failed
    stratumctl module-results module-lab "$check_service"|jq -e --arg sha "$report4" 'any(.[];.device=="module-test" and (.detail|fromjson|.current.sha256==$sha and .result.report.status=="ok" and
      (.result.report.metrics|any(.[];.name=="services_observed" and .value==1)) and
      (.result.report.metrics|any(.[];.name=="services_active" and .value==1))))' >/dev/null
    echo 'PASS: signed module observed active systemd service without control permission'

  fi
  sleep 3;systemctl stop stratum-server
else
  before=$(rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n'|sort|sha256sum)
  ! systemctl is-active --quiet stratum-package-helper-experiment.socket
  sed -i '/^STRATUM_CORE_AGENT_TOKEN=/d;/^STRATUM_CORE_PACKAGE_\(INSTALL\|UPDATE\)_/d;/^STRATUM_MODULE_DIR=/d;/^STRATUM_TRUSTED_MODULES=/d;/^STRATUM_CORE_PACKAGE_GRANT=/d;/^STRATUM_CORE_INVENTORY_GRANT=/d' /etc/stratum/agent.env
  install -d -o stratum-agent -g stratum-agent -m0700 /var/lib/stratum-agent /var/lib/stratum-agent/modules
  printf '%s\n' "STRATUM_CORE_AGENT_TOKEN=$(cat /opt/module-agent.key)" 'STRATUM_CORE_INVENTORY_GRANT=inventory.read' 'STRATUM_CORE_PACKAGE_GRANT=package.read' 'STRATUM_MANAGED_MODULE_DIR=/var/lib/stratum-agent/modules' 'STRATUM_CORE_MODULE_INSTALL_ALLOWLIST=package-assess,probe,health-report' >> /etc/stratum/agent.env
  if [[ -f /opt/module-publishers.json ]];then printf '%s\n' 'STRATUM_MODULE_TRUST_FILE=/opt/module-publishers.json' >>/etc/stratum/agent.env;else printf '%s\n' 'STRATUM_MODULE_PUBLISHER=stratum-lab' "STRATUM_MODULE_PUBLISHER_KEY=$publisher" >>/etc/stratum/agent.env;fi
  if [[ -f /opt/module-runtimes.tar ]];then
    install -d -m0755 /opt/stratum/runtimes
    tar --no-same-owner -xf /opt/module-runtimes.tar -C /opt/stratum/runtimes
    chmod -R go-w /opt/stratum/runtimes
    printf '%s\n' 'STRATUM_MODULE_RUNTIME_ROOT=/opt/stratum/runtimes' >> /etc/stratum/agent.env
  fi
  if [[ -f /opt/module-capabilities.json ]];then printf '%s\n' 'STRATUM_MODULE_CAPABILITY_FILE=/opt/module-capabilities.json' >>/etc/stratum/agent.env;fi
  if [[ $role == test ]];then
    printf '%s\n' 'STRATUM_CORE_MODULE_INSTALL_GRANT=module.install' 'STRATUM_TRUSTED_MODULES=package-assess,probe,health-report' 'STRATUM_CORE_MODULE_UPDATE_GRANT=module.update' 'STRATUM_CORE_MODULE_UPDATE_ALLOWLIST=package-assess,health-report' 'STRATUM_CORE_MODULE_REMOVE_GRANT=module.remove' 'STRATUM_CORE_MODULE_REMOVE_ALLOWLIST=package-assess' 'STRATUM_CORE_MODULE_READ_GRANT=module.read' 'STRATUM_CORE_MODULE_READ_ALLOWLIST=package-assess,probe,health-report' 'STRATUM_CORE_MODULE_RUN_GRANT=module.run' 'STRATUM_CORE_MODULE_RUN_ALLOWLIST=package-assess,probe,health-report' 'STRATUM_CORE_SERVICE_GRANT=service.read' >>/etc/stratum/agent.env
  fi
  chmod 0600 /etc/stratum/agent.env
  [[ ! -e /var/lib/stratum-agent/modules/package-assess && ! -e /opt/module-artifact ]]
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
  if [[ $role == test ]];then
    actual=/var/lib/stratum-agent/modules/package-assess/module
    [[ -f $actual && $(sha256sum "$actual"|cut -d' ' -f1) == "$digest" && $(stat -c '%U:%a' "$actual") == 'stratum-agent:500' ]]
    echo 'PASS: authorized agent has exact installed artifact and RPM package database unchanged'
  else
    [[ ! -e /var/lib/stratum-agent/modules/package-assess ]];echo 'PASS: forbidden agent has no installed artifact and RPM database unchanged'
  fi
  systemctl stop stratum-agent
  if [[ $role == test ]];then
    # Read-only preflight runs under the real service UID. The candidate is
    # deliberately separate from the active file; no policy/artefact is changed.
    candidate=/opt/stratum-agent-policy-candidate.json
    if [[ -f /opt/module-publishers.json ]];then
      jq -c '.revoked_module_ids=["package-assess"]' /opt/module-publishers.json >"$candidate"
      policy_env=(--setenv=STRATUM_MODULE_TRUST_FILE=/opt/module-publishers.json)
    else
      jq -nc --arg key "$publisher" '{publishers:[{id:"stratum-lab",public_key:$key,ids:["package-assess","probe","health-report"]}],revoked_module_ids:["package-assess"]}' >"$candidate"
      policy_env=(--setenv=STRATUM_MODULE_PUBLISHER=stratum-lab "--setenv=STRATUM_MODULE_PUBLISHER_KEY=$publisher")
    fi
    chmod 0644 "$candidate"
    before_digest=$(sha256sum "$actual")
    systemd-run --quiet --wait --collect --pipe --uid=stratum-agent --gid=stratum-agent \
      --setenv=STRATUM_MANAGED_MODULE_DIR=/var/lib/stratum-agent/modules "${policy_env[@]}" \
      /usr/local/bin/stratum-core agent-trust-plan "$candidate" | jq -e \
      '.store_verification_compatible and .policy_blocked==1 and .unverifiable==0 and
       any(.items[];.id=="package-assess" and .state=="installed" and .verification_status=="verified" and .policy_use_status=="blocked" and .reason=="candidate_explicitly_revoked")' >/dev/null
    [[ $(sha256sum "$actual") == "$before_digest" ]]
    rm -- "$candidate"
    echo 'PASS: non-root local agent policy plan checks exact managed release and candidate revocation without writes'
  fi
fi
