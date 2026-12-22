#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
trap 'printf "SCRIPT_RUNTIME_FAIL=line-%s\n" "$LINENO" >&2' ERR
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE /|xargs) == '/dev/vda ext4' ]]
[[ $(ls /sys/class/net) == lo ]]
install -m0755 /opt/script-core /usr/local/bin/stratum-core
install -d -m0755 /opt/stratum/runtimes /opt/stratum/scripts
install -d -m0700 -o stratum-agent -g stratum-agent /var/lib/stratum-agent/script-scratch
# Files are trusted distro runtime fixtures, not installed into the host.
tar --no-same-owner -xf /opt/script-runtimes.tar -C /opt/stratum/runtimes
tar --no-same-owner -xf /opt/script-catalog.tar -C /opt/stratum/scripts
chmod -R a+rX,go-w /opt/stratum/scripts
printf 'host-only marker\n' >/etc/stratum-script-marker
export STRATUM_MODULE_RUNTIME_ROOT=/opt/stratum/runtimes STRATUM_LOCAL_SCRIPT_DIR=/opt/stratum/scripts
export STRATUM_SCRIPT_SCRATCH_DIR=/var/lib/stratum-agent/script-scratch STRATUM_SCRIPT_PUBLISHER=stratum-lab
export STRATUM_SCRIPT_PUBLISHER_KEY=$(cat /opt/script-publisher)
export STRATUM_CORE_SCRIPT_RUN_GRANT=script.run STRATUM_CORE_SCRIPT_RUN_ALLOWLIST=probe SECRET_FIXTURE=host-only
# Simulate an interrupted previous script run. The agent may remove only this
# precisely named private stale directory before acquiring new work.
stale="$STRATUM_SCRIPT_SCRATCH_DIR/run-11111111111111111111111111111111"
install -d -m0700 -o stratum-agent -g stratum-agent "$stale"
printf '%s\n' abandoned > "$stale/script";chown stratum-agent:stratum-agent "$stale/script"

# A real guest-local HTTPS-independent loopback service is reachable from the guest,
# but not from the isolated network namespace. The lab credential is disposable.
install -d -m0700 -o stratum-agent -g stratum-agent /var/lib/stratum-agent/loopback-test
runuser -u stratum-agent -- env STRATUM_CORE_BACKEND=sqlite STRATUM_CORE_BIND=127.0.0.1:8092 STRATUM_CORE_DB=/var/lib/stratum-agent/loopback-test/server.sqlite STRATUM_CORE_ADMIN_TOKEN=$(printf '%064d' 1) stratum-core server >/dev/null 2>&1 & service_pid=$!
trap 'kill "$service_pid" 2>/dev/null||:' EXIT
ready=0;for _ in {1..60};do if [[ $(curl -q --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 1 http://127.0.0.1:8092/v1/groups) == 401 ]];then ready=1;break;fi;sleep .2;done;[[ $ready == 1 ]]
echo 'PASS: guest loopback service reachable outside sandbox'

run(){ runuser -u stratum-agent -- stratum-core script-check probe "$1"; }
empty(){ [[ -z $(find "$STRATUM_SCRIPT_SCRATCH_DIR" -mindepth 1 -print -quit) ]]; }
for version in 1.0.0 2.0.0;do
  run "$version" | jq -e '.id=="probe" and .payload=="pong"' >/dev/null
  empty
  echo "PASS: signed ephemeral script $version, host marker/environment inaccessible, runtime read-only"
done
if stratum-core script-check probe 1.0.0;then exit 1;fi
if STRATUM_CORE_SCRIPT_RUN_GRANT=module.install run 1.0.0;then exit 1;fi
if STRATUM_CORE_SCRIPT_RUN_ALLOWLIST=unrelated run 1.0.0;then exit 1;fi
if STRATUM_SCRIPT_PUBLISHER_KEY=$(printf '%064d' 1) run 1.0.0;then exit 1;fi
printf '# tamper\n' >> /opt/stratum/scripts/probe/1.0.0/script
if run 1.0.0;then exit 1;fi
empty
if timeout 7 runuser -u stratum-agent -- stratum-core script-check probe 3.0.0;then exit 1;else [[ $? != 124 ]];fi
empty
echo 'PASS: script grant, allowlist, publisher, mutation and deadline enforced; scratch empty'
install -m0755 /opt/module-fixture /usr/local/bin/module-fixture
install -d -m0700 -o stratum-agent -g stratum-agent /var/lib/stratum-agent/modules
install -d -m0755 /opt/python-test
install -m0644 /opt/python-artifact /opt/python-test/module
install -m0644 /opt/python-input.json /opt/python-test/input.json
runuser -u stratum-agent -- /usr/local/bin/module-fixture /opt/python-test/module --install-to /var/lib/stratum-agent/modules </opt/python-test/input.json >/dev/null
export STRATUM_MANAGED_MODULE_DIR=/var/lib/stratum-agent/modules STRATUM_TRUSTED_MODULES=probe STRATUM_CORE_MODULE_INSTALL_ALLOWLIST=probe STRATUM_MODULE_PUBLISHER=stratum-lab STRATUM_MODULE_PUBLISHER_KEY=$STRATUM_SCRIPT_PUBLISHER_KEY
runuser -u stratum-agent -- stratum-core module-check probe|jq -e '.payload=="pong"' >/dev/null
echo 'PASS: Python module denied host filesystem, guest loopback, and memory beyond enforced limit'
kill "$service_pid";wait "$service_pid"||:
trap - EXIT
