#!/bin/bash
set -eu
exec </dev/ttyS0 >/dev/ttyS0 2>&1
finish() {
  result=$?
  printf 'GUEST_EXIT_%s:%s\n' "$DEVICE" "$result"
  systemctl --no-block poweroff
}
. /etc/stratum/test.env
trap finish EXIT
. /etc/stratum/agent.env
export STRATUM_CORE_URL STRATUM_CORE_CA_CERT
export STRATUM_CORE_AGENT_DB=/var/lib/stratum-agent/device.sqlite
for module in /opt/stratum-modules/*.ko; do
  if [ -f "$module" ]; then insmod "$module"; fi
done
ip link set lo up
for devpath in /sys/class/net/*; do
  iface=${devpath##*/}
  [ "$iface" != lo ] && break
done
ip link set "$iface" up
ip addr add 10.0.2.15/24 dev "$iface"
cat /etc/altlinux-release
systemctl --version | head -1
agent() {
  setpriv --reuid=stratum-agent --regid=stratum-agent --clear-groups /usr/local/bin/stratum-core "$@"
}
echo "ENROLLING_$DEVICE"
agent agent-enroll < /etc/stratum/invitation
rm /etc/stratum/invitation
echo "STARTING_$DEVICE"
systemctl enable --now stratum-agent
systemctl is-enabled --quiet stratum-agent
systemctl is-active --quiet stratum-agent
echo "ENROLLED_$DEVICE"
if [ "$DEVICE" = room-a ]; then
  until [ "$(sqlite3 "$STRATUM_CORE_AGENT_DB" 'SELECT label FROM device_label' 2>/dev/null || true)" = pilot ]; do
    sleep 1
  done
  old_key=$(sqlite3 "$STRATUM_CORE_AGENT_DB" 'SELECT token FROM enrollment')
  echo "CHECKED_$DEVICE"
  until [ "$(systemctl show stratum-agent -p ExecMainStatus --value)" = 77 ]; do sleep 1; done
  systemctl is-failed --quiet stratum-agent
  stty -echo
  echo "REVOKED_$DEVICE"
  IFS= read -rs invitation
  printf '%s\n' "$invitation" | agent agent-reissue
  unset invitation
  systemctl restart stratum-agent
  systemctl is-active --quiet stratum-agent
  if denial=$(STRATUM_CORE_AGENT_TOKEN="$old_key" agent agent-once 2>&1); then exit 35; fi
  case "$denial" in
    *'Status(401)'*) ;;
    *) printf '%s\n' "$denial"; exit 36 ;;
  esac
  unset old_key
  echo "REISSUED_$DEVICE"
  until [ "$(sqlite3 "$STRATUM_CORE_AGENT_DB" 'SELECT label FROM device_label')" = restored ]; do sleep 1; done
else
  [ "$(sqlite3 "$STRATUM_CORE_AGENT_DB" "SELECT count(*) FROM sqlite_master WHERE name='device_label'")" = 0 ]
  echo "CHECKED_$DEVICE"
  until [ "$(sqlite3 "$STRATUM_CORE_AGENT_DB" 'SELECT label FROM device_label' 2>/dev/null || true)" = after-revocation ]; do
    sleep 1
  done
  systemctl is-active --quiet stratum-agent
fi
echo "VERIFIED_$DEVICE"
