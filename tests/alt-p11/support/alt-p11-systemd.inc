# Sourced by the host QEMU runner for --systemd only.
alt_install_systemd_fixture() {
  local root=$1 units="$1/etc/systemd/system"
  mkdir -p "$units/multi-user.target.wants" "$root/usr/local/bin" "$root/etc/stratum"
  install -m 755 "$binary" "$root/usr/local/bin/stratum-core"
  install -m 755 "$repo/core/bin/stratumctl" "$root/usr/local/bin/stratumctl"
  install -m 755 "$repo/tests/alt-p11/support/alt-p11-systemd-run.sh" "$root/usr/local/bin/stratum-systemd-test"
  cp -- "$repo/core/deploy/"stratum-{agent,server}.service "$units/"
  sed -e 's/StateDirectory=stratum-agent$/StateDirectory=stratum-agent-second/' \
      -e 's@/var/lib/stratum-agent/device.sqlite@/var/lib/stratum-agent-second/device.sqlite@' \
      -e 's@/etc/stratum/agent.env@/etc/stratum/agent-second.env@' \
      "$units/stratum-agent.service" > "$units/stratum-agent-second.service"
  printf '%s\n' 'stratum-server:x:611:611:Stratum server:/var/lib/stratum-server:/sbin/nologin' \
      'stratum-agent:x:612:612:Stratum agent:/var/lib/stratum-agent:/sbin/nologin' >> "$root/etc/passwd"
  printf '%s\n' 'stratum-server:x:611:' 'stratum-agent:x:612:' >> "$root/etc/group"
  cat > "$units/stratum-systemd-test.service" <<'UNIT'
[Unit]
Description=Stratum systemd acceptance test
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/stratum-systemd-test
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=120
UNIT
  ln -s ../stratum-systemd-test.service "$units/multi-user.target.wants/stratum-systemd-test.service"
  for unit in serial-getty@ttyS0.service getty@tty1.service systemd-vconsole-setup.service; do
    ln -sf /dev/null "$units/$unit"
  done
}
