#!/usr/bin/env bash
# Guest-only D3 exact installer boundary acceptance.
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P)
target="$repo/core/target"
base_root=$(realpath -e "${STRATUM_ALT_MIN_ROOT:?}")
fixture=$(realpath -e "${STRATUM_ALT_D3_REPO:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}")
early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
fp=${STRATUM_ALT_D3_FP:?}
(( EUID != 0 ))
[[ $fp =~ ^[0-9A-Fa-f]{40}$ ]]
for path in "$base_root" "$fixture" "$kernel" "$early"; do [[ $path == "$target/"* ]]; done
work=$(mktemp -d "$target/alt-p11-d3-helper.XXXXXX")
printf 'D3 helper evidence: %s\n' "$work"
root="$work/root"
mkdir "$root"
tar -C "$base_root" --exclude='./opt/stratum' --exclude='./etc/systemd/system/alt-p11-module-contract.service' --exclude='./etc/systemd/system/multi-user.target.wants/alt-p11-module-contract.service' -cf - . | tar --no-same-owner -xpf - -C "$root"
mkdir -p "$root"/{opt,tmp,run} "$root/etc/systemd/system/multi-user.target.wants"
mkdir "$root/opt/d3-fixture-repo"
cp -R -- "$fixture/." "$root/opt/d3-fixture-repo/"
printf '%s\n' "$fp" > "$root/opt/expected-fingerprint"
helper=$(realpath -e "${STRATUM_ALT_D3_HELPER:?}")
[[ $helper == "$target/"* && -f $helper ]]
install -m 0755 "$helper" "$root/opt/d3-package-helper"
install -m 0755 "$repo/tests/alt-p11/rollout/alt-p11-d3-helper-case.sh" "$root/opt/d3-snapshot-case"
cat > "$root/opt/d3-poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'D3_HELPER_QEMU_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
chmod 755 "$root/opt/d3-poweroff"
cat > "$root/etc/systemd/system/stratum-d3-case.service" <<'UNIT'
[Unit]
Description=Disposable Stratum installer boundary test
After=network.target
[Service]
Type=oneshot
ExecStart=/opt/d3-snapshot-case
ExecStopPost=+/opt/d3-poweroff
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=240
UNIT
ln -sf ../stratum-d3-case.service "$root/etc/systemd/system/multi-user.target.wants/stratum-d3-case.service"
for unit in serial-getty@ttyS0.service getty@tty1.service systemd-vconsole-setup.service; do ln -sf /dev/null "$root/etc/systemd/system/$unit"; done
chmod 755 "$root" "$root/opt" "$root/run"
chmod 1777 "$root/tmp"
truncate -s 1536M "$work/base.ext4"
FAKEROOTDONTTRYCHOWN=1 fakeroot -- bash -euc 'chown -hR 0:0 -- "$1"; mkfs.ext4 -q -F -d "$1" "$2"' _ "$root" "$work/base.ext4"
timeout 360 qemu-system-x86_64 -machine accel=tcg -cpu max -m 1536 -smp 2 -display none -serial stdio -monitor none -nic none -no-reboot -kernel "$kernel" -initrd "$early" -drive "file=$work/base.ext4,if=virtio,format=raw" -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_d3_helper_fixture=1' | tee "$work/serial.log"
grep -aFq 'D3_HELPER_QEMU_EXIT=0' "$work/serial.log"
grep -aFq 'PASS: agent UID cannot install RPM directly' "$work/serial.log"
grep -aFq 'PASS: socket rejects other UID' "$work/serial.log"
grep -aFq 'PASS: nonroot agent UID installs only' "$work/serial.log"
