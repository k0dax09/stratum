#!/usr/bin/env bash
# Demonstrate manual offline QEMU overlay restoration, not automatic Stratum rollback.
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
work=$(mktemp -d "$target/alt-p11-d3-snapshot.XXXXXX")
printf 'D3 snapshot evidence: %s\n' "$work"
root="$work/root"
mkdir "$root"
tar -C "$base_root" --exclude='./opt/stratum' --exclude='./etc/systemd/system/alt-p11-module-contract.service' --exclude='./etc/systemd/system/multi-user.target.wants/alt-p11-module-contract.service' -cf - . | tar --no-same-owner -xpf - -C "$root"
mkdir -p "$root"/{opt,tmp,run} "$root/etc/systemd/system/multi-user.target.wants"
mkdir "$root/opt/d3-fixture-repo"
cp -R -- "$fixture/." "$root/opt/d3-fixture-repo/"
printf '%s\n' "$fp" > "$root/opt/expected-fingerprint"
printf 'BASELINE\n' > "$root/opt/d3-baseline"
install -m 0755 "$repo/tests/alt-p11/rollout/alt-p11-d3-snapshot-case.sh" "$root/opt/d3-snapshot-case"
cat > "$root/opt/d3-poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'D3_SNAPSHOT_QEMU_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
chmod 755 "$root/opt/d3-poweroff"
cat > "$root/etc/systemd/system/stratum-d3-case.service" <<'UNIT'
[Unit]
Description=Disposable Stratum snapshot test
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
chmod 400 "$work/base.ext4"
sha256sum "$work/base.ext4" > "$work/base.sha256"
for mode in apply restore; do
  qemu-img create -f qcow2 -F raw -b "$work/base.ext4" "$work/$mode.qcow2"
  qemu-img info --backing-chain --output=json "$work/$mode.qcow2" > "$work/$mode.chain.json"
  timeout 360 qemu-system-x86_64 -machine accel=tcg -cpu max -m 1536 -smp 2 -display none -serial stdio -monitor none -nic none -no-reboot -kernel "$kernel" -initrd "$early" -drive "file=$work/$mode.qcow2,if=virtio,format=qcow2" -append "console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_d3_mode=$mode" | tee "$work/$mode.serial.log"
  grep -aFq 'D3_SNAPSHOT_QEMU_EXIT=0' "$work/$mode.serial.log"
  grep -aFq 'Power down' "$work/$mode.serial.log"
  case $mode in
    apply) grep -aFq 'PASS: changed overlay' "$work/$mode.serial.log";;
    restore) grep -aFq 'PASS: restored overlay' "$work/$mode.serial.log";;
  esac
  sha256sum -c "$work/base.sha256"
done
printf 'PASS: manual QEMU snapshot recovery, immutable base and independent overlays: %s\n' "$work"
