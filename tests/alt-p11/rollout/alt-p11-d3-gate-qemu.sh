#!/usr/bin/env bash
# Reuse a *copy* of the successful D2 disposable consumer disk, not any live system.
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P)
target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D2_CONSUMER_DISK:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}")
early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
(( EUID != 0 ))
for file in "$seed" "$kernel" "$early"; do [[ $file == "$target/"* && -f $file ]]; done
work=$(mktemp -d "$target/alt-p11-d3-gate.XXXXXX")
printf 'D3 gate evidence: %s\n' "$work"
cp --reflink=auto --sparse=always "$seed" "$work/root.ext4"
chmod 600 "$work/root.ext4"
cat > "$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'D3_GATE_QEMU_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
debugfs -w -R 'rm /opt/offline-plan' "$work/root.ext4"
debugfs -w -R "write $repo/tests/alt-p11/rollout/alt-p11-d3-gate-case.sh /opt/offline-plan" "$work/root.ext4"
debugfs -w -R 'set_inode_field /opt/offline-plan mode 0100755' "$work/root.ext4"
debugfs -w -R 'rm /opt/plan-poweroff' "$work/root.ext4"
debugfs -w -R "write $work/poweroff /opt/plan-poweroff" "$work/root.ext4"
debugfs -w -R 'set_inode_field /opt/plan-poweroff mode 0100755' "$work/root.ext4"
debugfs -w -R "write $repo/core/rollout.py /opt/rollout.py" "$work/root.ext4"
debugfs -w -R "write $repo/core/test_rollout.py /opt/test_rollout.py" "$work/root.ext4"
timeout 360 qemu-system-x86_64 -machine accel=tcg -cpu max -m 2048 -smp 2 -display none -serial stdio -monitor none -nic none -no-reboot -kernel "$kernel" -initrd "$early" -drive "file=$work/root.ext4,if=virtio,format=raw" -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet' | tee "$work/serial.log"
grep -aFq 'D3_GATE_QEMU_EXIT=0' "$work/serial.log"
grep -aFq 'PASS: offline preflight created no task' "$work/serial.log"
grep -aFq 'PASS: actual denied canary' "$work/serial.log"
