#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P);target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_FLEET:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}");early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
(( EUID != 0 ));for item in "$seed" "$kernel" "$early";do [[ $item == "$target/"* ]];done
work=$(mktemp -d "$target/alt-p11-btrfs-lab.XXXXXX");echo "Btrfs QEMU evidence: $work"
file="$work/test.ext4";cp --reflink=auto --sparse=always "$seed/test.ext4" "$file";chmod 600 "$file"
# Format a newly allocated project-local file only; no block device or real partition.
data="$work/lab-btrfs.raw"
[[ ! -e $data ]];truncate -s 512M "$data"
mkfs.btrfs -f -K -m single -d single "$data" >/dev/null
cat > "$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'BTRFS_LAB_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
for item in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "rm $item" "$file";done
debugfs -w -R "write $repo/tests/alt-p11/rollout/alt-p11-btrfs-lab-case.sh /opt/fleet-case" "$file"
debugfs -w -R "write $work/poweroff /opt/fleet-poweroff" "$file"
debugfs -w -R "write $repo/core/tests/btrfs_snapshot_experiment.py /opt/btrfs_snapshot_experiment.py" "$file"
for item in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "set_inode_field $item mode 0100755" "$file";done
timeout 240 qemu-system-x86_64 -machine accel=tcg -cpu max -display none -serial stdio -monitor none -no-reboot -kernel "$kernel" -initrd "$early" -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_d3_helper_fixture=1' -m 896 -smp 1 -drive "file=$file,if=virtio,format=raw" -drive "file=$data,if=virtio,format=raw" -nic none >"$work/test.serial.log" 2>&1
grep -aF 'BTRFS_LAB_EXIT=0' "$work/test.serial.log"
grep -aF 'Power down' "$work/test.serial.log"
grep -aF 'PASS: ALT kernel Btrfs data-disk experiment' "$work/test.serial.log"
