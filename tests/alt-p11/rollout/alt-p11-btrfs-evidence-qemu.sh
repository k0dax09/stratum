#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P);target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_FLEET:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}");early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
image=$(realpath -e "${STRATUM_ALT_BTRFS_ROOT_EVIDENCE:?}");binary=$(realpath -e "${STRATUM_ALT_BTRFS_EVIDENCE_BIN:?}")
(( EUID != 0 ));for item in "$seed" "$kernel" "$early" "$image" "$binary";do [[ $item == "$target/"* ]];done
work=$(mktemp -d "$target/alt-p11-btrfs-evidence.XXXXXX");echo "Btrfs receipt evidence: $work"
file="$work/test.ext4";cp --reflink=auto --sparse=always "$seed/test.ext4" "$file";chmod 600 "$file"
proof="$work/proof.raw";cp --reflink=auto --sparse=always "$image" "$proof";chmod 400 "$proof";sha256sum "$proof" >"$work/proof.sha256"
cat > "$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'BTRFS_EVIDENCE_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
for item in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "rm $item" "$file";done
debugfs -w -R "write $repo/tests/alt-p11/rollout/alt-p11-btrfs-evidence-case.sh /opt/fleet-case" "$file"
debugfs -w -R "write $work/poweroff /opt/fleet-poweroff" "$file"
debugfs -w -R "write $binary /opt/btrfs-evidence-fixture" "$file"
for item in /opt/fleet-case /opt/fleet-poweroff /opt/btrfs-evidence-fixture;do debugfs -w -R "set_inode_field $item mode 0100755" "$file";done
timeout 240 qemu-system-x86_64 -machine accel=tcg -cpu max -display none -serial stdio -monitor none -no-reboot -kernel "$kernel" -initrd "$early" -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_d3_helper_fixture=1' -m 896 -smp 1 -drive "file=$file,if=virtio,format=raw" -drive "file=$proof,if=virtio,format=raw,readonly=on" -nic none >"$work/test.serial.log" 2>&1
grep -aF 'BTRFS_EVIDENCE_EXIT=0' "$work/test.serial.log"
grep -aF 'Power down' "$work/test.serial.log"
grep -aF 'PASS: Btrfs kernel evidence' "$work/test.serial.log"
grep -aF 'PASS: read-only evidence disk' "$work/test.serial.log"
sha256sum -c "$work/proof.sha256"
