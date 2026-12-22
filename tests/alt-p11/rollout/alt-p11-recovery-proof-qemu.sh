#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P);target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_FLEET:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}");early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
image=$(realpath -e "${STRATUM_ALT_BTRFS_ROOT_EVIDENCE:?}")
btrfs_early=$(realpath -e "${STRATUM_ALT_BTRFS_EARLY:?}")
issuer=$(realpath -e "${STRATUM_ALT_BTRFS_ISSUER_BIN:?}");verifier=$(realpath -e "${STRATUM_ALT_RECOVERY_PROOF_BIN:?}")
(( EUID != 0 ));for item in "$seed" "$kernel" "$early" "$image" "$btrfs_early" "$issuer" "$verifier";do [[ $item == "$target/"* ]];done
health=""
if [[ -n ${STRATUM_ALT_RECOVERY_HEALTH_BIN:-} ]];then
    health=$(realpath -e "$STRATUM_ALT_RECOVERY_HEALTH_BIN");[[ $health == "$target/"* ]]
fi
work=$(mktemp -d "$target/alt-p11-recovery-proof.XXXXXX");echo "Recovery proof QEMU evidence: $work"
file="$work/prepare.ext4";cp --reflink=auto --sparse=always "$seed/test.ext4" "$file";chmod 600 "$file"
data="$work/restored.raw";cp --reflink=auto --sparse=always "$image" "$data";chmod 600 "$data"
for item in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "rm $item" "$file";done
cat > "$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'RECOVERY_PROOF_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
# Existing restored-root has BTRFS_ROOT_EXIT poweroff wrapper, which stays intact.
for pair in "$repo/tests/alt-p11/rollout/alt-p11-recovery-proof-prepare-case.sh:/opt/fleet-case" "$work/poweroff:/opt/fleet-poweroff" "$repo/tests/alt-p11/rollout/alt-p11-recovery-proof-boot-case.sh:/opt/proof-case" "$issuer:/opt/issuer" "$verifier:/opt/proof-verifier";do debugfs -w -R "write ${pair%:*} ${pair##*:}" "$file";done
for item in /opt/fleet-case /opt/fleet-poweroff /opt/proof-case /opt/issuer /opt/proof-verifier;do debugfs -w -R "set_inode_field $item mode 0100755" "$file";done
if [[ -n $health ]];then
    debugfs -w -R "write $health /opt/health-verifier" "$file"
    debugfs -w -R "set_inode_field /opt/health-verifier mode 0100755" "$file"
fi
boot=(-machine accel=tcg -cpu max -display none -serial stdio -monitor none -no-reboot -kernel "$kernel" -m 1536 -smp 2 -nic none)
timeout 240 qemu-system-x86_64 "${boot[@]}" -initrd "$early" -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_d3_helper_fixture=1' -drive "file=$file,if=virtio,format=raw" -drive "file=$data,if=virtio,format=raw" > "$work/prepare.serial.log" 2>&1
grep -aF 'RECOVERY_PROOF_EXIT=0' "$work/prepare.serial.log"
grep -aF 'PASS: fixture key and exact expiring challenge' "$work/prepare.serial.log"
timeout 240 qemu-system-x86_64 "${boot[@]}" -initrd "$btrfs_early" -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_d3_helper_fixture=1 stratum_btrfs_phase=restored stratum_btrfs_helper_fixture=1' -drive "file=$data,if=virtio,format=raw" > "$work/restored.serial.log" 2>&1
grep -aF 'BTRFS_ROOT_EXIT=0' "$work/restored.serial.log"
grep -aF 'PASS: Ed25519 recovery proof verified' "$work/restored.serial.log"
grep -aF 'PASS: actual restored root signed exact challenge' "$work/restored.serial.log"
grep -aF 'Power down' "$work/restored.serial.log"

if [[ -n $health ]];then
    grep -aF 'PASS: fresh Ed25519 health observation verified' "$work/restored.serial.log"
    grep -aF 'PASS: actual fresh root health signed independently' "$work/restored.serial.log"
fi
