#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P);target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_FLEET:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}");early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
corebin=$(realpath -e "${STRATUM_ALT_D3_UPDATE_CORE:?}");fixture=$(realpath -e "${STRATUM_ALT_D3_V2_REPO:?}")
(( EUID != 0 ));for item in "$seed" "$kernel" "$early" "$corebin" "$fixture";do [[ $item == "$target/"* ]];done
work=$(mktemp -d "$target/alt-p11-btrfs-root.XXXXXX");echo "Btrfs root evidence: $work"
data="$work/btrfs-root.raw";[[ ! -e $data ]];truncate -s 4G "$data";mkfs.btrfs -f -K -m single -d single "$data" >/dev/null
pkg="$fixture/noarch/RPMS.classic/stratum-rollout-fixture-2.0-alt1.noarch.rpm";sha256sum "$pkg"|cut -d' ' -f1 >"$work/rpm-sha256";cp -- "$fixture/FINGERPRINT" "$work/fingerprint"
cat > "$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'BTRFS_ROOT_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
for role in builder rescue;do
  file="$work/$role.ext4";cp --reflink=auto --sparse=always "$seed/test.ext4" "$file";chmod 600 "$file"
  for item in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "rm $item" "$file";done
  if [[ $role == builder ]];then casefile="$repo/tests/alt-p11/rollout/alt-p11-btrfs-root-build-case.sh";else casefile="$repo/tests/alt-p11/rollout/alt-p11-btrfs-root-rescue-case.sh";fi
  debugfs -w -R "write $casefile /opt/fleet-case" "$file"
  debugfs -w -R "write $work/poweroff /opt/fleet-poweroff" "$file"
  debugfs -w -R "write $repo/core/tests/btrfs_snapshot_experiment.py /opt/btrfs_snapshot_experiment.py" "$file"
  for item in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "set_inode_field $item mode 0100755" "$file";done
  if [[ $role == builder ]];then
    for pair in "$repo/tests/alt-p11/rollout/alt-p11-btrfs-root-update-case.sh:/opt/root-update-case" "$corebin:/opt/preflight-core" "$pkg:/opt/root-update-rpm" "$fixture/public.asc:/opt/root-update-public" "$work/fingerprint:/opt/root-update-fingerprint" "$work/rpm-sha256:/opt/root-update-sha256";do
      debugfs -w -R "write ${pair%:*} ${pair##*:}" "$file"
    done
    debugfs -w -R "set_inode_field /opt/preflight-core mode 0100755" "$file"
    if [[ ${STRATUM_ALT_BTRFS_HELPER:-0} == 1 ]];then
      helper=$(realpath -e "${STRATUM_ALT_BTRFS_HELPER_BIN:?}")
      issuer=$(realpath -e "${STRATUM_ALT_BTRFS_ISSUER_BIN:?}")
      [[ $helper == "$target/"* && $issuer == "$target/"* ]]
      debugfs -w -R "write $helper /opt/btrfs-helper" "$file"
      debugfs -w -R "write $issuer /opt/btrfs-receipt-fixture" "$file"
      for item in /opt/btrfs-helper /opt/btrfs-receipt-fixture;do debugfs -w -R "set_inode_field $item mode 0100755" "$file";done
    fi
  fi
done
# Append an isolated initramfs overlay with same vendor modules + Btrfs mount.
mkdir "$work/early-overlay"
module_root=/lib/modules/6.12.120-6.12-alt1/kernel
for module in crypto/xor lib/raid6/raid6_pq lib/libcrc32c fs/btrfs/btrfs;do
  name=${module##*/}
  debugfs -R "dump $module_root/$module.ko.zst $work/$name.ko.zst" "$seed/test.ext4"
  zstd -q -d -c "$work/$name.ko.zst" >"$work/early-overlay/$name.ko"
done
cat > "$work/early-overlay/init" <<'INIT'
#!/bin/bash
set -eu
export PATH=/bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
for driver in virtio_ring virtio virtio_pci_modern_dev virtio_pci_legacy_dev virtio_pci virtio_blk xor raid6_pq libcrc32c btrfs;do
    insmod "/$driver.ko"
done
for _ in {1..50};do [[ -b /dev/vda ]]&&break;sleep .1;done
subvol=@
case "$(</proc/cmdline)" in *stratum_btrfs_phase=restored*)subvol=restored-root;;esac
mount -t btrfs -o "subvol=$subvol" /dev/vda /newroot
printf 'STRATUM_DISK_ROOT=/dev/vda:btrfs:%s\n' "$subvol"
exec switch_root /newroot /lib/systemd/systemd --unit=multi-user.target
INIT
chmod 0755 "$work/early-overlay/init"
(cd "$work/early-overlay";find . -print0|cpio --null -o -H newc --owner=0:0 2>/dev/null)|gzip -c >"$work/overlay.gz"
cat "$early" "$work/overlay.gz" >"$work/btrfs-early.gz"
run(){
  local phase=$1 initrd=$2 rootdisk=$3 append=$4;shift 4
  echo "RUN: $phase"
  timeout 300 qemu-system-x86_64 -machine accel=tcg -cpu max -display none -serial stdio -monitor none -no-reboot -kernel "$kernel" -initrd "$initrd" -append "console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_d3_helper_fixture=1 $append" -m 1536 -smp 2 -drive "file=$rootdisk,if=virtio,format=raw" -nic none "$@" >"$work/$phase.serial.log" 2>&1
  grep -aF 'BTRFS_ROOT_EXIT=0' "$work/$phase.serial.log"
  grep -aF 'Power down' "$work/$phase.serial.log"
}
run builder "$early" "$work/builder.ext4" '' -drive "file=$data,if=virtio,format=raw"
grep -aF 'PASS: dedicated ALT Btrfs' "$work/builder.serial.log"
marker="";[[ ${STRATUM_ALT_BTRFS_HELPER:-0} != 1 ]]||marker="stratum_btrfs_helper_fixture=1"
run update "$work/btrfs-early.gz" "$data" "stratum_btrfs_phase=update $marker"
grep -aF 'PASS: Btrfs root @ snapshot' "$work/update.serial.log"
run rescue "$early" "$work/rescue.ext4" '' -drive "file=$data,if=virtio,format=raw"
grep -aF 'PASS: offline rescue created' "$work/rescue.serial.log"
run restored "$work/btrfs-early.gz" "$data" "stratum_btrfs_phase=restored $marker"
grep -aF 'PASS: restored Btrfs root booted' "$work/restored.serial.log"
if [[ ${STRATUM_ALT_BTRFS_HELPER:-0} == 1 ]];then
  grep -aF 'PASS: Btrfs helper denied tampered generation and wrong snapshot, genuine receipt applied' "$work/update.serial.log"
  grep -aF 'PASS: pre-update Btrfs receipt matches booted restored lineage' "$work/restored.serial.log"
fi
echo "PASS: ALT Btrfs root update and separate offline restored-root boot (disposable VM): $work"
