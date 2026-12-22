#!/usr/bin/env bash
# Convert a prepared stock systemd+Bwrap B1 fixture to a genuine ext4 root.
set -euo pipefail
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P)
seed=$(realpath -e -- "${1:?specify the local B1 QEMU fixture directory}")
store=$(realpath -e -- "${STRATUM_ALT_PODMAN_STORE:?specify project-local Podman store}")
[[ $seed == "$repo"/core/target/alt-p11-vm.* && $store == "$repo"/core/target/* ]]
[[ -f $seed/vmlinuz && -f $seed/root/etc/systemd/system/alt-p11-module-contract.service ]]
(( EUID != 0 ))
work=$(mktemp -d "$repo/core/target/alt-p11-disk.XXXXXX")
export TMPDIR="$store/tmp" XDG_RUNTIME_DIR="$store/xdg" XDG_CONFIG_HOME="$store/cfg"
shopt -s nullglob
configs=("$seed"/root/boot/config-*)
(( ${#configs[@]} == 1 ))
release=${configs[0]##*/config-}
grep -Fxq 'CONFIG_EXT4_FS=y' "${configs[0]}"
root="$work/root"
cp -a --reflink=auto "$seed/root" "$root"
truncate -s 1536M "$work/root.ext4"
fakeroot -- bash -euc '
  chown -hR 0:0 -- "$1"
  mkfs.ext4 -q -F -d "$1" "$2"
' _ "$root" "$work/root.ext4"

early="$work/early"
mkdir -p "$early"/{dev,proc,sys,newroot,bin,usr/lib64,drivers}
ln -s usr/lib64 "$early/lib64"
for bin in usr/bin/bash5 usr/bin/mount usr/bin/sleep usr/bin/kmod usr/sbin/switch_root; do
  cp -L -- "$seed/root/$bin" "$early/bin/${bin##*/}"
done
ln -s bash5 "$early/bin/bash"
ln -s kmod "$early/bin/insmod"
# Copy native ALT library files as installed; no host userspace goes into the guest.
cp -a --reflink=auto "$seed/root/usr/lib64/." "$early/usr/lib64/"
podman --root "$store/root" --runroot "$store/run" --storage-driver=vfs run \
  --rm --pull=never --network=none localhost/stratum-b1-bwrap-systemd bash -ec '
    cd "/lib/modules/$1/kernel/drivers"
    tar -cf - virtio/{virtio,virtio_ring,virtio_pci_legacy_dev,virtio_pci_modern_dev,virtio_pci}.ko.zst block/virtio_blk.ko.zst
  ' _ "$release" | tar -xf - -C "$early/drivers"
for name in virtio_ring virtio virtio_pci_modern_dev virtio_pci_legacy_dev virtio_pci virtio_blk; do
  path="$early/drivers/virtio/$name.ko.zst"
  if [[ $name == virtio_blk ]]; then path="$early/drivers/block/$name.ko.zst"; fi
  zstd -dc -- "$path" > "$early/$name.ko"
done
cat > "$early/init" <<'INIT'
#!/bin/bash
set -eu
export PATH=/bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
for driver in virtio_ring virtio virtio_pci_modern_dev virtio_pci_legacy_dev virtio_pci virtio_blk; do
  insmod "/$driver.ko"
done
for _ in {1..50}; do [[ -b /dev/vda ]] && break; sleep .1; done
mount -t ext4 /dev/vda /newroot
printf 'STRATUM_DISK_ROOT=/dev/vda:ext4\n'
exec switch_root /newroot /lib/systemd/systemd --unit=multi-user.target
INIT
chmod +x "$early/init"
(cd "$early"; find . -print0 | cpio --quiet --null -o -H newc --owner=0:0 | gzip -1) > "$work/early.gz"
timeout 180 qemu-system-x86_64 -machine accel=tcg -cpu max -m 1536 -smp 2 \
  -display none -serial stdio -monitor none -nic none -no-reboot \
  -kernel "$seed/vmlinuz" -initrd "$work/early.gz" \
  -drive "file=$work/root.ext4,if=virtio,format=raw" \
  -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet' | tee "$work/serial.log"
grep -Fxq 'STRATUM_DISK_ROOT=/dev/vda:ext4' <(tr -d '\r' < "$work/serial.log")
grep -Fxq 'STRATUM_ALT_VM_EXIT=0' <(tr -d '\r' < "$work/serial.log")
if grep -Fq 'Kernel panic' "$work/serial.log"; then exit 1; fi
printf 'Disk-backed ALT serial log: %s\n' "$work/serial.log"
