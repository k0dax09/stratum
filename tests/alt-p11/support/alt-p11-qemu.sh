#!/usr/bin/env bash
# Boot the official ALT packager's Linux kernel, not the host kernel.
set -euo pipefail
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P)
binary=$(realpath -e -- "${1:?specify ALT-native x86_64 stratum-core binary}")
store=$(realpath -e -- "${STRATUM_ALT_PODMAN_STORE:?specify project-local Podman store}")
[[ $store == "$repo"/core/target/* && $binary == "$repo"/core/target/* && -x $binary ]]
(( EUID != 0 ))
image=${STRATUM_ALT_VM_IMAGE:-localhost/stratum-a2-kernel}
mode=${2:-}
if [[ $mode == --module-contract || $mode == --package-assess ]]; then
  image=localhost/stratum-b1-bwrap-systemd
  replies=$(realpath -e -- "${3:?specify static reply fixtures}")
  [[ $replies == "$repo"/core/target/* ]]
fi
if [[ $mode == --systemd ]]; then
  image=localhost/stratum-a2-systemd
  source "$repo/tests/alt-p11/support/alt-p11-systemd.inc"
fi
work=$(mktemp -d "$repo/core/target/alt-p11-vm.XXXXXX")
export TMPDIR="$store/tmp" XDG_RUNTIME_DIR="$store/xdg" XDG_CONFIG_HOME="$store/cfg"
pod() { podman --root "$store/root" --runroot "$store/run" --storage-driver=vfs "$@"; }
mkdir "$work/root"
cid=$(pod create --pull=never --network=none "$image" /bin/true)
trap 'pod rm "$cid" >/dev/null' EXIT
pod export "$cid" | tar --no-same-owner --exclude=dev --exclude=proc --exclude=sys \
  --exclude=run --exclude=tmp --exclude=etc/tcb --exclude=root \
  --exclude=var/cache/apt --exclude=var/lib/apt/lists --exclude=lib/modules -xf - -C "$work/root"
find "$work/root" -type d -exec chmod u+rwx {} \;
shopt -s nullglob
kernels=("$work/root"/boot/vmlinuz-*)
(( ${#kernels[@]} == 1 ))
kernel="$work/vmlinuz"
mv -- "${kernels[0]}" "$kernel"
mkdir -p "$work/root"/{dev,proc,sys,run,tmp,opt/stratum/core/target/debug,opt/stratum/core/tests,opt/stratum/core/bin}
install -m 755 "$binary" "$work/root/opt/stratum/core/target/debug/stratum-core"
install -m 755 "$repo/core/bin/stratumctl" "$work/root/opt/stratum/core/bin/"
install -m 644 "$repo/core/tests/"{cli.sh,alt-p11-packages.inc} "$work/root/opt/stratum/core/tests/"
if [[ $mode == --systemd ]]; then alt_install_systemd_fixture "$work/root"; fi
if [[ $mode == --module-contract || $mode == --package-assess ]]; then
  mkdir -p "$work/root/opt/stratum/reply-fixtures"
  if [[ $mode == --package-assess ]]; then
    install -m 755 "$replies/package_assess" "$work/root/opt/stratum/reply-fixtures/"
    install -m 644 "$repo/core/modules/package-assess/manifest.json" "$work/root/opt/stratum/reply-fixtures/"
    install -m 644 "$repo/core/tests/package-assess.sh" "$work/root/opt/stratum/core/tests/"
  else
  install -m 755 "$replies/"{ok,wrong-payload,wrong-protocol,malformed,oversized,flood,slow} "$work/root/opt/stratum/reply-fixtures/"
  install -m 644 "$repo/core/tests/module-contract.sh" "$work/root/opt/stratum/core/tests/"
  fi
  mkdir -p "$work/root/etc/systemd/system/multi-user.target.wants"
  install -m 644 "$repo/tests/alt-p11/modules/alt-p11-module-contract.service" "$work/root/etc/systemd/system/"
  printf "%s\n" "stratum-probe:x:613:613:Stratum test peer:/tmp:/sbin/nologin" >> "$work/root/etc/passwd"
  printf "%s\n" "stratum-probe:x:613:" >> "$work/root/etc/group"
  ln -s ../alt-p11-module-contract.service "$work/root/etc/systemd/system/multi-user.target.wants/"
  ln -sf /dev/null "$work/root/etc/systemd/system/serial-getty@ttyS0.service"
fi
cat > "$work/root/init" <<'INIT'
#!/bin/bash
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs -o mode=1777 tmpfs /tmp
ip link set lo up
uname -r
grep -E '^(ID|VERSION_ID|ALT_BRANCH_ID)=' /etc/os-release
if [[ -x /usr/local/bin/stratum-systemd-test || -f /etc/systemd/system/alt-p11-module-contract.service ]]; then exec /lib/systemd/systemd --unit=multi-user.target; fi
cd /opt/stratum/core
rc=0
setpriv --reuid=1000 --regid=1000 --clear-groups env -i PATH="$PATH" HOME=/tmp TMPDIR=/tmp \
  bash tests/cli.sh --alt-p11-packages || rc=$?
printf 'STRATUM_ALT_VM_EXIT=%s\n' "$rc"
exec python3 -c 'import ctypes, os; os.sync(); libc = ctypes.CDLL(None, use_errno=True); libc.reboot(0x4321fedc); raise OSError(ctypes.get_errno(), "guest poweroff failed")'
INIT
chmod 755 "$work/root/init"
if [[ ( $mode == --module-contract || $mode == --package-assess ) && ${STRATUM_ALT_VM_PREPARE_ONLY:-0} == 1 ]]; then
  printf "Module test disk seed: %s\n" "$work"
  exit 0
fi
(cd "$work/root"; find . -print0 | cpio --quiet --null -o -H newc --owner=0:0 | gzip -1) > "$work/initramfs.gz"
timeout 180 qemu-system-x86_64 -machine accel=tcg -cpu max -m 2048 -smp 2 \
  -display none -serial stdio -monitor none -nic none -no-reboot \
  -kernel "$kernel" -initrd "$work/initramfs.gz" \
  -append 'console=ttyS0 rdinit=/init panic=1 quiet' | tee "$work/serial.log"
grep -Fxq 'STRATUM_ALT_VM_EXIT=0' <(tr -d '\r' < "$work/serial.log")
if grep -Fq 'Kernel panic' "$work/serial.log"; then exit 1; fi
printf 'VM serial log: %s\n' "$work/serial.log"
