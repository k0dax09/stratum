#!/usr/bin/env bash
# Disposable genuine disk-backed ALT p11 fresh-install package test.
set -euo pipefail
umask 077
[[ $# == 0 || ($# == 1 && $1 == --pg-profile=compact) ]] || exit 2
compact_arg=
if [[ $# == 1 ]]; then compact_arg=' stratum_pg_compact=1'; fi
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P)
target="$repo/core/target"
kernel=$(realpath -e -- "${STRATUM_ALT_QEMU_KERNEL:?existing packaged ALT p11 kernel}")
early=$(realpath -e -- "${STRATUM_ALT_QEMU_EARLY:?matching tested ALT disk early.gz}")
archive=$(realpath -e -- "${STRATUM_ALT_INSTALL_ARCHIVE:?native ALT fresh reinstall archive}")
(( EUID != 0 ))
for path in "$kernel" "$early" "$archive"; do [[ $path == "$target/"* ]]; done
[[ -f $kernel && -f $early && -f $archive ]]
work=$(mktemp -d "$target/alt-p11-pg-fresh.XXXXXX")
printf 'Fresh install VM evidence directory: %s\n' "$work"
root="$work/root"
mkdir "$root"
if [[ -n ${STRATUM_ALT_ROOTFS:-} ]]; then
  rootfs=$(realpath -e -- "$STRATUM_ALT_ROOTFS")
  [[ $rootfs == "$target/"* && -f $rootfs ]]
  tar --no-same-owner -xpf "$rootfs" -C "$root"
else
  store=$(realpath -e -- "${STRATUM_ALT_PODMAN_STORE:?project-local offline Podman store}")
  [[ $store == "$target/"* && -d $store ]]
  export TMPDIR="$store/tmp" XDG_RUNTIME_DIR="$store/xdg" XDG_CONFIG_HOME="$store/cfg"
  pod() { podman --root "$store/root" --runroot "$store/run" --storage-driver=vfs "$@"; }
  id=$(pod create --pull=never --network=none localhost/stratum-d1-pg-p11 /bin/bash)
  cleanup() { if [[ -n ${id:-} ]]; then pod rm "$id" >/dev/null; fi; }
  trap cleanup EXIT
  pod export "$id" | tar --no-same-owner -xpf - -C "$root"
  pod rm "$id" >/dev/null
  id=
fi
grep -Eq '^ALT_BRANCH_ID="?p11"?$' "$root/etc/os-release"
for bin in initdb pg_ctl pg_dump pg_restore psql openssl curl jq; do [[ -x "$root/usr/bin/$bin" ]]; done
mkdir -p "$root"/{opt,tmp,run} "$root/etc/systemd/system/multi-user.target.wants"
install -m 600 "$archive" "$root/opt/stratum-release.tar.gz"
install -m 755 "$repo/tests/alt-p11/storage/alt-p11-pg-fresh-case.sh" "$root/opt/stratum-install-case"
cat > "$root/opt/pg-fresh-poweroff" <<'GUEST'
#!/usr/bin/env bash
set -eu
printf 'STRATUM_PG_FRESH_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
chmod 755 "$root/opt/stratum-install-case" "$root/opt/pg-fresh-poweroff"
cat > "$root/etc/systemd/system/stratum-pg-fresh-test.service" <<'UNIT'
[Unit]
Description=Disposable Stratum PostgreSQL Fresh Install Acceptance
After=network.target

[Service]
Type=oneshot
ExecStart=/opt/stratum-install-case
ExecStopPost=+/opt/pg-fresh-poweroff
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=420
UNIT
ln -s ../stratum-pg-fresh-test.service "$root/etc/systemd/system/multi-user.target.wants/stratum-pg-fresh-test.service"
for unit in serial-getty@ttyS0.service getty@tty1.service systemd-vconsole-setup.service; do
  ln -sf /dev/null "$root/etc/systemd/system/$unit"
done
# Export contents are root-owned in the disk, with a single dedicated scratch owner.
# The host remains unprivileged throughout this fake metadata operation.
chmod 755 "$root" "$root/opt" "$root/run"
chmod 1777 "$root/tmp"
truncate -s 2048M "$work/root.ext4"
fakeroot -- bash -euc '
  chown -hR 0:0 -- "$1"
  chown -hR 46:46 -- "$1/var/lib/pgsql"
  if [[ -d "$1/var/log/postgres" ]]; then chown -hR 46:46 -- "$1/var/log/postgres"; fi
  mkfs.ext4 -q -F -d "$1" "$2"
' _ "$root" "$work/root.ext4"

timeout 540 qemu-system-x86_64 -machine accel=tcg -cpu max -m 2048 -smp 2 \
  -display none -serial stdio -monitor none -nic none -no-reboot \
  -kernel "$kernel" -initrd "$early" -drive "file=$work/root.ext4,if=virtio,format=raw" \
  -append "console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet$compact_arg" | tee "$work/serial.log"
serial=$(tr -d '\r' < "$work/serial.log")
grep -Fxq 'STRATUM_DISK_ROOT=/dev/vda:ext4' <<<"$serial"
grep -Eq 'STRATUM_PG_FRESH_ENV=ALT-p11:.*:ext4:systemd$' <<<"$serial"
grep -Eq 'STRATUM_PG_FRESH_EXIT=0$' <<<"$serial"
grep -Fq 'PASS: fresh PostgreSQL server service and read-only agent' <<<"$serial"
if [[ -n $compact_arg ]]; then grep -Fq 'PASS: installed compact PostgreSQL profile' <<<"$serial"; fi
! grep -Fq 'Kernel panic' <<<"$serial"
printf 'Verified QEMU fresh PostgreSQL install: %s\n' "$work/serial.log"
