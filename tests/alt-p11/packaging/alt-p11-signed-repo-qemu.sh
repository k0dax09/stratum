#!/usr/bin/env bash
# Disposable ALT p11 signed repository builder.
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P)
target="$repo/core/target"
kernel=$(realpath -e -- "${STRATUM_ALT_QEMU_KERNEL:?existing packaged ALT p11 kernel}")
early=$(realpath -e -- "${STRATUM_ALT_QEMU_EARLY:?matching tested ALT disk early.gz}")
rpm_repo=$(realpath -e -- "${STRATUM_ALT_RPM_REPO:?APT-RPM repository assembled by core/deploy/rpm/repo.sh}")
(( EUID != 0 ))
for path in "$kernel" "$early" "$rpm_repo"; do [[ $path == "$target/"* ]]; done
[[ -f $kernel && -f $early && -d $rpm_repo ]]
work=$(mktemp -d "$target/alt-p11-signed-repo.XXXXXX")
printf 'RPM VM evidence directory: %s\n' "$work"
root="$work/root"
mkdir "$root"
if [[ -n ${STRATUM_ALT_ROOTFS:-} ]]; then
  rootfs=$(realpath -e -- "$STRATUM_ALT_ROOTFS")
  [[ $rootfs == "$target/"* && -f $rootfs ]]
  tar --no-same-owner -xpf "$rootfs" -C "$root"
else
  store=$(realpath -e -- "${STRATUM_ALT_PODMAN_STORE:?project-local offline Podman store}")
  [[ $store == "$target/"* && -d $store ]]
  pod() {
    TMPDIR="$store/tmp" XDG_RUNTIME_DIR="$store/xdg" XDG_CONFIG_HOME="$store/cfg" \
      podman --root "$store/root" --runroot "$store/run" --storage-driver=vfs "$@"
  }
  id=$(pod create --pull=never --network=none localhost/stratum-d1-pg-p11 /bin/bash)
  trap 'pod rm "$id" >/dev/null' EXIT
  pod export "$id" | tar --no-same-owner -xpf - -C "$root"
  pod rm "$id" >/dev/null
  trap - EXIT
fi
grep -Eq '^ALT_BRANCH_ID="?p11"?$' "$root/etc/os-release"
for bin in apt-get initdb pg_ctl pg_dump pg_restore psql openssl curl jq; do [[ -x "$root/usr/bin/$bin" ]]; done
mkdir -p "$root"/{opt,tmp,run} "$root/etc/systemd/system/multi-user.target.wants"
mkdir "$root/opt/stratum-repo"
cp -R -- "$rpm_repo/." "$root/opt/stratum-repo/"
chmod -R go-w "$root/opt/stratum-repo"
deps=$(realpath -e -- "${STRATUM_ALT_OFFLINE_DEPS:?}")
[[ $deps == "$target/"* && -d $deps ]]
mkdir "$root/opt/deps"
cp -- "$deps"/*.rpm "$root/opt/deps/"
install -m 755 "$repo/tests/alt-p11/packaging/alt-p11-signed-repo-case.sh" "$root/opt/stratum-install-case"
cat > "$root/opt/rpm-poweroff" <<'GUEST'
#!/usr/bin/env bash
set -eu
printf 'STRATUM_REPO_BUILD_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
chmod 755 "$root/opt/stratum-install-case" "$root/opt/rpm-poweroff"
cat > "$root/etc/systemd/system/stratum-rpm-test.service" <<'UNIT'
[Unit]
Description=Disposable Stratum Signed Repository Builder
After=network.target

[Service]
Type=oneshot
ExecStart=/opt/stratum-install-case
ExecStopPost=+/opt/rpm-poweroff
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=420
UNIT
ln -sf ../stratum-rpm-test.service "$root/etc/systemd/system/multi-user.target.wants/stratum-rpm-test.service"
for unit in serial-getty@ttyS0.service getty@tty1.service systemd-vconsole-setup.service; do
  ln -sf /dev/null "$root/etc/systemd/system/$unit"
done
# Export contents are root-owned in the disk, with a single dedicated scratch owner.
# The host remains unprivileged throughout this fake metadata operation.
chmod 755 "$root" "$root/opt" "$root/run"
chmod 1777 "$root/tmp"
truncate -s 2048M "$work/root.ext4"
FAKEROOTDONTTRYCHOWN=1 fakeroot -- bash -euc '
  chown -hR 0:0 -- "$1"
  chown -hR 46:46 -- "$1/var/lib/pgsql"
  if [[ -d "$1/var/log/postgres" ]]; then chown -hR 46:46 -- "$1/var/log/postgres"; fi
  mkfs.ext4 -q -F -d "$1" "$2"
' _ "$root" "$work/root.ext4"

timeout 540 qemu-system-x86_64 -machine accel=tcg -cpu max -m 2048 -smp 2 \
  -display none -serial stdio -monitor none -nic none -no-reboot \
  -kernel "$kernel" -initrd "$early" -drive "file=$work/root.ext4,if=virtio,format=raw" \
  -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet' | tee "$work/serial.log"
serial=$(tr -d '\r' < "$work/serial.log")
grep -Fxq 'STRATUM_DISK_ROOT=/dev/vda:ext4' <<<"$serial"
grep -Eq 'STRATUM_REPO_BUILD_EXIT=0$' <<<"$serial"
grep -Fq 'PASS: official bundle RPM signatures verified' <<<"$serial"
grep -Fq 'PASS: native ALT created signed indexed APT repository' <<<"$serial"
! grep -Fq 'Kernel panic' <<<"$serial"
printf 'Verified ALT QEMU signed repository build: %s\n' "$work/serial.log"

mkdir "$work/export"
debugfs -R "rdump /opt/signed-repo $work/export" "$work/root.ext4"
[[ -s $work/export/signed-repo/FINGERPRINT && -s $work/export/signed-repo/public.asc ]]
printf 'Signed repository: %s\n' "$work/export/signed-repo"
