#!/usr/bin/env bash
# Disposable genuine disk-backed ALT p11 boot. Reads, but never changes, seed artifacts.
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P)
target="$repo/core/target"
store=$(realpath -e -- "${STRATUM_ALT_PODMAN_STORE:?project-local offline Podman store}")
kernel=$(realpath -e -- "${STRATUM_ALT_QEMU_KERNEL:?existing packaged ALT p11 kernel}")
early=$(realpath -e -- "${STRATUM_ALT_QEMU_EARLY:?matching tested ALT disk early.gz}")
binary=$(realpath -e -- "${STRATUM_ALT_NATIVE_BINARY:?native ALT postgres-storage stratum-core}")
fixture=$(realpath -e -- "${STRATUM_ALT_IMPORT_FIXTURE:?native ALT sqlite_import_fixture example}")
(( EUID != 0 ))
for path in "$store" "$kernel" "$early" "$binary" "$fixture"; do [[ $path == "$target/"* ]]; done
[[ -d $store && -f $kernel && -f $early && -x $binary && -x $fixture ]]
export TMPDIR="$store/tmp" XDG_RUNTIME_DIR="$store/xdg" XDG_CONFIG_HOME="$store/cfg"
pod() { podman --root "$store/root" --runroot "$store/run" --storage-driver=vfs "$@"; }
work=$(mktemp -d "$target/alt-p11-pg-restore.XXXXXX")
printf 'Restore VM evidence directory: %s\n' "$work"
root="$work/root"
mkdir "$root"
id=$(pod create --pull=never --network=none localhost/stratum-d1-pg-p11 /bin/bash)
cleanup() { if [[ -n ${id:-} ]]; then pod rm "$id" >/dev/null; fi; }
trap cleanup EXIT
pod export "$id" | tar --no-same-owner -xpf - -C "$root"
pod rm "$id" >/dev/null
id=
grep -Eq '^ALT_BRANCH_ID="?p11"?$' "$root/etc/os-release"
for bin in initdb pg_ctl pg_dump pg_restore psql openssl curl jq; do [[ -x "$root/usr/bin/$bin" ]]; done
mkdir -p "$root"/{opt,src/deploy/postgres,work,tmp,run} "$root/etc/systemd/system/multi-user.target.wants"
for file in 0001_body.sql 0001_server.sql schema-{apply,check,target,upgrade}.sql smoke.sql schema-smoke.sh sqlite-import-smoke.sh; do
  install -m 644 "$repo/core/deploy/postgres/$file" "$root/src/deploy/postgres/$file"
done
install -m 755 "$binary" "$root/opt/stratum-core"
install -m 755 "$fixture" "$root/opt/sqlite-import-fixture"
install -m 755 "$repo/core/bin/stratumctl" "$root/opt/stratumctl"
! grep -Eq '^[^:]+:[^:]+:611:' "$root/etc/passwd" "$root/etc/group"
printf '%s\n' 'stratum-test:x:611:611:Stratum fixture:/work:/sbin/nologin' >> "$root/etc/passwd"
printf '%s\n' 'stratum-test:x:611:' >> "$root/etc/group"
cat > "$root/opt/pg-restore-case" <<'GUEST'
#!/usr/bin/env bash
set -euo pipefail
[[ $EUID != 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
[[ ! -e /sys/class/net/eth0 ]]
echo "STRATUM_PG_QEMU_ENV=ALT-p11:$(uname -r):ext4:systemd"
rpm -q postgresql18-server
STRATUM_PG_BINDIR=/usr/bin STRATUM_PG_SMOKE_TMP=/work bash /src/deploy/postgres/schema-smoke.sh --isolated-alt-p11 --sqlite-import-restore
GUEST
cat > "$root/opt/pg-restore-poweroff" <<'GUEST'
#!/usr/bin/env bash
set -eu
printf 'STRATUM_PG_QEMU_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
chmod 755 "$root/opt/pg-restore-case" "$root/opt/pg-restore-poweroff"
cat > "$root/etc/systemd/system/stratum-pg-restore-test.service" <<'UNIT'
[Unit]
Description=Disposable Stratum PostgreSQL Restore Acceptance
After=network.target

[Service]
User=stratum-test
Group=stratum-test
Type=oneshot
ExecStart=/opt/pg-restore-case
ExecStopPost=+/opt/pg-restore-poweroff
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=420
UNIT
ln -s ../stratum-pg-restore-test.service "$root/etc/systemd/system/multi-user.target.wants/stratum-pg-restore-test.service"
for unit in serial-getty@ttyS0.service getty@tty1.service systemd-vconsole-setup.service; do
  ln -sf /dev/null "$root/etc/systemd/system/$unit"
done
# Export contents are root-owned in the disk, with a single dedicated scratch owner.
# The host remains unprivileged throughout this fake metadata operation.
chmod 755 "$root" "$root/opt" "$root/src" "$root/src/deploy" "$root/src/deploy/postgres" "$root/run"
chmod 1777 "$root/tmp"
chmod 700 "$root/work"
truncate -s 2048M "$work/root.ext4"
fakeroot -- bash -euc '
  chown -hR 0:0 -- "$1"
  chown 611:611 -- "$1/work"
  mkfs.ext4 -q -F -d "$1" "$2"
' _ "$root" "$work/root.ext4"

timeout 540 qemu-system-x86_64 -machine accel=tcg -cpu max -m 2048 -smp 2 \
  -display none -serial stdio -monitor none -nic none -no-reboot \
  -kernel "$kernel" -initrd "$early" -drive "file=$work/root.ext4,if=virtio,format=raw" \
  -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet' | tee "$work/serial.log"
serial=$(tr -d '\r' < "$work/serial.log")
grep -Fxq 'STRATUM_DISK_ROOT=/dev/vda:ext4' <<<"$serial"
grep -Eq 'STRATUM_PG_QEMU_ENV=ALT-p11:.*:ext4:systemd$' <<<"$serial"
grep -Eq 'STRATUM_PG_QEMU_EXIT=0$' <<<"$serial"
grep -Fq 'PASS: authenticated PG18 dump and separate restore' <<<"$serial"
! grep -Fq 'Kernel panic' <<<"$serial"
printf 'Verified QEMU PostgreSQL restore: %s\n' "$work/serial.log"
