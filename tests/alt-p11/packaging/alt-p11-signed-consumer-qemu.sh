#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P)
target="$repo/core/target"
base=$(realpath -e "${STRATUM_ALT_MIN_ROOT:?}" )
signed=$(realpath -e "${STRATUM_ALT_SIGNED_REPO:?}" )
expected=${STRATUM_ALT_SIGNED_FINGERPRINT:?}
[[ $expected =~ ^[0-9A-Fa-f]{40}$ ]]
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}" )
early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}" )
(( EUID != 0 ))
for path in "$base" "$signed" "$kernel" "$early"; do [[ $path == "$target/"* ]]; done
work=$(mktemp -d "$target/alt-p11-signed-consumer.XXXXXX")
printf 'Signed consumer VM evidence directory: %s\n' "$work"
root="$work/root"
mkdir "$root"
# Copy a disposable root tree from a prior ALT p11 native disk test; exclude its test service and payload.
tar -C "$base" --exclude='./opt/stratum' --exclude='./etc/systemd/system/alt-p11-module-contract.service' --exclude='./etc/systemd/system/multi-user.target.wants/alt-p11-module-contract.service' -cf - . | tar --no-same-owner -xpf - -C "$root"
mkdir -p "$root"/{opt,tmp,run,var/lib/apt/lists/partial,var/cache/apt/archives/partial} "$root/etc/systemd/system/multi-user.target.wants"
mkdir "$root/opt/signed-repo"
cp -R -- "$signed/." "$root/opt/signed-repo/"
printf '%s\n' "$expected" > "$root/opt/expected-fingerprint"
sed -n '/^\/usr\/sbin\/stratum-prepare server/,$p' "$repo/tests/alt-p11/packaging/alt-p11-stratum-rpm-case.sh" > "$root/opt/stratum-service-case"
install -m 0755 "$repo/tests/alt-p11/packaging/alt-p11-signed-consumer-case.sh" "$root/opt/offline-plan"
cat > "$root/opt/plan-poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'STRATUM_SIGNED_CONSUMER_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
chmod 755 "$root/opt/plan-poweroff"
cat > "$root/etc/systemd/system/stratum-offline-plan.service" <<'UNIT'
[Unit]
Description=Disposable Stratum signed APT consumer
After=network.target
[Service]
Type=oneshot
ExecStart=/opt/offline-plan
ExecStopPost=+/opt/plan-poweroff
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=420
UNIT
ln -sf ../stratum-offline-plan.service "$root/etc/systemd/system/multi-user.target.wants/stratum-offline-plan.service"
for unit in serial-getty@ttyS0.service getty@tty1.service systemd-vconsole-setup.service; do ln -sf /dev/null "$root/etc/systemd/system/$unit"; done
chmod 755 "$root" "$root/opt" "$root/run"
chmod 1777 "$root/tmp"
truncate -s 2048M "$work/root.ext4"
FAKEROOTDONTTRYCHOWN=1 fakeroot -- bash -euc 'chown -hR 0:0 -- "$1"; mkfs.ext4 -q -F -d "$1" "$2"' _ "$root" "$work/root.ext4"
timeout 540 qemu-system-x86_64 -machine accel=tcg -cpu max -m 2048 -smp 2 -display none -serial stdio -monitor none -nic none -no-reboot -kernel "$kernel" -initrd "$early" -drive "file=$work/root.ext4,if=virtio,format=raw" -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet' | tee "$work/serial.log"
grep -aFq 'STRATUM_SIGNED_CONSUMER_EXIT=0' "$work/serial.log"
grep -aFq 'PASS: trusted indexed APT installed and upgraded' "$work/serial.log"
grep -aFq 'PASS: APT denied local repository' "$work/serial.log"
grep -aFq 'PASS: RPM stock services' "$work/serial.log"
