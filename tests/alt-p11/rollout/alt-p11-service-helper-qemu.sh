#!/usr/bin/env bash
# Manually staged, disposable QEMU lab only. Never boots/modifies the seed itself.
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "$0")")/../../.." && pwd -P)
common=$(git -C "$repo" rev-parse --path-format=absolute --git-common-dir)
project=$(dirname -- "$common")
seed=$(realpath -e -- "${STRATUM_ALT_SERVICE_HELPER_SEED:?disposable ALT p11 raw disk seed}")
binary=$(realpath -e -- "${STRATUM_ALT_SERVICE_HELPER_BINARY:?native ALT helper binary}")
kernel=$(realpath -e -- "${STRATUM_ALT_QEMU_KERNEL:?matching packaged ALT p11 kernel}")
early=$(realpath -e -- "${STRATUM_ALT_QEMU_EARLY:?matching ext4 ALT p11 initrd}")
for f in "$seed" "$binary" "$kernel" "$early"; do
  [[ -f "$f" && ( $f == "$project/.stratum-demo-build/"* || $f == "$repo/core/target/"* ) ]]
done
if (( EUID == 0 )) || [[ ! -x "$binary" ]]; then
  echo 'Use an unprivileged host account and a native executable helper' >&2
  exit 2
fi
[[ $(free -m | awk '/^Mem:/ {print $NF}') -ge 3072 ]] ||
  { echo 'Need at least 3 GiB available RAM for disposable guest' >&2; exit 2; }
target="$repo/core/target"
mkdir -p -- "$target"
work=$(mktemp -d "$target/alt-p11-service-helper.XXXXXX")
echo "QEMU service helper evidence: $work"
disk="$work/guest.ext4"
cp --reflink=auto --sparse=always -- "$seed" "$disk"
chmod 0600 "$disk"
put() {
  local source=$1 dest=$2 mode=$3
  debugfs -w -R "rm $dest" "$disk" 2>/dev/null || :
  debugfs -w -R "write \"$source\" $dest" "$disk"
  debugfs -w -R "set_inode_field $dest mode $mode" "$disk"
  debugfs -R "dump $dest \"$work/check\"" "$disk"
  cmp -s -- "$source" "$work/check"
}
cat >"$work/lab.service" <<'UNIT'
[Unit]
Description=Disposable Stratum service-helper acceptance
[Service]
Type=oneshot
ExecStart=/opt/stratum-service-helper-case
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=100
UNIT
put "$binary" /opt/stratum-service-helper-experiment 0100755
put "$repo/tests/alt-p11/rollout/alt-p11-service-helper-case.sh" /opt/stratum-service-helper-case 0100755
# Replace the seed's enabled disposable pilot test. Leaving it active
# would race this fixture and may power off when it finds no network card.
put "$work/lab.service" /etc/systemd/system/stratum-pilot-test.service 0100644
wants=/etc/systemd/system/multi-user.target.wants
debugfs -w -R "mkdir $wants" "$disk" 2>/dev/null
debugfs -w -R "rm $wants/stratum-pilot-test.service" "$disk" 2>/dev/null
debugfs -w -R "symlink $wants/stratum-pilot-test.service ../stratum-pilot-test.service" "$disk"
debugfs -R "stat $wants/stratum-pilot-test.service" "$disk" |
  grep -F 'Fast link dest: "../stratum-pilot-test.service"'
nice -n19 timeout 145 qemu-system-x86_64 -machine accel=tcg -cpu max -m 1280 -smp 1 \
  -display none -serial stdio -monitor none -nic none -no-reboot \
  -kernel "$kernel" -initrd "$early" -drive "file=$disk,if=virtio,format=raw" \
  -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_service_helper_fixture=1' | tee "$work/serial.log"
grep -aFq 'STRATUM_SERVICE_HELPER_QEMU_ENV=ALT-p11:' "$work/serial.log"
grep -aFq 'STRATUM_SERVICE_HELPER_QEMU_EXIT=0' "$work/serial.log"
grep -aFq 'PASS: disposable Stratum service helper systemd socket acceptance' "$work/serial.log"
grep -aFq 'Power down' "$work/serial.log"
! grep -aFq 'Kernel panic' "$work/serial.log"
