#!/usr/bin/env bash
# Manually staged, disposable QEMU lab only. Never boots/modifies the seed itself.
set -euo pipefail
umask 077
profile=${STRATUM_ALT_SERVICE_LEASE_PROFILE:-1}
[[ $profile == 1 || $profile == 2 ]]
signed_flag=''
if [[ $profile == 2 ]]; then signed_flag=' stratum_service_lease_signed_fixture=1'; fi
repo=$(cd -- "$(dirname -- "$(realpath -e -- "$0")")/../../.." && pwd -P)
common=$(git -C "$repo" rev-parse --path-format=absolute --git-common-dir)
project=$(dirname -- "$common")
seed=$(realpath -e -- "${STRATUM_ALT_SERVICE_PG_SEED:?disposable ALT p11 raw disk seed}")
binary=$(realpath -e -- "${STRATUM_ALT_SERVICE_PG_TRANSPORT_BINARY:?native ALT postgres-storage stock binary}")
kernel=$(realpath -e -- "${STRATUM_ALT_QEMU_KERNEL:?matching packaged ALT p11 kernel}")
early=$(realpath -e -- "${STRATUM_ALT_QEMU_EARLY:?matching ext4 ALT p11 initrd}")
helper=$(realpath -e -- "${STRATUM_ALT_SERVICE_HELPER_BINARY:?native ALT helper binary}")
for f in "$seed" "$binary" "$helper" "$kernel" "$early"; do
  [[ -f "$f" && ( $f == "$project/.stratum-demo-build/"* || $f == "$repo/core/target/"* ) ]]
done
if (( EUID == 0 )) || [[ ! -x "$binary" || ! -x "$helper" ]]; then
  echo 'Use an unprivileged host account and a native executable test fixture' >&2
  exit 2
fi
[[ $(free -m | awk '/^Mem:/ {print $NF}') -ge 3072 ]] ||
  { echo 'Need at least 3 GiB available RAM for disposable guest' >&2; exit 2; }
target="$repo/core/target"
mkdir -p -- "$target"
[[ $(df -Pm "$target" | awk 'NR==2 {print $4}') -ge 3072 ]] ||
  { echo 'Need at least 3 GiB project space for disposable guest' >&2; exit 2; }
work=$(mktemp -d "$target/alt-p11-service-operations-e2e.XXXXXX")
echo "QEMU service-operation end-to-end evidence: $work"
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
# Seed must be the tested PostgreSQL restore fixture, with its own
# unprivileged test user and isolated poweroff unit. Never boot an unknown seed.
unit=/etc/systemd/system/stratum-pg-restore-test.service
debugfs -R "cat $unit" "$disk" >"$work/restore-unit"
grep -qx 'User=stratum-test' "$work/restore-unit"
grep -qx 'ExecStart=/opt/pg-restore-case' "$work/restore-unit"
grep -qx 'ExecStopPost=+/opt/pg-restore-poweroff' "$work/restore-unit"
debugfs -R 'stat /etc/systemd/system/multi-user.target.wants/stratum-pg-restore-test.service' "$disk" |
  grep -F 'Fast link dest: "../stratum-pg-restore-test.service"'
cat >"$work/e2e.service" <<'UNIT'
[Unit]
Description=Disposable Stratum service operation end-to-end acceptance
[Service]
Type=oneshot
ExecStart=/opt/pg-restore-case
ExecStopPost=+/opt/pg-restore-poweroff
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=300
UNIT
put "$work/e2e.service" "$unit" 0100644
put "$binary" /opt/stratum-core 0100755
put "$helper" /opt/stratum-service-helper-experiment 0100755
put "$repo/cli/stratumctl" /opt/stratumctl 0100755
put "$repo/tests/alt-p11/rollout/alt-p11-service-helper-case.sh" /opt/stratum-service-helper-case 0100755
put "$repo/tests/alt-p11/rollout/alt-p11-service-operations-e2e-case.sh" /opt/pg-restore-case 0100755
put "$repo/tests/alt-p11/rollout/alt-p11-service-operations-e2e.py" /opt/stratum-service-operations-e2e.py 0100644
put "$repo/tests/integration/api_fixture.py" /opt/api_fixture.py 0100644
for file in 0001_server 0001_body schema-apply schema-target schema-check rollout-schema-check \
    0002_rollout_body rollout-schema-apply 0003_rollout_stages_body rollout-stage-schema-apply \
    0004_rollout_probes_body rollout-probe-schema-apply 0005_recovery_body recovery-schema-apply \
    0006_recovery_health_body recovery-health-schema-apply 0007_service_operations_body service-operations-schema-apply; do
  put "$repo/deploy/postgres/$file.sql" "/src/deploy/postgres/$file.sql" 0100644
done
nice -n19 timeout --foreground --kill-after=10s 320 qemu-system-x86_64 -machine accel=tcg -cpu max -m 1280 -smp 1 \
  -display none -serial stdio -monitor none -nic none -no-reboot \
  -kernel "$kernel" -initrd "$early" -drive "file=$disk,if=virtio,format=raw" \
  -append "console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_service_helper_fixture=1 stratum_service_e2e_fixture=1$signed_flag" | tee "$work/serial.log"
grep -aFq 'STRATUM_SERVICE_E2E_QEMU_ENV=ALT-p11:' "$work/serial.log"
grep -aFq 'PASS: real Stratum service operation end-to-end' "$work/serial.log"
grep -aFq 'STRATUM_PG_QEMU_EXIT=0' "$work/serial.log"
grep -aFq 'Power down' "$work/serial.log"
! grep -aFq 'Kernel panic' "$work/serial.log"

if [[ $profile == 2 ]]; then
  grep -aFq 'PASS: signed profile2 native ALT service lease acceptance; no ordinary tasks' "$work/serial.log"
  grep -aFq 'PASS: signed helper rejected unsigned, tampered, old-scope and expired frames' "$work/serial.log"
fi
