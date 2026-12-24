#!/usr/bin/env bash
# Manually staged, disposable QEMU lab only. Never boots/modifies the seed itself.
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "$0")")/../../.." && pwd -P)
common=$(git -C "$repo" rev-parse --path-format=absolute --git-common-dir)
project=$(dirname -- "$common")
seed=$(realpath -e -- "${STRATUM_ALT_SERVICE_PG_SEED:?disposable ALT p11 raw disk seed}")
binary=$(realpath -e -- "${STRATUM_ALT_SERVICE_PG_TEST_BINARY:?native ALT postgres-storage test binary}")
kernel=$(realpath -e -- "${STRATUM_ALT_QEMU_KERNEL:?matching packaged ALT p11 kernel}")
early=$(realpath -e -- "${STRATUM_ALT_QEMU_EARLY:?matching ext4 ALT p11 initrd}")
for f in "$seed" "$binary" "$kernel" "$early"; do
  [[ -f "$f" && ( $f == "$project/.stratum-demo-build/"* || $f == "$repo/core/target/"* ) ]]
done
if (( EUID == 0 )) || [[ ! -x "$binary" ]]; then
  echo 'Use an unprivileged host account and a native executable test fixture' >&2
  exit 2
fi
transport=
transport_arg=
if [[ -n ${STRATUM_ALT_SERVICE_PG_TRANSPORT_BINARY:-} ]]; then
  transport=$(realpath -e -- "$STRATUM_ALT_SERVICE_PG_TRANSPORT_BINARY")
  [[ -f "$transport" && -x "$transport" && ( $transport == "$project/.stratum-demo-build/"* || $transport == "$repo/core/target/"* ) ]]
  transport_arg=' stratum_service_pg_transport=1'
fi
[[ $(free -m | awk '/^Mem:/ {print $NF}') -ge 3072 ]] ||
  { echo 'Need at least 3 GiB available RAM for disposable guest' >&2; exit 2; }
target="$repo/core/target"
mkdir -p -- "$target"
[[ $(df -Pm "$target" | awk 'NR==2 {print $4}') -ge 3072 ]] ||
  { echo 'Need at least 3 GiB project space for disposable guest' >&2; exit 2; }
work=$(mktemp -d "$target/alt-p11-service-operations-pg.XXXXXX")
echo "QEMU service-operation PostgreSQL evidence: $work"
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
put "$binary" /opt/service-operations-pg-test 0100755
put "$repo/tests/alt-p11/rollout/alt-p11-service-operations-pg-case.sh" /opt/pg-restore-case 0100755
for file in 0001_server 0001_body schema-apply schema-target schema-check rollout-schema-check \
    0002_rollout_body rollout-schema-apply 0003_rollout_stages_body rollout-stage-schema-apply \
    0004_rollout_probes_body rollout-probe-schema-apply 0005_recovery_body recovery-schema-apply \
    0006_recovery_health_body recovery-health-schema-apply 0007_service_operations_body service-operations-schema-apply; do
  put "$repo/deploy/postgres/$file.sql" "/src/deploy/postgres/$file.sql" 0100644
done
if [[ -n "$transport" ]]; then
  put "$transport" /opt/stratum-core 0100755
  put "$repo/cli/stratumctl" /opt/stratumctl 0100755
  for dir in /src/tests /src/tests/integration /src/docs /src/docs/public /src/docs/public/api; do
    debugfs -w -R "mkdir $dir" "$disk" 2>/dev/null
  done
  for file in service-operations-api.py rollout-api.py api_fixture.py; do
    put "$repo/tests/integration/$file" "/src/tests/integration/$file" 0100644
  done
  for file in admin-draft rollout-draft service-operations-draft; do
    put "$repo/docs/public/api/$file.openapi.json" "/src/docs/public/api/$file.openapi.json" 0100644
  done
fi
nice -n19 timeout 260 qemu-system-x86_64 -machine accel=tcg -cpu max -m 1280 -smp 1 \
  -display none -serial stdio -monitor none -nic none -no-reboot \
  -kernel "$kernel" -initrd "$early" -drive "file=$disk,if=virtio,format=raw" \
  -append "console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_service_pg_fixture=1$transport_arg" | tee "$work/serial.log"
grep -aFq 'STRATUM_SERVICE_PG_QEMU_ENV=ALT-p11:' "$work/serial.log"
grep -aFq 'PASS: PG18 V7 explicit migration, constraints, read-only startup validation and preserved v6 data' "$work/serial.log"
grep -aFq 'test result: ok. 1 passed; 0 failed' "$work/serial.log"
if [[ -n "$transport" ]]; then
  grep -aFq 'PASS: native PG18 HTTPS service operations' "$work/serial.log"
fi
grep -aFq 'STRATUM_PG_QEMU_EXIT=0' "$work/serial.log"
grep -aFq 'Power down' "$work/serial.log"
! grep -aFq 'Kernel panic' "$work/serial.log"
