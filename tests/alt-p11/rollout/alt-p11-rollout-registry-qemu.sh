#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P)
target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_FLEET:?}");corebin=$(realpath -e "${STRATUM_ALT_D3_UPDATE_CORE:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}");early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
(( EUID != 0 ));for path in "$seed" "$corebin" "$kernel" "$early";do [[ $path == "$target/"* ]];done
work=$(mktemp -d "$target/alt-p11-rollout-registry.XXXXXX");echo "Registry QEMU evidence: $work"
file="$work/server.ext4";cp --reflink=auto --sparse=always "$seed/server.ext4" "$file";chmod 600 "$file"
cat > "$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'ROLLOUT_REGISTRY_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
for path in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "rm $path" "$file";done
debugfs -w -R "write $repo/tests/alt-p11/rollout/alt-p11-rollout-registry-case.sh /opt/fleet-case" "$file"
debugfs -w -R "write $work/poweroff /opt/fleet-poweroff" "$file"
for path in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "set_inode_field $path mode 0100755" "$file";done
debugfs -w -R "write $corebin /opt/rollout-core" "$file"
debugfs -w -R "write $repo/core/bin/stratumctl /opt/rollout-cli" "$file"
debugfs -w -R "mkdir /opt/registry-schema" "$file"
for sql in schema-check.sql rollout-schema-check.sql rollout-schema-apply.sql 0002_rollout_body.sql rollout-stage-schema-apply.sql 0003_rollout_stages_body.sql rollout-probe-schema-apply.sql 0004_rollout_probes_body.sql recovery-schema-apply.sql 0005_recovery_body.sql;do
  debugfs -w -R "write $repo/core/deploy/postgres/$sql /opt/registry-schema/$sql" "$file"
  debugfs -w -R "set_inode_field /opt/registry-schema/$sql mode 0100644" "$file"
done
timeout 300 qemu-system-x86_64 -machine accel=tcg -cpu max -display none -serial stdio -monitor none -no-reboot -kernel "$kernel" -initrd "$early" -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_d3_helper_fixture=1' -m 2048 -smp 2 -drive "file=$file,if=virtio,format=raw" -nic none >"$work/server.serial.log" 2>&1
grep -aF 'ROLLOUT_REGISTRY_EXIT=0' "$work/server.serial.log"
grep -aF 'Power down' "$work/server.serial.log"
grep -aF 'PASS: v1 ordinary API preserved' "$work/server.serial.log"
grep -aF 'PASS: immutable rollout registration' "$work/server.serial.log"

grep -aF 'PASS: explicit v5 recovery schema' "$work/server.serial.log"

grep -aF 'PASS: recovery key admin registration' "$work/server.serial.log"

grep -aF 'PASS: exact stopped challenge issued via HTTPS' "$work/server.serial.log"

grep -aF 'PASS: authenticated HTTPS recovery proof of synthetic observation' "$work/server.serial.log"

grep -aF 'PASS: real server admin rollout list' "$work/server.serial.log"
grep -aF 'PASS: admin read-only verified recovery proof view' "$work/server.serial.log"

grep -aF 'PASS: stock stratumctl read-only rollout views over HTTPS' "$work/server.serial.log"
