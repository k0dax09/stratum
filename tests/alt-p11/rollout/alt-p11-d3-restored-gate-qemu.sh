#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P);target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_UPDATE_WIRE:?}")
corebin=$(realpath -e "${STRATUM_ALT_D3_UPDATE_CORE:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}");early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
(( EUID != 0 ));for path in "$seed" "$corebin" "$kernel" "$early";do [[ $path == "$target/"* ]];done
work=$(mktemp -d "$target/alt-p11-d3-restored-gate.XXXXXX");echo "Restored gate evidence: $work"
pids=();cleanup(){ for pid in "${pids[@]}";do if kill -0 "$pid" 2>/dev/null;then kill "$pid" 2>/dev/null||:;wait "$pid" 2>/dev/null||:;fi;done;};trap cleanup EXIT
cp --reflink=auto --sparse=always "$seed/server.ext4" "$work/server.ext4"
# Convert the actual restored overlay (not the updated guest) to a disposable disk.
qemu-img convert -f qcow2 -O raw "$seed/restore.qcow2" "$work/agent.ext4"
chmod 600 "$work/server.ext4" "$work/agent.ext4"
cat > "$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'D3_RESTORED_GATE_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
for file in "$work/server.ext4" "$work/agent.ext4";do
  for path in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "rm $path" "$file";done
  debugfs -w -R "write $repo/tests/alt-p11/rollout/alt-p11-d3-restored-gate-case.sh /opt/fleet-case" "$file"
  debugfs -w -R "write $work/poweroff /opt/fleet-poweroff" "$file"
  for path in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "set_inode_field $path mode 0100755" "$file";done
done
debugfs -w -R "write $repo/core/rollout.py /opt/d3-fresh-rollout.py" "$work/server.ext4"
cd "$work"
boot=(-machine accel=tcg -cpu max -smp 2 -display none -serial stdio -monitor none -no-reboot -kernel "$kernel" -initrd "$early" -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet')
timeout 360 qemu-system-x86_64 "${boot[@]}" -m 1536 -drive file=server.ext4,if=virtio,format=raw -netdev stream,id=server,server=on,addr.type=unix,addr.path=gate.sock -device e1000,netdev=server,mac=52:54:00:44:00:01 >server.serial.log 2>&1 & pids+=("$!")
for _ in {1..150};do [[ -S gate.sock ]]&&break;kill -0 "${pids[0]}";sleep .1;done;[[ -S gate.sock ]]
timeout 360 qemu-system-x86_64 "${boot[@]}" -m 1024 -drive file=agent.ext4,if=virtio,format=raw -netdev stream,id=agent,server=off,addr.type=unix,addr.path=gate.sock -device e1000,netdev=agent >agent.serial.log 2>&1 & pids+=("$!")
failed=0;for pid in "${pids[@]}";do wait "$pid"||failed=1;done;pids=();[[ $failed == 0 ]]
for role in server agent;do grep -aFq 'D3_RESTORED_GATE_EXIT=0' "$role.serial.log";done
grep -aFq 'PASS: previous applied audit was 2.0; fresh observation' server.serial.log
grep -aFq 'PASS: explicit invalidation freezes local rollout' server.serial.log
grep -aFq 'PASS: restored separate guest retained 1.0' agent.serial.log
echo "PASS: fresh-version gate after actual restored overlay reconnect: $work"
