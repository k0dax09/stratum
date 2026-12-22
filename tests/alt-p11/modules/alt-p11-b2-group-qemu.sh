#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P);target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_FLEET:?}");corebin=$(realpath -e "${STRATUM_ALT_B2_CORE:?}");module=$(realpath -e "${STRATUM_ALT_B2_MODULE:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}");early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
((EUID!=0));for path in "$seed" "$corebin" "$module" "$kernel" "$early";do [[ $path == "$target/"* ]];done
work=$(mktemp -d "$target/alt-p11-b2-group.XXXXXX");echo "B2 group evidence: $work"
pids=();cleanup(){ for pid in "${pids[@]}";do if kill -0 "$pid" 2>/dev/null;then kill "$pid" 2>/dev/null||:;wait "$pid" 2>/dev/null||:;fi;done;};trap cleanup EXIT
for role in test control;do openssl rand -hex 32 > "$work/$role.key";done
cat >"$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'B2_GROUP_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
for role in server test control;do
  file="$work/$role.ext4";cp --reflink=auto --sparse=always "$seed/$role.ext4" "$file";chmod 600 "$file"
  for path in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "rm $path" "$file";done
  debugfs -w -R "write $repo/tests/alt-p11/modules/alt-p11-b2-group-case.sh /opt/fleet-case" "$file"
  debugfs -w -R "write $work/poweroff /opt/fleet-poweroff" "$file"
  for path in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "set_inode_field $path mode 0100755" "$file";done
  debugfs -w -R "write $corebin /opt/b2-core" "$file";debugfs -w -R "write $repo/core/bin/stratumctl /opt/b2-ctl" "$file"
  if [[ $role == server ]];then
    for name in test control;do debugfs -w -R "write $work/$name.key /opt/b2-$name.key" "$file";done
  else
    debugfs -w -R "write $work/$role.key /opt/b2-agent.key" "$file"
    debugfs -w -R "write $module /opt/b2-module" "$file"
    debugfs -w -R "write $repo/core/modules/package-assess/manifest.json /opt/b2-manifest" "$file"
  fi
done
rm -- "$work/test.key" "$work/control.key"
cd "$work"
boot=(-machine accel=tcg -cpu max -display none -serial stdio -monitor none -no-reboot -kernel "$kernel" -initrd "$early" -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet')
timeout 360 qemu-system-x86_64 "${boot[@]}" -m 1536 -smp 2 -drive file=server.ext4,if=virtio,format=raw -netdev stream,id=test,server=on,addr.type=unix,addr.path=test.sock -device e1000,netdev=test,mac=52:54:00:44:00:01 -netdev stream,id=control,server=on,addr.type=unix,addr.path=control.sock -device e1000,netdev=control,mac=52:54:00:44:00:04 >server.serial.log 2>&1 &
pids+=("$!")
for role in test control;do
  for _ in {1..150};do [[ -S $role.sock ]]&&break;kill -0 "${pids[0]}";sleep .1;done;[[ -S $role.sock ]]
  timeout 360 qemu-system-x86_64 "${boot[@]}" -m 1024 -smp 1 -drive file="$role.ext4",if=virtio,format=raw -netdev "stream,id=agent,server=off,addr.type=unix,addr.path=$role.sock" -device e1000,netdev=agent >"$role.serial.log" 2>&1 &
  pids+=("$!")
done
failed=0;for pid in "${pids[@]}";do wait "$pid"||failed=1;done;pids=();[[ $failed == 0 ]]
for role in server test control;do grep -aFq 'B2_GROUP_EXIT=0' "$role.serial.log";grep -aFq 'Power down' "$role.serial.log";done
for verdict in match mismatch missing;do grep -aFq "PASS: grouped package_assess $verdict;" server.serial.log;done
grep -aFq 'PASS: CLI group assessment report' server.serial.log
for role in test control;do grep -aFq "PASS: $role package state unchanged" "$role.serial.log";done
echo "PASS: B2 multi-agent read-only module assessment on three independent ALT p11 guests: $work"
