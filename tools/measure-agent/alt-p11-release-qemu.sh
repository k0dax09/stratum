#!/usr/bin/env bash
# Reuse only disposable, verified fleet fixture disks; never host devices.
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_FLEET:?}")
corebin=$(realpath -e "${STRATUM_ALT_RELEASE_CORE:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}")
early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
(( EUID != 0 ))
for path in "$seed" "$corebin" "$kernel" "$early";do [[ $path == "$target/"* ]];done
[[ $corebin == */release/stratum-core ]]
work=$(mktemp -d "$target/alt-p11-a3-release.XXXXXX")
echo "A3 release evidence: $work"
pids=()
cleanup(){ for pid in "${pids[@]}";do if kill -0 "$pid" 2>/dev/null;then kill "$pid" 2>/dev/null||:;wait "$pid" 2>/dev/null||:;fi;done; }
trap cleanup EXIT
cat > "$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'A3_RELEASE_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
for role in server control;do
  file="$work/$role.ext4"
  cp --reflink=auto --sparse=always "$seed/$role.ext4" "$file";chmod 600 "$file"
  for path in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "rm $path" "$file";done
  debugfs -w -R "write $repo/tools/measure-agent/alt-p11-release-case.sh /opt/fleet-case" "$file"
  debugfs -w -R "write $work/poweroff /opt/fleet-poweroff" "$file"
  for path in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "set_inode_field $path mode 0100755" "$file";done
  debugfs -w -R "write $corebin /opt/a3-release-core" "$file"
  if [[ $role == control ]];then debugfs -w -R "write $repo/tools/measure-agent/measure_agent.py /opt/a3-measure-agent.py" "$file";fi
done
cd "$work"
start=$(($(date +%s)+75))
boot=(-machine accel=tcg -cpu max -smp 2 -display none -serial stdio -monitor none -no-reboot -kernel "$kernel" -initrd "$early" -append "console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_a3_start=$start")
timeout 570 qemu-system-x86_64 "${boot[@]}" -m 1536 -drive file=server.ext4,if=virtio,format=raw -netdev stream,id=bench,server=on,addr.type=unix,addr.path=bench.sock -device e1000,netdev=bench >server.serial.log 2>&1 &
pids+=("$!")
for _ in {1..150};do [[ -S bench.sock ]]&&break;kill -0 "${pids[0]}";sleep .1;done;[[ -S bench.sock ]]
timeout 570 qemu-system-x86_64 "${boot[@]}" -m 1024 -drive file=control.ext4,if=virtio,format=raw -netdev stream,id=bench,server=off,addr.type=unix,addr.path=bench.sock -device e1000,netdev=bench >control.serial.log 2>&1 &
pids+=("$!")
failed=0;for pid in "${pids[@]}";do wait "$pid"||failed=1;done;pids=();[[ $failed == 0 ]]
for role in server control;do grep -aFq 'A3_RELEASE_EXIT=0' "$role.serial.log";grep -aFq 'Power down' "$role.serial.log";done
[[ $(grep -ac 'A3_MEASURE:' control.serial.log) == 6 ]]
[[ $(grep -ac 'A3_SERVER_LOAD:.*applied=6' server.serial.log) == 3 ]]
grep -aFq 'A3_SERVER_IDLE: applied=0' server.serial.log
grep -a 'A3_MEASURE:' control.serial.log
echo "PASS: six release agent windows and isolated link counters: $work"
