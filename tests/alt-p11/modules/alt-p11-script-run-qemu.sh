#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P);target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_FLEET:?}");corebin=$(realpath -e "${STRATUM_ALT_MODULE_CORE:?}");runtimes=$(realpath -e "${STRATUM_ALT_MODULE_RUNTIMES:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}");early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
((EUID!=0));for f in "$seed" "$corebin" "$runtimes" "$kernel" "$early";do [[ $f == "$target/"* ]];done
work=$(mktemp -d "$target/alt-p11-script-run.XXXXXX");echo "Script run QEMU evidence: $work"
pids=();cleanup(){ for pid in "${pids[@]}";do if kill -0 "$pid" 2>/dev/null;then kill "$pid" 2>/dev/null||:;wait "$pid" 2>/dev/null||:;fi;done;};trap cleanup EXIT
for role in test control;do openssl rand -hex 32 > "$work/$role.key";done
# Disposable publisher key is never copied into guests.
openssl genpkey -algorithm ED25519 -out "$work/issuer.pem"
for row in 'bash:probe:ping:probe.sh' 'lua54:assess:package_assess:package-assess.lua';do
  IFS=: read -r engine id schema source <<<"$row"
  python3 "$repo/core/module-sdk/build_script.py" --language "$engine" --source "$repo/core/module-sdk/examples/scripts/$source" --output "$work/$id.script"
  issuer="$work/issuer.pem";issuer_name=stratum-lab
  if [[ ${STRATUM_ALT_MULTI_PUBLISHER:-0} == 1 ]];then issuer="$work/$id.pem";issuer_name="stratum-$id";openssl genpkey -algorithm ED25519 -out "$issuer";fi
  python3 "$repo/core/module-sdk/pack_script.py" --id "$id" --version 1.0.0 --engine "$engine" --schema "$schema" --publisher "$issuer_name" --author Laboratory --license AGPL-3.0-only --artifact "$work/$id.script" --key "$issuer" --output "$work/catalog" |python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key"])' > "$work/$id.publisher"
  if [[ $issuer != "$work/issuer.pem" ]];then rm "$issuer";fi
done
cp "$work/probe.publisher" "$work/publisher"
if [[ ${STRATUM_ALT_MULTI_PUBLISHER:-0} == 1 ]];then
  python3 - "$work" <<'POLICY'
import json,pathlib,sys
w=pathlib.Path(sys.argv[1]);(w/"script-publishers.json").write_text(json.dumps({"publishers":[{"id":"stratum-"+id,"public_key":(w/(id+".publisher")).read_text().strip(),"ids":[id]} for id in ["probe","assess"]]}))
POLICY
fi
rm "$work/issuer.pem"
tar -C "$work/catalog" -cf "$work/catalog.tar" probe assess
tar -C "$runtimes" -cf "$work/runtimes.tar" bash lua54
cat >"$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'SCRIPT_RUN_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
for role in server test control;do
  file="$work/$role.ext4";cp --reflink=auto --sparse=always "$seed/$role.ext4" "$file";chmod 600 "$file"
  for p in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "rm $p" "$file";done
  debugfs -w -R "write $repo/tests/alt-p11/modules/alt-p11-script-run-case.sh /opt/fleet-case" "$file"
  debugfs -w -R "write $work/poweroff /opt/fleet-poweroff" "$file"
  for p in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "set_inode_field $p mode 0100755" "$file";done
  debugfs -w -R "write $corebin /opt/module-core" "$file"
  debugfs -w -R "write $repo/core/bin/stratumctl /opt/module-ctl" "$file"
  debugfs -w -R "write $work/publisher /opt/module-publisher" "$file"
  if [[ -f $work/script-publishers.json ]];then debugfs -w -R "write $work/script-publishers.json /opt/script-publishers.json" "$file";debugfs -w -R "set_inode_field /opt/script-publishers.json mode 0100644" "$file";fi
  if [[ $role == server ]];then
    debugfs -w -R "write $work/catalog.tar /opt/script-catalog.tar" "$file"
    for name in test control;do debugfs -w -R "write $work/$name.key /opt/module-$name.key" "$file";done
  else
    debugfs -w -R "write $work/$role.key /opt/module-agent.key" "$file"
    debugfs -w -R "write $work/runtimes.tar /opt/script-runtimes.tar" "$file"
  fi
done
rm -- "$work/test.key" "$work/control.key"
cd "$work"
boot=(-machine accel=tcg -cpu max -display none -serial stdio -monitor none -no-reboot -kernel "$kernel" -initrd "$early" -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet')
timeout 420 qemu-system-x86_64 "${boot[@]}" -m 1536 -smp 2 -drive file=server.ext4,if=virtio,format=raw -netdev stream,id=test,server=on,addr.type=unix,addr.path=test.sock -device e1000,netdev=test,mac=52:54:00:44:00:01 -netdev stream,id=control,server=on,addr.type=unix,addr.path=control.sock -device e1000,netdev=control,mac=52:54:00:44:00:04 >server.serial.log 2>&1 & pids+=("$!")
for role in test control;do
  for _ in {1..150};do [[ -S $role.sock ]]&&break;kill -0 "${pids[0]}";sleep .1;done;[[ -S $role.sock ]]
  timeout 420 qemu-system-x86_64 "${boot[@]}" -m 1024 -smp 1 -drive file="$role.ext4",if=virtio,format=raw -netdev "stream,id=agent,server=off,addr.type=unix,addr.path=$role.sock" -device e1000,netdev=agent >"$role.serial.log" 2>&1 & pids+=("$!")
done
failed=0;for pid in "${pids[@]}";do wait "$pid"||failed=1;done;pids=();[[ $failed == 0 ]]
for role in server test control;do grep -aFq 'SCRIPT_RUN_EXIT=0' "$role.serial.log";grep -aFq 'Power down' "$role.serial.log";done
grep -aFq 'PASS: script remained queued for offline agent' server.serial.log
grep -aFq 'PASS: signed Bash script ran via CLI' server.serial.log
grep -aFq 'PASS: signed Lua script assessed actual Bash RPM' server.serial.log
grep -aFq 'PASS: authorized script agent retained no script/module files' test.serial.log
grep -aFq 'PASS: forbidden script agent retained no script/module files' control.serial.log
echo "PASS: separate script automation on three ALT p11 QEMU guests: $work"
