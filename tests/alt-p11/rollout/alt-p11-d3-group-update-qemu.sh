#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P);target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_FLEET:?}");fixture=$(realpath -e "${STRATUM_ALT_D3_V2_REPO:?}");helper=$(realpath -e "${STRATUM_ALT_D3_UPDATE_HELPER:?}");corebin=$(realpath -e "${STRATUM_ALT_D3_UPDATE_CORE:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}");early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}");fp=${STRATUM_ALT_D3_V2_FP:?}
(( EUID != 0 ));[[ $fp =~ ^[A-Fa-f0-9]{40}$ && $(cat "$fixture/FINGERPRINT") == "$fp" ]];for path in "$seed" "$fixture" "$helper" "$corebin" "$kernel" "$early";do [[ $path == "$target/"* ]];done
work=$(mktemp -d "$target/alt-p11-d3-group-update.XXXXXX");echo "D3 group update evidence: $work"
pids=();cleanup(){ for pid in "${pids[@]}";do if kill -0 "$pid" 2>/dev/null;then kill "$pid" 2>/dev/null||:;wait "$pid" 2>/dev/null||:;fi;done;};trap cleanup EXIT
roles=(test pilot control);artifact=stratum-rollout-fixture-2.0-alt1.noarch.rpm;pkg="$fixture/noarch/RPMS.classic/$artifact";digest=$(sha256sum "$pkg"|cut -d' ' -f1)
printf '%s\n' "$fp" > "$work/fingerprint"
for role in test pilot;do openssl rand -hex 32 > "$work/$role.key";done
cat > "$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'D3_GROUP_UPDATE_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
for role in server "${roles[@]}";do
  file="$work/$role.ext4";cp --reflink=auto --sparse=always "$seed/$role.ext4" "$file";chmod 600 "$file"
  for path in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "rm $path" "$file";done
  debugfs -w -R "write $repo/tests/alt-p11/rollout/alt-p11-d3-group-update-case.sh /opt/fleet-case" "$file";debugfs -w -R "write $work/poweroff /opt/fleet-poweroff" "$file"
  for path in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "set_inode_field $path mode 0100755" "$file";done
  debugfs -w -R "write $corebin /opt/d3-update-core" "$file"
  if [[ $role == server ]];then
    if [[ ${STRATUM_ALT_D3_SERVER_STAGE:-0} == 1 ]];then
      debugfs -w -R "mkdir /opt/registry-schema" "$file"
      for sql in schema-check.sql rollout-schema-check.sql rollout-schema-apply.sql 0002_rollout_body.sql rollout-stage-schema-apply.sql 0003_rollout_stages_body.sql;do
        debugfs -w -R "write $repo/core/deploy/postgres/$sql /opt/registry-schema/$sql" "$file"
        debugfs -w -R "set_inode_field /opt/registry-schema/$sql mode 0100644" "$file"
      done
    fi
    debugfs -w -R "write $repo/core/bin/stratumctl /opt/d3-cancel-ctl" "$file";debugfs -w -R "write $repo/core/rollout.py /opt/d3-update-rollout.py" "$file";for name in test pilot;do debugfs -w -R "write $work/$name.key /opt/group-$name.key" "$file";done;continue;fi
  [[ $role != control ]]||continue
  debugfs -w -R "write $work/$role.key /opt/group-agent.key" "$file"
  for pair in "$helper:/opt/d3-updated-helper" "$pkg:/opt/d3-update-rpm" "$fixture/public.asc:/opt/d3-update-public" "$work/fingerprint:/opt/d3-update-fingerprint";do debugfs -w -R "write ${pair%:*} ${pair##*:}" "$file";done
  chmod 400 "$file";sha256sum "$file" > "$work/$role.sha256";base=$(cut -d' ' -f1 "$work/$role.sha256");sid=$(openssl rand -hex 16);printf '%s\n' "$sid" > "$work/$role.sid"
  qemu-img create -f qcow2 -F raw -b "$file" "$work/$role.qcow2"
  qemu-img info --backing-chain --output=json "$work/$role.qcow2" > "$work/$role.chain.json"
  python3 - "$work/$role.chain.json" "$file" <<'PY'
import json,pathlib,sys
c=json.load(open(sys.argv[1]));assert len(c)==2 and c[0]['format']=='qcow2' and c[1]['format']=='raw';assert pathlib.Path(c[0]['full-backing-filename']).resolve()==pathlib.Path(sys.argv[2]).resolve()
PY
  mkdir "$work/$role-receipt";printf '%s\t%s\n' "$sid" "$base" > "$work/$role-receipt/snapshot.tsv"
  printf 'stratum-rollout-fixture\t1.0-alt1\t2.0-alt1\t%s\t%s\t%s\t%s\t%s\n' "$artifact" "$digest" "$fp" "$sid" "$base" > "$work/$role-receipt/update.tsv"
  truncate -s 8M "$work/$role-receipt.ext4";FAKEROOTDONTTRYCHOWN=1 fakeroot -- bash -euc 'chown -hR 0:0 -- "$1";mkfs.ext4 -q -F -d "$1" "$2"' _ "$work/$role-receipt" "$work/$role-receipt.ext4";chmod 400 "$work/$role-receipt.ext4"
done
rm -- "$work/test.key" "$work/pilot.key"
jq -nc --arg a "$(cat "$work/test.sid")" --arg b "$(cat "$work/pilot.sid")" '{"multi-test":$a,"multi-pilot":$b}' > "$work/snapshot-ids.json"
debugfs -w -R "write $work/snapshot-ids.json /opt/d3-snapshot-ids.json" "$work/server.ext4"
cd "$work"
boot=(-machine accel=tcg -cpu max -display none -serial stdio -monitor none -no-reboot -kernel "$kernel" -initrd "$early" -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_d3_helper_fixture=1')
server_nics=();for i in 0 1 2;do role=${roles[i]};mac=$(printf '52:54:00:44:00:%02x' "$((i+1))");server_nics+=(-netdev "stream,id=$role,server=on,addr.type=unix,addr.path=$role.sock" -device "e1000,netdev=$role,mac=$mac");done
timeout 600 qemu-system-x86_64 "${boot[@]}" -m 2048 -smp 2 -drive file=server.ext4,if=virtio,format=raw "${server_nics[@]}" >server.serial.log 2>&1 & pids+=("$!")
for role in "${roles[@]}";do
  for _ in {1..150};do [[ -S $role.sock ]]&&break;kill -0 "${pids[0]}";sleep .1;done;[[ -S $role.sock ]]
  if [[ $role == control ]];then drives=(-drive "file=$role.ext4,if=virtio,format=raw");else drives=(-drive "file=$role.qcow2,if=virtio,format=qcow2" -drive "file=$role-receipt.ext4,if=virtio,format=raw,readonly=on");fi
  timeout 600 qemu-system-x86_64 "${boot[@]}" -m 896 -smp 1 "${drives[@]}" -netdev "stream,id=agent,server=off,addr.type=unix,addr.path=$role.sock" -device e1000,netdev=agent >"$role.serial.log" 2>&1 & pids+=("$!");sleep 2
done
failed=0;for pid in "${pids[@]}";do wait "$pid"||failed=1;done;pids=();[[ $failed == 0 ]]
for role in server "${roles[@]}";do grep -aFq 'D3_GROUP_UPDATE_EXIT=0' "$role.serial.log";grep -aFq 'Power down' "$role.serial.log";done
for role in test pilot;do grep -aFq "PASS: separate $role guest updated" "$role.serial.log";sha256sum -c "$role.sha256";done
grep -aFq 'PASS: offline group cancelled atomically' server.serial.log;grep -aFq 'PASS: cancellation of an issued batch refused' server.serial.log;grep -aFq 'PASS: atomic group update verified each distinct snapshot receipt' server.serial.log;grep -aFq 'PASS: update control guest unchanged' control.serial.log
if [[ ${STRATUM_ALT_D3_SERVER_STAGE:-0} == 1 ]];then
  grep -aFq 'PASS: server-owned stage receipt and terminal stop persisted' server.serial.log
  grep -aFq 'PASS: recovery view retains exact per-device receipt' server.serial.log
fi
echo "PASS: four-guest group exact update, swapped receipts denied, immutable snapshots: $work"
