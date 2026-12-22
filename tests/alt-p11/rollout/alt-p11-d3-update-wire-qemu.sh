#!/usr/bin/env bash
# Separate server and test agent on one project-local Unix link; restore agent offline.
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P);target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_FLEET:?}")
fixture=$(realpath -e "${STRATUM_ALT_D3_V2_REPO:?}")
helper=$(realpath -e "${STRATUM_ALT_D3_UPDATE_HELPER:?}")
corebin=$(realpath -e "${STRATUM_ALT_D3_UPDATE_CORE:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}")
early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
fp=${STRATUM_ALT_D3_V2_FP:?}
(( EUID != 0 )); [[ $fp =~ ^[A-Fa-f0-9]{40}$ && $(cat "$fixture/FINGERPRINT") == "$fp" ]]
for path in "$seed" "$fixture" "$helper" "$corebin" "$kernel" "$early"; do [[ $path == "$target/"* ]]; done
work=$(mktemp -d "$target/alt-p11-d3-update-wire.XXXXXX");echo "D3 wire update evidence: $work"
pids=();cleanup(){ for pid in "${pids[@]}";do if kill -0 "$pid" 2>/dev/null;then kill "$pid" 2>/dev/null||:;wait "$pid" 2>/dev/null||:;fi;done;};trap cleanup EXIT
cp --reflink=auto --sparse=always "$seed/server.ext4" "$work/server.ext4"
cp --reflink=auto --sparse=always "$seed/test.ext4" "$work/base.ext4"
chmod 600 "$work/server.ext4" "$work/base.ext4"
printf '%s\n' "$fp" > "$work/fingerprint"
cat > "$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'D3_UPDATE_WIRE_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
for file in "$work/server.ext4" "$work/base.ext4"; do
  for path in /opt/fleet-case /opt/fleet-poweroff; do debugfs -w -R "rm $path" "$file";done
  debugfs -w -R "write $repo/tests/alt-p11/rollout/alt-p11-d3-update-wire-case.sh /opt/fleet-case" "$file"
  debugfs -w -R "write $work/poweroff /opt/fleet-poweroff" "$file"
  for path in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "set_inode_field $path mode 0100755" "$file";done
  debugfs -w -R "write $corebin /opt/d3-update-core" "$file"
done
artifact=stratum-rollout-fixture-2.0-alt1.noarch.rpm;pkg="$fixture/noarch/RPMS.classic/$artifact"
for pair in "$helper:/opt/d3-updated-helper" "$pkg:/opt/d3-update-rpm" "$fixture/public.asc:/opt/d3-update-public" "$work/fingerprint:/opt/d3-update-fingerprint"; do debugfs -w -R "write ${pair%:*} ${pair##*:}" "$work/base.ext4";done
debugfs -w -R "write $repo/core/rollout.py /opt/d3-update-rollout.py" "$work/server.ext4"
chmod 400 "$work/base.ext4";sha256sum "$work/base.ext4" > "$work/base.sha256";base=$(cut -d' ' -f1 "$work/base.sha256");sid=$(openssl rand -hex 16);digest=$(sha256sum "$pkg"|cut -d' ' -f1)
printf '%s\n' "$sid" > "$work/snapshot-id";debugfs -w -R "write $work/snapshot-id /opt/d3-snapshot-id" "$work/server.ext4"
qemu-img create -f qcow2 -F raw -b "$work/base.ext4" "$work/apply.qcow2"
qemu-img info --backing-chain --output=json "$work/apply.qcow2" > "$work/apply.chain.json"
python3 - "$work/apply.chain.json" "$work/base.ext4" <<'PY'
import json,pathlib,sys
c=json.load(open(sys.argv[1]));assert len(c)==2 and c[0]['format']=='qcow2' and c[1]['format']=='raw';assert pathlib.Path(c[0]['full-backing-filename']).resolve()==pathlib.Path(sys.argv[2]).resolve()
PY
mkdir "$work/receipt-root";printf '%s\t%s\n' "$sid" "$base" > "$work/receipt-root/snapshot.tsv"
printf 'stratum-rollout-fixture\t1.0-alt1\t2.0-alt1\t%s\t%s\t%s\t%s\t%s\n' "$artifact" "$digest" "$fp" "$sid" "$base" > "$work/receipt-root/update.tsv"
truncate -s 8M "$work/receipt.ext4";FAKEROOTDONTTRYCHOWN=1 fakeroot -- bash -euc 'chown -hR 0:0 -- "$1";mkfs.ext4 -q -F -d "$1" "$2"' _ "$work/receipt-root" "$work/receipt.ext4";chmod 400 "$work/receipt.ext4"
cd "$work"
boot=(-machine accel=tcg -cpu max -smp 2 -display none -serial stdio -monitor none -no-reboot -kernel "$kernel" -initrd "$early")
cmdline='console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_d3_helper_fixture=1'
timeout 420 qemu-system-x86_64 "${boot[@]}" -m 1536 -drive file=server.ext4,if=virtio,format=raw -netdev stream,id=server,server=on,addr.type=unix,addr.path=wire.sock -device e1000,netdev=server,mac=52:54:00:44:00:01 -append "$cmdline stratum_d3_wire_mode=apply" >server.serial.log 2>&1 & pids+=("$!")
for _ in {1..150};do [[ -S wire.sock ]]&&break;kill -0 "${pids[0]}";sleep .1;done;[[ -S wire.sock ]]
timeout 420 qemu-system-x86_64 "${boot[@]}" -m 1024 -drive file=apply.qcow2,if=virtio,format=qcow2 -drive file=receipt.ext4,if=virtio,format=raw,readonly=on -netdev stream,id=agent,server=off,addr.type=unix,addr.path=wire.sock -device e1000,netdev=agent -append "$cmdline stratum_d3_wire_mode=apply" >agent.serial.log 2>&1 & pids+=("$!")
failed=0;for pid in "${pids[@]}";do wait "$pid"||failed=1;done;pids=();[[ $failed == 0 ]]
for role in server agent;do grep -aFq 'D3_UPDATE_WIRE_EXIT=0' "$role.serial.log";done
grep -aFq 'PASS: real agent rejected update' server.serial.log;grep -aFq 'PASS: PostgreSQL API and rollout --update' server.serial.log;grep -aFq 'PASS: separate nonroot stock agent upgraded' agent.serial.log
sha256sum -c base.sha256
qemu-img create -f qcow2 -F raw -b "$work/base.ext4" "$work/restore.qcow2"
timeout 300 qemu-system-x86_64 "${boot[@]}" -m 1024 -nic none -drive file=restore.qcow2,if=virtio,format=qcow2 -append "$cmdline stratum_d3_wire_mode=restore" >restore.serial.log 2>&1
grep -aFq 'D3_UPDATE_WIRE_EXIT=0' restore.serial.log;grep -aFq 'PASS: restored separate agent disk has old RPM' restore.serial.log
sha256sum -c base.sha256
echo "PASS: separate API exact update and offline restore: $work"
