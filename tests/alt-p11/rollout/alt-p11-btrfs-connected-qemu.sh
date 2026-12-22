#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P);target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_FLEET:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}");early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
btrfs_early=$(realpath -e "${STRATUM_ALT_BTRFS_EARLY:?}")
corebin=$(realpath -e "${STRATUM_ALT_D3_UPDATE_CORE:?}");fixture=$(realpath -e "${STRATUM_ALT_D3_V2_REPO:?}")
helper=$(realpath -e "${STRATUM_ALT_BTRFS_HELPER_BIN:?}");issuer=$(realpath -e "${STRATUM_ALT_BTRFS_ISSUER_BIN:?}")
(( EUID != 0 ));for item in "$seed" "$kernel" "$early" "$btrfs_early" "$corebin" "$fixture" "$helper" "$issuer";do [[ $item == "$target/"* ]];done
work=$(mktemp -d "$target/alt-p11-btrfs-connected.XXXXXX");echo "Connected Btrfs evidence: $work"
data="$work/btrfs.raw";[[ ! -e $data ]];truncate -s 4G "$data";mkfs.btrfs -f -K -m single -d single "$data" >/dev/null
exchange="$work/exchange.ext4";truncate -s 8M "$exchange";mkfs.ext4 -q -F "$exchange"
artifact=stratum-rollout-fixture-2.0-alt1.noarch.rpm
pkg="$fixture/noarch/RPMS.classic/$artifact";sha256sum "$pkg"|cut -d' ' -f1 >"$work/rpm-sha256";cp -- "$fixture/FINGERPRINT" "$work/fingerprint"
cat >"$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'BTRFS_CONNECTED_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
for role in builder rescue server;do
  file="$work/$role.ext4";base=test;[[ $role != server ]]||base=server
  cp --reflink=auto --sparse=always "$seed/$base.ext4" "$file";chmod 600 "$file"
  for item in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "rm $item" "$file";done
  case $role in builder)casefile=alt-p11-btrfs-root-build-case.sh;;rescue)casefile=alt-p11-btrfs-root-rescue-case.sh;;server)casefile=alt-p11-btrfs-connected-server-case.sh;;esac
  debugfs -w -R "write $repo/core/tests/$casefile /opt/fleet-case" "$file"
  debugfs -w -R "write $work/poweroff /opt/fleet-poweroff" "$file"
  for item in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "set_inode_field $item mode 0100755" "$file";done
  if [[ $role == server ]];then
    debugfs -w -R "write $corebin /opt/connected-core" "$file"
    debugfs -w -R "mkdir /opt/registry-schema" "$file"
    for sql in schema-check.sql rollout-schema-check.sql rollout-schema-apply.sql 0002_rollout_body.sql rollout-stage-schema-apply.sql 0003_rollout_stages_body.sql rollout-probe-schema-apply.sql 0004_rollout_probes_body.sql recovery-schema-apply.sql 0005_recovery_body.sql;do
      debugfs -w -R "write $repo/core/deploy/postgres/$sql /opt/registry-schema/$sql" "$file"
      debugfs -w -R "set_inode_field /opt/registry-schema/$sql mode 0100644" "$file"
    done
    continue
  fi
  debugfs -w -R "write $repo/core/tests/btrfs_snapshot_experiment.py /opt/btrfs_snapshot_experiment.py" "$file"
  if [[ $role == builder ]];then
    for pair in "$repo/tests/alt-p11/rollout/alt-p11-btrfs-connected-agent-case.sh:/opt/root-update-case" "$corebin:/opt/preflight-core" "$pkg:/opt/root-update-rpm" "$fixture/public.asc:/opt/root-update-public" "$work/fingerprint:/opt/root-update-fingerprint" "$work/rpm-sha256:/opt/root-update-sha256" "$helper:/opt/btrfs-helper" "$issuer:/opt/btrfs-receipt-fixture";do
      debugfs -w -R "write ${pair%:*} ${pair##*:}" "$file"
    done
    for item in /opt/preflight-core /opt/btrfs-helper /opt/btrfs-receipt-fixture;do debugfs -w -R "set_inode_field $item mode 0100755" "$file";done
  fi
done
cd "$work"
boot=(-machine accel=tcg -cpu max -display none -serial stdio -monitor none -no-reboot -kernel "$kernel")
base='console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_d3_helper_fixture=1 stratum_btrfs_helper_fixture=1'
check(){ grep -aFq 'BTRFS_CONNECTED_EXIT=0' "$1.serial.log";grep -aFq 'Power down' "$1.serial.log";grep -aF 'PASS:' "$1.serial.log"; }
solo(){ local phase=$1 initrd=$2 disk=$3 append=$4;shift 4;echo "RUN: $phase";timeout 300 qemu-system-x86_64 "${boot[@]}" -initrd "$initrd" -append "$base $append" -m 1536 -smp 2 -drive "file=$disk,if=virtio,format=raw" -nic none "$@" >"$phase.serial.log" 2>&1;check "$phase"; }
solo builder "$early" builder.ext4 '' -drive file=btrfs.raw,if=virtio,format=raw
solo prepare "$btrfs_early" btrfs.raw 'stratum_btrfs_phase=update stratum_connected_prepare=1' -drive file=exchange.ext4,if=virtio,format=raw
debugfs -R 'dump /handoff.json handoff.json' exchange.ext4
jq -e '.snapshot_id|test("^[0-9a-f]{32}$")' handoff.json >/dev/null
jq -e '.public_key|test("^[0-9a-f]{64}$")' handoff.json >/dev/null
debugfs -w -R 'write handoff.json /opt/connected-handoff.json' server.ext4
pids=();cleanup(){ for pid in "${pids[@]}";do if kill -0 "$pid" 2>/dev/null;then kill "$pid" 2>/dev/null||:;wait "$pid" 2>/dev/null||:;fi;done; };trap cleanup EXIT
pair(){
  local phase=$1 server_append=$2 agent_append=$3;shift 3; echo "RUN pair: $phase"
  local socket="pair-$phase.sock"
  timeout 400 qemu-system-x86_64 "${boot[@]}" -initrd "$early" -append "$base $server_append" -m 2048 -smp 2 -drive file=server.ext4,if=virtio,format=raw -netdev "stream,id=agent,server=on,addr.type=unix,addr.path=$socket" -device e1000,netdev=agent >"server-$phase.serial.log" 2>&1 & pids+=("$!")
  for _ in {1..160};do [[ -S $socket ]]&&break;kill -0 "${pids[0]}";sleep .1;done;[[ -S $socket ]]
  timeout 400 qemu-system-x86_64 "${boot[@]}" -initrd "$btrfs_early" -append "$base $agent_append" -m 1536 -smp 2 -drive file=btrfs.raw,if=virtio,format=raw -netdev "stream,id=server,server=off,addr.type=unix,addr.path=$socket" -device e1000,netdev=server "$@" >"agent-$phase.serial.log" 2>&1 & pids+=("$!")
  local finished pid
  if ! wait -n -p finished "${pids[@]}";then cleanup;return 1;fi
  if [[ $finished == "${pids[0]}" ]];then
    grep -aFq 'BTRFS_CONNECTED_EXIT=0' "server-$phase.serial.log" || { cleanup;return 1; }
  else
    grep -aFq 'BTRFS_CONNECTED_EXIT=0' "agent-$phase.serial.log" || { cleanup;return 1; }
  fi
  for pid in "${pids[@]}";do [[ $pid == "$finished" ]]||wait "$pid"||{ cleanup;return 1;};done
  pids=()
  check "server-$phase";check "agent-$phase"
}
pair active '' 'stratum_btrfs_phase=update'
grep -aFq 'PASS: stock nonroot agent applied exact signed RPM' agent-active.serial.log
grep -aFq 'PASS: server issued real snapshot-bound stage' server-active.serial.log
debugfs -R 'dump /opt/connected-challenge.json challenge.json' server.ext4
jq -e --slurpfile handoff handoff.json '.snapshot_id==$handoff[0].snapshot_id and .device=="vm-test"' challenge.json >/dev/null
mkdir challenge-disk;cp challenge.json challenge-disk/challenge.json
truncate -s 8M challenge.ext4;FAKEROOTDONTTRYCHOWN=1 fakeroot -- bash -euc 'chown -hR 0:0 -- "$1";mkfs.ext4 -q -F -d "$1" "$2"' _ "$PWD/challenge-disk" "$PWD/challenge.ext4"
chmod 400 challenge.ext4
solo rescue "$early" rescue.ext4 '' -drive file=btrfs.raw,if=virtio,format=raw
grep -aFq 'PASS: offline rescue created' rescue.serial.log
pair restored 'stratum_connected_restored=1' 'stratum_btrfs_phase=restored' -drive file=challenge.ext4,if=virtio,format=raw,readonly=on
grep -aFq 'PASS: actual restored Btrfs root signed server challenge' agent-restored.serial.log
grep -aFq 'PASS: real Btrfs recovery proof accepted' server-restored.serial.log
echo "PASS: connected ALT p11 Btrfs exact update, proof on restored boot, fence remains: $work"
