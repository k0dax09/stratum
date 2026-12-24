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
# Old disposable fleet images contain one-day fixture certificates. Refresh
# this test's trust deliberately instead of reusing expired TLS or bypassing it.
tls="$work/tls-fixture";mkdir -m 0700 "$tls"
clear_fixture_keys(){ rm -f -- "$tls/ca.key" "$tls/server.key" "$tls/server.csr" "$tls/ca.srl" "$work/injected-copy"; }
trap clear_fixture_keys EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Stratum connected recovery fixture CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' \
  -keyout "$tls/ca.key" -out "$tls/ca.pem" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=stratum-fleet.test' \
  -addext 'subjectAltName=DNS:stratum-fleet.test' -addext 'extendedKeyUsage=serverAuth' \
  -keyout "$tls/server.key" -out "$tls/server.csr" >/dev/null 2>&1
openssl x509 -req -days 1 -copy_extensions copy -in "$tls/server.csr" \
  -CA "$tls/ca.pem" -CAkey "$tls/ca.key" -CAcreateserial -out "$tls/server.pem" >/dev/null 2>&1
openssl verify -CAfile "$tls/ca.pem" "$tls/server.pem"
openssl x509 -in "$tls/server.pem" -checkend 600 -noout
put(){
  local file=$1 from=$2 to=$3 mode=$4 gid=${5:-0}
  debugfs -w -R "rm $to" "$file" 2>/dev/null || :
  debugfs -w -R "write \"$from\" $to" "$file" >/dev/null
  debugfs -w -R "set_inode_field $to mode $mode" "$file" >/dev/null
  debugfs -w -R "set_inode_field $to uid 0" "$file" >/dev/null
  debugfs -w -R "set_inode_field $to gid $gid" "$file" >/dev/null
  debugfs -R "dump $to \"$work/injected-copy\"" "$file" >/dev/null
  cmp -s "$from" "$work/injected-copy";rm -f -- "$work/injected-copy"
}
cat >"$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'BTRFS_CONNECTED_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
for role in builder rescue server;do
  file="$work/$role.ext4";base=test;[[ $role != server ]]||base=server
  cp --reflink=auto --sparse=always "$seed/$base.ext4" "$file";chmod 600 "$file"
  case $role in builder)casefile=alt-p11-btrfs-root-build-case.sh;;rescue)casefile=alt-p11-btrfs-root-rescue-case.sh;;server)casefile=alt-p11-btrfs-connected-server-case.sh;;esac
  put "$file" "$repo/core/tests/$casefile" /opt/fleet-case 0100755
  put "$file" "$work/poweroff" /opt/fleet-poweroff 0100755
  if [[ $role == server ]];then
    # Retain the seed's demonstrated non-root service group access to its
    # TLS private key; obtain file metadata only, not prior key contents.
    key_gid=$(debugfs -R 'stat /etc/stratum/tls/server.key' "$file" 2>/dev/null|awk '/User:/{print $4;exit}')
    [[ $key_gid =~ ^[1-9][0-9]*$ ]]
    put "$file" "$tls/ca.pem" /etc/stratum/ca.pem 0100644
    put "$file" "$tls/server.pem" /etc/stratum/tls/server.pem 0100644
    put "$file" "$tls/server.key" /etc/stratum/tls/server.key 0100640 "$key_gid"
    put "$file" "$corebin" /opt/connected-core 0100755
    put "$file" "$repo/core/bin/stratumctl" /opt/connected-ctl 0100755
    debugfs -R "stat /opt/registry-schema" "$file" 2>/dev/null |grep -q "Type: directory" || debugfs -w -R "mkdir /opt/registry-schema" "$file"
    for sql in schema-check.sql rollout-schema-check.sql rollout-schema-apply.sql 0002_rollout_body.sql rollout-stage-schema-apply.sql 0003_rollout_stages_body.sql rollout-probe-schema-apply.sql 0004_rollout_probes_body.sql recovery-schema-apply.sql 0005_recovery_body.sql recovery-health-schema-apply.sql 0006_recovery_health_body.sql;do
      put "$file" "$repo/core/deploy/postgres/$sql" "/opt/registry-schema/$sql" 0100644
    done
    continue
  fi
  put "$file" "$repo/core/tests/btrfs_snapshot_experiment.py" /opt/btrfs_snapshot_experiment.py 0100644
  if [[ $role == builder ]];then
    put "$file" "$tls/ca.pem" /etc/stratum/ca.pem 0100644
    put "$file" "$repo/tests/alt-p11/rollout/alt-p11-btrfs-connected-agent-case.sh" /opt/root-update-case 0100755
    put "$file" "$corebin" /opt/preflight-core 0100755
    put "$file" "$pkg" /opt/root-update-rpm 0100644
    put "$file" "$fixture/public.asc" /opt/root-update-public 0100644
    put "$file" "$work/fingerprint" /opt/root-update-fingerprint 0100644
    put "$file" "$work/rpm-sha256" /opt/root-update-sha256 0100644
    put "$file" "$helper" /opt/btrfs-helper 0100755
    put "$file" "$issuer" /opt/btrfs-receipt-fixture 0100755
  fi
done
clear_fixture_keys;trap - EXIT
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
grep -aFq 'PASS: administrator stock CLI issued fresh V6 health challenge' server-restored.serial.log
debugfs -R 'dump /opt/connected-health-challenge.json health-challenge.json' server.ext4
jq -e --slurpfile challenge challenge.json '.recovery_nonce==$challenge[0].nonce and .task_id==$challenge[0].task_id and .device==$challenge[0].device and .expires_at-.issued_at==120 and (has("credential")|not)' health-challenge.json >/dev/null
mkdir health-disk;cp health-challenge.json health-disk/health-challenge.json
truncate -s 8M health.ext4;FAKEROOTDONTTRYCHOWN=1 fakeroot -- bash -euc 'chown -hR 0:0 -- "$1";mkfs.ext4 -q -F -d "$1" "$2"' _ "$PWD/health-disk" "$PWD/health.ext4"
chmod 400 health.ext4
pair health 'stratum_connected_restored=1 stratum_connected_health=1' 'stratum_btrfs_phase=restored stratum_connected_health=1' -drive file=health.ext4,if=virtio,format=raw,readonly=on
grep -aFq 'PASS: fresh restored Btrfs boot observed kernel/RPM' agent-health.serial.log
grep -aFq 'PASS: PG18 accepted fresh health proof from same restored root on distinct boot' server-health.serial.log
echo "PASS: connected ALT p11 Btrfs exact update, restored proof, fresh health on distinct boot, fence remains: $work"
