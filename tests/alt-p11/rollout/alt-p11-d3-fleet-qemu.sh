#!/usr/bin/env bash
# Five disposable QEMU VMs. No bridge, host TCP ports, LAN, or internet.
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P)
target="$repo/core/target"
store=$(realpath -e "${STRATUM_ALT_PODMAN_STORE:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}")
early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
archive=$(realpath -e "${STRATUM_ALT_INSTALL_ARCHIVE:?}")
corebin=$(realpath -e "${STRATUM_ALT_EXACT_CORE:?}")
helper=$(realpath -e "${STRATUM_ALT_D3_HELPER:?}")
fixture=$(realpath -e "${STRATUM_ALT_D3_REPO:?}")
fp=${STRATUM_ALT_D3_FP:?}
(( EUID != 0 ))
[[ $fp =~ ^[0-9A-Fa-f]{40}$ ]]
for path in "$store" "$kernel" "$early" "$archive" "$corebin" "$helper" "$fixture"; do [[ $path == "$target/"* ]]; done
export TMPDIR="$store/tmp" XDG_RUNTIME_DIR="$store/xdg" XDG_CONFIG_HOME="$store/cfg"
pod() { podman --root "$store/root" --runroot "$store/run" --storage-driver=vfs "$@"; }
work=$(mktemp -d "$target/alt-p11-d3-fleet.XXXXXX")
echo "D3 fleet evidence: $work"
kit="$work/.fixture-secrets"; mkdir -m 700 "$kit"
id=; pids=()
cleanup() {
  for pid in "${pids[@]}"; do if kill -0 "$pid" 2>/dev/null; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done
  if [[ -n $id ]]; then pod rm "$id" >/dev/null || :; fi
  rm -rf -- "$kit"
}
trap cleanup EXIT
roles=(test pilot production control)
pod run --rm --pull=never --network=none --userns=keep-id --user "$(id -u):$(id -g)" -v "$kit:/kit:rw" localhost/stratum-d1-pg-p11 bash -ec '
  umask 077; cd /kit
  for role in test pilot production control; do openssl rand -hex 32 > "$role.key"; done
  openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj "/CN=Stratum D3 fleet test CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" -keyout ca.key -out ca.pem 2>/dev/null
  openssl req -new -newkey rsa:2048 -noenc -subj /CN=stratum-fleet.test -addext subjectAltName=DNS:stratum-fleet.test -keyout server.key -out server.csr 2>/dev/null
  openssl x509 -req -days 1 -copy_extensions copy -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem 2>/dev/null
'
pod run --rm --pull=never --network=none localhost/stratum-b1-bwrap-systemd cat /lib/modules/6.12.120-6.12-alt1/kernel/drivers/net/ethernet/intel/e1000/e1000.ko.zst | zstd -dc > "$work/e1000.ko"
# Export once per role type, then independently stage each VM disk.
for kind in server agent; do
  image=localhost/stratum-b1-bwrap-systemd; [[ $kind != server ]] || image=localhost/stratum-d1-pg-p11
  id=$(pod create --pull=never --network=none "$image" /bin/bash)
  pod export "$id" > "$work/$kind-rootfs.tar"
  pod rm "$id" >/dev/null; id=
done
for role in server "${roles[@]}"; do
  root="$work/$role-root"; mkdir "$root"
  kind=agent; [[ $role != server ]] || kind=server
  tar --no-same-owner -xpf "$work/$kind-rootfs.tar" -C "$root"
  grep -Eq '^ALT_BRANCH_ID="?p11"?$' "$root/etc/os-release"
  mkdir -p "$root"/{opt,tmp,run} "$root/etc/systemd/system/multi-user.target.wants"
  stage="$root/opt/fleet-fixture"; install -d -m 0700 "$stage"
  install -m 0600 "$archive" "$stage/release.tar.gz"
  install -m 0755 "$corebin" "$stage/stratum-core"
  install -m 0644 "$kit/ca.pem" "$stage/ca.pem"
  install -m 0644 "$work/e1000.ko" "$stage/e1000.ko"
  ln -s /usr/bin/kmod "$stage/insmod"
  if [[ $role == server ]]; then
    install -m 0600 "$kit"/{server.pem,server.key,test.key,pilot.key,production.key,control.key} "$stage/"
    install -m 0600 "$repo/core/rollout.py" "$stage/rollout.py"
  else
    install -m 0600 "$kit/$role.key" "$stage/agent.key"
    install -m 0755 "$helper" "$stage/helper"
    mkdir "$stage/repo"; cp -R -- "$fixture/." "$stage/repo/"
    printf '%s\n' "$fp" > "$stage/expected-fingerprint"
  fi
  install -m 0755 "$repo/tests/alt-p11/rollout/alt-p11-d3-fleet-case.sh" "$root/opt/fleet-case"
  printf 'stratum-fleet-%s\n' "$role" > "$root/etc/hostname"
  cat > "$root/opt/fleet-poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'D3_FLEET_QEMU_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
  chmod 755 "$root/opt/fleet-poweroff"
  cat > "$root/etc/systemd/system/stratum-fleet-test.service" <<UNIT
[Unit]
Description=Disposable Stratum staged exact installation $role
After=network.target
[Service]
Type=oneshot
ExecStart=/opt/fleet-case $role
ExecStopPost=+/opt/fleet-poweroff
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=520
UNIT
  ln -sf ../stratum-fleet-test.service "$root/etc/systemd/system/multi-user.target.wants/stratum-fleet-test.service"
  for unit in serial-getty@ttyS0.service getty@tty1.service systemd-vconsole-setup.service; do ln -sf /dev/null "$root/etc/systemd/system/$unit"; done
  chmod 755 "$root" "$root/opt" "$root/run"; chmod 1777 "$root/tmp"
  truncate -s 2048M "$work/$role.ext4"
  fakeroot -- bash -euc 'chown -hR 0:0 -- "$1"; for d in var/lib/pgsql var/log/postgres; do if [[ -d "$1/$d" ]]; then chown -hR 46:46 -- "$1/$d"; fi; done; mkfs.ext4 -q -F -d "$1" "$2"' _ "$root" "$work/$role.ext4"
done
rm -rf -- "$kit"
cd "$work"
boot=(-machine accel=tcg -cpu max -display none -serial stdio -monitor none -no-reboot -kernel "$kernel" -initrd "$early" -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_d3_helper_fixture=1')
server_nics=()
for i in 0 1 2 3; do
  role=${roles[i]}; mac=$(printf '52:54:00:44:00:%02x' "$((i+1))")
  server_nics+=(-netdev "stream,id=$role,server=on,addr.type=unix,addr.path=$role.sock" -device "e1000,netdev=$role,mac=$mac")
done
timeout 600 qemu-system-x86_64 "${boot[@]}" -m 2048 -smp 2 -drive file=server.ext4,if=virtio,format=raw "${server_nics[@]}" >server.serial.log 2>&1 & pids+=("$!")
for role in "${roles[@]}"; do
  for _ in {1..150}; do [[ -S $role.sock ]] && break; kill -0 "${pids[0]}"; sleep .1; done
  [[ -S $role.sock ]]
  timeout 600 qemu-system-x86_64 "${boot[@]}" -m 896 -smp 1 -drive "file=$role.ext4,if=virtio,format=raw" -netdev "stream,id=agent,server=off,addr.type=unix,addr.path=$role.sock" -device "e1000,netdev=agent" >"$role.serial.log" 2>&1 & pids+=("$!")
  sleep 2
done
failed=0
for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
# No process remains owned by the runner; logs are evidence even on failure.
pids=()
[[ $failed == 0 ]]
for role in server "${roles[@]}"; do
  grep -aFq 'D3_FLEET_QEMU_EXIT=0' "$role.serial.log"
  grep -aFq 'Power down' "$role.serial.log"
  ! grep -aFq 'Kernel panic' "$role.serial.log"
done
grep -aFq 'PASS: all three distinct target guests verified' server.serial.log
for role in test pilot production; do grep -aFq "PASS: separate $role VM installed exact fixture" "$role.serial.log"; done
grep -aFq 'PASS: control VM unchanged' control.serial.log
printf 'PASS: separate ALT p11 fleet QEMU: %s\n' "$work"
