#!/usr/bin/env bash
# Two independently booted ext4 disks. Ethernet frames travel over a Unix socket.
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P)
target="$repo/core/target"
store=$(realpath -e -- "${STRATUM_ALT_PODMAN_STORE:?offline project-local Podman store}")
kernel=$(realpath -e -- "${STRATUM_ALT_QEMU_KERNEL:?packaged ALT kernel}")
early=$(realpath -e -- "${STRATUM_ALT_QEMU_EARLY:?tested matching ALT early disk bootstrap}")
archive=$(realpath -e -- "${STRATUM_ALT_INSTALL_ARCHIVE:?native ALT deployment archive}")
(( EUID != 0 ))
for path in "$store" "$kernel" "$early" "$archive"; do [[ $path == "$target/"* ]]; done
export TMPDIR="$store/tmp" XDG_RUNTIME_DIR="$store/xdg" XDG_CONFIG_HOME="$store/cfg"
pod() { podman --root "$store/root" --runroot "$store/run" --storage-driver=vfs "$@"; }
work=$(mktemp -d "$target/alt-p11-pg-pilot.XXXXXX")
printf 'Two-guest pilot evidence: %s\n' "$work"
id=
server_pid=
agent_pid=
kit="$work/.fixture-secrets"
cleanup() {
  for pid in "$server_pid" "$agent_pid"; do
    if [[ -n $pid ]] && kill -0 "$pid" 2>/dev/null; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
  done
  if [[ -n $id ]]; then pod rm "$id" >/dev/null || true; fi
  rm -rf -- "$kit"
}
trap cleanup EXIT
mkdir -m 700 "$kit"
# Official ALT tools generate a synthetic one-run CA and unrelated operator
# and agent credentials. The CA private key never enters either guest disk.
pod run --rm --pull=never --network=none --userns=keep-id --user "$(id -u):$(id -g)" \
  -v "$kit:/kit:rw" localhost/stratum-d1-pg-p11 bash -ec '
  umask 077; cd /kit
  openssl rand -hex 32 >operator.key
  openssl rand -hex 32 >agent.key
  openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj "/CN=Stratum QEMU pilot CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" -keyout ca.key -out ca.pem 2>/dev/null
  openssl req -new -newkey rsa:2048 -noenc -subj /CN=stratum-pilot.test \
    -addext subjectAltName=DNS:stratum-pilot.test -keyout server.key -out server.csr 2>/dev/null
  openssl x509 -req -days 1 -copy_extensions copy -in server.csr -CA ca.pem -CAkey ca.key \
    -CAcreateserial -out server.pem 2>/dev/null
'
pod run --rm --pull=never --network=none localhost/stratum-b1-bwrap-systemd \
  cat /lib/modules/6.12.120-6.12-alt1/kernel/drivers/net/ethernet/intel/e1000/e1000.ko.zst |
  zstd -dc >"$work/e1000.ko"
for role in server agent; do
  root="$work/$role-root"
  mkdir "$root"
  image=localhost/stratum-b1-bwrap-systemd
  if [[ $role == server ]]; then image=localhost/stratum-d1-pg-p11; fi
  id=$(pod create --pull=never --network=none "$image" /bin/bash)
  pod export "$id" | tar --no-same-owner -xpf - -C "$root"
  pod rm "$id" >/dev/null; id=
  grep -Eq '^ALT_BRANCH_ID="?p11"?$' "$root/etc/os-release"
  mkdir -p "$root"/{opt,tmp,run} "$root/etc/systemd/system/multi-user.target.wants"
  install -d -m 700 "$root/opt/pilot-fixture"
  install -m 600 "$archive" "$root/opt/pilot-fixture/release.tar.gz"
  install -m 600 "$kit"/{ca.pem,operator.key,agent.key} "$root/opt/pilot-fixture/"
  if [[ $role == server ]]; then
    install -m 600 "$kit"/{server.pem,server.key} "$root/opt/pilot-fixture/"
  fi
  install -m 644 "$work/e1000.ko" "$root/opt/pilot-fixture/e1000.ko"
  ln -s /usr/bin/kmod "$root/opt/pilot-fixture/insmod"
  install -m 755 "$repo/tests/alt-p11/storage/alt-p11-pg-pilot-case.sh" "$root/opt/stratum-pilot-case"
  printf '%s\n' "stratum-$role-vm" >"$root/etc/hostname"
  cat > "$root/opt/stratum-pilot-poweroff" <<'GUEST'
#!/usr/bin/env bash
set -eu
printf 'STRATUM_PG_PILOT_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
  chmod 755 "$root/opt/stratum-pilot-poweroff"
  cat > "$root/etc/systemd/system/stratum-pilot-test.service" <<UNIT
[Unit]
Description=Disposable Stratum $role pilot
After=network.target

[Service]
Type=oneshot
ExecStart=/opt/stratum-pilot-case $role
ExecStopPost=+/opt/stratum-pilot-poweroff
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=420
UNIT
  ln -s ../stratum-pilot-test.service "$root/etc/systemd/system/multi-user.target.wants/stratum-pilot-test.service"
  for unit in serial-getty@ttyS0.service getty@tty1.service systemd-vconsole-setup.service; do
    ln -sf /dev/null "$root/etc/systemd/system/$unit"
  done
  chmod 755 "$root" "$root/opt" "$root/run"
  chmod 1777 "$root/tmp"
  truncate -s 2048M "$work/$role.ext4"
  fakeroot -- bash -euc '
    chown -hR 0:0 -- "$1"
    for d in var/lib/pgsql var/log/postgres; do
      if [[ -d "$1/$d" ]]; then chown -hR 46:46 -- "$1/$d"; fi
    done
    mkfs.ext4 -q -F -d "$1" "$2"
  ' _ "$root" "$work/$role.ext4"
done
rm -rf -- "$kit"
cd "$work"
boot_args=(-machine accel=tcg -cpu max -smp 2 -display none -serial stdio -monitor none -no-reboot
  -kernel "$kernel" -initrd "$early"
  -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet')
# Relative path keeps the Unix socket address short; never open a host TCP port.
timeout 540 qemu-system-x86_64 "${boot_args[@]}" -m 1536 \
  -drive "file=server.ext4,if=virtio,format=raw" \
  -netdev stream,id=pilot,server=on,addr.type=unix,addr.path=pilot.sock \
  -device e1000,netdev=pilot,mac=52:54:00:32:01:01 >server.serial.log 2>&1 &
server_pid=$!
for _ in {1..150}; do [[ -S pilot.sock ]] && break; kill -0 "$server_pid"; sleep .1; done
[[ -S pilot.sock ]]
timeout 540 qemu-system-x86_64 "${boot_args[@]}" -m 1024 \
  -drive "file=agent.ext4,if=virtio,format=raw" \
  -netdev stream,id=pilot,server=off,addr.type=unix,addr.path=pilot.sock \
  -device e1000,netdev=pilot,mac=52:54:00:32:01:02 >agent.serial.log 2>&1 &
agent_pid=$!
wait "$agent_pid"; agent_pid=
wait "$server_pid"; server_pid=
for role in server agent; do
  serial=$(tr -d '\r' < "$role.serial.log")
  grep -Fxq 'STRATUM_DISK_ROOT=/dev/vda:ext4' <<<"$serial"
  grep -Fq "STRATUM_PG_PILOT_ENV=$role:ALT-p11:" <<<"$serial"
  grep -Eq 'STRATUM_PG_PILOT_EXIT=0$' <<<"$serial"
  grep -Fq 'Power down' <<<"$serial"
  ! grep -Fq 'Kernel panic' <<<"$serial"
done
grep -Fq 'PASS: pilot server scoped audit' server.serial.log
grep -Fq 'PASS: pilot agent offline queue' agent.serial.log
printf 'Verified two independent disk-backed ALT guests: %s/{server,agent}.serial.log\n' "$work"
