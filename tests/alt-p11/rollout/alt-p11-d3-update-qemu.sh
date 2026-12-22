#!/usr/bin/env bash
# Host-side QEMU provider for disposable guest; optional test-only automatic recovery.
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P)
target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_V1_DISK:?}")
fixture=$(realpath -e "${STRATUM_ALT_D3_V2_REPO:?}")
helper=$(realpath -e "${STRATUM_ALT_D3_UPDATE_HELPER:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}")
early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
fp=${STRATUM_ALT_D3_V2_FP:?}
(( EUID != 0 ))
postcheck=${STRATUM_ALT_D3_POSTCHECK:-manual}
[[ $postcheck == manual || $postcheck == healthy || $postcheck == fault ]]
extra=
if [[ $postcheck != manual ]]; then extra=" stratum_d3_postcheck=$postcheck"; fi
[[ $fp =~ ^[A-Fa-f0-9]{40}$ && $(cat "$fixture/FINGERPRINT") == "$fp" ]]
for path in "$seed" "$fixture" "$helper" "$kernel" "$early"; do [[ $path == "$target/"* ]]; done
work=$(mktemp -d "$target/alt-p11-d3-update.XXXXXX")
echo "D3 exact update evidence: $work"
artifact=stratum-rollout-fixture-2.0-alt1.noarch.rpm
pkg="$fixture/noarch/RPMS.classic/$artifact"
[[ -f $pkg ]]
cp --reflink=auto --sparse=always "$seed" "$work/base.ext4"
chmod 600 "$work/base.ext4"
printf '%s\n' "$fp" > "$work/fingerprint"
cat > "$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'D3_UPDATE_QEMU_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
for path in /opt/d3-snapshot-case /opt/d3-package-helper /opt/d3-poweroff; do debugfs -w -R "rm $path" "$work/base.ext4"; done
debugfs -w -R "write $repo/tests/alt-p11/rollout/alt-p11-d3-update-case.sh /opt/d3-snapshot-case" "$work/base.ext4"
debugfs -w -R "write $helper /opt/d3-package-helper" "$work/base.ext4"
debugfs -w -R "write $work/poweroff /opt/d3-poweroff" "$work/base.ext4"
for path in /opt/d3-snapshot-case /opt/d3-package-helper /opt/d3-poweroff; do debugfs -w -R "set_inode_field $path mode 0100755" "$work/base.ext4"; done
debugfs -w -R "write $pkg /opt/d3-update.rpm" "$work/base.ext4"
debugfs -w -R "write $fixture/public.asc /opt/d3-update-public.asc" "$work/base.ext4"
debugfs -w -R "write $work/fingerprint /opt/d3-update-fingerprint" "$work/base.ext4"
chmod 400 "$work/base.ext4"
sha256sum "$work/base.ext4" > "$work/base.sha256"
base=$(cut -d' ' -f1 "$work/base.sha256")
sid=$(openssl rand -hex 16)
digest=$(sha256sum "$pkg" | cut -d' ' -f1)
qemu-img create -f qcow2 -F raw -b "$work/base.ext4" "$work/apply.qcow2"
qemu-img info --backing-chain --output=json "$work/apply.qcow2" > "$work/apply.chain.json"
python3 - "$work/apply.chain.json" "$work/base.ext4" <<'PY'
import json,pathlib,sys
chain=json.load(open(sys.argv[1]));assert len(chain)==2 and chain[0]['format']=='qcow2' and chain[1]['format']=='raw';assert pathlib.Path(chain[0]['full-backing-filename']).resolve()==pathlib.Path(sys.argv[2]).resolve()
PY
# Receipt is created only after verifying the actual overlay chain, then attached read-only.
mkdir "$work/receipt-root"
printf '%s\t%s\n' "$sid" "$base" > "$work/receipt-root/snapshot.tsv"
printf 'stratum-rollout-fixture\t1.0-alt1\t2.0-alt1\t%s\t%s\t%s\t%s\t%s\n' "$artifact" "$digest" "$fp" "$sid" "$base" > "$work/receipt-root/update.tsv"
truncate -s 8M "$work/receipt.ext4"
FAKEROOTDONTTRYCHOWN=1 fakeroot -- bash -euc 'chown -hR 0:0 -- "$1"; mkfs.ext4 -q -F -d "$1" "$2"' _ "$work/receipt-root" "$work/receipt.ext4"
chmod 400 "$work/receipt.ext4"
boot=(-machine accel=tcg -cpu max -m 1536 -smp 2 -display none -serial stdio -monitor none -nic none -no-reboot -kernel "$kernel" -initrd "$early")
timeout 360 qemu-system-x86_64 "${boot[@]}" -drive "file=$work/apply.qcow2,if=virtio,format=qcow2" -drive "file=$work/receipt.ext4,if=virtio,format=raw,readonly=on" -append "console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_d3_helper_fixture=1 stratum_d3_update_mode=apply$extra" | tee "$work/apply.serial.log"
if [[ $postcheck == manual ]]; then
  grep -aFq 'D3_UPDATE_QEMU_EXIT=0' "$work/apply.serial.log"
else
  decision=$(python3 "$repo/core/tests/d3_recovery_gate.py" "$work/apply.serial.log")
  sha256sum -c "$work/base.sha256"
  if [[ $decision == retain ]]; then
    [[ $postcheck == healthy && ! -e $work/restore.qcow2 ]]
    echo "PASS: healthy postcheck retained updated overlay: $work"
    exit 0
  fi
  [[ $postcheck == fault && $decision == restore ]]
  echo 'RESTORE: explicit failed fixture postcheck; keeping failed overlay for inspection'
fi
grep -aFq 'PASS: missing and mismatched provider receipt denied' "$work/apply.serial.log"
grep -aFq 'PASS: signed exact update 1.0 to 2.0' "$work/apply.serial.log"
sha256sum -c "$work/base.sha256"
qemu-img create -f qcow2 -F raw -b "$work/base.ext4" "$work/restore.qcow2"
timeout 360 qemu-system-x86_64 "${boot[@]}" -drive "file=$work/restore.qcow2,if=virtio,format=qcow2" -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_d3_helper_fixture=1 stratum_d3_update_mode=restore' | tee "$work/restore.serial.log"
grep -aFq 'D3_UPDATE_QEMU_EXIT=0' "$work/restore.serial.log"
grep -aFq 'PASS: restored snapshot has exact old RPM and old marker' "$work/restore.serial.log"
sha256sum -c "$work/base.sha256"
if [[ $postcheck == fault ]]; then
  [[ -f $work/apply.qcow2 && -f $work/restore.qcow2 ]]
  echo "PASS: automatic lab recovery after failed postcheck; failed overlay retained: $work"
else
  echo "PASS: explicit QEMU provider receipt and manual restoration: $work"
fi
