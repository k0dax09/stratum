#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P)
target="$repo/core/target"
builder=$(realpath -e "${STRATUM_ALT_NATIVE_RPM_DISK:?}")
indexer=$(realpath -e "${STRATUM_ALT_INDEXER_RPM:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}")
early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
(( EUID != 0 ))
version=${STRATUM_ALT_D3_FIXTURE_VERSION:-1.0}
[[ $version == 1.0 || $version == 2.0 ]]
for file in "$builder" "$indexer" "$kernel" "$early"; do [[ $file == "$target/"* && -f $file ]]; done
work=$(mktemp -d "$target/alt-p11-d3-fixture.XXXXXX")
echo "D3 fixture evidence: $work"
cp --reflink=auto --sparse=always "$builder" "$work/root.ext4"
chmod 600 "$work/root.ext4"
debugfs -w -R 'rm /opt/build-case' "$work/root.ext4"
debugfs -w -R "write $repo/tests/alt-p11/rollout/alt-p11-d3-fixture-case.sh /opt/build-case" "$work/root.ext4"
debugfs -w -R 'set_inode_field /opt/build-case mode 0100755' "$work/root.ext4"
debugfs -w -R "write $indexer /opt/d3-indexer.rpm" "$work/root.ext4"
timeout 300 qemu-system-x86_64 -machine accel=tcg -cpu max -m 2048 -smp 2 -display none -serial stdio -monitor none -nic none -no-reboot -kernel "$kernel" -initrd "$early" -drive "file=$work/root.ext4,if=virtio,format=raw" -append "console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet stratum_fixture_version=$version" | tee "$work/serial.log"
grep -aFq 'PASS: synthetic noarch RPM' "$work/serial.log"
grep -aFq 'STRATUM_NATIVE_VM_EXIT=0' "$work/serial.log"
mkdir "$work/export"
fakeroot -- debugfs -R "rdump /opt/d3-fixture-repo $work/export" "$work/root.ext4"
[[ -s $work/export/d3-fixture-repo/FINGERPRINT && -s $work/export/d3-fixture-repo/public.asc ]]
