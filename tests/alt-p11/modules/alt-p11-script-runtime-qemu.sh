#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P);target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_FLEET:?}");corebin=$(realpath -e "${STRATUM_ALT_MODULE_CORE:?}");runtime=$(realpath -e "${STRATUM_ALT_MODULE_RUNTIMES:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}");early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
fixture=$(realpath -e "${STRATUM_ALT_MODULE_FIXTURE:?}")
((EUID!=0));[[ $fixture == "$target/"* ]];for f in "$seed" "$corebin" "$runtime" "$kernel" "$early";do [[ $f == "$target/"* ]];done
work=$(mktemp -d "$target/alt-p11-script-runtime.XXXXXX");echo "Script runtime QEMU evidence: $work"
cat >"$work/bash-body" <<'BODY'
[[ ! -e /etc/stratum-script-marker && ! -e /proc/self/status && -z ${SECRET_FIXTURE+x} ]] || exit 70
if (printf x >> /module) 2>/dev/null; then exit 71; fi
if (printf x > /usr/bin/pwn) 2>/dev/null; then exit 72; fi
if (printf x > /dev/tcp/127.0.0.1/8092) 2>/dev/null; then exit 73; fi
stratum_reply ping probe
BODY
cat >"$work/lua-body" <<'BODY'
assert(not io.open('/etc/stratum-script-marker','r'))
assert(not io.open('/proc/self/status','r'))
assert(not os.getenv('SECRET_FIXTURE'))
assert(not io.open('/module','a'))
assert(not io.open('/usr/bin/pwn','w'))
assert(not pcall(require,'socket'))
sdk.run('ping','probe')
BODY
printf 'while :;do :;done\n' > "$work/loop-body"
openssl genpkey -algorithm ED25519 -out "$work/issuer.pem"
for item in 'bash:1.0.0:bash-body' 'lua54:2.0.0:lua-body' 'bash:3.0.0:loop-body';do
  IFS=: read -r engine version body <<<"$item"
  python3 "$repo/core/module-sdk/build_script.py" --language "$engine" --source "$work/$body" --output "$work/$version.script"
  python3 "$repo/core/module-sdk/pack_script.py" --id probe --version "$version" --engine "$engine" --schema ping --publisher stratum-lab --author Laboratory --license AGPL-3.0-only --artifact "$work/$version.script" --key "$work/issuer.pem" --output "$work/catalog" |python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key"])' > "$work/publisher"
done
cat >"$work/python-body" <<'BODY'
import os, resource, socket, sys
assert not os.path.exists('/etc/stratum-script-marker') and not os.path.exists('/proc/self/status')
assert 'SECRET_FIXTURE' not in os.environ
assert resource.getrlimit(resource.RLIMIT_AS) == (268435456,268435456)
assert resource.getrlimit(resource.RLIMIT_CPU) == (3,3)
assert resource.getrlimit(resource.RLIMIT_NPROC) == (64,64)
try:
    with socket.create_connection(('127.0.0.1',8092),timeout=.4):
        raise AssertionError('guest loopback accessible from sandbox')
except OSError:
    pass
try:
    bytearray(300 * 1024 * 1024)
    raise AssertionError('memory exceeded limit')
except MemoryError:
    pass
try:
    with open('/module','ab'): pass
    raise AssertionError('module was writable')
except OSError:
    pass
write_pong(sys.stdout.buffer, read_ping(sys.stdin.buffer, 'probe'))
BODY
python3 "$repo/core/module-sdk/build_script.py" --language python3 --source "$work/python-body" --output "$work/python-artifact"
python3 "$repo/core/module-sdk/pack_release.py" --id probe --version 1.0.0 --platform linux-x86_64-python3 --schema ping --publisher stratum-lab --author Laboratory --license AGPL-3.0-only --artifact "$work/python-artifact" --key "$work/issuer.pem" --output "$work/python-catalog" >/dev/null
python3 - "$work" <<'PY2'
import json,pathlib,sys
w=pathlib.Path(sys.argv[1])
(w/'python-input.json').write_text(json.dumps({'release':json.loads((w/'python-catalog/probe/1.0.0/release.json').read_text()),'publisher':'stratum-lab','public_key':(w/'publisher').read_text().strip()}))
PY2
rm "$work/issuer.pem"
tar -C "$runtime" -cf "$work/runtimes.tar" bash lua54 python3
tar -C "$work/catalog" -cf "$work/catalog.tar" probe
cat >"$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'SCRIPT_RUNTIME_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
file="$work/test.ext4";cp --reflink=auto --sparse=always "$seed/test.ext4" "$file";chmod 600 "$file"
for p in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "rm $p" "$file";done
debugfs -w -R "write $repo/tests/alt-p11/modules/alt-p11-script-runtime-case.sh /opt/fleet-case" "$file"
debugfs -w -R "write $work/poweroff /opt/fleet-poweroff" "$file"
for p in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "set_inode_field $p mode 0100755" "$file";done
debugfs -w -R "write $corebin /opt/script-core" "$file"
debugfs -w -R "write $fixture /opt/module-fixture" "$file"
debugfs -w -R "write $work/python-artifact /opt/python-artifact" "$file"
debugfs -w -R "write $work/python-input.json /opt/python-input.json" "$file"
for p in publisher runtimes.tar catalog.tar;do debugfs -w -R "write $work/$p /opt/script-$p" "$file";done
cd "$work"
timeout 240 qemu-system-x86_64 -machine accel=tcg -cpu max -display none -serial stdio -monitor none -no-reboot -kernel "$kernel" -initrd "$early" -append 'console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet' -m 1024 -smp 1 -nic none -drive file=test.ext4,if=virtio,format=raw >test.serial.log 2>&1
grep -aFq 'SCRIPT_RUNTIME_EXIT=0' test.serial.log
grep -aFq 'PASS: signed ephemeral script 1.0.0' test.serial.log
grep -aFq 'PASS: signed ephemeral script 2.0.0' test.serial.log
grep -aFq 'PASS: script grant, allowlist, publisher, mutation and deadline enforced; scratch empty' test.serial.log
grep -aFq 'PASS: guest loopback service reachable outside sandbox' test.serial.log
grep -aFq 'PASS: Python module denied host filesystem, guest loopback, and memory beyond enforced limit' test.serial.log
grep -aFq 'Power down' test.serial.log
echo "PASS: Bash/Lua automation (not modules) on genuine ALT p11 QEMU: $work"
