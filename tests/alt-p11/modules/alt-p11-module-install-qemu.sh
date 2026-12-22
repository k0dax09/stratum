#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P);target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_FLEET:?}");corebin=$(realpath -e "${STRATUM_ALT_MODULE_CORE:?}");module=$(realpath -e "${STRATUM_ALT_MODULE_BINARY:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}");early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
((EUID!=0));for f in "$seed" "$corebin" "$module" "$kernel" "$early";do [[ $f == "$target/"* ]];done
work=$(mktemp -d "$target/alt-p11-module-install.XXXXXX");echo "Module install QEMU evidence: $work"
platform=${STRATUM_ALT_MODULE_PLATFORM:-linux-x86_64-static}
case "$platform" in
  linux-x86_64-static) ;;
  linux-x86_64-python3)
    runtime=$(realpath -e "${STRATUM_ALT_MODULE_RUNTIMES:?}");[[ $runtime == "$target/"* && -d $runtime/python3 ]]
    tar -C "$runtime" -cf "$work/runtimes.tar" python3
    ;;
  *) exit 1;;
esac
pids=();cleanup(){ for pid in "${pids[@]}";do if kill -0 "$pid" 2>/dev/null;then kill "$pid" 2>/dev/null||:;wait "$pid" 2>/dev/null||:;fi;done;};trap cleanup EXIT
for role in test control;do openssl rand -hex 32 > "$work/$role.key";done
# Disposable laboratory publisher; only signed metadata, public key and executable
# enter the server image. Neither the private key nor module bytes enter agents.
openssl genpkey -algorithm ED25519 -out "$work/issuer.pem"
openssl pkey -in "$work/issuer.pem" -pubout -outform DER > "$work/issuer.der"
python3 - "$work" "$module" "$platform" <<'PY'
import hashlib,json,pathlib,subprocess,sys
w=pathlib.Path(sys.argv[1]);module=pathlib.Path(sys.argv[2]);data=module.read_bytes()
assert len(data)<=8*1024*1024
r=dict(id="package-assess",version="1.0.0",protocol=1,schema="package_assess",platform=sys.argv[3],publisher="stratum-lab",author="Laboratory",license="AGPL-3.0-only",permissions=[],size=len(data),sha256=hashlib.sha256(data).hexdigest())
m=w/"signature-input";m.write_bytes(b"STRATUM-MODULE-RELEASE-V1\x00"+json.dumps(r,separators=(",",":"),ensure_ascii=False).encode())
sig=subprocess.check_output(["openssl","pkeyutl","-sign","-rawin","-inkey",str(w/"issuer.pem"),"-in",str(m)])
der=(w/"issuer.der").read_bytes();assert len(der)==44 and der[:12]==bytes.fromhex("302a300506032b6570032100")
(w/"publisher").write_text(der[12:].hex()+"\n")
(w/"sha256").write_text(r["sha256"]+"\n")
(w/"release.json").write_text(json.dumps(dict(release=r,signature=sig.hex())))
PY
rm -- "$work/issuer.pem" "$work/signature-input"
cat >"$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'MODULE_INSTALL_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
for role in server test control;do
  file="$work/$role.ext4";cp --reflink=auto --sparse=always "$seed/$role.ext4" "$file";chmod 600 "$file"
  for p in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "rm $p" "$file";done
  debugfs -w -R "write $repo/tests/alt-p11/modules/alt-p11-module-install-case.sh /opt/fleet-case" "$file"
  debugfs -w -R "write $work/poweroff /opt/fleet-poweroff" "$file"
  for p in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "set_inode_field $p mode 0100755" "$file";done
  debugfs -w -R "write $corebin /opt/module-core" "$file"
  debugfs -w -R "write $repo/core/bin/stratumctl /opt/module-ctl" "$file"
  debugfs -w -R "write $work/publisher /opt/module-publisher" "$file"
  debugfs -w -R "write $work/sha256 /opt/module-sha256" "$file"
  if [[ $role == server ]];then
    debugfs -w -R "write $module /opt/module-artifact" "$file"
    debugfs -w -R "write $work/release.json /opt/module-release.json" "$file"
    for name in test control;do debugfs -w -R "write $work/$name.key /opt/module-$name.key" "$file";done
  else
    debugfs -w -R "write $work/$role.key /opt/module-agent.key" "$file"
    if [[ $platform == linux-x86_64-python3 ]];then
      debugfs -w -R "write $work/runtimes.tar /opt/module-runtimes.tar" "$file"
    fi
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
for role in server test control;do grep -aFq 'MODULE_INSTALL_EXIT=0' "$role.serial.log";grep -aFq 'Power down' "$role.serial.log";done
grep -aFq 'PASS: module remained queued for offline agent' server.serial.log
grep -aFq 'PASS: signed module installed via CLI' server.serial.log
grep -aFq 'PASS: stock installed module executed inside Bubblewrap' server.serial.log
grep -aFq 'PASS: authorized agent has exact installed artifact' test.serial.log
grep -aFq 'PASS: forbidden agent has no installed artifact' control.serial.log
echo "PASS: signed module installation on three separate ALT p11 QEMU guests: $work"
