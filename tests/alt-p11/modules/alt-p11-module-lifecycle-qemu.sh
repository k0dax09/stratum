#!/usr/bin/env bash
set -euo pipefail
umask 077
rc_package=${STRATUM_ALT_RC_MODULE_PACKAGE:-0}
[[ $rc_package == 0 || $rc_package == 1 ]]
if [[ $rc_package == 1 ]]; then [[ ${STRATUM_ALT_REPORT_MODULES:-0} == 1 && ${STRATUM_ALT_MULTI_PUBLISHER:-0} == 0 ]]; fi
repo=$(cd -- "$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")/../../.." && pwd -P);target="$repo/core/target"
seed=$(realpath -e "${STRATUM_ALT_D3_FLEET:?}");corebin=$(realpath -e "${STRATUM_ALT_MODULE_CORE:?}");module=$(realpath -e "${STRATUM_ALT_MODULE_BINARY:?}")
kernel=$(realpath -e "${STRATUM_ALT_QEMU_KERNEL:?}");early=$(realpath -e "${STRATUM_ALT_QEMU_EARLY:?}")
((EUID!=0));for f in "$seed" "$corebin" "$module" "$kernel" "$early";do [[ $f == "$target/"* ]];done
work=$(mktemp -d "$target/alt-p11-module-lifecycle.XXXXXX");echo "Module lifecycle QEMU evidence: $work"
runtime=$(realpath -e "${STRATUM_ALT_MODULE_RUNTIMES:?}");[[ $runtime == "$target/"* && -d $runtime/python3 ]]
rust_probe=$(realpath -e "${STRATUM_ALT_RUST_MODULE:?}");[[ $rust_probe == "$target/"* ]]
if [[ ${STRATUM_ALT_REPORT_MODULES:-0} == 1 ]];then
  go_report=$(realpath -e "${STRATUM_ALT_GO_REPORT:?}");rust_report=$(realpath -e "${STRATUM_ALT_RUST_REPORT:?}")
  [[ $go_report == "$target/"* && $rust_report == "$target/"* ]]
fi
tar -C "$runtime" -cf "$work/runtimes.tar" python3
pids=();cleanup(){ for pid in "${pids[@]}";do if kill -0 "$pid" 2>/dev/null;then kill "$pid" 2>/dev/null||:;wait "$pid" 2>/dev/null||:;fi;done;};trap cleanup EXIT
for role in test control;do openssl rand -hex 32 > "$work/$role.key";done
# Disposable laboratory publisher; only signed metadata, public key and executable
# enter the server image. Neither the private key nor module bytes enter agents.
openssl genpkey -algorithm ED25519 -out "$work/issuer.pem"
openssl pkey -in "$work/issuer.pem" -pubout -outform DER > "$work/issuer.der"
python3 - "$work" "$module" linux-x86_64-static <<'PY'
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
if [[ $rc_package == 1 ]]; then
  # Existing signed metadata and exact artifact, packaged into the stock
  # single-file wire format via the real SDK. No private key enters a guest.
  python3 "$repo/core/module-sdk/pack_release.py" --id package-assess --version 1.0.0 \
    --publisher stratum-lab --author Laboratory --license AGPL-3.0-only --schema package_assess \
    --platform linux-x86_64-static --artifact "$module" --key "$work/issuer.pem" --package "$work/rc.stratummod" >/dev/null
  python3 - "$work" <<'TAMPER'
import json,pathlib,sys
w=pathlib.Path(sys.argv[1]);p=json.loads((w/"rc.stratummod").read_text())
assert p["signed_release"]==json.loads((w/"release.json").read_text())
sig=p["signed_release"]["signature"]
p["signed_release"]["signature"]=("0" if sig[0]!="0" else "1")+sig[1:]
(w/"tampered.stratummod").write_text(json.dumps(p,separators=(",",":")))
TAMPER
fi
python3 "$repo/core/module-sdk/build_script.py" --language python3 --source "$repo/core/module-sdk/examples/scripts/package-assess.py" --output "$work/module-v2.py"
python3 "$repo/core/module-sdk/pack_release.py" --id package-assess --version 2.0.0 --publisher stratum-lab --author Laboratory --license AGPL-3.0-only --schema package_assess --platform linux-x86_64-python3 --artifact "$work/module-v2.py" --key "$work/issuer.pem" --output "$work/catalog" > /dev/null
probe_key="$work/issuer.pem";probe_publisher=stratum-lab
if [[ ${STRATUM_ALT_MULTI_PUBLISHER:-0} == 1 ]];then
  probe_key="$work/issuer-probe.pem";probe_publisher=stratum-probe
  openssl genpkey -algorithm ED25519 -out "$probe_key"
  openssl pkey -in "$probe_key" -pubout -outform DER > "$work/probe.der"
  python3 - "$work" <<'POLICY'
import json,pathlib,sys
w=pathlib.Path(sys.argv[1]);key1=(w/'publisher').read_text().strip();key2=(w/'probe.der').read_bytes()[12:].hex()
(w/'module-publishers.json').write_text(json.dumps({'publishers':[{'id':'stratum-lab','public_key':key1,'ids':['package-assess','health-report'] if __import__('os').environ.get('STRATUM_ALT_REPORT_MODULES')=='1' else ['package-assess']},{'id':'stratum-probe','public_key':key2,'ids':['probe']}]}))
POLICY
fi
python3 "$repo/core/module-sdk/pack_release.py" --id probe --version 1.0.0 --publisher "$probe_publisher" --author Laboratory --license AGPL-3.0-only --schema ping --platform linux-x86_64-static --artifact "$rust_probe" --key "$probe_key" --output "$work/catalog" >/dev/null
if [[ ${STRATUM_ALT_REPORT_MODULES:-0} == 1 ]];then
  python3 "$repo/core/module-sdk/build_script.py" --language python3 --source "$repo/core/module-sdk/examples/scripts/read-report.py" --output "$work/report-python.py"
  for item in "1.0.0:linux-x86_64-python3:$work/report-python.py" "2.0.0:linux-x86_64-static:$go_report" "3.0.0:linux-x86_64-static:$rust_report";do
    IFS=: read -r version platform artifact <<<"$item"
    python3 "$repo/core/module-sdk/pack_release.py" --id health-report --version "$version" --publisher stratum-lab --author Laboratory --license AGPL-3.0-only --schema read_report --platform "$platform" --permission inventory.read --permission os_release.read --permission package.read --artifact "$artifact" --key "$work/issuer.pem" --output "$work/catalog" >/dev/null
  done
  # Preserve older signed releases; new permissions belong to a new version.
  python3 "$repo/core/module-sdk/pack_release.py" --id health-report --version 4.0.0 --publisher stratum-lab --author Laboratory --license AGPL-3.0-only --schema read_report --platform linux-x86_64-static --permission inventory.read --permission os_release.read --permission package.read --permission service.read --artifact "$rust_report" --key "$work/issuer.pem" --output "$work/catalog" >/dev/null
  printf '%s\n' '{"modules":[{"id":"health-report","permissions":["inventory.read","package.read","service.read"]}]}' > "$work/module-capabilities.json"
fi
rm -- "$work/issuer.pem" "$work/signature-input";[[ ! -e $work/issuer-probe.pem ]]||rm -- "$work/issuer-probe.pem"
cat >"$work/poweroff" <<'GUEST'
#!/usr/bin/env bash
printf 'MODULE_LIFECYCLE_EXIT=%s\n' "${EXIT_STATUS:-unknown}"
sync
systemctl --no-block poweroff
GUEST
rc_verify(){
  local disk=$1 source=$2 destination=$3
  rm -f -- "$work/rc-check"
  debugfs -R "dump $destination $work/rc-check" "$disk"
  cmp -s -- "$source" "$work/rc-check"
  rm -- "$work/rc-check"
}
for role in server test control;do
  file="$work/$role.ext4";cp --reflink=auto --sparse=always "$seed/$role.ext4" "$file";chmod 600 "$file"
  if [[ $rc_package == 1 ]];then
    # Only the known fleet seed fixture is permitted; validate its role and
    # existing isolated boot/poweroff unit on the clone before substitution.
    unit=/etc/systemd/system/stratum-fleet-test.service
    debugfs -R "cat $unit" "$file" >"$work/$role-seed-unit"
    grep -Fxq "ExecStart=/opt/fleet-case $role" "$work/$role-seed-unit"
    grep -Fxq 'ExecStopPost=+/opt/fleet-poweroff' "$work/$role-seed-unit"
    debugfs -R "stat /etc/systemd/system/multi-user.target.wants/stratum-fleet-test.service" "$file" |
      grep -Fq 'Fast link dest: "../stratum-fleet-test.service"'
  fi
  for p in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "rm $p" "$file";done
  debugfs -w -R "write $repo/tests/alt-p11/modules/alt-p11-module-lifecycle-case.sh /opt/fleet-case" "$file"
  debugfs -w -R "write $work/poweroff /opt/fleet-poweroff" "$file"
  for p in /opt/fleet-case /opt/fleet-poweroff;do debugfs -w -R "set_inode_field $p mode 0100755" "$file";done
  debugfs -w -R "write $corebin /opt/module-core" "$file"
  debugfs -w -R "write $repo/core/bin/stratumctl /opt/module-ctl" "$file"
  debugfs -w -R "write $work/publisher /opt/module-publisher" "$file"
  if [[ -f $work/module-publishers.json ]];then debugfs -w -R "write $work/module-publishers.json /opt/module-publishers.json" "$file";debugfs -w -R "set_inode_field /opt/module-publishers.json mode 0100644" "$file";fi
  debugfs -w -R "write $work/sha256 /opt/module-sha256" "$file"
  if [[ $role == server ]];then
    debugfs -w -R "write $module /opt/module-artifact" "$file"
    debugfs -w -R "write $work/release.json /opt/module-release.json" "$file"
    if [[ $rc_package == 1 ]]; then
      debugfs -w -R "write $work/rc.stratummod /opt/rc.stratummod" "$file"
      debugfs -w -R "write $work/tampered.stratummod /opt/tampered.stratummod" "$file"
    fi
    debugfs -w -R "write $work/catalog/package-assess/2.0.0/module /opt/module-v2" "$file"
    debugfs -w -R "write $work/catalog/package-assess/2.0.0/release.json /opt/module-v2.json" "$file"
    debugfs -w -R "write $work/catalog/probe/1.0.0/module /opt/module-rust" "$file"
    debugfs -w -R "write $work/catalog/probe/1.0.0/release.json /opt/module-rust.json" "$file"
    if [[ ${STRATUM_ALT_REPORT_MODULES:-0} == 1 ]];then
      for v in 1 2 3 4;do
        debugfs -w -R "write $work/catalog/health-report/$v.0.0/module /opt/report-v$v" "$file"
        debugfs -w -R "write $work/catalog/health-report/$v.0.0/release.json /opt/report-v$v.json" "$file"
      done
    fi
    for name in test control;do debugfs -w -R "write $work/$name.key /opt/module-$name.key" "$file";done
  else
    debugfs -w -R "write $work/$role.key /opt/module-agent.key" "$file"
    debugfs -w -R "write $work/runtimes.tar /opt/module-runtimes.tar" "$file"
    if [[ -f $work/module-capabilities.json ]];then
      debugfs -w -R "write $work/module-capabilities.json /opt/module-capabilities.json" "$file"
      debugfs -w -R "set_inode_field /opt/module-capabilities.json mode 0100644" "$file"
    fi
  fi
  if [[ $rc_package == 1 ]];then
    rc_verify "$file" "$repo/tests/alt-p11/modules/alt-p11-module-lifecycle-case.sh" /opt/fleet-case
    rc_verify "$file" "$work/poweroff" /opt/fleet-poweroff
    rc_verify "$file" "$corebin" /opt/module-core
    rc_verify "$file" "$repo/core/bin/stratumctl" /opt/module-ctl
    rc_verify "$file" "$work/publisher" /opt/module-publisher
    rc_verify "$file" "$work/sha256" /opt/module-sha256
    if [[ $role == server ]];then
      rc_verify "$file" "$module" /opt/module-artifact
      rc_verify "$file" "$work/release.json" /opt/module-release.json
      rc_verify "$file" "$work/rc.stratummod" /opt/rc.stratummod
      rc_verify "$file" "$work/tampered.stratummod" /opt/tampered.stratummod
      rc_verify "$file" "$work/catalog/package-assess/2.0.0/module" /opt/module-v2
      rc_verify "$file" "$work/catalog/package-assess/2.0.0/release.json" /opt/module-v2.json
      rc_verify "$file" "$work/catalog/probe/1.0.0/module" /opt/module-rust
      rc_verify "$file" "$work/catalog/probe/1.0.0/release.json" /opt/module-rust.json
      for v in 1 2 3 4;do
        rc_verify "$file" "$work/catalog/health-report/$v.0.0/module" "/opt/report-v$v"
        rc_verify "$file" "$work/catalog/health-report/$v.0.0/release.json" "/opt/report-v$v.json"
      done
      for name in test control;do rc_verify "$file" "$work/$name.key" "/opt/module-$name.key";done
    else
      rc_verify "$file" "$work/$role.key" /opt/module-agent.key
      rc_verify "$file" "$work/runtimes.tar" /opt/module-runtimes.tar
      rc_verify "$file" "$work/module-capabilities.json" /opt/module-capabilities.json
    fi
  fi
done
rm -- "$work/test.key" "$work/control.key"
cd "$work"
rc_flag=''
if [[ $rc_package == 1 ]];then rc_flag=' stratum_rc_module_fixture=1';fi
boot=(-machine accel=tcg -cpu max -display none -serial stdio -monitor none -no-reboot -kernel "$kernel" -initrd "$early" -append "console=ttyS0 root=/dev/vda rw rdinit=/init panic=1 quiet$rc_flag")
timeout --foreground --kill-after=10s 420 qemu-system-x86_64 "${boot[@]}" -m 1536 -smp 2 -drive file=server.ext4,if=virtio,format=raw -netdev stream,id=test,server=on,addr.type=unix,addr.path=test.sock -device e1000,netdev=test,mac=52:54:00:44:00:01 -netdev stream,id=control,server=on,addr.type=unix,addr.path=control.sock -device e1000,netdev=control,mac=52:54:00:44:00:04 >server.serial.log 2>&1 & pids+=("$!")
for role in test control;do
  for _ in {1..150};do [[ -S $role.sock ]]&&break;kill -0 "${pids[0]}";sleep .1;done;[[ -S $role.sock ]]
  timeout --foreground --kill-after=10s 420 qemu-system-x86_64 "${boot[@]}" -m 1024 -smp 1 -drive file="$role.ext4",if=virtio,format=raw -netdev "stream,id=agent,server=off,addr.type=unix,addr.path=$role.sock" -device e1000,netdev=agent >"$role.serial.log" 2>&1 & pids+=("$!")
done
failed=0;for pid in "${pids[@]}";do wait "$pid"||failed=1;done;pids=();[[ $failed == 0 ]]
for role in server test control;do grep -aFq 'MODULE_LIFECYCLE_EXIT=0' "$role.serial.log";grep -aFq 'Power down' "$role.serial.log";done
grep -aFq 'PASS: module remained queued for offline agent' server.serial.log
grep -aFq 'PASS: signed module installed via CLI' server.serial.log
grep -aFq 'PASS: stock installed module executed inside Bubblewrap' server.serial.log
grep -aFq 'PASS: authorized agent has exact installed artifact' test.serial.log
grep -aFq 'PASS: forbidden agent has no installed artifact' control.serial.log
grep -aFq 'PASS: exact update from static to Python and rollback' server.serial.log
grep -aFq 'PASS: module removal denied execution until explicit restoration' server.serial.log
grep -aFq 'PASS: signed Rust SDK probe installed and invoked' server.serial.log
grep -aFq 'PASS: module status reported removed and restored state' server.serial.log
if [[ ${STRATUM_ALT_REPORT_MODULES:-0} == 1 ]];then grep -aFq 'PASS: Python, Go and Rust read-report modules received only explicitly permitted observations' server.serial.log; grep -aFq 'PASS: signed module observed active systemd service without control permission' server.serial.log;fi
if [[ $rc_package == 1 ]]; then
  grep -aFq 'PASS: signed single-file module imported over HTTPS; tampered signature rejected; exact admission' server.serial.log
fi
echo "PASS: complete tested module lifecycle on three separate ALT p11 QEMU guests: $work"
