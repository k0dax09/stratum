#!/usr/bin/env python3
"""Exercise the HTTPS agent flow from two independent QEMU Linux guests."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

project = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--kernel-release", default=os.uname().release)
parser.add_argument("--enrollment", action="store_true", help="test invitation and revocation instead of preissued keys")
parser.add_argument("--alt-rootfs", type=Path, help="ALT p11 root filesystem tar with systemd, iproute2 and sqlite3")
parser.add_argument("--binary", type=Path, default=project / "core/target/debug/stratum-core")
args = parser.parse_args()
if args.alt_rootfs:
    args.enrollment = True
kernel = Path("/usr/lib/modules") / args.kernel_release / "vmlinuz"


def run(*command, **kwargs):
    return subprocess.run(command, check=True, **kwargs)


def copy_binary(tree, name, source):
    dest = tree / "bin" / name
    shutil.copyfile(source, dest)
    dest.chmod(0o755)
    libraries = run("ldd", str(source), capture_output=True, text=True).stdout
    interpreter = re.search(r"(?m)^\s*(/\S+/ld-linux[^ ]+)\s+=>", libraries)
    if interpreter:
        dest = tree / interpreter[1].lstrip("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(interpreter[1], dest)
    for library in re.findall(r"(?m)(?:=>\s+|^\s*)(/\S+)\s+\(", libraries):
        dest = tree / library.lstrip("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(library, dest)


def create_image(directory, name, token, port):
    tree = directory / name
    for path in ["bin", "dev", "proc", "sys", "etc", "modules", "root"]:
        (tree / path).mkdir(parents=True)
    for command in ["bash", "ip", "mount", "insmod", "sqlite3", "sleep"]:
        copy_binary(tree, command, shutil.which(command))
    copy_binary(tree, "stratum-core", args.binary)
    if shutil.which("strip"):
        run("strip", "--strip-debug", str(tree / "bin/stratum-core"))
    modules = []
    for driver in ["virtio_pci", "virtio_net"]:
        output = run("modprobe", "--set-version", args.kernel_release, "--show-depends",
                     driver, capture_output=True, text=True).stdout
        for line in output.splitlines():
            if line.startswith("insmod "):
                source = Path(line.split()[1])
                name_on_disk = source.name.removesuffix(".zst")
                dest = tree / "modules" / name_on_disk
                if dest.exists():
                    continue
                if source.name.endswith(".zst"):
                    with dest.open("wb") as file:
                        run("zstd", "-dc", str(source), stdout=file)
                else:
                    shutil.copyfile(source, dest)
                modules.append(f"insmod /modules/{name_on_disk}")
    shutil.copyfile(directory / "ca.pem", tree / "ca.pem")
    shutil.copyfile(directory / "wrong.pem", tree / "wrong.pem")
    (tree / "etc/hosts").write_text("10.0.2.2 wrong.test\n")
    init = tree / "init"
    expected = (
        '[[ "$(sqlite3 /root/device.sqlite "SELECT label FROM device_label")" == "pilot" ]]'
        if name == "room-a" else '[[ ! -e /root/device.sqlite ]]'
    )
    if args.enrollment:
        role_check = """
while :; do
    if output=$(stratum-core agent-once 2>&1); then sleep 1; else
        [[ "$output" == *"Status(401)"* ]] || { echo "$output"; exit 36; }
        break
    fi
done
""" if name == "room-a" else """
until [[ "$(sqlite3 /root/device.sqlite     "SELECT label FROM device_label" 2>/dev/null || true)" == "after-revocation" ]]; do
    stratum-core agent-once
    sleep 1
done
"""
        first_check = """
until [[ "$(sqlite3 /root/device.sqlite     "SELECT label FROM device_label" 2>/dev/null || true)" == "pilot" ]]; do
    stratum-core agent-once
    sleep 1
done
""" if name == "room-a" else """
stratum-core agent-once
[[ "$(sqlite3 /root/device.sqlite     "SELECT count(*) FROM sqlite_master WHERE name='device_label'")" == 0 ]]
"""
        scenario = f"""
export STRATUM_CORE_AGENT_DB=/root/device.sqlite
export STRATUM_CORE_URL=https://10.0.2.2:{port}
export STRATUM_CORE_CA_CERT=/wrong.pem
if stratum-core agent-enroll <<< "{token}"; then exit 31; fi
export STRATUM_CORE_CA_CERT=/ca.pem
if STRATUM_CORE_AGENT_DB=/root/wrong-host.sqlite STRATUM_CORE_URL=https://wrong.test:{port} stratum-core agent-enroll <<< "{token}"; then exit 32; fi
stratum-core agent-enroll <<< "{token}"
if STRATUM_CORE_AGENT_DB=/root/replay.sqlite stratum-core agent-enroll <<< "{token}"; then exit 33; fi
echo ENROLLED_{name}
{first_check}
echo CHECKED_{name}
{role_check}
echo VERIFIED_{name}
"""
    else:
        scenario = f"""
export STRATUM_CORE_AGENT_TOKEN={token}
export STRATUM_CORE_AGENT_DB=/root/device.sqlite
export STRATUM_CORE_URL=https://10.0.2.2:{port}
export STRATUM_CORE_CA_CERT=/wrong.pem
if stratum-core agent-once; then exit 31; fi
export STRATUM_CORE_CA_CERT=/ca.pem
if STRATUM_CORE_URL=https://wrong.test:{port} stratum-core agent-once; then exit 32; fi
stratum-core agent-once
{expected}
echo VERIFIED_{name}
"""
    init.write_text(f"""#!/bin/bash
export PATH=/bin
mount -t devtmpfs devtmpfs /dev
exec >/dev/console 2>&1
mount -t proc proc /proc
mount -t sysfs sysfs /sys
set -eu
trap 'rc=$?; echo GUEST_EXIT_{name}:$rc; echo 1 > /proc/sys/kernel/sysrq; echo b > /proc/sysrq-trigger' EXIT
{chr(10).join(modules)}
ip link set lo up
for devpath in /sys/class/net/*; do
    dev=${{devpath##*/}}
    [ "$dev" != lo ] && break
done
ip link set "$dev" up
ip addr add 10.0.2.15/24 dev "$dev"
{scenario}
""")
    init.chmod(0o755)
    image = directory / (name + ".cpio")
    with image.open("wb") as out:
        names = b"\0".join(str(path.relative_to(tree)).encode() for path in sorted(tree.rglob("*"))) + b"\0"
        run("cpio", "--null", "-o", "-H", "newc", "--quiet", cwd=tree, input=names, stdout=out)
    return image


def create_alt_disk(directory, name, token, port):
    overlay = directory / (name + "-overlay")
    units = overlay / "etc/systemd/system"
    wants = units / "multi-user.target.wants"
    keys = overlay / "etc/stratum"
    userbin = overlay / "usr/local/bin"
    kmods = overlay / "opt/stratum-modules"
    for path in [wants, keys, userbin, kmods]:
        path.mkdir(parents=True)
    installer = project / "core/deploy/stratum-agent.service"
    shutil.copyfile(installer, units / installer.name)
    shutil.copy(project / "core/tests/alt-systemd-guest.sh", userbin / "stratum-test")
    (userbin / "stratum-test").chmod(0o755)
    shutil.copy(args.binary, userbin / "stratum-core")
    (units / "stratum-test.service").write_text(
        "[Unit]\nAfter=basic.target\n[Service]\nExecStart=/usr/local/bin/stratum-test\n"
    )
    (wants / "stratum-test.service").symlink_to("../stratum-test.service")
    for getty in ("console-getty.service", "serial-getty@ttyS0.service"):
        (units / getty).symlink_to("/dev/null")
    (keys / "agent.env").write_text(
        f"STRATUM_CORE_URL=https://10.0.2.2:{port}\nSTRATUM_CORE_CA_CERT=/etc/stratum/ca.pem\n"
    )
    (keys / "test.env").write_text(f"DEVICE={name}\n")
    (keys / "invitation").write_text(token + "\n")
    (keys / "invitation").chmod(0o600)
    shutil.copyfile(directory / "ca.pem", keys / "ca.pem")
    modules = {}
    for driver in ("virtio_net", "virtio_rng"):
        for line in run("modprobe", "--set-version", args.kernel_release, "--show-depends",
                        driver, capture_output=True, text=True).stdout.splitlines():
            if line.startswith("insmod "):
                modules[Path(line.split()[1])] = None
    for index, source in enumerate(modules):
        dest = kmods / f"{index:02}.ko"
        if source.suffix == ".zst":
            with dest.open("wb") as file:
                run("zstd", "-dc", str(source), stdout=file)
        else:
            shutil.copyfile(source, dest)
    tree = directory / (name + "-root")
    tree.mkdir()
    disk = directory / (name + ".img")
    with disk.open("wb") as file:
        file.truncate(1024 * 1024 * 1024)
    run("fakeroot", "--", "sh", "-ec", r"""
        tar --exclude=dev --exclude=proc --exclude=sys -xf "$1" -C "$2"
        if ! test -x "$2/sbin/init" && ! test -L "$2/sbin/init"; then
            echo "ALT rootfs lacks /sbin/init" >&2
            exit 1
        fi
        mkdir -p "$2/dev" "$2/proc" "$2/sys" "$2/var/lib/stratum-agent"
        : > "$2/etc/machine-id"
        printf '%s\n' 'stratum-agent:x:611:611:Stratum agent:/var/lib/stratum-agent:/sbin/nologin' >> "$2/etc/passwd"
        printf '%s\n' 'stratum-agent:x:611:' >> "$2/etc/group"
        chown 611:611 "$2/var/lib/stratum-agent"
        chmod 700 "$2/var/lib/stratum-agent"
        cp -a "$3/." "$2/"
        mkfs.ext4 -q -F -d "$2" "$4"
    """, "stratum-alt-disk", str(args.alt_rootfs.resolve()), str(tree), str(overlay), str(disk))
    return disk


def issue_ca(directory, name):
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-noenc", "-days", "1", "-subj", f"/CN=Stratum {name} VM CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", f"{name}.key", "-out", f"{name}.pem", cwd=directory, capture_output=True)


def check(directory):
    issue_ca(directory, "ca")
    issue_ca(directory, "wrong")
    run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-noenc", "-subj", "/CN=Stratum VM server", "-keyout", "server.key", "-out", "server.csr",
        cwd=directory, capture_output=True)
    (directory / "extensions").write_text("subjectAltName=IP:10.0.2.2,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nauthorityKeyIdentifier=keyid:always\n")
    run("openssl", "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-out", "server.pem", "-days", "1", "-extfile", "extensions",
        cwd=directory, capture_output=True)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    admin, token_a, token_b = [secrets.token_hex(32) for _ in range(3)]
    server_env = {
        **os.environ,
        "STRATUM_CORE_ADMIN_TOKEN": admin,
        "STRATUM_CORE_DB": str(directory / "server.sqlite"),
        "STRATUM_CORE_BIND": f"127.0.0.1:{port}",
        "STRATUM_CORE_TLS_CERT": str(directory / "server.pem"),
        "STRATUM_CORE_TLS_KEY": str(directory / "server.key"),
    }
    context = ssl.create_default_context(cafile=str(directory / "ca.pem"))

    def api(path, payload=None, *, method=None, key="vm-demo"):
        headers = {"Authorization": "Bearer " + admin, "Content-Type": "application/json",
                   "Idempotency-Key": key}
        request = Request(f"https://127.0.0.1:{port}/v1/{path}",
                          data=json.dumps(payload).encode() if payload is not None else None, headers=headers, method=method)
        with urlopen(request, context=context, timeout=3) as response:
            return json.loads(response.read() or b"null")

    with subprocess.Popen([str(args.binary.resolve()), "server"], env=server_env) as server:
        guests = []
        try:
            for _ in range(30):
                try:
                    api("groups")
                    break
                except (HTTPError, ssl.SSLError):
                    raise
                except URLError as error:
                    if isinstance(error.reason, ssl.SSLError):
                        raise
                    if server.poll() is not None:
                        raise RuntimeError("HTTPS server exited")
                    time.sleep(0.1)
            for name, group, token in [("room-a", "group-a", token_a), ("room-b", "group-b", token_b)]:
                api("groups", {"id": group})
                if args.enrollment:
                    token = api("invitations", {"device": name, "group": group, "ttl_seconds": 300})["token"]
                else:
                    api("devices", {"id": name, "group": group, "token": token})
                build_guest = create_alt_disk if args.alt_rootfs else create_image
                image = build_guest(directory, name, token, port)
                guests.append((name, image))
            assignment = {"group": "group-a", "action": {"type": "device_label", "label": "pilot"}}
            if not args.enrollment:
                api("tasks", assignment)
            with ExitStack() as processes:
                handles = {}
                for name, image in guests:
                    log = directory / (name + ".log")
                    out = processes.enter_context(log.open("wb"))
                    boot = (
                        ["-drive", f"file={image},format=raw,if=virtio",
                         "-object", "rng-random,id=rng0,filename=/dev/urandom",
                         "-device", "virtio-rng-pci,rng=rng0", "-append",
                         "root=/dev/vda rw console=ttyS0 panic=1 systemd.log_target=console"]
                        if args.alt_rootfs else ["-initrd", str(image), "-append",
                                                 "console=ttyS0 quiet panic=1 rdinit=/init"]
                    )
                    process = processes.enter_context(subprocess.Popen([
                        "qemu-system-x86_64", "-machine", "accel=tcg", "-cpu", "max", "-m", "512",
                        "-display", "none", "-serial", "stdio", "-monitor", "none", "-no-reboot",
                        "-nic", "user,model=virtio-net-pci", "-kernel", str(kernel), *boot,
                    ], stdin=subprocess.PIPE, stdout=out, stderr=subprocess.STDOUT))
                    processes.callback(lambda p=process: p.kill() if p.poll() is None else None)
                    handles[name] = (process, log)
                def wait_for(name, marker):
                    process, log = handles[name]
                    deadline = time.monotonic() + (65 if args.alt_rootfs else 40)
                    while True:
                        output = log.read_text(errors="replace")
                        if f"{marker}_{name}" in output:
                            return
                        if process.poll() is not None or time.monotonic() >= deadline:
                            raise RuntimeError(f"{name} did not reach {marker}\n{output}")
                        time.sleep(0.2)
                if args.enrollment:
                    for name in handles:
                        wait_for(name, "ENROLLED")
                    api("tasks", assignment)
                    for name in handles:
                        wait_for(name, "CHECKED")
                    api("devices/room-a/key", method="DELETE")
                    if args.alt_rootfs:
                        wait_for("room-a", "REVOKED")
                        invitation = api("devices/room-a/key/reissue", {"ttl_seconds": 120})["token"]
                        process, _ = handles["room-a"]
                        process.stdin.write((invitation + "\n").encode())
                        process.stdin.flush()
                        wait_for("room-a", "REISSUED")
                        api("tasks", {"group": "group-a", "action": {
                            "type": "device_label", "label": "restored"}}, key="vm-restored")
                    api("tasks", {"group": "group-b", "action": {
                        "type": "device_label", "label": "after-revocation"}}, key="vm-after-revoke")
                for name, (process, log) in handles.items():
                    wait_for(name, "VERIFIED")
                    process.wait(timeout=20)
                    assert f"GUEST_EXIT_{name}:0" in log.read_text(errors="replace")
                    scenario = ("ALT p11 systemd, TLS and credential lifecycle"
                                if args.alt_rootfs else
                                "TLS and enrollment lifecycle" if args.enrollment else "TLS and task delivery")
                    print(f"{name}: {scenario} verified")
            history = api("tasks?group=group-a")
            assert history[0]["device"] == "room-a" and history[0]["status"] == "applied"
            assert history[0]["detail"] == "pilot"
            if args.alt_rootfs:
                assert len(history) == 2 and history[1]["status"] == "applied"
                assert history[1]["detail"] == "restored" and history[1]["device"] == "room-a"
            other = api("tasks?group=group-b")
            if args.enrollment:
                assert len(other) == 1 and other[0]["status"] == "applied"
                assert other[0]["device"] == "room-b" and other[0]["detail"] == "after-revocation"
            else:
                assert other == []
        finally:
            server.terminate()
            server.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="stratum-tls-vm-") as work:
        try:
            check(Path(work))
        except subprocess.TimeoutExpired as error:
            raise SystemExit((error.stdout or b"").decode(errors="replace") if isinstance(error.stdout, bytes) else error.stdout or str(error)) from error
