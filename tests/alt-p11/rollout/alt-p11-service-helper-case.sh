#!/usr/bin/env bash
# Invoked by an isolated systemd guest; never run on the host.
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '(^| )stratum_service_helper_fixture=1( |$)' /proc/cmdline
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
[[ $(ls -1 /sys/class/net) == lo && -z $(ip route show default) ]]
[[ $# == 0 || ( $# == 1 && ( $1 == --prepare-only || $1 == --prepare-signed ) ) ]]
prepare_only=$#
signed=0
if [[ ${1:-} == --prepare-signed ]]; then
  grep -qw 'stratum_service_lease_signed_fixture=1' /proc/cmdline
  signed=1
fi
finish() {
  local rc=$?
  if (( rc != 0 )); then
    systemctl show --all --no-pager \
      --property=Id,Names,LoadState,ActiveState,SubState,InvocationID,StateChangeTimestampMonotonic,FragmentPath,DropInPaths,NeedDaemonReload,Job \
      -- stratum-service-control-fixture.service >&2 || :
    journalctl --no-pager -n 25 -u 'stratum-service-helper-experiment@*.service' >&2 || :
  fi
  printf "STRATUM_SERVICE_HELPER_QEMU_EXIT=%d\n" "$rc"
  sync
  systemctl --no-block poweroff
}
if (( ! prepare_only )); then trap finish EXIT; fi
trap 'printf "STRATUM_SERVICE_HELPER_FIXTURE_FAIL=line-%s\n" "$LINENO" >&2' ERR
echo "STRATUM_SERVICE_HELPER_QEMU_ENV=ALT-p11:$(uname -r):ext4:no-nic"
path=/var/lib/stratum-service-helper-experiment
unit=stratum-service-control-fixture.service
test -x /opt/stratum-service-helper-experiment
test ! -e "$path"
! getent passwd 611
! getent passwd 612
groupadd stratum-service-fixture-clients
useradd -u 611 -g stratum-service-fixture-clients -M -s /sbin/nologin service-fixture-agent
useradd -u 612 -g stratum-service-fixture-clients -M -s /sbin/nologin service-fixture-other
install -d -o root -g root -m0700 "$path" "$path/journal"
if (( ! signed )); then
  printf 'schema\t1\nuid\t611\nunit\t%s\tstart,stop,restart\n' "$unit" >"$path/policy.tsv"
  chmod 0600 "$path/policy.tsv"
fi
cat >"/etc/systemd/system/$unit" <<'UNIT'
[Unit]
Description=Disposable Stratum service-control fixture
[Service]
Type=simple
ExecStart=/usr/bin/sleep infinity
UNIT
chmod 0644 "/etc/systemd/system/$unit"
retain=stratum-service-control-fixture-retain.target
cat >"/etc/systemd/system/$retain" <<'UNIT'
[Unit]
Description=Disposable Stratum service-control retention
Wants=stratum-service-control-fixture.service
After=stratum-service-control-fixture.service
UNIT
chmod 0644 "/etc/systemd/system/$retain"
cat >/etc/systemd/system/stratum-service-helper-experiment.socket <<'UNIT'
[Unit]
Description=Disposable Stratum service helper fixture socket
[Socket]
ListenStream=/run/stratum-service-helper-experiment.sock
Accept=yes
SocketUser=root
SocketGroup=stratum-service-fixture-clients
SocketMode=0660
RemoveOnStop=yes
UNIT
cat >/etc/systemd/system/stratum-service-helper-experiment@.service <<'UNIT'
[Unit]
Description=Disposable Stratum service helper fixture connection
[Service]
Type=exec
ExecStart=/opt/stratum-service-helper-experiment
StandardInput=socket
StandardOutput=inherit
StandardError=journal
UNIT
chmod 0644 /etc/systemd/system/stratum-service-helper-experiment{.socket,@.service}
systemctl daemon-reload
# Keep a real PID1 reference to the stopped fixture; without it systemd
# may garbage-collect the unit and subsequent observation has timestamp 0.
systemctl --job-mode=fail start -- "$retain"
systemctl --job-mode=fail stop -- "$unit"
[[ $(systemctl show --property=ActiveState --value -- "$retain") == active ]]
[[ $(systemctl show --property=ActiveState --value -- "$unit") == inactive ]]
[[ $(systemctl show --property=StateChangeTimestampMonotonic --value -- "$unit") =~ ^[1-9][0-9]*$ ]]
echo "PASS: inert retention target preserves the stopped fixture observation"
if (( signed )); then
  # Root pins a signed profile only after the isolated server has a fresh epoch.
  [[ ! -e "$path/policy.tsv" && ! -e /run/stratum-service-helper-experiment.sock ]]
  ! systemctl is-active --quiet stratum-service-helper-experiment.socket
  exit 0
fi
systemctl start stratum-service-helper-experiment.socket
[[ -S /run/stratum-service-helper-experiment.sock ]]
if (( prepare_only )); then exit 0; fi
/usr/bin/python3 - <<'PY'
import os
import pathlib
import re
import socket

unit = "stratum-service-control-fixture.service"
path = pathlib.Path("/var/lib/stratum-service-helper-experiment")
socket_path = "/run/stratum-service-helper-experiment.sock"

def exchange(request, uid=611):
    # Drop every user and group ID in a separate process; the peer check must
    # distinguish the two users even though both can connect to the socket.
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(read_fd)
            import pwd
            info = pwd.getpwuid(uid)
            os.setgroups([])
            os.setgid(info.pw_gid)
            os.setuid(uid)
            assert os.getresuid() == (uid, uid, uid)
            with socket.socket(socket.AF_UNIX) as conn:
                conn.settimeout(18)
                conn.connect(socket_path)
                reply = bytearray()
                try:
                    if request:
                        conn.sendall(request.encode("ascii"))
                        conn.shutdown(socket.SHUT_WR)
                    while chunk := conn.recv(512):
                        reply.extend(chunk)
                        assert len(reply) <= 256, "oversized helper reply"
                except (ConnectionResetError, BrokenPipeError):
                    # Rejection before reading an unauthorized request can
                    # leave unread bytes and reset only this test connection.
                    if uid != 612 or not request:
                        raise
                    reply[:] = b"RESET\n"
            os.write(write_fd, bytes(reply))
        except BaseException as error:
            os.write(write_fd, ("CLIENT_ERROR " + repr(error)).encode("ascii", "backslashreplace"))
            os._exit(1)
        os._exit(0)
    os.close(write_fd)
    with os.fdopen(read_fd, "rb") as f:
        reply = f.read()
    _, status = os.waitpid(pid, 0)
    assert status == 0, reply
    return reply.decode("ascii")

def observation(reply, state, boot=None):
    match = re.fullmatch(r"OK\t([0-9a-f]{32})\t(active|inactive)\t([0-9a-f]{32}|-)\t([0-9]{1,20})\n", reply)
    assert match, reply
    result = match.groups()
    assert result[1] == state and (boot is None or result[0] == boot), reply
    assert state != "active" or result[2] != "-", reply
    assert int(result[3]) < 2**64, reply
    return result

def observe(state, boot=None):
    return observation(exchange(f"observe\t{unit}\n"), state, boot)

def action(number, verb, prior, target=unit):
    return "\t".join(("control", f"{number:032x}", verb, target, *prior)) + "\n"

def denied(request, witness, uid=611):
    reply = exchange(request, uid)
    assert re.fullmatch(r"ERR\t[a-z0-9_-]+\n", reply), (witness, reply)

assert exchange("", uid=612) == "ERR\tpeer_denied\n"
initial = observe("inactive")
boot = initial[0]
denied(action(10, "start", initial, "not-allowed.service"), "not our exact unit")
denied(action(11, "reload", initial), "unlisted verb")
assert observe("inactive", boot) == initial

start = action(1, "start", initial)
assert exchange(start, uid=612) in ("ERR\tpeer_denied\n", "RESET\n")
assert observe("inactive", boot) == initial
assert not (path / "journal" / f"{1:032x}").exists()
started_reply = exchange(start)
started = observation(started_reply, "active", boot)
assert int(started[3]) > int(initial[3]), started
assert exchange(start) == started_reply and observe("active", boot) == started
denied(action(1, "stop", started), "same ID with different payload")
assert observe("active", boot) == started
print("PASS: exact authorization, start receipt, identical replay and conflicting ID denial", flush=True)

policy = path / "policy.tsv"
allowed = policy.read_bytes()
policy.write_bytes(allowed.replace(b"start,stop,restart", b"start,stop"))
denied(action(12, "restart", started), "canonical unit but unapproved verb")
assert observe("active", boot) == started
policy.write_bytes(allowed)
stale = (*started[:3], str(int(started[3]) - 1))
denied(action(13, "restart", stale), "stale full observation")
assert observe("active", boot) == started

pending = action(14, "restart", started)
pending_id = pending.split("\t")[1]
journal = path / "journal" / pending_id
with journal.open("x", encoding="ascii") as file:
    os.fchmod(file.fileno(), 0o600)
    file.write("pending\n" + pending)
    file.flush()
    os.fsync(file.fileno())
assert exchange(pending) == "UNCERTAIN\n"
assert observe("active", boot) == started
print("PASS: per-unit verb policy, stale observation and persisted pending refusal", flush=True)

restart = action(2, "restart", started)
restarted_reply = exchange(restart)
restarted = observation(restarted_reply, "active", boot)
assert restarted[2] != started[2] and int(restarted[3]) > int(started[3])
assert exchange(restart) == restarted_reply and observe("active", boot) == restarted
stop = action(3, "stop", restarted)
stopped_reply = exchange(stop)
stopped = observation(stopped_reply, "inactive", boot)
assert int(stopped[3]) > int(restarted[3]), stopped
assert exchange(stop) == stopped_reply and observe("inactive", boot) == stopped
# A historical replay after later operations returns the old receipt, not a new action.
assert exchange(start) == started_reply and observe("inactive", boot) == stopped
print("PASS: restart changed invocation exactly once; stop and historical replays made no new transitions", flush=True)
PY
echo "PASS: disposable Stratum service helper systemd socket acceptance"
