#!/usr/bin/env python3
"""Disposable ALT guest experiment, not a production provider.

Use Linux's documented BTRFS_IOC_* UAPI on an isolated, newly formatted
data disk, never the running root. Names are fixed fixture literals.
"""
import errno
import fcntl
import os
from pathlib import Path
import struct

LAB = Path("/mnt/stratum-btrfs-lab")
# Linux x86_64 generic ioctl encoding, linux/btrfs.h:
# btrfs_ioctl_vol_args_v2 = 4096 bytes; name at offset 56.
MAGIC = 0x94
CREATE = (1 << 30) | (4096 << 16) | (MAGIC << 8) | 24
SNAP = (1 << 30) | (4096 << 16) | (MAGIC << 8) | 23
GETFLAGS = (2 << 30) | (8 << 16) | (MAGIC << 8) | 25
READONLY = 1 << 1


def fd(path):
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)


def vol_args(name, source=0, flags=0):
    assert name in ("@", "nested", "before", "restored", "@home", "root-before", "restored-root")
    buf = bytearray(4096)
    struct.pack_into("=qQQ", buf, 0, source, 0, flags)
    data = name.encode("ascii")
    buf[56:56 + len(data)] = data
    return buf


def create(parent, name):
    parent_fd = fd(parent)
    try:
        fcntl.ioctl(parent_fd, CREATE, vol_args(name), True)
    finally:
        os.close(parent_fd)


def snapshot(parent, source, name, readonly):
    parent_fd = fd(parent)
    source_fd = fd(source)
    try:
        fcntl.ioctl(parent_fd, SNAP, vol_args(name, source_fd, READONLY if readonly else 0), True)
    finally:
        os.close(source_fd)
        os.close(parent_fd)


def flags(path):
    value = bytearray(8)
    handle = fd(path)
    try:
        fcntl.ioctl(handle, GETFLAGS, value, True)
        return struct.unpack("=Q", value)[0]
    finally:
        os.close(handle)


def main():
    # Caller has independently verified /dev/vdb, its size, fs type and mountpoint.
    assert os.geteuid() == 0 and LAB.is_mount()
    assert list(LAB.iterdir()) == []
    create(LAB, "@")
    active = LAB / "@"
    (active / "fixture.txt").write_text("before\n")
    create(active, "nested")
    (active / "nested" / "state.txt").write_text("nested state\n")
    os.sync()
    snapshot(LAB, active, "before", True)
    saved = LAB / "before"
    assert flags(saved) & READONLY
    assert (saved / "fixture.txt").read_text() == "before\n"
    assert not (saved / "nested" / "state.txt").exists()
    print("PASS: read-only Btrfs snapshot, nested subvolume not included")
    (active / "fixture.txt").write_text("after\n")
    assert (saved / "fixture.txt").read_text() == "before\n"
    try:
        (saved / "fixture.txt").write_text("must not write\n")
        raise AssertionError("read-only snapshot was writable")
    except OSError as exc:
        assert exc.errno == errno.EROFS, exc
    snapshot(LAB, saved, "restored", False)
    restored = LAB / "restored"
    assert not flags(restored) & READONLY
    assert (restored / "fixture.txt").read_text() == "before\n"
    assert (active / "fixture.txt").read_text() == "after\n"
    assert (active / "nested" / "state.txt").read_text() == "nested state\n"
    (restored / "fixture.txt").write_text("restored writable\n")
    assert (saved / "fixture.txt").read_text() == "before\n"
    os.sync()
    print("PASS: separate writable restored subvolume and preserved source/snapshot")


if __name__ == "__main__":
    main()
