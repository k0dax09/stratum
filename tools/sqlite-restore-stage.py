#!/usr/bin/env python3
"""Stage, never activate, a pinned quiescent SQLite v0/v1 server backup.

This offline repository tool refuses unsupported schema versions; it is not a
backup creator, migration, repair, or proof that an old backup is current.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import subprocess
import sys

REPO = Path(__file__).resolve().parents[1]
LIMIT = 64 * 1024 * 1024
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
READ_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
WRITE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class Refused(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def pinned_parent(path, reason):
    require(path.is_absolute() and ".." not in path.parts and path.name, reason)
    direction = os.open("/", DIR_FLAGS)
    try:
        for part in path.parent.parts[1:]:
            next_fd = os.open(part, DIR_FLAGS, dir_fd=direction)
            os.close(direction)
            direction = next_fd
            info = os.fstat(direction)
            require(info.st_uid in (0, os.getuid()) and not info.st_mode & 0o022, reason)
        info = os.fstat(direction)
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700, reason)
        return direction
    except (OSError, Refused):
        os.close(direction)
        raise Refused(reason) from None


def same_entry(fd, name, expected):
    try:
        actual = os.stat(name, dir_fd=fd, follow_symlinks=False)
        return (actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino)
    except OSError:
        return False


def absent(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
        return False
    except FileNotFoundError:
        return True


def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
            info.st_uid, info.st_mode, info.st_nlink)


def private_snapshot(parent, name):
    try:
        fd = os.open(name, READ_FLAGS, dir_fd=parent)
    except OSError:
        raise Refused("unsafe snapshot") from None
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or
            stat.S_IMODE(info.st_mode) != 0o400 or info.st_nlink != 1 or
            not 0 < info.st_size <= LIMIT or
            not all(absent(parent, name + ext) for ext in ("-wal", "-shm", "-journal"))):
        os.close(fd)
        raise Refused("unsafe snapshot")
    return fd, info


def check(core, path, expected):
    # Use the same stock checker for source and staged bytes. Suppress its
    # raw stderr and any unexpected output, which are not receipt material.
    clean = {k: v for k, v in os.environ.items() if not k.startswith("STRATUM_")}
    try:
        result = subprocess.run([core, "sqlite-snapshot-check", path], env=clean,
                                capture_output=True, timeout=30, check=True)
        report = json.loads(result.stdout)
        require(re.fullmatch("[0-9a-f]{64}", report["source_sha256"]) is not None,
                "snapshot check refused")
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        raise Refused("snapshot check refused") from None
    require(report["source_sha256"] == expected, "SHA-256 pin mismatch")
    require(report["schema_version"] in (0, 1), "restore staging supports only v0/v1")
    return report


def canonical_schema(connection):
    return connection.execute(
        "SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name"
    ).fetchall()


def group_index_shape(connection):
    # Compare semantics, not the formatting of the optional CREATE statement.
    return (
        connection.execute(
            "SELECT name, [unique], origin, partial FROM pragma_index_list('devices') "
            "WHERE name='devices_by_group'"
        ).fetchall(),
        connection.execute(
            "SELECT * FROM pragma_index_xinfo('devices_by_group') ORDER BY seqno"
        ).fetchall(),
    )


def quiescent_schema(path):
    # Exact base schema (including all other indexes and constraints). The
    # optional physical group index may be absent on historical snapshots.
    with sqlite3.connect(":memory:") as baseline:
        baseline.executescript((REPO / "core/src/db/schema.sql").read_text())
        expected = canonical_schema(baseline)
        baseline.executescript((REPO / "core/src/db/device_group_index.sql").read_text())
        expected_index = group_index_shape(baseline)
    db = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        actual = canonical_schema(db)
        optional = [row for row in actual if row[1].lower() == "devices_by_group"]
        if optional:
            require(len(optional) == 1 and optional[0][:3] == (
                "index", "devices_by_group", "devices"
            ) and group_index_shape(db) == expected_index, "inconsistent optional group index")
            actual.remove(optional[0])
        require(actual == expected, "not the current canonical schema")
        pending = db.execute("SELECT count(*) FROM tasks WHERE status NOT IN "
                             "('applied','failed') OR lease_until IS NOT NULL").fetchone()[0]
        require(pending == 0, "snapshot contains nonterminal task or outstanding lease")
    finally:
        db.close()


def stage(source, destination, core, expected):
    require(os.getuid() != 0, "run staging as a dedicated unprivileged user")
    require(re.fullmatch("[0-9a-f]{64}", expected) is not None, "invalid SHA-256 pin")
    require(core.is_absolute() and core.is_file(), "provide absolute stock core binary")
    source_parent = pinned_parent(source, "unsafe snapshot parent")
    parent = None
    temporary = ".restore-stage-" + secrets.token_hex(16)
    temp_fd = output_fd = source_fd = None
    output_info = output_file = None
    committed = False
    try:
        source_fd, first = private_snapshot(source_parent, source.name)
        parent = pinned_parent(destination, "unsafe destination parent")
        require(absent(parent, destination.name), "destination already exists")
        report = check(core, source, expected)
        require(report["outstanding_leases"] == 0, "snapshot contains nonterminal task or outstanding lease")
        require(same_entry(source_parent, source.name, first), "snapshot changed")
        os.mkdir(temporary, mode=0o700, dir_fd=parent)
        temp_fd = os.open(temporary, DIR_FLAGS, dir_fd=parent)
        fd = os.open("snapshot.sqlite", WRITE_FLAGS, 0o400, dir_fd=temp_fd)
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "wb") as stream:
            while chunk := os.read(source_fd, 65536):
                total += len(chunk)
                require(total <= LIMIT, "snapshot exceeds limit")
                digest.update(chunk)
                stream.write(chunk)
            stream.flush()
            os.fchmod(stream.fileno(), 0o400)
            os.fsync(stream.fileno())
        require(total == first.st_size and digest.hexdigest() == expected and
                identity(os.fstat(source_fd)) == identity(first) and
                same_entry(source_parent, source.name, first), "snapshot changed")
        copied = destination.parent / temporary / "snapshot.sqlite"
        require(check(core, copied, expected) == report, "staged snapshot report mismatch")
        quiescent_schema(copied)
        require(check(core, source, expected) == report and
                identity(os.fstat(source_fd)) == identity(first) and
                same_entry(source_parent, source.name, first), "snapshot changed")
        # Create fresh private directory only after all validation. Hard link
        # publishes the complete file exclusively; remove temporary name before
        # success, yielding exactly one link. Interrupted staging is not a
        # verified receipt and must never be activated automatically.
        try:
            os.mkdir(destination.name, mode=0o700, dir_fd=parent)
        except FileExistsError:
            raise Refused("destination already exists") from None
        output_fd = os.open(destination.name, DIR_FLAGS, dir_fd=parent)
        output_info = os.fstat(output_fd)
        os.link("snapshot.sqlite", "snapshot.sqlite", src_dir_fd=temp_fd,
                dst_dir_fd=output_fd, follow_symlinks=False)
        output_file = os.stat("snapshot.sqlite", dir_fd=output_fd, follow_symlinks=False)
        os.unlink("snapshot.sqlite", dir_fd=temp_fd)
        os.fsync(output_fd)
        require(same_entry(parent, destination.name, output_info), "destination changed")
        require(check(core, destination / "snapshot.sqlite", expected) == report,
                "staged snapshot report mismatch")
        os.fsync(parent)
        committed = True
        return {"source_sha256": expected, "staged_sha256": expected,
                "schema_version": report["schema_version"], "pending_tasks": 0,
                "size_bytes": total, "activated": False}
    finally:
        if output_fd is not None:
            if not committed:
                if output_file is not None and same_entry(output_fd, "snapshot.sqlite", output_file):
                    os.unlink("snapshot.sqlite", dir_fd=output_fd)
                if same_entry(parent, destination.name, output_info):
                    os.rmdir(destination.name, dir_fd=parent)
            os.close(output_fd)
        if temp_fd is not None:
            if not absent(temp_fd, "snapshot.sqlite"):
                os.unlink("snapshot.sqlite", dir_fd=temp_fd)
            if same_entry(parent, temporary, os.fstat(temp_fd)):
                os.rmdir(temporary, dir_fd=parent)
            os.close(temp_fd)
        if source_fd is not None:
            os.close(source_fd)
        if parent is not None:
            os.close(parent)
        os.close(source_parent)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        receipt = stage(args.source, args.destination, args.core, args.expected_sha256)
        print(json.dumps(receipt, sort_keys=True))
    except Refused as error:
        print(f"restore staging refused: {error}", file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError):
        print("restore staging refused: protected filesystem or database validation failed",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
