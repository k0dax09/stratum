#!/usr/bin/env python3
"""Generate a reproducible Cargo build-graph inventory and upstream notices.

Local source inspection, not a binary linkage map or a legal assessment.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tomllib
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parents[1]
NAME = re.compile(r"[A-Za-z0-9_-]+")
VERSION = re.compile(r"[A-Za-z0-9.+_-]+")
DIGEST = re.compile(r"[a-f0-9]{64}")
NOTICE_PREFIXES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT", "UNLICENSE")
MAX_NOTICE = 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_FILES = 4096
FEATURES = ["postgres-storage"]
AGENT_FEATURES = ["agent-binary"]
SCOPE = ("Cargo-resolved normal and build dependency graph for stratum-core on the "
         "recorded target, including proc macros/build tooling; excludes dev-only edges. "
         "Notice discovery from cached crate source is not a binary linkage map, "
         "complete third-party license assessment, or approval to distribute. "
         "review_needed only flags missing source metadata/notices or a non-workspace local path; "
         "zero does not mean legal clearance.")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def package_key(package):
    return package["name"], package["version"], package.get("source")


def selected_packages(metadata):
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    if len(packages) != len(metadata["packages"]) or len(nodes) != len(metadata["resolve"]["nodes"]):
        raise ValueError("duplicate Cargo metadata ID")
    members = set(metadata["workspace_members"])
    roots = [p["id"] for p in packages.values()
             if p["name"] == "stratum-core" and p["id"] in members]
    if len(roots) != 1:
        raise ValueError("expected one stratum-core workspace package")
    pending, seen = roots, set()
    while pending:
        key = pending.pop()
        if key in seen:
            continue
        if key not in packages or key not in nodes:
            raise ValueError("unresolved dependency in Cargo graph")
        seen.add(key)
        for dep in nodes[key]["deps"]:
            kinds = [k["kind"] for k in dep["dep_kinds"]]
            if not kinds or any(k not in (None, "build", "dev") for k in kinds):
                raise ValueError("unknown dependency edge type")
            if any(k != "dev" for k in kinds):
                pending.append(dep["pkg"])
    selected = sorted((packages[key] for key in seen),
                      key=lambda p: (p["name"], p["version"], p.get("source") or ""))
    return selected, members


def safe_source(source):
    if source is None:
        return
    kind, sep, address = source.partition("+")
    if not sep or kind not in ("registry", "sparse", "git"):
        raise ValueError("unsupported dependency source in inventory")
    try:
        url = urlsplit(address)
    except ValueError as error:
        raise ValueError("invalid dependency source") from error
    if (url.scheme not in ("http", "https", "ssh") or not url.hostname
            or url.username or url.password
            or any(key not in ("branch", "tag", "rev") for key, _ in parse_qsl(url.query, keep_blank_values=True))):
        raise ValueError("dependency source is local or contains unsupported credentials/query")


def safe_relative(name):
    path = PurePosixPath(name)
    if (not name or path.is_absolute() or path.as_posix() != name
            or any(part in (".", "..") for part in path.parts)
            or any(ord(char) < 32 or ord(char) == 127 for char in name)):
        raise ValueError("unsafe inventory path")
    return path


def bounded_read(root, relative, limit=MAX_NOTICE):
    relative = safe_relative(relative)
    current = root
    for component in relative.parts[:-1]:
        current = current / component
        if not stat.S_ISDIR(current.lstat().st_mode):
            raise ValueError("notice parent is not a real directory")
    path = current / relative.name
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
        raise ValueError("notice file is not regular or exceeds the size bound")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) !=
                (before.st_dev, before.st_ino)):
            raise ValueError("notice file changed while opening")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("notice file exceeds the size bound")
    return data


def notice_contents(package):
    root = Path(package["manifest_path"]).parent.resolve(strict=True)
    locations = set()
    def fail(error):
        raise error
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=fail):
        parent = Path(directory)
        for name in dirs:
            if name.upper().startswith(NOTICE_PREFIXES) and (parent / name).is_symlink():
                raise ValueError("notice directory is a symbolic link")
        dirs[:] = sorted(name for name in dirs
                         if name not in (".git", "target", "node_modules") and not (parent / name).is_symlink())
        for name in files:
            if name.upper().startswith(NOTICE_PREFIXES):
                locations.add((parent / name).relative_to(root).as_posix())
                if len(locations) > MAX_FILES:
                    raise ValueError("too many notice files in crate source")
    declared = package.get("license_file")
    if declared:
        path = Path(declared)
        if path.is_absolute():
            try:
                path = path.relative_to(root)
            except ValueError:
                raise ValueError("declared license file outside crate source") from None
        locations.add(path.as_posix())
    return [(name, bounded_read(root, name)) for name in sorted(locations)]


def package_record(package, members, locked, files):
    name, version, source = package_key(package)
    if not NAME.fullmatch(name) or not VERSION.fullmatch(version) or ".." in version:
        raise ValueError("invalid dependency name or version")
    safe_source(source)
    if (name, version, source) not in locked:
        raise ValueError("Cargo package absent from lockfile")
    checksum = locked[(name, version, source)].get("checksum")
    if source and source.startswith(("registry+", "sparse+")) and not DIGEST.fullmatch(checksum or ""):
        raise ValueError("registry dependency lacks locked checksum")
    if checksum is not None and not DIGEST.fullmatch(checksum):
        raise ValueError("invalid locked dependency checksum")
    kind = "workspace" if package["id"] in members and source is None else (
        "third_party" if source else "local_path")
    notices = []
    if kind != "workspace":
        identity = sha((source or "local-path").encode())[:12]
        directory = f"licenses/{name}-{version}-{identity}"
        for relative, data in notice_contents(package):
            path = f"{directory}/{relative}"
            safe_relative(path)
            if path in files:
                raise ValueError("duplicate notice destination")
            files[path] = data
            notices.append({"path": path, "sha256": sha(data), "size": len(data)})
    return {"name": name, "version": version, "source": source, "kind": kind,
            "checksum": checksum, "license": package.get("license"), "notices": notices,
            "review_needed": not package.get("license") or kind == "local_path"
            or (kind == "third_party" and not notices)}


def summary(packages):
    return {"packages": len(packages),
            "third_party": sum(p["kind"] == "third_party" for p in packages),
            "notices": sum(len(p["notices"]) for p in packages),
            "review_needed": sum(bool(p["review_needed"]) for p in packages)}


def write_inventory(output, files):
    output = Path(output)
    output.mkdir(mode=0o755)
    created_dirs, created_files = [output], []
    try:
        output.chmod(0o755)
        for name, data in sorted(files.items()):
            path = output / name
            parent = output
            for part in path.relative_to(output).parts[:-1]:
                parent /= part
                if parent not in created_dirs:
                    parent.mkdir(mode=0o755)
                    created_dirs.append(parent)
                    parent.chmod(0o755)
            with path.open("xb") as stream:
                created_files.append(path)
                os.fchmod(stream.fileno(), 0o644)
                stream.write(data)
    except BaseException:
        for path in reversed(created_files):
            path.unlink(missing_ok=True)
        for path in reversed(created_dirs):
            try:
                path.rmdir()
            except OSError:
                pass
        raise


def validate_features(features):
    if features not in (FEATURES, AGENT_FEATURES):
        raise ValueError("unsupported dependency inventory features")


def generate(metadata, lock_path, target, output, *, features=FEATURES):
    validate_features(features)
    if not re.fullmatch(r"[A-Za-z0-9_-]+", target):
        raise ValueError("invalid target triple")
    lock_bytes = Path(lock_path).read_bytes()
    parsed = tomllib.loads(lock_bytes.decode("utf-8"))["package"]
    locked = {package_key(p): p for p in parsed}
    if len(locked) != len(parsed):
        raise ValueError("duplicate locked dependency")
    packages, members = selected_packages(metadata)
    files = {}
    records = []
    for package in packages:
        records.append(package_record(package, members, locked, files))
        if len(files) > MAX_FILES or sum(map(len, files.values())) > MAX_TOTAL:
            raise ValueError("notice inventory exceeds the size bound")
    report = {"schema": 1, "scope": SCOPE, "target": target, "features": features,
              "cargo_lock_sha256": sha(lock_bytes), "packages": records, "summary": summary(records)}
    files["DEPENDENCIES.json"] = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode()
    write_inventory(output, files)
    return report


def verify(output, *, features=FEATURES):
    validate_features(features)
    output = Path(output)
    if not stat.S_ISDIR(output.lstat().st_mode):
        raise ValueError("inventory must be a real directory")
    try:
        report = json.loads(bounded_read(output, "DEPENDENCIES.json", MAX_TOTAL))
        if report["schema"] != 1 or report["features"] != features or not DIGEST.fullmatch(report["cargo_lock_sha256"]):
            raise ValueError("unsupported dependency inventory")
        packages = report["packages"]
        if summary(packages) != report["summary"]:
            raise ValueError("inventory summary mismatch")
        if len({package_key(p) for p in packages}) != len(packages):
            raise ValueError("duplicate package in inventory")
        expected = {"DEPENDENCIES.json"}
        total = 0
        for p in packages:
            for notice in p["notices"]:
                name = safe_relative(notice["path"]).as_posix()
                if not name.startswith("licenses/") or name in expected:
                    raise ValueError("invalid or duplicate notice path")
                data = bounded_read(output, name)
                if sha(data) != notice["sha256"] or len(data) != notice["size"]:
                    raise ValueError("notice bytes do not match inventory")
                expected.add(name)
                total += len(data)
                if len(expected) > MAX_FILES + 1 or total > MAX_TOTAL:
                    raise ValueError("notice inventory exceeds the size bound")
        actual = set()
        for directory, dirs, filenames in os.walk(output, followlinks=False):
            parent = Path(directory)
            if any((parent / name).is_symlink() for name in dirs + filenames):
                raise ValueError("symbolic link in dependency inventory")
            for filename in filenames:
                actual.add((parent / filename).relative_to(output).as_posix())
        if actual != expected:
            raise ValueError("missing or unexpected inventory files")
        return report
    except (KeyError, TypeError, OSError) as error:
        raise ValueError("invalid or incomplete dependency inventory") from error


def host_target():
    version = subprocess.check_output(["rustc", "-vV"], text=True)
    for line in version.splitlines():
        if line.startswith("host: "):
            return line.removeprefix("host: ")
    raise ValueError("could not determine the Rust host target")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--output", type=Path, help="new directory for inventory and notices")
    action.add_argument("--verify", type=Path, help="check inventory and recorded notice bytes")
    parser.add_argument("--offline", action="store_true", help="require an existing Cargo cache")
    parser.add_argument("--agent-only", action="store_true", help="select the standalone agent Cargo feature")
    args = parser.parse_args()
    features = AGENT_FEATURES if args.agent_only else FEATURES
    try:
        if args.verify:
            report = verify(args.verify, features=features)
        else:
            target = host_target()
            command = ["cargo", "metadata", "--locked", "--format-version", "1", "--manifest-path",
                       str(ROOT / "core/Cargo.toml"), "--features", ",".join(features),
                       "--filter-platform", target]
            if args.offline:
                command.append("--offline")
            metadata = json.loads(subprocess.check_output(command))
            report = generate(metadata, ROOT / "Cargo.lock", target, args.output, features=features)
        print(json.dumps(report["summary"], sort_keys=True))
    except (ValueError, OSError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"dependency inventory: {error}\n")


if __name__ == "__main__":
    main()
