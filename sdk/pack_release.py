#!/usr/bin/env python3
"""Build an offline protocol-1 catalog release from an existing static executable."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unicodedata

MAX_ARTIFACT = 8 * 1024 * 1024
MAX_SCRIPT = 1024 * 1024
PLATFORMS = ("linux-x86_64-static", "linux-x86_64-python3")
DOMAIN = b"STRATUM-MODULE-RELEASE-V1\0"
ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
VERSION = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._+\-]{0,62}[A-Za-z0-9])?")
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")


def canonical(release):
    return DOMAIN + json.dumps(release, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def version(value):
    return VERSION.fullmatch(value) is not None and ".." not in value


def static_elf(data):
    if not (64 <= len(data) <= MAX_ARTIFACT):
        return False
    u16 = lambda offset: struct.unpack_from("<H", data, offset)[0]
    u32 = lambda offset: struct.unpack_from("<I", data, offset)[0]
    u64 = lambda offset: struct.unpack_from("<Q", data, offset)[0]
    if (data[:7] != b"\x7fELF\x02\x01\x01" or u16(16) not in (2, 3)
            or u16(18) != 62 or u32(20) != 1 or u16(52) != 64 or u16(54) != 56):
        return False
    start, count = u64(32), u16(56)
    if start < 64 or not 1 <= count <= 1024 or start + count * 56 > len(data):
        return False
    loaded = False
    for entry in range(start, start + count * 56, 56):
        kind = u32(entry)
        if kind == 3:
            return False
        if kind == 1:
            offset, size, memory = u64(entry + 8), u64(entry + 32), u64(entry + 40)
            if size > memory or offset + size > len(data):
                return False
            loaded = True
    return loaded


def metadata(*, id, version_id, schema, publisher, author, license_id, data, platform="linux-x86_64-static", permissions=()):
    if not ID.fullmatch(id) or id in ("os_release", "os-release"):
        raise ValueError("invalid or reserved module ID")
    if not version(version_id) or not version(license_id):
        raise ValueError("invalid version or license token")
    if schema not in ("ping", "package_assess", "read_report") or not ID.fullmatch(publisher):
        raise ValueError("unsupported schema or publisher ID")
    if (not 1 <= len(author.encode("utf-8")) <= 128 or author.strip() != author
            or any(unicodedata.category(char) == "Cc" for char in author)):
        raise ValueError("invalid author")
    permissions = list(permissions)
    allowed = ("inventory.read", "os_release.read", "package.read")
    if schema == "read_report":
        if not permissions or any(p not in allowed for p in permissions) or permissions != sorted(set(permissions)):
            raise ValueError("read_report needs sorted, unique read capabilities")
    elif permissions:
        raise ValueError("legacy schemas cannot request host capabilities")
    if platform not in PLATFORMS:
        raise ValueError("unsupported module platform; Bash/Lua are automation scripts, not module releases")
    if platform == "linux-x86_64-static":
        if not static_elf(data):
            raise ValueError("expected a 64 B–8 MiB static Linux x86_64 ELF without PT_INTERP")
    else:
        if not 1 <= len(data) <= MAX_SCRIPT or b"\0" in data:
            raise ValueError("expected a nonempty script (up to 1 MiB, no NUL)")
        data.decode("utf-8")
    # Order is part of the signature contract; do not sort these fields.
    return dict(id=id, version=version_id, protocol=1, schema=schema,
                platform=platform, publisher=publisher,
                author=author, license=license_id, permissions=permissions,
                size=len(data), sha256=hashlib.sha256(data).hexdigest())


def openssl(*args):
    return subprocess.check_output(["openssl", *map(str, args)])


def pack(args):
    with args.artifact.open("rb") as source:
        data = source.read(MAX_ARTIFACT + 1)
    release = metadata(id=args.id, version_id=args.version, schema=args.schema,
                       publisher=args.publisher, author=args.author,
                       license_id=args.license, data=data, platform=args.platform, permissions=args.permission or ())
    der = openssl("pkey", "-in", args.key, "-pubout", "-outform", "DER")
    if len(der) != 44 or not der.startswith(ED25519_SPKI):
        raise ValueError("publisher key must be Ed25519")
    with tempfile.TemporaryDirectory() as tmp:
        message = Path(tmp) / "message"
        message.write_bytes(canonical(release))
        signature = openssl("pkeyutl", "-sign", "-rawin", "-inkey", args.key, "-in", message)
    if len(signature) != 64:
        raise ValueError("invalid Ed25519 signature size")
    # Exclusively create the destination; no overwrite of an existing release.
    # This is an offline staging directory, not a live server catalog.
    destination = args.output / args.id / args.version
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.mkdir(mode=0o700)
    try:
        (destination / "module").write_bytes(data)
        (destination / "module").chmod(0o700)
        (destination / "release.json").write_text(
            json.dumps(dict(release=release, signature=signature.hex()),
                       ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        (destination / "release.json").chmod(0o600)
    except BaseException:
        for path in destination.iterdir():
            path.unlink()
        destination.rmdir()
        raise
    return destination, der[len(ED25519_SPKI):].hex()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="offline staging root")
    parser.add_argument("--key", type=Path, required=True, help="offline Ed25519 private key PEM")
    parser.add_argument("--platform", choices=PLATFORMS)
    parser.add_argument("--permission",action="append",help="read capability (repeat in sorted order)")
    parser.add_argument("--manifest", type=Path, help="authoring TOML metadata (Python 3.11+)")
    fields = ("id", "version", "publisher", "author", "license", "schema")
    for name in fields:
        parser.add_argument("--" + name)
    args = parser.parse_args()
    try:
        if args.manifest is not None:
            if any(getattr(args, name) is not None for name in fields):
                raise ValueError("use either --manifest or explicit metadata flags")
            try:
                import tomllib
            except ImportError as error:
                raise ValueError("TOML manifests require Python 3.11+") from error
            with args.manifest.open("rb") as manifest:
                config = tomllib.load(manifest)
            if set(config) - set(fields) - {"platform", "permissions"} or not set(fields) <= set(config) or any(not isinstance(v, str) for k,v in config.items() if k != "permissions"):
                raise ValueError("manifest needs six string metadata fields, optional platform and permissions")
            for name in fields:
                setattr(args, name, config[name])
            if args.platform is not None and "platform" in config:
                raise ValueError("specify platform only once")
            args.platform = args.platform or config.get("platform")
            if args.permission is not None and "permissions" in config:
                raise ValueError("specify permissions only once")
            if "permissions" in config and (not isinstance(config["permissions"], list) or any(not isinstance(v,str) for v in config["permissions"])):
                raise ValueError("permissions must be a list of strings")
            args.permission = args.permission or config.get("permissions")
        elif any(getattr(args, name) is None for name in fields):
            raise ValueError("provide --manifest or all six metadata flags")
        args.platform = args.platform or PLATFORMS[0]
        destination, public_key = pack(args)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"pack-release: {error}\n")
    print(json.dumps({"directory": str(destination), "publisher": args.publisher,
                      "public_key": public_key}))


if __name__ == "__main__":
    main()
