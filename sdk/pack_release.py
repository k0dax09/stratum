#!/usr/bin/env python3
"""Build an offline protocol-1 catalog release from an existing static executable."""
import argparse
import base64
import hashlib
import json
import os
import stat
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unicodedata

from staging import _open_path, read_regular, write_package, write_release

MAX_ARTIFACT = 8 * 1024 * 1024
MAX_SCRIPT = 1024 * 1024
MAX_PACKAGE = 12 * 1024 * 1024
MAX_KEY = 64 * 1024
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


def validate_metadata(*, id, version_id, schema, publisher, author, license_id, platform="linux-x86_64-static", permissions=()):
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
    allowed = ("inventory.read", "os_release.read", "package.read", "service.read")
    if schema == "read_report":
        if not permissions or any(p not in allowed for p in permissions) or permissions != sorted(set(permissions)):
            raise ValueError("read_report needs sorted, unique read capabilities")
    elif permissions:
        raise ValueError("legacy schemas cannot request host capabilities")
    if platform not in PLATFORMS:
        raise ValueError("unsupported module platform; Bash/Lua are automation scripts, not module releases")
    return permissions


def metadata(*, id, version_id, schema, publisher, author, license_id, data, platform="linux-x86_64-static", permissions=()):
    permissions = validate_metadata(id=id, version_id=version_id, schema=schema,
                                    publisher=publisher, author=author, license_id=license_id,
                                    platform=platform, permissions=permissions)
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


def read_signing_key(path):
    """Capture one bounded regular private key, never reopen a mutable path."""
    path = Path(path).absolute()
    parent = _open_path(path.parent, create=False)
    try:
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                             dir_fd=parent)
        with os.fdopen(descriptor, "rb") as stream:
            meta = os.fstat(stream.fileno())
            if not stat.S_ISREG(meta.st_mode) or not 1 <= meta.st_size <= MAX_KEY:
                raise ValueError("publisher key must be a bounded regular file")
            key = stream.read(MAX_KEY + 1)
            if not 1 <= len(key) <= MAX_KEY:
                raise ValueError("publisher key must be a bounded regular file")
            return key
    finally:
        os.close(parent)


def sign_artifact(path, data, message_bytes, artifact_kind):
    """Sign a domain-specific message with one captured publisher key."""
    key = read_signing_key(path)
    whitespace = b" \t\r\n\v\f"
    normalized = key.translate(None, whitespace)
    # This is an accidental same-key disclosure guard, not a secret scanner.
    # The whitespace-normalized comparison also catches copied PEM blocks.
    if normalized and (key in data or normalized in data.translate(None, whitespace)):
        raise ValueError(f"{artifact_kind} artifact contains the signing key; no release written")
    # Keep both OpenSSL operations bound to the same captured bytes, and avoid
    # a second disk copy or leaking key bytes in argv. On Linux memfd allows
    # OpenSSL to read the key while preserving its normal passphrase prompt.
    descriptor = os.memfd_create("stratum-publisher", os.MFD_CLOEXEC)
    try:
        with os.fdopen(os.dup(descriptor), "wb") as stream:
            stream.write(key)
        key_file = f"/proc/self/fd/{descriptor}"
        def openssl(*args):
            os.lseek(descriptor, 0, os.SEEK_SET)
            return subprocess.check_output(["openssl", *map(str, args)], pass_fds=(descriptor,))
        der = openssl("pkey", "-in", key_file, "-pubout", "-outform", "DER")
        if len(der) != 44 or not der.startswith(ED25519_SPKI):
            raise ValueError("publisher key must be Ed25519")
        with tempfile.TemporaryDirectory() as tmp:
            message = Path(tmp) / "message"
            message.write_bytes(message_bytes)
            signature = openssl("pkeyutl", "-sign", "-rawin", "-inkey", key_file, "-in", message)
        if len(signature) != 64:
            raise ValueError("invalid Ed25519 signature size")
        return der[len(ED25519_SPKI):].hex(), signature
    finally:
        os.close(descriptor)


def sign_release(path, data, release):
    return sign_artifact(path, data, canonical(release), "module")


def pack(args):
    # Legacy callers may explicitly select an ordinary file through a symlink.
    data = read_regular(os.path.realpath(args.artifact, strict=True), MAX_ARTIFACT)
    return pack_bytes(args, data)


def pack_bytes(args, data):
    """Sign the exact already captured bytes using the existing V1 contract."""
    release = metadata(id=args.id, version_id=args.version, schema=args.schema,
                       publisher=args.publisher, author=args.author,
                       license_id=args.license, data=data, platform=args.platform, permissions=args.permission or ())
    public_key, signature = sign_release(args.key, data, release)
    # Offline staging only: no symlink traversal or replacing an old release.
    signed = dict(release=release, signature=signature.hex())
    receipt = {"publisher": args.publisher, "public_key": public_key}
    if args.package is not None:
        # Only metadata needs JSON escaping/UTF-8; the RFC 4648 alphabet
        # cannot contain JSON escapes or quotes. Keep the large payload in
        # bytes and preserve the envelope's exact field order and line ending.
        # This avoids full-sized Unicode text copies (and wide-character
        # storage for an otherwise ASCII artifact when the author is Unicode).
        record = b"".join((b'{"signed_release":',
                           json.dumps(signed, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
                           b',"artifact_base64":"', base64.b64encode(data), b'"}\n'))
        if len(record) > MAX_PACKAGE:
            raise ValueError("package exceeds 12 MiB")
        destination = write_package(args.package, record)
        receipt.update(package=str(destination), package_size=len(record),
                       package_sha256=hashlib.sha256(record).hexdigest())
    else:
        record = (json.dumps(signed, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        destination = write_release(args.output, args.id, args.version,
                                    {"module": (data, 0o700),
                                     "release.json": (record, 0o600)})
        receipt["directory"] = str(destination)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, required=True)
    output = parser.add_mutually_exclusive_group(required=True)
    output.add_argument("--output", type=Path, help="legacy offline staging root")
    output.add_argument("--package", type=Path, help="one portable .stratummod file in an existing real directory")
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
            config = tomllib.loads(read_regular(os.path.realpath(args.manifest, strict=True), 64 * 1024).decode("utf-8"))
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
        receipt = pack(args)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"pack-release: {error}\n")
    print(json.dumps(receipt))


if __name__ == "__main__":
    main()
