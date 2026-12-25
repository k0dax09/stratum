#!/usr/bin/env python3
"""Prepare a signed offline automation script, separately from module releases."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import unicodedata

from pack_release import ID, MAX_SCRIPT, sign_artifact, version
from staging import read_regular, write_release

DOMAIN = b"STRATUM-SCRIPT-RELEASE-V1\0"
ENGINES = ("bash", "lua54")
FIELDS = ("id", "version", "engine", "schema", "publisher", "author", "license")


def canonical(script):
    return DOMAIN + json.dumps(script, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def validate_metadata(*, id, version_id, engine, schema, publisher, author, license_id):
    if not ID.fullmatch(id) or id in ("os_release", "os-release"):
        raise ValueError("invalid or reserved script ID")
    if not version(version_id) or not version(license_id):
        raise ValueError("invalid version or license token")
    if engine not in ENGINES or schema not in ("ping", "package_assess") or not ID.fullmatch(publisher):
        raise ValueError("unsupported engine, schema or publisher")
    if (not 1 <= len(author.encode("utf-8")) <= 128 or author.strip() != author
            or any(unicodedata.category(char) == "Cc" for char in author)):
        raise ValueError("invalid author")


def metadata(*, id, version_id, engine, schema, publisher, author, license_id, data):
    validate_metadata(id=id, version_id=version_id, engine=engine, schema=schema,
                      publisher=publisher, author=author, license_id=license_id)
    if not 1 <= len(data) <= MAX_SCRIPT or b"\0" in data:
        raise ValueError("expected a nonempty UTF-8 script (up to 1 MiB, no NUL)")
    data.decode("utf-8")
    return dict(id=id, version=version_id, engine=engine, schema=schema,
                publisher=publisher, author=author, license=license_id, permissions=[],
                size=len(data), sha256=hashlib.sha256(data).hexdigest())


def pack(args):
    data = read_regular(os.path.realpath(args.artifact, strict=True), MAX_SCRIPT)
    script = metadata(id=args.id, version_id=args.version, engine=args.engine,
                      schema=args.schema, publisher=args.publisher, author=args.author,
                      license_id=args.license, data=data)
    public_key, signature = sign_artifact(args.key, data, canonical(script), "script")
    record = (json.dumps(dict(script=script, signature=signature.hex()),
                         ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    destination = write_release(args.output, args.id, args.version,
                                {"script": (data, 0o600),
                                 "script.json": (record, 0o600)})
    return destination, public_key


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="offline automation staging root")
    parser.add_argument("--key", type=Path, required=True, help="offline Ed25519 private key PEM")
    parser.add_argument("--manifest", type=Path, help="TOML authoring manifest (Python 3.11+)")
    for name in FIELDS:
        parser.add_argument("--" + name)
    args = parser.parse_args()
    try:
        if args.manifest is not None:
            if any(getattr(args, field) is not None for field in FIELDS):
                raise ValueError("use either --manifest or explicit metadata flags")
            try:
                import tomllib
            except ImportError as error:
                raise ValueError("TOML manifests require Python 3.11+") from error
            config = tomllib.loads(read_regular(os.path.realpath(args.manifest, strict=True), 64 * 1024).decode("utf-8"))
            if set(config) != set(FIELDS) or any(not isinstance(v, str) for v in config.values()):
                raise ValueError("script manifest needs exactly seven string metadata fields")
            for name in FIELDS:
                setattr(args, name, config[name])
        elif any(getattr(args, name) is None for name in FIELDS):
            raise ValueError("provide --manifest or all seven metadata flags")
        destination, key = pack(args)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"pack-script: {error}\n")
    print(json.dumps({"directory": str(destination), "publisher": args.publisher, "public_key": key}))


if __name__ == "__main__":
    main()
