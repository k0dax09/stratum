#!/usr/bin/env python3
"""Initialize, check and pack Stratum modules offline, without publishing or installing."""
import argparse
import configparser
import hashlib
import json
import ipaddress
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tomllib
from urllib.parse import urlsplit

# The read-only author check must not create SDK bytecode caches.
if __name__ == "__main__":
    sys.dont_write_bytecode = True

import build_script
import new_project
import pack_release
from staging import _open_path, write_project_files

FIELDS = ("id", "version", "publisher", "author", "license", "schema")
CAPABILITIES = ("inventory.read", "os_release.read", "package.read", "service.read")
MAX_CARD = 16 * 1024


def read_regular(path, limit):
    """Capture one bounded regular file, never follow a substituted path."""
    path = Path(path).absolute()
    parent = _open_path(path.parent, create=False)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            meta = os.fstat(stream.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_size > limit:
                raise ValueError("expected a bounded regular file")
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise ValueError("file exceeds size limit")
            return data
    finally:
        os.close(parent)


def repository(value):
    """Normalize a public HTTPS URL or ordinary GitHub SSH origin; never expose credentials."""
    if not value or len(value.encode("utf-8")) > 512 or any(c.isspace() or ord(c) < 32 for c in value):
        raise ValueError("invalid source repository; use a public HTTPS repository URL")
    if value.startswith("git@github.com:"):
        value = "https://github.com/" + value[len("git@github.com:"):]
    try:
        url = urlsplit(value)
        host = url.hostname
        if (url.scheme != "https" or not host or url.username is not None or url.password is not None
                or url.query or url.fragment or url.port not in (None, 443)
                or not re.fullmatch(r"[A-Za-z0-9.-]+", host) or "." not in host
                or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label) for label in host.split("."))):
            raise ValueError
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError
        path = url.path.rstrip("/")
        if path.endswith(".git"):
            path = path[:-4]
        parts = path.split("/")[1:]
        if len(parts) < 2 or any(not re.fullmatch(r"[A-Za-z0-9_.-]+", item)
                                 or item in (".", "..") for item in parts):
            raise ValueError
        return f"https://{host.lower()}{path}"
    except ValueError:
        raise ValueError("invalid source repository; use a public HTTPS repository URL") from None


def detect_origin(project):
    """Read only explicit local .git/config; no includes, hooks, Git or network."""
    try:
        raw = read_regular(project / ".git/config", 64 * 1024)
        config = configparser.RawConfigParser(interpolation=None, strict=True)
        config.read_string(raw.decode("utf-8"))
        value = config.get('remote "origin"', "url", fallback=None)
        return repository(value) if value else None
    except (ValueError, OSError, configparser.Error, UnicodeError):
        return None


def text_field(value, name, maximum):
    if not value or value != value.strip() or len(value.encode("utf-8")) > maximum:
        raise ValueError(f"{name} must contain 1–{maximum} UTF-8 bytes without outer whitespace")
    import unicodedata
    if any(unicodedata.category(c) == "Cc" for c in value):
        raise ValueError(f"{name} must not contain control characters")
    return value


def card_metadata(path):
    """Validate the unsigned submission card with the registry builder's rules."""
    card = tomllib.loads(read_regular(path, MAX_CARD).decode("utf-8"))
    if set(card) - {"title", "description", "source_repo"} or any(not isinstance(v, str) for v in card.values()):
        raise ValueError("invalid registry submission card")
    result = {}
    for name, maximum in (("title", 128), ("description", 512)):
        if name in card:
            result[name] = text_field(card[name], name, maximum)
    if "source_repo" in card:
        result["source_repo"] = repository(card["source_repo"])
    return result


def prompt(label, default=None):
    print(f"{label}" + (f" [{default}]" if default else "") + ": ", end="", file=sys.stderr, flush=True)
    answer = sys.stdin.readline()
    if not answer:
        raise ValueError("initialization cancelled; no files written")
    answer = answer.rstrip("\r\n")
    return answer or default


def choose(args, field, label, default=None):
    value = getattr(args, field)
    if value is None:
        value = default if args.non_interactive else prompt(label, default)
    if not value:
        raise ValueError(f"{label} is required")
    setattr(args, field, value)


def initialize(args):
    project = args.directory.absolute()
    if project.exists() or project.is_symlink():
        directory = _open_path(project, create=False)
        try:
            present = set(os.listdir(directory))
            if present & {"manifest.toml", "registry-card.toml"}:
                raise ValueError("author metadata already exists; edit the existing files")
            if present - {".git"} and not args.manifest_only:
                if args.non_interactive:
                    raise ValueError("existing source: use --manifest-only; nothing will be overwritten")
                if prompt("Existing files found. Create only metadata files? (yes/no)", "no") != "yes":
                    raise ValueError("initialization cancelled; no files written")
                args.manifest_only = True
        finally:
            os.close(directory)
    args.kind = "module"
    choose(args, "language", "Language (rust/go/python3)", "python3")
    default_id = project.name if pack_release.ID.fullmatch(project.name) else None
    choose(args, "id", "Module ID", default_id)
    choose(args, "version", "Version", "0.1.0")
    choose(args, "publisher", "Publisher ID")
    choose(args, "author", "Author")
    choose(args, "license", "License", "Apache-2.0")
    choose(args, "schema", "Schema (ping/package_assess/read_report)", "ping")
    if args.schema == "read_report" and args.permission is None and not args.non_interactive:
        selected = prompt("Capabilities (comma-separated, explicit): " + ", ".join(CAPABILITIES))
        args.permission = [part.strip() for part in selected.split(",")] if selected else []
    args.permission = sorted(args.permission or [])
    # Reuse the existing strict V1 manifest validator; no new signed fields.
    manifest = new_project.author_metadata(args)
    choose(args, "title", "Display title", args.id)
    choose(args, "description", "Short description")
    card = {"title": text_field(args.title, "title", 128),
            "description": text_field(args.description, "description", 512)}
    if not args.no_source_repo:
        origin = detect_origin(project)
        value = args.source_repo
        if value is None:
            value = origin if args.non_interactive else prompt("Source repository (HTTPS; - to omit)", origin or "-")
        if value and value != "-":
            card["source_repo"] = repository(value)
    card_text = ("# Local registry submission card; NOT signed by publisher release V1.\n"
                 + "".join(f"{k} = {new_project.quoted(v)}\n" for k, v in card.items()))
    files = {"manifest.toml": "# Publisher-signed V1 metadata at pack time.\n"
             + "".join(f"{k} = {new_project.quoted(v)}\n" for k,v in manifest.items()),
             "registry-card.toml": card_text}
    if not args.manifest_only:
        files = {**new_project.project_files(args, manifest, project), "registry-card.toml": card_text}
        files[".gitignore"] += "*.stratummod\n"
    write_project_files(project, {name: body.encode("utf-8") for name,body in files.items()},
                                    existing=project.exists() or project.is_symlink(),
                                    metadata_only=args.manifest_only)
    return {"directory": str(project), "id": args.id, "schema": args.schema, "language": args.language,
            "manifest": "manifest.toml", "registry_card": "registry-card.toml"}


def load_manifest(project):
    config = tomllib.loads(read_regular(project / "manifest.toml", 64 * 1024).decode("utf-8"))
    if (set(config) - set(FIELDS) - {"platform", "permissions"} or not set(FIELDS) <= set(config)
            or any(not isinstance(v, str) for k,v in config.items() if k != "permissions")
            or "permissions" in config and (not isinstance(config["permissions"], list)
            or any(not isinstance(v, str) for v in config["permissions"]))):
        raise ValueError("invalid module manifest; expected V1 metadata only")
    return config


def prepare_release(args):
    """Capture exactly the metadata and artifact used by author check and pack."""
    project = args.directory.absolute()
    config = load_manifest(project)
    values = {k: config[k] for k in FIELDS}
    values["platform"] = config.get("platform", pack_release.PLATFORMS[0])
    values["permission"] = config.get("permissions", [])
    if args.build_python:
        if values["platform"] != "linux-x86_64-python3":
            raise ValueError("--build-python requires the Python module platform")
        source = read_regular(project / "main.py", pack_release.MAX_SCRIPT).decode("utf-8")
        data = build_script.assemble("python3", source).encode("utf-8")
    else:
        artifact = args.artifact
        if artifact is None:
            candidates = ([project / "build/module"] if values["platform"] == "linux-x86_64-python3" else
                          [project / "build/module", project / "target/x86_64-unknown-linux-gnu/release/stratum-authored-module"])
            existing = [path for path in candidates if path.exists()]
            if len(existing) != 1:
                raise ValueError("build a reviewed artifact offline first or specify --artifact; Python can use --build-python")
            artifact = existing[0]
        data = read_regular(artifact, pack_release.MAX_ARTIFACT)
    release = pack_release.metadata(
        id=values["id"], version_id=values["version"], schema=values["schema"],
        publisher=values["publisher"], author=values["author"], license_id=values["license"],
        platform=values["platform"], permissions=values["permission"], data=data)
    return project, values, data, release


def unsigned_release_sha256(release):
    return hashlib.sha256(pack_release.canonical(release)).hexdigest()


def check(args):
    project, _, _, release = prepare_release(args)
    try:
        card = card_metadata(project / "registry-card.toml")
    except FileNotFoundError:
        card = None
    return {
        "release": release,
        "unsigned_release_sha256": unsigned_release_sha256(release),
        "registry_card": card,
        "registry_card_status": "not_provided" if card is None else "validated_unsigned",
        "signature": "not_signed",
        "publisher_policy": "not_checked",
        "server_admission": "not_checked",
        "publication": "not_published",
    }


def pack(args):
    project, values, data, release = prepare_release(args)
    expected = args.expected_unsigned_release_sha256
    if expected is not None:
        if not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise ValueError("expected unsigned release SHA-256 must be 64 lowercase hex characters")
        if expected != unsigned_release_sha256(release):
            raise ValueError("unsigned release digest mismatch; re-run check before signing")
    # Keep keys outside project and never copy them into output or metadata.
    key_path = args.key.absolute()
    parent = _open_path(key_path.parent, create=False)
    try:
        key_info = os.stat(key_path.name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(key_info.st_mode):
            raise ValueError("publisher private key must be a regular file, not a symlink")
    finally:
        os.close(parent)
    key = key_path.resolve(strict=True)
    if key_path.is_relative_to(project) or key.is_relative_to(project.resolve(strict=True)):
        raise ValueError("publisher private key must be an existing file outside the project")
    values["key"] = key
    values["package"] = args.output or project / f'{values["id"]}-{values["version"]}.stratummod'
    destination, public_key = pack_release.pack_bytes(argparse.Namespace(**values), data)
    return {"package": str(destination), "publisher": values["publisher"], "public_key": public_key,
            "status": "packed", "publication": "not_published"}


def artifact_arguments(parser):
    parser.add_argument("--directory", type=Path, default=Path.cwd())
    build = parser.add_mutually_exclusive_group()
    build.add_argument("--artifact", type=Path, help="existing reviewed artifact")
    build.add_argument("--build-python", action="store_true", help="assemble local main.py + SDK without executing source")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="interactive authoring; --non-interactive for scripts/CI")
    init.add_argument("--directory", type=Path, default=Path.cwd())
    init.add_argument("--non-interactive", action="store_true")
    init.add_argument("--manifest-only", action="store_true", help="create only manifest.toml and registry-card.toml for existing code")
    init.add_argument("--language", choices=new_project.MODULE_LANGUAGES)
    for field in FIELDS + ("title","description"):
        init.add_argument("--" + field)
    init.add_argument("--permission", action="append", choices=CAPABILITIES)
    repo = init.add_mutually_exclusive_group()
    repo.add_argument("--source-repo")
    repo.add_argument("--no-source-repo", action="store_true")
    check_parser = commands.add_parser("check", help="review exact unsigned metadata and artifact offline; no key or writes")
    artifact_arguments(check_parser)
    pack_parser = commands.add_parser("pack", help="sign one portable .stratummod; no upload")
    artifact_arguments(pack_parser)
    pack_parser.add_argument("--key", type=Path, required=True, help="existing Ed25519 private key outside project")
    pack_parser.add_argument("--output", type=Path, help="new .stratummod file (default ID-VERSION.stratummod in module directory)")
    pack_parser.add_argument("--expected-unsigned-release-sha256",
                             help="optional exact digest from check; reject changed metadata or artifact")
    args = parser.parse_args()
    try:
        result = {"init": initialize, "check": check, "pack": pack}[args.command](args)
    except subprocess.CalledProcessError:
        parser.exit(1, "stratum-module: OpenSSL signing failed; inspect the local publisher key\n")
    except (OSError, ValueError, KeyboardInterrupt) as error:
        parser.exit(1, f"stratum-module: {error}\n")
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
