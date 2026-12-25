#!/usr/bin/env python3
"""Check the strict initial server or agent profile without loading or executing it."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_BYTES = 16 * 1024
COMMON = {
    "STRATUM_CORE_BIND": "127.0.0.1:8092",
    "STRATUM_CORE_TLS_CERT": "/etc/stratum/tls/server.pem",
    "STRATUM_CORE_TLS_KEY": "/etc/stratum/tls/server.key",
}
POSTGRES = {
    "STRATUM_CORE_BACKEND": "postgres",
    "STRATUM_CORE_PG_SOCKET_DIR": "/run/stratum-pg",
    "STRATUM_CORE_PG_PORT": "5432",
    "STRATUM_CORE_PG_DATABASE": "stratum",
    "STRATUM_CORE_PG_USER": "stratum_app",
}
ADMIN = "STRATUM_CORE_ADMIN_TOKEN"
PASSWORD = "STRATUM_CORE_PG_PASSWORD"
HEX = re.compile(r"[0-9a-f]{64}")
ASSIGNMENT = re.compile(r"([A-Z][A-Z0-9_]*)=([A-Za-z0-9_./:\[\]-]*)")


class Rejected(Exception):
    """Only fixed messages or known schema field names may reach output."""


def read_config(path: Path) -> str:
    # A private, independently managed file; this is not a filesystem
    # sandbox against a concurrent administrator replacing ancestors.
    if path.resolve(strict=True) != path.absolute():
        raise Rejected("configuration path must be canonical and contain no symlinks")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        before = os.fstat(file.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_uid not in (0, os.geteuid())
                or stat.S_IMODE(before.st_mode) != 0o600
                or before.st_size > MAX_BYTES):
            raise Rejected("expected an independent owner-only mode 0600 regular configuration")
        data = file.read(MAX_BYTES + 1)
        after = os.fstat(file.fileno())
        if (len(data) > MAX_BYTES or len(data) != before.st_size
                or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns):
            raise Rejected("configuration exceeds bounds or changed during check")
    if any(byte < 32 and byte not in (9, 10) for byte in data):
        raise Rejected("unexpected control character")
    return data.decode("utf-8", errors="strict")


AGENT_URL = "STRATUM_CORE_URL"
AGENT_CA = "STRATUM_CORE_CA_CERT"
ORIGIN = re.compile(r"https://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?/?")
DNS_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def assignments(content: str, known: set[str]) -> dict[str, str]:
    values = {}
    for line in content.split("\n"):
        if line.rstrip().endswith("\\"):
            raise Rejected("line continuation is not allowed")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = ASSIGNMENT.fullmatch(line)
        if not match:
            raise Rejected("expected literal KEY=value assignments; no quoting, shell syntax or continuation")
        key, value = match.groups()
        if key not in known:
            raise Rejected("unexpected active setting; initial profile only")
        if key in values:
            raise Rejected(f"duplicate setting: {key}")
        values[key] = value
    return values


def validate_agent(content: str) -> None:
    values = assignments(content, {AGENT_URL, AGENT_CA})
    origin = ORIGIN.fullmatch(values.get(AGENT_URL, ""))
    if origin is None:
        raise Rejected("agent requires a literal HTTPS origin without credentials, path or query")
    host, port = origin.groups()
    if host.lower() == "stratum.example":
        raise Rejected("replace the example server hostname before enrollment")
    if port is not None and not 1 <= int(port) <= 65535:
        raise Rejected("invalid agent HTTPS port")
    try:
        if host.startswith("["):
            ipaddress.IPv6Address(host[1:-1])
        elif all(c in "0123456789." for c in host):
            ipaddress.IPv4Address(host)
        elif len(host) > 253 or not all(DNS_LABEL.fullmatch(part) for part in host.split(".")):
            raise ValueError("invalid host")
    except ValueError:
        raise Rejected("invalid agent HTTPS hostname") from None
    ca = values.get(AGENT_CA, "")
    if (not ca.startswith("/") or len(ca) > 4096
            or any(not part or part in (".", "..") for part in ca[1:].split("/"))
            or any(c in "[]:" for c in ca)):
        raise Rejected("agent requires an absolute literal CA file path")


def validate(content: str, profile: str) -> None:
    if profile == "agent-enroll":
        return validate_agent(content)
    expected = COMMON | (POSTGRES if profile == "postgres-alt" else
                         {"STRATUM_CORE_BACKEND": "sqlite"})
    secrets = (ADMIN, PASSWORD) if profile == "postgres-alt" else (ADMIN,)
    values = assignments(content, set(expected) | set(secrets))
    for key, value in expected.items():
        if values.get(key) != value:
            raise Rejected(f"missing or incompatible initial setting: {key}")
    for key in secrets:
        if not HEX.fullmatch(values.get(key, "")):
            raise Rejected(f"missing or invalid bootstrap credential: {key}")
    if profile == "postgres-alt" and values[ADMIN] == values[PASSWORD]:
        raise Rejected("admin token and PostgreSQL password must differ")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path, help="private server.env or agent.env file")
    parser.add_argument("--profile", choices=("postgres-alt", "sqlite-lab", "agent-enroll"), default="postgres-alt")
    args = parser.parse_args()
    try:
        validate(read_config(args.config), args.profile)
    except Rejected as exc:
        print(f"configuration rejected: {exc}", file=sys.stderr)
        return 2
    except (OSError, UnicodeError, RuntimeError):
        print("configuration rejected: cannot read a safe UTF-8 configuration", file=sys.stderr)
        return 2
    print(json.dumps({"status": "configuration_only", "profile": args.profile,
                      "runtime_verified": False}, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
