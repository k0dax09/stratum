#!/usr/bin/env python3
"""Validate canonical test entrypoints and compatibility paths."""
from pathlib import Path
import subprocess
import sys


def validate(root: Path) -> int:
    canonical = [
        p for folder in ("cli", "alt-p11")
        for p in (root / "tests" / folder).rglob("*")
        if p.is_file()
        and "__pycache__" not in p.relative_to(root / "tests").parts
        and p.suffix not in {".pyc", ".pyo", ".pyd"}
    ]
    if not canonical:
        raise ValueError("canonical test directories are empty")
    names = set()
    for path in canonical:
        if path.name in names:
            raise ValueError(f"ambiguous compatibility name: {path.name}")
        names.add(path.name)
        alias = root / "core" / "tests" / path.name
        if not alias.is_symlink() or alias.resolve(strict=True) != path.resolve(strict=True):
            raise ValueError(f"missing or incorrect compatibility alias: {alias.relative_to(root)}")
        if path.suffix in {".sh", ".inc"}:
            subprocess.run(["bash", "-n", str(path)], check=True)
    for alias in (root / "core" / "tests").iterdir():
        if alias.is_symlink() and alias.name not in names:
            raise ValueError(f"unexpected compatibility alias: {alias.relative_to(root)}")
    return len(canonical)


if __name__ == "__main__":
    try:
        count = validate(Path(__file__).resolve().parents[1])
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
    print(f"PASS: {count} canonical test files, compatibility aliases and shell syntax")
