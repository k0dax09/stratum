#!/usr/bin/env python3
"""Combine Python SDK or Bash/Lua automation helpers and a body into one file.
Only Python is a module-release artifact; Bash/Lua are local automation helpers.
"""
import argparse
import os
from pathlib import Path

from pack_release import MAX_SCRIPT
from staging import read_regular

ROOT = Path(__file__).resolve().parent


def assemble(language, body):
    if language == "python3":
        prefix = (ROOT / "python/stratum_module_sdk/__init__.py").read_text(encoding="utf-8")
    elif language == "lua54":
        library = (ROOT / "lua/sdk.lua").read_text(encoding="utf-8")
        prefix = "local sdk = (function()\n" + library + "\nend)()"
    elif language == "bash":
        prefix = (ROOT / "bash/sdk.sh").read_text(encoding="utf-8")
    else:
        raise ValueError("unsupported script language")
    return prefix + "\n\n" + body + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", required=True, choices=("python3","lua54","bash"))
    parser.add_argument("--source", required=True, type=Path, help="module body with in-scope SDK")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        body = read_regular(os.path.realpath(args.source, strict=True), MAX_SCRIPT).decode("utf-8")
        # Retain the previous universal-newline behavior for local source.
        artifact = assemble(args.language, body.replace("\r\n", "\n").replace("\r", "\n")).encode("utf-8")
        if len(artifact) > MAX_SCRIPT:
            raise ValueError("assembled script exceeds 1 MiB")
        with args.output.open("xb") as output:
            output.write(artifact)
    except (ValueError, OSError) as error:
        parser.exit(1, f"build-script: {error}\n")


if __name__ == "__main__":
    main()
