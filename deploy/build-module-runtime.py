#!/usr/bin/env python3
"""Build a small optional interpreter root from *installed trusted distro packages*.

Run on the target distribution, e.g. an isolated ALT preparation VM/container.
Never point the output at / or a live system root. No package downloads,
module execution, shell scripts from artifacts, or root mounts.
"""
import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import sysconfig

LOADER = pathlib.Path("/lib64/ld-linux-x86-64.so.2")
PROFILES = {
    "python3": ("/usr/bin/python3", []),
    "bash": ("/usr/bin/bash", ["/usr/bin/jq"]),
    "lua54": ("/usr/bin/lua5.4", []),
}
ALLOWED = ("/lib64/", "/lib/", "/usr/lib64/", "/usr/lib/")


def run(*args):
    return subprocess.check_output(args, text=True, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})


def copy_at(root, source, destination=None):
    source = pathlib.Path(source)
    if not source.is_file():
        raise RuntimeError(f"missing trusted runtime file: {source}")
    destination = pathlib.Path(destination or source)
    if not destination.is_absolute() or ".." in destination.parts:
        raise RuntimeError("invalid runtime destination")
    target = root / destination.relative_to("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target, follow_symlinks=True)
    target.chmod(0o755 if os.access(source, os.X_OK) else 0o644)
    return target


def deps(root, executable):
    # The dynamic loader lists only already installed, trusted system files.
    # Never call it on an untrusted module artifact.
    listing = run(str(LOADER), "--list", str(executable))
    if "not found" in listing:
        raise RuntimeError(f"missing system dependency for {executable}")
    for line in listing.splitlines():
        # "libc.so.6 => /lib64/libc.so.6 (...)" and loader itself.
        for token in line.strip().split():
            if token.startswith("/"):
                if not token.startswith(ALLOWED):
                    raise RuntimeError(f"unexpected dependency outside system library roots: {token}")
                copy_at(root, token)
    copy_at(root, LOADER)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("profile", choices=PROFILES)
    parser.add_argument("output", type=pathlib.Path)
    args = parser.parse_args()
    profile = args.profile
    output = args.output
    if not output.is_absolute() or output.exists() or output.is_symlink():
        parser.error("output must be a new absolute directory")
    parent = output.parent.resolve(strict=True)
    if parent != output.parent or parent == pathlib.Path("/"):
        parser.error("output needs an existing, real, non-root parent directory")
    stage = pathlib.Path(__import__("tempfile").mkdtemp(prefix=".runtime-", dir=parent))
    try:
        exe, helpers = PROFILES[profile]
        copy_at(stage, exe)
        deps(stage, exe)
        for helper in helpers:
            copy_at(stage, helper)
            deps(stage, helper)
        if profile == "python3":
            stdlib = pathlib.Path(sysconfig.get_path("stdlib")).resolve(strict=True)
            if not str(stdlib).startswith(("/usr/lib64/python3.", "/usr/lib/python3.")):
                raise RuntimeError("unexpected Python standard library path")
            allowed = lambda directory, names: {n for n in names if n in ("site-packages", "dist-packages", "__pycache__", "test", "tests", "ensurepip") or n.endswith((".pyc", ".pyo"))}
            shutil.copytree(stdlib, stage / stdlib.relative_to("/"), ignore=allowed, symlinks=False, dirs_exist_ok=True)
            for ext in (stage / stdlib.relative_to("/")).rglob("*.so"):
                original = stdlib / ext.relative_to(stage / stdlib.relative_to("/"))
                deps(stage, original)
            version = run(exe, "--version").strip()
        elif profile == "bash":
            version = run(exe, "--version").splitlines()[0]
        else:
            version = run(exe, "-v").splitlines()[0]
        (stage / "dev").mkdir()
        (stage / "module").write_bytes(b"")
        manifest={"profile":profile,"version":version,"entrypoint":exe,"platform":"linux-x86_64-"+profile}
        (stage / "runtime.json").write_text(json.dumps(manifest, ensure_ascii=False)+"\n")
        for p in stage.rglob("*"):
            if p.is_symlink():
                raise RuntimeError("runtime contains a symlink")
            if not (p.is_file() or p.is_dir()):
                raise RuntimeError("runtime contains a special file")
            if p.is_dir():
                p.chmod(0o755)
            else:
                p.chmod(0o755 if os.access(p, os.X_OK) else 0o644)
        entries=list(stage.rglob("*"))
        size=sum(p.stat().st_size for p in entries if p.is_file())
        if len(entries)>20000 or size>256*1024*1024:
            raise RuntimeError("runtime exceeds bounded size")
        stage.chmod(0o755)
        stage.rename(output)
        print(json.dumps({"profile":profile,"version":version,"files":len(entries),"bytes":size},ensure_ascii=False))
    finally:
        if stage.exists():
            shutil.rmtree(stage)


if __name__ == "__main__":
    main()
