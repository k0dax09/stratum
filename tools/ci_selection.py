#!/usr/bin/env python3
"""Conservative CI selection from the actual checked-out Git tree."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

CORE = frozenset(("rust", "sdk", "api", "package", "agent-package", "measure"))
JOBS = CORE | {"docs", "site"}
PACKAGES = frozenset(("package", "agent-package"))
SHA = re.compile(r"[0-9a-f]{40}")
# Leaf program bodies have no dependency edge into the core or API fixtures.
# The SDK and installed-release suites execute the actual five module binaries.
# Manifests, registry metadata, other modules and new paths retain full checks.
LEAF_MODULES = frozenset(
    f"modules/{module}/{file}"
    for module in (
        "capacity-report", "service-health", "package-checklist",
        "maintenance-readiness", "alt-platform-report",
    )
    for file in ("src/main.rs", "tests/contract.rs")
)


def classify(paths):
    """None means the Git comparison was untrustworthy; run everything."""
    if paths is None:
        return JOBS
    selected = {"docs"}
    for path in paths:
        if path in {"README.md", "README.ru.md", "tools/measure-agent/README.md"}:
            continue
        if path in {"LICENSE", "LICENSES.md", "docs/LICENSE"}:
            selected.update(PACKAGES)
            if path == "docs/LICENSE":
                selected.add("site")
        elif path.startswith("docs/public/api/"):
            return JOBS
        elif path.startswith("docs/") and (
            path.endswith(".md")
            or path.startswith(("docs/.vitepress/", "docs/public/", "docs/tests/"))
            or path in {"docs/package.json", "docs/package-lock.json"}
        ):
            selected.add("site")
        elif path.startswith("tools/measure-agent/evidence/"):
            if not path.endswith((".md", ".json", ".jsonl")):
                return JOBS
        elif path.startswith("tools/measure-agent/"):
            relative = path.removeprefix("tools/measure-agent/")
            if "/" in relative or not relative.endswith((".py", ".sh")):
                return JOBS
            selected.add("measure")
        elif path in LEAF_MODULES:
            selected.update(("rust", "sdk", "package"))
        elif path in {"Cargo.toml", "Cargo.lock", "cli"} or path.startswith(
            (".cargo/", "core/", "sdk/", "modules/", "deploy/", "tests/")
        ):
            selected.update(CORE)
        else:
            return JOBS
    return frozenset(selected)


def changed_paths(root, event, ref, base, head):
    """Return paths from base to the actual tested tree, or None (full suite)."""
    if event not in {"push", "pull_request"} or not ref.startswith(
        "refs/heads/" if event == "push" else "refs/pull/"
    ):
        return None
    if not SHA.fullmatch(base or "") or not SHA.fullmatch(head or ""):
        return None

    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(root), *args], stderr=subprocess.DEVNULL
        )

    try:
        if git("rev-parse", "HEAD").decode().strip() != head:
            return None
        if event == "pull_request":
            parents = git("rev-list", "--parents", "-n", "1", head).decode().split()
            if len(parents) != 3 or parents[1] != base:
                return None
        else:
            git("merge-base", "--is-ancestor", base, head)
        raw = git("diff", "--name-only", "--no-renames", "-z", base, head, "--")
        if raw and not raw.endswith(b"\0"):
            return None
        return [os.fsdecode(path) for path in raw.split(b"\0")[:-1]]
    except (OSError, subprocess.CalledProcessError, UnicodeError):
        return None


def gate(selection_result, selected, results, jobs):
    """A selected job must succeed; an unselected job must be skipped."""
    if selection_result != "success":
        raise ValueError(f"CI selection did not succeed: {selection_result}")
    for job in sorted(jobs):
        selection = selected.get(job)
        if selection not in {"true", "false"}:
            raise ValueError(f"Missing or invalid selection for {job}: {selection!r}")
        expected = "success" if selection == "true" else "skipped"
        if results.get(job) != expected:
            raise ValueError(f"{job}: expected {expected}, got {results.get(job)!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("select", "gate"))
    args = parser.parse_args()
    if args.command == "select":
        paths = changed_paths(
            Path.cwd(), os.environ.get("EVENT_NAME", ""), os.environ.get("EVENT_REF", ""),
            os.environ.get("BASE_SHA", ""), os.environ.get("HEAD_SHA", ""),
        )
        selected = classify(paths)
        print("Full comparison fallback" if paths is None else f"Compared {len(paths)} changed paths")
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            for job in sorted(JOBS):
                print(f"{job}={'true' if job in selected else 'false'}", file=output)
        print("Selected:", ", ".join(sorted(selected)))
    else:
        gate(os.environ.get("SELECTION_RESULT"), {
            job: os.environ.get("SELECT_" + job.upper().replace("-", "_")) for job in CORE
        }, {
            job: os.environ.get("RESULT_" + job.upper().replace("-", "_")) for job in CORE
        }, CORE)
        print("PASS: all selected jobs succeeded; all excluded jobs were skipped")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError) as exc:
        sys.exit(str(exc))
