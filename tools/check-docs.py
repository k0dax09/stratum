#!/usr/bin/env python3
"""Check current task reference and both README entry points against the repository."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent

def verify(readmes, contract, reference):
    readme_commands = []
    for name, text in readmes.items():
        for link in re.findall(r"\]\(([^)]+)\)", text):
            if link.startswith(("http://", "https://", "#")):
                continue
            path = link.split("#", 1)[0]
            if not (ROOT / path).exists():
                raise ValueError(f"{name}: missing local link {path}")
        readme_commands.append(re.findall(r"```sh\n(.*?)\n```", text, re.S))
    if len(readmes) != 2 or not readme_commands[0] or readme_commands[0] != readme_commands[1]:
        raise ValueError("README build/verification commands differ")
    action = contract.split("pub enum Action {", 1)[1].split("\n}\n", 1)[0]
    variants = re.findall(r"^    ([A-Z][A-Za-z0-9]*)\s*\{", action, re.M)
    types = {re.sub(r"(?<!^)([A-Z])", r"_\1", v).lower() for v in variants}
    table = re.findall(r"^\| `([a-z][a-z0-9_]*)` \|", reference, re.M)
    if not types or types != set(table) or len(table) != len(set(table)):
        raise ValueError(f"Action reference mismatch: missing={sorted(types-set(table))}, extra={sorted(set(table)-types)}")
    return len(types)

def verify_component_links(root):
    """Moved component guides must resolve from their canonical file location."""
    for directory in ("sdk", "modules", "deploy", "tests"):
        for page in (root / directory).rglob("*.md"):
            if any(part in {"target", "node_modules", ".git"} for part in page.relative_to(root).parts):
                continue
            for link in re.findall(r"\]\(([^ )]+)\)", page.read_text()):
                if link.startswith(("http://", "https://", "mailto:", "#", "/")):
                    continue
                path = link.split("#", 1)[0]
                if path and not (page.parent / path).exists():
                    raise ValueError(f"{page.relative_to(root)}: missing relative link {path}")

def main():
    readmes = {name: (ROOT / name).read_text() for name in ("README.md", "README.ru.md")}
    count = verify(readmes, (ROOT / "core/src/contract.rs").read_text(),
                   (ROOT / "docs/api/index.md").read_text())
    verify_component_links(ROOT)
    print(f"PASS: {count} current action types, matching bilingual README commands and local links")

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, IndexError) as exc:
        sys.exit(str(exc))
