#!/usr/bin/env python3
"""Verify canonical workspace and historical path compatibility."""
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    aliases = {
        "core/module-sdk": "sdk",
        "core/modules": "modules",
        "core/bin": "cli",
        "core/deploy": "deploy",
        "core/Cargo.lock": "Cargo.lock",
    }
    for old, new in aliases.items():
        link, canonical = ROOT / old, ROOT / new
        if not link.is_symlink() or link.resolve(strict=True) != canonical.resolve(strict=True):
            raise SystemExit(f"FAIL: compatibility alias {old} -> {new}")
    for path in ("Cargo.toml", "core/Cargo.toml"):
        result = json.loads(subprocess.check_output([
            "cargo", "metadata", "--offline", "--locked", "--no-deps",
            "--manifest-path", str(ROOT / path), "--format-version", "1",
        ], cwd=ROOT))
        assert Path(result["workspace_root"]) == ROOT, path
        packages = {item["name"] for item in result["packages"]}
        assert packages == {
            "stratum-core",
            "stratum-module-sdk",
            "stratum-os-release",
            "stratum-service-lease",
            "stratum-capacity-report",
            "stratum-service-health",
            "stratum-package-checklist",
            "stratum-maintenance-readiness",
            "stratum-alt-platform-report",
        }, packages
        assert Path(result["target_directory"]) == ROOT / "core" / "target", path
    print("PASS: canonical Cargo workspace, compatibility paths and preserved build output")


if __name__ == "__main__":
    main()
