#!/usr/bin/env python3
"""Check that all registered HTTP operations are documented by the draft contracts."""
import json
import re
from pathlib import Path

from openapi_common import ROUTER_SOURCE, registered_router_paths

ROOT = Path(__file__).resolve().parents[1]
API = ROOT / "docs/public/api"


def main():
    files = ("admin-draft.openapi.json", "modules-draft.openapi.json", "rollout-draft.openapi.json", "service-operations-draft.openapi.json")
    seen = {}
    for name in files:
        document = json.loads((API / name).read_text())
        for route, methods in document["paths"].items():
            for method, op in methods.items():
                key = route, method
                scope = op["x-stratum-role"], op["x-stratum-requires-https"]
                if key in seen:
                    assert key == ("/v1/tasks", "get"), f"unexpected shared path: {key}"
                    assert seen[key] == scope, f"inconsistent shared role/TLS: {key}"
                seen[key] = scope
    path = ROUTER_SOURCE
    source = path.read_text().split("fn managed_routes()", 1)[1].split("pub fn router(", 1)[0]
    managed = set(re.findall(r'\.route\(\s*"([^"]+)"\s*,\s*(get|post|put|delete)\(', source))
    registered = registered_router_paths(path) | managed
    assert set(seen) == registered, (registered - set(seen), set(seen) - registered)
    print(f"PASS: all {len(registered)} distinct HTTP operations documented, "
          "shared role and transport consistent")


if __name__ == "__main__":
    main()
