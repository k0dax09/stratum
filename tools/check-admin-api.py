#!/usr/bin/env python3
"""Validate the foundational HTTP API draft against current core contracts."""
import argparse
import json
import re
from pathlib import Path

from openapi_common import ROUTER_SOURCE, local_refs, registered_router_paths, rust_struct_fields

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "docs/public/api/admin-draft.openapi.json"

# Rollout/recovery and claim/report are intentionally specified separately.
EXPECTED = {
    ("/v1/groups", "get"): "group-reader",
    ("/v1/groups", "post"): "admin",
    ("/v1/devices", "get"): "group-reader",
    ("/v1/devices", "post"): "admin",
    ("/v1/devices/{id}", "get"): "group-reader",
    ("/v1/devices/{id}/key", "delete"): "admin",
    ("/v1/devices/{id}/key/reissue", "post"): "admin",
    ("/v1/invitations", "post"): "admin",
    ("/v1/packages", "get"): "group-reader",
    ("/v1/packages", "put"): "group-writer",
    ("/v1/operators", "post"): "admin",
    ("/v1/tasks", "get"): "group-reader",
    ("/v1/tasks", "post"): "group-writer-or-admin",
    ("/v1/batches/{id}/cancel", "post"): "group-writer",
    ("/v1/events", "get"): "group-reader",
    ("/v1/agent/enroll", "post"): "invitation-holder",
    ("/v1/agent/claim", "post"): "agent",
    ("/v1/agent/tasks/{id}/report", "post"): "agent",
}
DTO = {
    "DeviceSummary": ("api/storage.rs", "DeviceSummary"),
    "GroupInput": ("api/registry.rs", "GroupInput"),
    "DeviceInput": ("api/registry.rs", "DeviceInput"),
    "OperatorInput": ("api/registry.rs", "OperatorInput"),
    "PackageCatalog": ("api/catalog.rs", "PackageCatalog"),
    "TaskDispatch": ("tasks/dispatch.rs", "DispatchInput"),
    "Batch": ("tasks/dispatch.rs", "DispatchResult"),
    "Task": ("api/storage.rs", "TaskSummary"),
    "AuditRecord": ("api/storage.rs", "AuditRecord"),
    "InvitationInput": ("api/enrollment.rs", "InvitationInput"),
    "ReissueInput": ("api/enrollment.rs", "ReissueInput"),
    "EnrollInput": ("api/enrollment.rs", "EnrollInput"),
    "PackagePin": ("contract.rs", "PackagePin"),
    "PackageUpdatePin": ("contract.rs", "PackageUpdatePin"),
    "PackageGroupUpdatePin": ("contract.rs", "PackageGroupUpdatePin"),
    "SnapshotTarget": ("contract.rs", "SnapshotTarget"),
    "SignedScript": ("scripts/contract.rs", "SignedScript"),
    "Assignment": ("contract.rs", "Assignment"),
    "Report": ("contract.rs", "Report"),
}


def static_check(document):
    assert document["openapi"] == "3.1.0"
    actual = {(path, method): op.get("x-stratum-role")
              for path, methods in document["paths"].items()
              for method, op in methods.items()}
    assert actual == EXPECTED, f"foundational route coverage mismatch: {actual}"
    assert set(actual) <= registered_router_paths(ROUTER_SOURCE), "draft route absent from core router"
    assert all(server["url"].startswith("https://") for server in document["servers"])
    ids = []
    for path, methods in document["paths"].items():
        for method, op in methods.items():
            ids.append(op["operationId"])
            assert op["x-stratum-requires-https"] == (
                "conditional" if (path, method) in {
                    ("/v1/tasks", "post"), ("/v1/agent/claim", "post"),
                    ("/v1/agent/tasks/{id}/report", "post"),
                }
                else path == "/v1/agent/enroll")
    assert len(ids) == len(set(ids))
    local_refs(document, document)
    claim = document["paths"]["/v1/agent/claim"]["post"]
    headers = {header["name"] for header in claim["parameters"]}
    core_claim = (ROOT / "core/src/api/task_routes.rs").read_text()
    protocol = (ROOT / "core/src/contract.rs").read_text()
    retry_header = re.search(r'ARTIFACT_RETRY_HEADER: &str = "([^"]+)"', protocol).group(1)
    assert headers == set(re.findall(r'supported\("([^"]+)"\)', core_claim)) | {retry_header}, headers
    assert all(header["schema"]["const"] == "1" and not header["required"]
               and header["in"] == "header" for header in claim["parameters"])
    assert {"204", "400"} <= set(claim["responses"]) and "requestBody" not in claim

    schemas = document["components"]["schemas"]
    for name, (path, dto) in DTO.items():
        fields = rust_struct_fields(ROOT / "core/src" / path, dto)
        assert set(schemas[name]["properties"]) == fields, (name, fields)
        required = fields - ({"expected_devices"} if name == "TaskDispatch" else set())
        assert set(schemas[name]["required"]) == required, name

    core = (ROOT / "core/src/contract.rs").read_text()
    action = core.split("pub enum Action {", 1)[1].split("\n}", 1)[0]
    expected_actions = {re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()
                        for name in re.findall(r"^    ([A-Z][A-Za-z]+)\s*\{", action, re.M)}
    documented = {variant["properties"]["type"]["const"]
                  for variant in schemas["Action"]["oneOf"]}
    assert documented == expected_actions, (documented, expected_actions)
    assert {example["type"] for example in schemas["Action"]["examples"]} == expected_actions
    # Generic dispatch is not artificially constrained to the 64-device
    # managed-module roster. Its conditional rules apply only to each type.
    assert "maxItems" not in schemas["OrdinaryRoster"]


def validate_examples(document, required):
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        if required:
            raise RuntimeError("install jsonschema for draft example validation")
        print("Schema examples skipped: optional jsonschema unavailable")
        return
    components = document["components"]
    schemas = components["schemas"]

    def validator(name):
        return Draft202012Validator({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$ref": f"#/components/schemas/{name}", "components": components,
        })

    count = 0
    for name, schema in schemas.items():
        Draft202012Validator.check_schema(schema)
        for example in schema.get("examples", []):
            validator(name).validate(example)
            count += 1
    dispatch = validator("TaskDispatch")
    assert dispatch.is_valid({"group": "lab", "action": {"type": "inventory"}})
    assert dispatch.is_valid({"group": "lab", "action": {"type": "inventory"},
                              "expected_devices": [f"pc-{n}" for n in range(80)]})
    for action in ({"type": "inventory", "unknown": 1},
                   {"type": "package_check", "package": "../bad"},
                   {"type": "module_status", "id": "probe"},
                   {"type": "package_list_check", "packages": []}):
        assert not dispatch.is_valid({"group": "lab", "action": action}), action
    assert dispatch.is_valid({"group": "lab",
                              "action": {"type": "module_status", "id": "probe"},
                              "expected_devices": ["pc"]})
    assert not dispatch.is_valid({"group": "lab",
                                  "action": {"type": "module_status", "id": "probe"},
                                  "expected_devices": [f"pc-{n}" for n in range(65)]})
    by_type = {example["type"]: example for example in schemas["Action"]["examples"]}
    for kind, roster in (("package_update_exact", ["pc-a"]),
                         ("package_update_group_exact", ["pc-a", "pc-b"])):
        request = {"group": "lab", "action": by_type[kind]}
        assert not dispatch.is_valid(request), kind
        assert dispatch.is_valid({**request, "expected_devices": roster}), kind
    assert not dispatch.is_valid({"group": "lab", "action": by_type["package_update_exact"],
                                  "expected_devices": ["pc-a", "pc-b"]})
    assert validator("Assignment").is_valid({
        "id": 1, "attempt": 1, "lease_until": 100, "action": by_type["inventory"]})
    assert not validator("Assignment").is_valid({
        "id": 1, "attempt": 1, "lease_until": 100, "action": by_type["package_update_group_exact"]})
    assert not validator("Report").is_valid({"attempt": 0, "outcome": "applied", "detail": ""})
    assert not validator("Report").is_valid({"attempt": 1, "outcome": "applied", "detail": "x"*4097})
    assert not validator("InvitationInput").is_valid({
        "device": "pc", "group": "lab", "ttl_seconds": 86401})
    print(f"PASS: {count} schema examples and negative request/roster vectors")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-jsonschema", action="store_true")
    args = parser.parse_args()
    document = json.loads(SPEC.read_text())
    static_check(document)
    print(f"PASS: {len(EXPECTED)} foundational operations, roles, TLS, refs and DTO fields")
    validate_examples(document, args.require_jsonschema)


if __name__ == "__main__":
    main()
