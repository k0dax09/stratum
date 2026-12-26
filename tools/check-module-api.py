#!/usr/bin/env python3
"""Check the managed API draft against route names and public wire DTOs."""
import argparse
import json
import re
from pathlib import Path
from openapi_common import ROUTER_SOURCE

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "docs/public/api/modules-draft.openapi.json"
EXPECTED = {
    ("/v1/modules", "get"): "admin",
    ("/v1/modules/revoked", "get"): "admin",
    ("/v1/modules/admissions", "get"): "admin",
    ("/v1/modules/admission-errors", "get"): "admin",
    ("/v1/modules/trust-history", "get"): "admin",
    ("/v1/modules/trust-status", "get"): "group-reader",
    ("/v1/modules/observations", "get"): "group-reader",
    ("/v1/modules/update-candidates", "get"): "admin",
    ("/v1/modules/update-overview", "get"): "admin",
    ("/v1/modules/import", "post"): "admin",
    ("/v1/module-registry/releases", "get"): "admin",
    ("/v1/module-registry/refresh", "post"): "admin",
    ("/v1/module-registry/import", "post"): "admin",
    ("/v1/module-registry/import-preview", "post"): "admin",
    ("/v1/modules/install", "post"): "admin",
    ("/v1/modules/install-preview", "post"): "admin",
    ("/v1/modules/replace", "post"): "admin",
    ("/v1/modules/remove", "post"): "admin",
    ("/v1/modules/status", "post"): "admin",
    ("/v1/modules/invoke", "post"): "admin",
    ("/v1/agent/module-artifacts/{task_id}", "get"): "agent",
    ("/v1/scripts", "get"): "admin",
    ("/v1/scripts/run", "post"): "admin",
    ("/v1/agent/script-artifacts/{task_id}", "get"): "agent",
    ("/v1/tasks", "get"): "group-reader",
}
DTO = {
    "ModuleRelease": ("core/src/modules/bundle/metadata.rs", "Release"),
    "SignedRelease": ("core/src/modules/bundle/metadata.rs", "SignedRelease"),
    "ReleasePin": ("core/src/modules/bundle/receipts.rs", "ReleasePin"),
    "ImportRequest": ("core/src/api/module_import.rs", "ImportInput"),
    "RegistrySelector": ("core/src/modules/registry_index.rs","Selector"),
    "RegistryImportPreview": ("core/src/api/module_registry.rs","RegistryImportPreview"),
    "InstallRequest": ("core/src/api/module_install.rs", "InstallInput"),
    "ModuleInstallPreview": ("core/src/api/module_install.rs", "InstallPreview"),
    "ReplaceRequest": ("core/src/api/module_install.rs", "ReplaceInput"),
    "RemoveRequest": ("core/src/api/module_install.rs", "RemoveInput"),
    "StatusRequest": ("core/src/api/module_install.rs", "StatusInput"),
    "InvokeRequest": ("core/src/api/module_install.rs", "InvokeInput"),
    "ImportReceipt": ("core/src/modules/admission.rs", "Admission"),
    "AdmissionRecord": ("core/src/modules/catalog.rs", "AdmissionRecord"),
    "ClaimedRelease": ("core/src/modules/admission_journal.rs", "ClaimedRelease"),
    "AdmissionErrorEvent": ("core/src/modules/admission_journal.rs", "AdmissionErrorEvent"),
    "AdmissionErrorHistory": ("core/src/modules/admission_journal.rs", "AdmissionErrorHistory"),
    "PolicyHistory": ("core/src/modules/trust_apply.rs", "PolicyHistory"),
    "PolicyEvent": ("core/src/runtime/publisher_policy_document.rs", "PolicyEvent"),
    "ScriptRelease": ("core/src/scripts/contract.rs", "ScriptRelease"),
    "RunScriptRequest": ("core/src/api/script_run.rs", "RunInput"),
    "Batch": ("core/src/tasks/dispatch.rs", "DispatchResult"),
    "Task": ("core/src/api/storage.rs", "TaskSummary"),
    "LatestModuleTask": ("core/src/modules/observation.rs", "LatestModuleTask"),
    "ModuleObservation": ("core/src/modules/observation.rs", "ModuleObservation"),
    "ModuleObservationDevice": ("core/src/modules/observation.rs", "ModuleObservationDevice"),
    "ModuleObservationsResponse": ("core/src/modules/observation.rs", "ModuleObservationsResponse"),
    "ModuleUpdateCandidate": ("core/src/modules/observation/updates.rs", "UpdateCandidate"),
    "ModuleUpdateCandidates": ("core/src/modules/observation/updates.rs", "UpdateResponse"),
    "ModuleUpdateOverviewItem": ("core/src/modules/observation/updates.rs", "UpdateOverviewItem"),
    "ModuleUpdateOverview": ("core/src/modules/observation/updates.rs", "UpdateOverview"),
}

def fields(path, name):
    source = (ROOT / path).read_text()
    match = re.search(rf"\bstruct {name}\s*\{{(.*?)\n\}}", source, re.S)
    if not match:
        raise ValueError(f"DTO missing: {path}:{name}")
    return set(re.findall(r"^\s*(?:pub(?:\([^)]*\))?\s+)?([a-z][a-z0-9_]*):", match.group(1), re.M))

def walk_refs(node, document):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref":
                if not value.startswith("#/"):
                    raise ValueError(f"external ref: {value}")
                target = document
                for part in value[2:].split("/"):
                    target = target[part.replace("~1", "/").replace("~0", "~")]
            else:
                walk_refs(value, document)
    elif isinstance(node, list):
        for item in node:
            walk_refs(item, document)

def static_check(spec):
    assert spec["openapi"] == "3.1.0"
    assert all(server["url"].startswith("https://") for server in spec["servers"])
    assert spec["components"]["securitySchemes"]["bearerAuth"]["scheme"] == "bearer"
    routes = (ROUTER_SOURCE).read_text()
    registered = set(re.findall(r'\.route\(\s*"([^"]+)"\s*,\s*(get|post|put|delete)\(', routes))
    actual = {(path, method): op["x-stratum-role"] for path, methods in spec["paths"].items()
              for method, op in methods.items()}
    assert actual == EXPECTED, f"managed route drift: {actual}"
    assert set(EXPECTED) <= registered, f"schema routes absent from router: {set(EXPECTED)-registered}"
    managed_source = routes.split("fn managed_routes()", 1)[1].split("pub fn router(", 1)[0]
    managed_registered = set(re.findall(r'\.route\(\s*"([^"]+)"\s*,\s*(get|post|put|delete)\(', managed_source))
    # The HTTPS middleware also protects the independent V7 lab service
    # contract; neither draft owns the other's routes.
    service_spec = json.loads((ROOT / "docs/public/api/service-operations-draft.openapi.json").read_text())
    service = {(path, method) for path, methods in service_spec["paths"].items() for method in methods}
    assert not service.intersection(EXPECTED), "overlapping managed drafts"
    assert managed_registered == (set(EXPECTED) - {("/v1/tasks", "get")}) | service, "managed routes added/removed without draft update"
    operations = [op["operationId"] for methods in spec["paths"].values() for op in methods.values()]
    assert len(set(operations)) == len(operations)
    for path, methods in spec["paths"].items():
        for method, op in methods.items():
            assert op["x-stratum-requires-https"] == (path != "/v1/tasks"), (path, method)
    walk_refs(spec, spec)
    schemas = spec["components"]["schemas"]
    for name, (path, dto) in DTO.items():
        wanted = fields(path, dto)
        schema = schemas[name]
        assert set(schema["properties"]) == wanted == set(schema["required"]), (name, wanted)
    service = schemas["ReadReportInput"]
    assert "services" not in service["required"]
    assert service["properties"]["services"]["minItems"] == 1
    assert service["properties"]["services"]["maxItems"] == 4
    assert "service.read" in schemas["ModuleRelease"]["properties"]["permissions"]["items"]["enum"]
    assert schemas["ScriptRelease"]["properties"]["permissions"]["maxItems"] == 0

def validate_examples(spec, required):
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        if required:
            raise RuntimeError("install jsonschema for full draft schema validation")
        print("Schema examples: skipped (optional jsonschema not installed)")
        return
    schemas = spec["components"]["schemas"]
    def validator(name):
        return Draft202012Validator({"$schema": "https://json-schema.org/draft/2020-12/schema",
            "$ref": f"#/components/schemas/{name}", "components": spec["components"]})
    count = 0
    for name, schema in schemas.items():
        Draft202012Validator.check_schema(schema)
        for example in schema.get("examples", []):
            validator(name).validate(example)
            count += 1
    read = {"kind":"read_report", "inventory":False, "os_release":False, "packages":[]}
    good = dict(read, services=["sshd.service"])
    assert validator("ModuleInput").is_valid(good)
    assert validator("ModuleInput").is_valid(dict(read, inventory=True))
    for bad in (read, dict(good, services=[]), dict(good, services=None),
                dict(good, services=["/tmp/evil.service"]),
                dict(good, services=["sshd.service"]*2),
                dict(good, services=["a.service","b.service","c.service","d.service","e.service"])):
        assert not validator("ModuleInput").is_valid(bad), bad
    assert not validator("ScriptInput").is_valid(good)
    print(f"PASS: {count} schema examples + negative service/script vectors (JSON Schema 2020-12)")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-jsonschema", action="store_true")
    args = parser.parse_args()
    spec = json.loads(SPEC.read_text())
    static_check(spec)
    print(f"PASS: {len(EXPECTED)} managed API operations, roles, TLS, refs and DTO fields")
    validate_examples(spec, args.require_jsonschema)

if __name__ == "__main__":
    main()
