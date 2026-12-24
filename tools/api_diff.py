#!/usr/bin/env python3
"""Conservative, deterministic local OpenAPI change review.

This is a structural review aid, not a proof of backwards compatibility.
No service or registry is contacted.
"""

import argparse
import json
from pathlib import Path
import sys

from openapi_common import resolve_reference

FILES = ("admin-draft.openapi.json", "modules-draft.openapi.json",
         "rollout-draft.openapi.json", "service-operations-draft.openapi.json")
METHODS = frozenset(("get", "post", "put", "patch", "delete", "head", "options", "trace"))
ANNOTATIONS = frozenset(("description", "summary", "title", "example", "examples", "externalDocs"))
SCHEMA_MAPS = frozenset(("properties", "patternProperties", "$defs", "definitions",
                         "dependentSchemas", "dependentRequired", "headers", "content"))
LITERALS = frozenset(("const", "default"))
UNORDERED = frozenset(("required", "enum", "allOf", "anyOf", "oneOf", "type"))


def sort_key(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def normalize(value, document, stack=()):
    """Resolve local refs and ignore non-contract annotations.

    Preserve actual schema property names and literal JSON values. Recursion
    is rejected rather than producing an incomplete comparison.
    """
    if isinstance(value, list):
        return [normalize(item, document, stack) for item in value]
    if not isinstance(value, dict):
        return value
    if "$ref" in value:
        path = value["$ref"]
        if not isinstance(path, str) or path in stack:
            raise ValueError(f"unsupported recursive/invalid reference: {path}")
        resolved = normalize(resolve_reference(path, document), document, (*stack, path))
        siblings = {key: item for key, item in value.items()
                    if key != "$ref" and key not in ANNOTATIONS}
        if not siblings:
            return resolved
        # JSON Schema 2020-12 applies sibling keywords as well as the ref.
        return {"resolved": resolved, "siblings": normalize(siblings, document, stack)}
    result = {}
    for key, item in value.items():
        if key in ANNOTATIONS:
            continue
        if key in LITERALS:
            result[key] = item
        elif key == "enum" and isinstance(item, list):
            result[key] = sorted(item, key=sort_key)
        elif key in SCHEMA_MAPS and isinstance(item, dict):
            result[key] = {name: normalize(element, document, stack)
                           for name, element in item.items()}
        else:
            normalized = normalize(item, document, stack)
            if key in UNORDERED and isinstance(normalized, list):
                normalized = sorted(normalized, key=sort_key)
            result[key] = normalized
    return result


def parameter_map(path_item, operation, document):
    result = {}
    for entries in (path_item.get("parameters", []), operation.get("parameters", [])):
        layer = {}
        for raw in entries:
            parameter = normalize(raw, document)
            key = parameter["in"], parameter["name"]
            if key in layer:
                raise ValueError(f"duplicate parameter: {key}")
            layer[key] = parameter
        result.update(layer)  # operation-level override is legal
    return result


def operations(document):
    for route, path_item in document.get("paths", {}).items():
        if "$ref" in path_item:
            raise ValueError(f"path-item references are unsupported: {route}")
        for method, operation in path_item.items():
            if method in METHODS:
                yield (route, method), (path_item, operation)


def read_snapshot(path):
    if not path.is_dir():
        raise ValueError(f"snapshot directory missing: {path}")
    result = {}
    for name in FILES:
        file = path / name
        if file.is_file():
            document = json.loads(file.read_text())
            if (not isinstance(document, dict) or
                    not isinstance(document.get("openapi"), str) or
                    not document["openapi"].startswith("3.1.") or
                    not isinstance(document.get("paths"), dict)):
                raise ValueError(f"expected OpenAPI 3.1 paths: {file}")
            result[name] = document
    if not result:
        raise ValueError(f"no recognized draft files: {path}")
    return result


def operation_changes(filename, key, old, new, before, after, record):
    route, method = key
    subject = f"{method.upper()} {route}"
    old_path, a = old
    new_path, b = new

    def add(severity, field, detail):
        record(filename, subject, severity, field, detail)

    if a.get("operationId") != b.get("operationId"):
        add("breaking", "operationId", "generated client operation name changed")
    for name in ("x-stratum-role", "x-stratum-requires-https"):
        if a.get(name) != b.get(name):
            add("needs_review", name, "authorization or transport rule changed")
    auth_a = a.get("security", before.get("security", []))
    auth_b = b.get("security", after.get("security", []))

    def security_key(value):
        return sorted(({key: sorted(scopes) for key, scopes in alt.items()}
                       for alt in value), key=sort_key)

    if security_key(auth_a) != security_key(auth_b):
        add("needs_review", "security", "credential requirements changed")

    pa, pb = parameter_map(old_path, a, before), parameter_map(new_path, b, after)
    for param_key in sorted(pa.keys() | pb.keys()):
        label = f"parameter:{param_key[0]}:{param_key[1]}"
        if param_key not in pb:
            add("needs_review", label, "parameter removed")
        elif param_key not in pa:
            add("breaking" if pb[param_key].get("required", False) else "additive",
                label, "parameter added")
        else:
            old_p, new_p = pa[param_key], pb[param_key]
            if not old_p.get("required", False) and new_p.get("required", False):
                add("breaking", label, "optional parameter became required")
            elif old_p != new_p:
                add("needs_review", label, "parameter contract changed")

    old_body = a.get("requestBody")
    new_body = b.get("requestBody")
    if old_body is None and new_body is not None:
        body = normalize(new_body, after)
        add("breaking" if body.get("required", False) else "additive",
            "requestBody", "body added")
    elif old_body is not None and new_body is None:
        add("breaking", "requestBody", "body removed")
    elif old_body is not None:
        body_a, body_b = normalize(old_body, before), normalize(new_body, after)
        if not body_a.get("required", False) and body_b.get("required", False):
            add("breaking", "requestBody", "optional body became required")
        elif body_a != body_b:
            add("needs_review", "requestBody", "request body contract changed")

    ra, rb = a.get("responses", {}), b.get("responses", {})
    for status in sorted(ra.keys() | rb.keys()):
        label = f"response:{status}"
        if status not in rb:
            add("breaking", label, "response status removed")
        elif status not in ra:
            add("needs_review", label, "response status added; clients may need handling")
        elif normalize(ra[status], before) != normalize(rb[status], after):
            add("needs_review", label, "response body, header or media contract changed")


def compare(before, after):
    changes = []

    def record(filename, operation, severity, field, detail):
        changes.append({"document": filename, "operation": operation, "severity": severity,
                        "field": field, "detail": detail})

    for filename in sorted(before.keys() | after.keys()):
        old_document, new_document = before.get(filename, {}), after.get(filename, {})
        old_ops, new_ops = dict(operations(old_document)), dict(operations(new_document))
        for route, method in sorted(old_ops.keys() | new_ops.keys()):
            key = route, method
            subject = f"{method.upper()} {route}"
            if key not in new_ops:
                record(filename, subject, "breaking", "operation", "route removed")
            elif key not in old_ops:
                record(filename, subject, "additive", "operation", "route added")
            else:
                operation_changes(filename, key, old_ops[key], new_ops[key],
                                  old_document, new_document, record)

        if old_document and new_document:
            if normalize(old_document.get("servers", []), old_document) != normalize(
                    new_document.get("servers", []), new_document):
                record(filename, "", "needs_review", "servers", "documented server endpoints changed")
            old_security = old_document.get("components", {}).get("securitySchemes", {})
            new_security = new_document.get("components", {}).get("securitySchemes", {})
            for name in sorted(old_security.keys() | new_security.keys()):
                if name not in new_security:
                    record(filename, "", "breaking", f"securityScheme:{name}", "credential scheme removed")
                elif name not in old_security:
                    record(filename, "", "additive", f"securityScheme:{name}", "credential scheme added")
                elif normalize(old_security[name], old_document) != normalize(new_security[name], new_document):
                    record(filename, "", "needs_review", f"securityScheme:{name}", "credential scheme changed")
        old_schemas = old_document.get("components", {}).get("schemas", {})
        new_schemas = new_document.get("components", {}).get("schemas", {})
        for name in sorted(old_schemas.keys() | new_schemas.keys()):
            field = f"schema:{name}"
            if name not in new_schemas:
                record(filename, "", "needs_review", field, "schema component removed")
            elif name not in old_schemas:
                record(filename, "", "additive", field, "schema component added")
            elif normalize(old_schemas[name], old_document) != normalize(new_schemas[name], new_document):
                record(filename, "", "needs_review", field, "schema component changed")
        # Validate references and recursion even for newly introduced or
        # removed operations/components, not only intersecting ones.
        for document in (old_document, new_document):
            for _, (path_item, operation) in operations(document):
                parameter_map(path_item, operation, document)
                for body in ("requestBody", "responses"):
                    normalize(operation.get(body, {}), document)
            for section in ("schemas", "responses", "parameters", "requestBodies",
                            "headers", "securitySchemes"):
                for component in document.get("components", {}).get(section, {}).values():
                    normalize(component, document)

    changes.sort(key=lambda entry: (entry["document"], entry["operation"], entry["field"], entry["severity"]))
    summary = {severity: sum(item["severity"] == severity for item in changes)
               for severity in ("breaking", "needs_review", "additive")}
    return {"summary": summary, "changes": changes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="directory containing previous API drafts")
    parser.add_argument("candidate", type=Path, help="directory containing candidate API drafts")
    parser.add_argument("--strict", action="store_true", help="exit 1 on breaking/review changes")
    args = parser.parse_args()
    try:
        report = compare(read_snapshot(args.baseline), read_snapshot(args.candidate))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError) as error:
        print(f"API comparison failed: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return int(args.strict and bool(report["summary"]["breaking"] or report["summary"]["needs_review"]))


if __name__ == "__main__":
    sys.exit(main())
