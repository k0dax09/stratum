"""Structural compatibility-review regressions. No external registry access."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import api_diff

NAME = "admin-draft.openapi.json"
SCRIPT = Path(__file__).with_name("api_diff.py")


def document():
    return {
        "openapi": "3.1.0",
        "security": [{"bearer": []}],
        "servers": [{"url": "https://fixture.example", "description": "old"}],
        "paths": {
            "/v1/example": {"get": {
                "operationId": "readExample",
                "x-stratum-role": "group-reader", "x-stratum-requires-https": False,
                "parameters": [{"name": "group", "in": "query", "required": True,
                                "schema": {"type": "string"}}],
                "responses": {"200": {"description": "old response", "content": {
                    "application/json": {"schema": {"$ref": "#/components/schemas/Item"}}}}},
            }},
        },
        "components": {
            "schemas": {"Item": {
                "type": "object", "required": ["description", "id"],
                "properties": {"description": {"type": "string"}, "id": {"type": "integer"}},
                "description": "old schema prose",
            }},
            "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
        },
    }


def compare(old, new):
    return api_diff.compare({NAME: old}, {NAME: new})


def op(doc):
    return doc["paths"]["/v1/example"]["get"]


class ApiDiffTest(unittest.TestCase):
    def test_examples_descriptions_and_order_do_not_change_contract(self):
        old = document()
        new = copy.deepcopy(old)
        op(new)["responses"]["200"]["description"] = "better prose"
        new["servers"][0]["description"] = "new prose"
        item = new["components"]["schemas"]["Item"]
        item["description"] = "new schema documentation"
        item["examples"] = [{"id": 1, "description": "example"}]
        item["required"].reverse()
        self.assertEqual(compare(old, new)["changes"], [])

    def test_property_named_description_is_not_an_annotation(self):
        old = document()
        new = copy.deepcopy(old)
        new["components"]["schemas"]["Item"]["properties"]["description"]["type"] = "integer"
        report = compare(old, new)
        self.assertEqual(report["summary"], {"breaking": 0, "needs_review": 2, "additive": 0})
        self.assertEqual({change["field"] for change in report["changes"]},
                         {"schema:Item", "response:200"})

    def test_optional_and_required_parameters_are_different(self):
        old = document()
        new = copy.deepcopy(old)
        op(new)["parameters"].extend([
            {"name": "cursor", "in": "query", "required": False, "schema": {"type": "integer"}},
            {"name": "secret", "in": "header", "required": True, "schema": {"type": "string"}},
        ])
        changes = compare(old, new)["changes"]
        self.assertEqual({c["field"]: c["severity"] for c in changes},
                         {"parameter:query:cursor": "additive", "parameter:header:secret": "breaking"})
        required = copy.deepcopy(new)
        op(required)["parameters"][1]["required"] = True
        self.assertEqual(compare(new, required)["changes"][0]["severity"], "breaking")

    def test_path_parameter_inheritance_and_override(self):
        old = document()
        new = copy.deepcopy(old)
        group = op(new)["parameters"].pop()
        new["paths"]["/v1/example"]["parameters"] = [group]
        self.assertEqual(compare(old, new)["changes"], [])
        op(new)["parameters"] = [{**group, "required": False}]
        self.assertEqual(compare(old, new)["changes"][0]["severity"], "needs_review")

    def test_operation_status_security_and_tls(self):
        old = document()
        new = copy.deepcopy(old)
        op(new)["responses"].pop("200")
        op(new)["responses"]["204"] = {"description": "empty"}
        op(new)["operationId"] = "renamed"
        op(new)["x-stratum-requires-https"] = True
        new["components"]["securitySchemes"]["bearer"]["scheme"] = "basic"
        changes = {c["field"]: c["severity"] for c in compare(old, new)["changes"]}
        self.assertEqual(changes, {
            "response:200": "breaking", "response:204": "needs_review",
            "operationId": "breaking", "x-stratum-requires-https": "needs_review",
            "securityScheme:bearer": "needs_review",
        })
        deleted = copy.deepcopy(new)
        deleted["paths"] = {}
        self.assertEqual(compare(new, deleted)["changes"][0]["severity"], "breaking")

    def test_ref_target_literal_and_order(self):
        old = document()
        new = copy.deepcopy(old)
        item = new["components"]["schemas"]["Item"]
        item["properties"]["id"]["enum"] = [1, 2]
        self.assertEqual(compare(old, new)["summary"]["needs_review"], 2)
        reordered = copy.deepcopy(new)
        reordered["components"]["schemas"]["Item"]["properties"]["id"]["enum"].reverse()
        self.assertEqual(compare(new, reordered)["changes"], [])
        literal = copy.deepcopy(new)
        literal["components"]["schemas"]["Item"]["const"] = {"description": "a"}
        changed = copy.deepcopy(literal)
        changed["components"]["schemas"]["Item"]["const"]["description"] = "b"
        self.assertEqual(compare(literal, changed)["summary"]["needs_review"], 2)

    def test_unsupported_missing_external_and_recursive_refs_fail(self):
        old = document()
        for ref in ("#/components/schemas/Absent", "https://other.example/schema",
                    "#/components/schemas/Item"):
            new = copy.deepcopy(old)
            new["components"]["schemas"]["Item"]["properties"]["id"] = {"$ref": ref}
            with self.assertRaises((ValueError, KeyError)):
                compare(old, new)

    def test_request_body_and_status_header_changes(self):
        old = document()
        new = copy.deepcopy(old)
        op(new)["requestBody"] = {"required": True, "content": {
            "application/json": {"schema": {"type": "object"}}}}
        op(new)["responses"]["200"]["headers"] = {"Cache-Control": {"schema": {"const": "no-store"}}}
        changes = {c["field"]: c["severity"] for c in compare(old, new)["changes"]}
        self.assertEqual(changes, {"requestBody": "breaking", "response:200": "needs_review"})

    def test_cli_strict_additive_and_breaking_result(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before, after = root / "before", root / "after"
            before.mkdir()
            after.mkdir()
            old, new = document(), document()
            op(new)["parameters"].append({"name": "cursor", "in": "query",
                                         "schema": {"type": "integer"}})
            (before / NAME).write_text(json.dumps(old))
            (after / NAME).write_text(json.dumps(new))

            def run(*args):
                return subprocess.run([sys.executable, str(SCRIPT), str(before), str(after), *args],
                                      capture_output=True, text=True, timeout=10)

            self.assertEqual(run("--strict").returncode, 0)
            op(new)["parameters"][-1]["required"] = True
            (after / NAME).write_text(json.dumps(new))
            strict = run("--strict")
            self.assertEqual(strict.returncode, 1)
            self.assertEqual(json.loads(strict.stdout)["summary"]["breaking"], 1)
            self.assertEqual(run().returncode, 0)
            self.assertEqual(run().stdout, run().stdout)
            (after / NAME).write_text("not JSON")
            self.assertEqual(run("--strict").returncode, 2)


if __name__ == "__main__":
    unittest.main()
