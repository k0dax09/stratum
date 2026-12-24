#!/usr/bin/env python3
"""Check the experimental rollout/recovery draft against current routes and DTOs."""
import argparse
import json
from pathlib import Path

from openapi_common import local_refs, registered_router_paths, rust_struct_fields

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "docs/public/api/rollout-draft.openapi.json"
EXPECTED = {
    ("/v1/rollouts", "get"), ("/v1/rollouts", "post"),
    ("/v1/rollouts/{id}", "get"), ("/v1/rollouts/{id}/stop", "post"),
    ("/v1/rollouts/{id}/stages/{stage}", "get"),
    ("/v1/rollouts/{id}/stages/{stage}/submit", "post"),
    ("/v1/rollouts/{id}/recovery", "get"),
    ("/v1/devices/{id}/recovery-key", "put"),
    ("/v1/rollouts/{id}/recovery/challenges", "post"),
    ("/v1/agent/recovery-proofs", "post"),
    ("/v1/rollouts/{id}/recovery/health-challenges", "post"),
    ("/v1/agent/recovery-health-proofs", "post"),
    ("/v1/rollouts/{id}/recovery/proofs/{task_id}", "get"),
}
DTO = {
    "Stage": "api/rollout_plan.rs",
    "RolloutPlan": "api/rollout_plan.rs",
    "CreateInput": "api/rollout_plan.rs",
    "StopInput": "api/rollout_plan.rs",
    "RolloutView": "api/rollout_plan.rs",
    "RolloutCursor": "api/rollout_plan.rs",
    "RolloutSummary": "api/rollout_plan.rs",
    "RolloutPage": "api/rollout_plan.rs",
    "ApproveInput": "api/rollout_plan/stages.rs",
    "ProbeReceipt": "api/rollout_plan/stages.rs",
    "RecoveryTask": "api/rollout_plan/recovery_view.rs",
    "RecoveryView": "api/rollout_plan/recovery_view.rs",
    "KeyInput": "api/recovery.rs",
    "KeyView": "api/recovery.rs",
    "ChallengeInput": "api/recovery.rs",
    "VerifiedProofView": "api/recovery.rs",
    "Challenge": "recovery/proof.rs",
    "Observation": "recovery/proof.rs",
    "Proof": "recovery/proof.rs",
    "ProofReceipt": "recovery/proof.rs",
    "HealthChallenge": "recovery/health.rs",
    "HealthProof": "recovery/health.rs",
}


def static_check(document):
    assert document["openapi"] == "3.1.0"
    actual = {(route, method) for route, methods in document["paths"].items() for method in methods}
    assert actual == EXPECTED, (actual - EXPECTED, EXPECTED - actual)
    assert actual <= registered_router_paths(ROOT / "core/src/api.rs")
    operations = []
    for path, methods in document["paths"].items():
        for op in methods.values():
            agent_proof = path in {"/v1/agent/recovery-proofs", "/v1/agent/recovery-health-proofs"}
            expected_role = "agent" if agent_proof else "admin"
            assert op["x-stratum-role"] == expected_role
            assert op["x-stratum-requires-https"] == agent_proof
            operations.append(op["operationId"])
    assert len(operations) == len(set(operations))
    local_refs(document, document)
    schemas = document["components"]["schemas"]
    for name, path in DTO.items():
        actual_fields = rust_struct_fields(ROOT / "core/src" / path, name)
        assert set(schemas[name]["properties"]) == actual_fields == set(schemas[name]["required"]), name
    assert schemas["ProofReceipt"]["properties"]["fence_cleared"]["const"] is False
    assert "202" in document["paths"]["/v1/rollouts/{id}/stages/{stage}/submit"]["post"]["responses"]
    # Foundational and rollout drafts together cover the ordinary router.
    # Dedicated managed routes are specified separately.
    admin = json.loads((ROOT / "docs/public/api/admin-draft.openapi.json").read_text())
    registry = {(route, method) for route, methods in admin["paths"].items() for method in methods}
    omitted = registered_router_paths(ROOT / "core/src/api.rs") - actual - registry
    assert not omitted, omitted


def examples(document, required):
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        if required:
            raise RuntimeError("install jsonschema to validate draft examples")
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
    receipt = schemas["ProofReceipt"]["examples"][0]
    assert not validator("ProofReceipt").is_valid({**receipt, "fence_cleared": True})
    proof = schemas["Proof"]["examples"][0]
    assert not validator("Proof").is_valid({**proof, "unknown": 1})
    challenge = {"recovery_nonce": "aa" * 32, "nonce": "bb" * 32,
                 "rollout_id": "r1", "device": "pc-pilot", "task_id": 42,
                 "attempt": 1, "restored_uuid": proof["observation"]["restored_uuid"],
                 "issued_at": 1200, "expires_at": 1320}
    health = {"challenge": challenge, "observation": proof["observation"], "signature": "ab" * 64}
    validator("HealthProof").validate(health)
    assert not validator("HealthProof").is_valid({**health, "unknown": 1})
    assert not validator("HealthChallenge").is_valid({**challenge, "nonce": "0" * 64})
    assert not validator("HealthChallenge").is_valid({**challenge, "attempt": 0})
    observation = proof["observation"]
    for bad in ({**observation, "snapshot_readonly": False},
                {**observation, "rpm_verified": False},
                {**observation, "snapshot_generation": 0},
                {**observation, "restored_uuid": "0" * 32}):
        assert not validator("Observation").is_valid(bad)
    assert not validator("ApproveInput").is_valid({"approve": "all"})
    plan = schemas["RolloutView"]["examples"][0]
    assert not validator("RolloutView").is_valid({**plan, "phase": "stopped"})
    print(f"PASS: {count} rollout schema examples and negative fence/observation vectors")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-jsonschema", action="store_true")
    args = parser.parse_args()
    document = json.loads(SPEC.read_text())
    static_check(document)
    print(f"PASS: {len(EXPECTED)} rollout/recovery operations, roles, refs and DTO fields")
    examples(document, args.require_jsonschema)


if __name__ == "__main__":
    main()
