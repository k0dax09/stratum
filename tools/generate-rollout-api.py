#!/usr/bin/env python3
"""Generate the experimental rollout/recovery HTTP contract (OpenAPI 3.1)."""
import argparse
import json
from pathlib import Path

from openapi_common import (
    arr, enum, error, integer, json_response, nullable, obj, param, query, ref,
    resp, scalar, schema_closure, string,
)

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs/public/api/rollout-draft.openapi.json"
ADMIN = ROOT / "docs/public/api/admin-draft.openapi.json"


def schemas_for_rollout():
    source = json.loads(ADMIN.read_text())["components"]["schemas"]
    schemas = schema_closure(source, (
        "Error", "Identifier", "ExactPackageName", "ExactPackageVersion",
        "SnapshotId", "SnapshotTarget", "Batch", "Signature",
    ))
    ident = ref("Identifier")
    package = ref("ExactPackageName")
    version = ref("ExactPackageVersion")
    stage = ref("StageName")
    phase = ref("Phase")
    timestamp = nullable(integer())
    names = ("test", "pilot", "production")
    plan = {
        "name": "fixture", "from_version": "1.0-alt1", "version": "2.0-alt1",
        **{name: {"group": name,
                  "targets": [{"device_id": f"pc-{name}", "snapshot_id": byte * 16}]}
           for name, byte in zip(names, ("11", "22", "33"))},
    }
    challenge = {
        "rollout_id": "r1", "task_id": 42, "attempt": 1, "device": "pc-pilot",
        "package": "fixture", "from_version": "1.0-alt1", "target_version": "2.0-alt1",
        "snapshot_id": "22" * 16, "nonce": "aa" * 32, "issued_at": 1000,
        "expires_at": 1300,
    }
    observation = {
        "provider": "btrfs-v1", "package": "fixture", "version": "1.0-alt1",
        "rpm_verified": True, "fsid": "99" * 16, "source_uuid": "11" * 16,
        "snapshot_uuid": "22" * 16, "snapshot_generation": 18,
        "snapshot_change_transaction": 13, "snapshot_creation_transaction": 13,
        "snapshot_readonly": True, "restored_uuid": "33" * 16,
        "restored_parent_uuid": "22" * 16, "boot_id": "55" * 16,
    }
    receipt = {"nonce": challenge["nonce"], "task_id": 42, "attempt": 1,
               "accepted_at": 1100, "fence_cleared": False}
    disposition = enum("not_issued", "issued_live", "uncertain_fenced",
                       "reported_applied", "reported_failed")
    phase_fields = {"phase": phase, "reason": nullable(string(minLength=1, maxLength=256)),
                    "created_at": integer(), "stopped_at": timestamp}
    phase_invariant = [{
        "if": {"properties": {"phase": {"const": "open"}}},
        "then": {"properties": {"reason": {"type": "null"}, "stopped_at": {"type": "null"}}},
        "else": {"properties": {"reason": string(minLength=1, maxLength=256),
                               "stopped_at": integer()}},
    }]
    hex16 = string(pattern="^[0-9a-f]{32}$", **{"not": {"const": "0" * 32}})
    hex32 = string(pattern="^[0-9a-f]{64}$", **{"not": {"const": "0" * 64}})
    u64 = {"type": "integer", "minimum": 1, "maximum": 18446744073709551615}

    schemas.update({
        "StageName": enum(*names),
        "Phase": enum("open", "stopped"),
        "Stage": obj({"group": ident, "targets": arr(ref("SnapshotTarget"), 1, 200, True)}),
        "RolloutPlan": obj({
            "name": package, "from_version": version, "version": version,
            **{name: ref("Stage") for name in names},
        }, description="Canonical immutable plan. Groups, devices and snapshot IDs are distinct "
                       "across all stages; exact source/target versions differ. Server checks roster "
                       "and catalog at creation and again before assigning. Snapshot IDs are receipts, "
                       "not evidence that a real snapshot exists.", examples=[plan]),
        "CreateInput": obj({"id": ident, "plan": ref("RolloutPlan")},
                           examples=[{"id": "r1", "plan": plan}]),
        "StopInput": obj({"reason": string(minLength=1, maxLength=256,
                                          description="Trimmed, at most 256 UTF-8 bytes, no control characters.")},
                         examples=[{"reason": "operator stopped pilot"}]),
        "RolloutView": obj({"id": ident, "plan": ref("RolloutPlan"), **phase_fields},
                           allOf=phase_invariant,
                           examples=[{"id": "r1", "plan": plan, "phase": "open",
                                      "reason": None, "created_at": 1000, "stopped_at": None}]),
        "RolloutCursor": obj({"before_at": integer(), "before_id": ident}),
        "RolloutSummary": obj({"id": ident, "package": package,
                               "from_version": version, "target_version": version, **phase_fields},
                              allOf=phase_invariant,
                              examples=[{"id": "r1", "package": "fixture", "from_version": "1.0-alt1",
                                         "target_version": "2.0-alt1", "phase": "stopped",
                                         "reason": "test stopped", "created_at": 1000, "stopped_at": 1100}]),
        "RolloutPage": obj({"items": arr(ref("RolloutSummary"), 0, 50),
                            "next": nullable(ref("RolloutCursor"))},
                           examples=[{"items": [], "next": None}]),
        "ApproveInput": obj({"approve": stage}, description="Must equal the path stage.",
                            examples=[{"approve": "test"}]),
        "ProbeReceipt": obj({"prior_stage": enum("test", "pilot"),
                             "batch_id": integer(1), "task_ids": arr(integer(1), 1, 200, True),
                             "created_at": integer()}),
        "PendingProbes": obj({
            "state": {"type": "string", "const": "awaiting_fresh_checks"},
            "probes": arr(ref("ProbeReceipt"), 1, 2),
        }, examples=[{"state": "awaiting_fresh_checks", "probes": [
            {"prior_stage": "test", "batch_id": 21, "task_ids": [31], "created_at": 1000}]}]),
        "RecoveryTask": obj({
            "stage": stage, "group": ident, "task_id": integer(1), "device": ident,
            "snapshot_id": ref("SnapshotId"), "package": package, "from_version": version,
            "version": version, "status": enum("queued", "leased", "applied", "failed"),
            "attempt": integer(), "lease_until": timestamp, "disposition": disposition,
        }, description="Stopped rollout task classification. An uncertain fence is not cleared "
                       "by a successful recovery proof.",
           examples=[{"stage": "pilot", "group": "pilot", "task_id": 42, "device": "pc-pilot",
                      "snapshot_id": "22" * 16, "package": "fixture", "from_version": "1.0-alt1",
                      "version": "2.0-alt1", "status": "leased", "attempt": 1,
                      "lease_until": 1000, "disposition": "uncertain_fenced"}]),
        "RecoveryView": obj({"id": ident, "phase": {"const": "stopped"},
                             "tasks": arr(ref("RecoveryTask"), 0, 600)}),
        "RecoveryHex16": hex16,
        "RecoveryHex32": hex32,
        "KeyInput": obj({"public_key": ref("RecoveryHex32")},
                        description="Nonzero lowercase Ed25519 public key, not a private key."),
        "KeyView": obj({"device": ident, "public_key": ref("RecoveryHex32"),
                        "registered_at": integer()}),
        "ChallengeInput": obj({"task_id": integer(1)}, examples=[{"task_id": 42}]),
        "Challenge": obj({
            "rollout_id": ident, "task_id": integer(1), "attempt": integer(1), "device": ident,
            "package": package, "from_version": version, "target_version": version,
            "snapshot_id": ref("RecoveryHex16"), "nonce": ref("RecoveryHex32"),
            "issued_at": integer(), "expires_at": integer(),
        }, description="Bound to the exact uncertain stopped task and provider. New challenge "
                       "valid 300 seconds; exact live reissue reuses nonce. Server verifies time, "
                       "attempt, identity, task and snapshot binding.",
           examples=[challenge]),
        "HealthChallenge": obj({
            "recovery_nonce": ref("RecoveryHex32"), "nonce": ref("RecoveryHex32"),
            "rollout_id": ident, "device": ident, "task_id": integer(1), "attempt": integer(1),
            "restored_uuid": ref("RecoveryHex16"), "issued_at": integer(), "expires_at": integer(),
        }, description="Explicit v6 health challenge bound to a prior verified recovery proof and current enrolled identity. At most 120 seconds; no authorization to release a fence."),
        "HealthProof": obj({"challenge": ref("HealthChallenge"), "observation": ref("Observation"),
                            "signature": ref("Signature")},
                           description="Ed25519 over STRATUM-RECOVERY-HEALTH-V1, NUL, then canonical JSON array [challenge, observation]. Same prior observation except a valid boot ID."),
        "Observation": obj({
            "provider": {"type": "string", "const": "btrfs-v1"},
            "package": package, "version": version,
            "rpm_verified": {"type": "boolean", "const": True},
            "fsid": ref("RecoveryHex16"), "source_uuid": ref("RecoveryHex16"),
            "snapshot_uuid": ref("RecoveryHex16"), "snapshot_generation": u64,
            "snapshot_change_transaction": u64, "snapshot_creation_transaction": u64,
            "snapshot_readonly": {"type": "boolean", "const": True},
            "restored_uuid": ref("RecoveryHex16"), "restored_parent_uuid": ref("RecoveryHex16"),
            "boot_id": ref("RecoveryHex16"),
        }, description="Provider observation must describe expected source version, exact readonly "
                       "snapshot, a distinct restored root and its parent. Generation/transaction "
                       "relationships and semantic equality are checked by the verifier.",
           examples=[observation]),
        "Proof": obj({"challenge": ref("Challenge"), "observation": ref("Observation"),
                      "signature": ref("Signature")},
                     description="Ed25519 signature over STRATUM-RECOVERY-PROOF-V1 followed by "
                                 "NUL and canonical JSON array [challenge, observation]. Use the "
                                 "provider codec; JSON object order in this schema is not signing order.",
                     examples=[{"challenge": challenge, "observation": observation,
                                "signature": "ab" * 64}]),
        "ProofReceipt": obj({
            "nonce": ref("RecoveryHex32"), "task_id": integer(1), "attempt": integer(1),
            "accepted_at": integer(), "fence_cleared": {"type": "boolean", "const": False},
        }, examples=[receipt]),
        "VerifiedProofView": obj({
            "receipt": ref("ProofReceipt"), "device": ident, "package": package,
            "snapshot_id": ref("RecoveryHex16"), "restored_version": version,
            "restored_uuid": ref("RecoveryHex16"), "boot_id": ref("RecoveryHex16"),
            "disposition": {"type": "string", "const": "uncertain_fenced"},
        }, description="Reverified stored proof; does not return the signature or clear the fence.",
           examples=[{"receipt": receipt, "device": "pc-pilot", "package": "fixture",
                      "snapshot_id": "22" * 16, "restored_version": "1.0-alt1",
                      "restored_uuid": "33" * 16, "boot_id": "55" * 16,
                      "disposition": "uncertain_fenced"}]),
    })
    return schemas


def generate():
    responses = {
        "Unauthorized": {**error("Missing or invalid bearer credential."),
                         "headers": {"WWW-Authenticate": {"schema": {"const": "Bearer"}}}},
        "Forbidden": error("Wrong role or device binding."),
        "BadRequest": error("Invalid identifier, approval, payload or proof.", text=True),
        "NotFound": error("Required plan, stage, task, challenge or proof not found."),
        "Conflict": error("Conflicting plan, stage, roster, receipt, challenge or recovery state."),
        "Unavailable": error("Required explicit schema migration not configured."),
        "Internal": error("Internal storage or verification error."),
        "InvalidJson": {"description": "Invalid JSON schema.",
                        "content": {"text/plain": {"schema": string()}}},
        "BodyTooLarge": {"description": "Request body exceeds route size limit.",
                         "content": {"text/plain": {"schema": string()}}},
        "UnsupportedMedia": {"description": "Request must be application/json.",
                             "content": {"text/plain": {"schema": string()}}},
    }

    def operation(id_, description, success, *, params=(), body=None, role="admin", conflict=True,
                  https=False):
        errors = {"400": resp("BadRequest"), "401": resp("Unauthorized"),
                  "403": resp("Forbidden"), "404": resp("NotFound"),
                  "500": resp("Internal"), "503": resp("Unavailable")}
        if conflict:
            errors["409"] = resp("Conflict")
        if body:
            errors.update({"413": resp("BodyTooLarge"), "415": resp("UnsupportedMedia"),
                           "422": resp("InvalidJson")})
        result = {
            "operationId": id_, "description": description, "x-stratum-role": role,
            "x-stratum-requires-https": https, "responses": {**success, **errors},
        }
        if params:
            result["parameters"] = list(params)
        if body:
            result["requestBody"] = {
                "required": True, "content": {"application/json": {"schema": ref(body)}}}
        return result

    def success(code, description, schema):
        return {str(code): json_response(description, ref(schema))}

    rid = param("RolloutId")
    sid = param("Stage")
    device = param("DeviceId")
    task = param("TaskId")
    paths = {
        "/v1/rollouts": {
            "get": operation("listRollouts", "Schema v2+. Up to 50 plans ordered newest first, "
                             "then ID ascending; both cursor fields must be supplied together.",
                             success(200, "Page of plans.", "RolloutPage"),
                             params=(query("before_at", integer()), query("before_id", ref("Identifier"))),
                             conflict=False),
            "post": operation("createRollout", "Schema v2+. Immutable exact-version plan with frozen "
                              "group roster and snapshot receipts. Creates no tasks; exact ID/plan replay "
                              "returns existing plan, different payload conflicts. Body limit 128 KiB.",
                              {**success(201, "Plan created.", "RolloutView"),
                               **success(200, "Exact plan replay.", "RolloutView")},
                              body="CreateInput"),
        },
        "/v1/rollouts/{id}": {
            "get": operation("getRollout", "Schema v2+. Read immutable plan and current phase.",
                             success(200, "Plan view.", "RolloutView"), params=(rid,), conflict=False),
        },
        "/v1/rollouts/{id}/stop": {
            "post": operation("stopRollout", "Schema v2+. Stop irreversibly; queued never-issued update "
                              "tasks cancelled in v3+, outstanding read-only probes stopped in v4+. "
                              "Issued update does not become physically cancelled. First reason retained.",
                              success(200, "Stopped plan or exact stop replay.", "RolloutView"),
                              params=(rid,), body="StopInput", conflict=False),
        },
        "/v1/rollouts/{id}/stages/{stage}": {
            "get": operation("getStageReceipt", "Schema v3+. Pilot/production require v4. "
                             "Returns exact stored stage batch receipt, 404 when not yet submitted.",
                             success(200, "Stored stage receipt.", "Batch"), params=(rid, sid),
                             conflict=False),
        },
        "/v1/rollouts/{id}/stages/{stage}/submit": {
            "post": operation("submitStage", "Schema v3 test, v4 pilot/production. Explicit approval "
                              "must match stage and plan open. Exact roster, catalog and heartbeat "
                              "(last 120s) required; predecessor confirmed exact version. "
                              "Fresh predecessor read-only probes can return 202 with receipts; "
                              "recheck until confirmed within their 120s window. Receipt is queue "
                              "acceptance, not completion; does not perform rollback.",
                              {**success(201, "Stage batch dispatched.", "Batch"),
                               **success(200, "Exact prior stage receipt.", "Batch"),
                               **success(202, "Awaiting fresh checks.", "PendingProbes")},
                              params=(rid, sid), body="ApproveInput"),
        },
        "/v1/rollouts/{id}/recovery": {
            "get": operation("getRecoveryView", "Schema v3+, stopped plan only. Read task dispositions "
                             "including never issued, live issued, uncertain fenced and reported result; "
                             "does not verify physical recovery or authorize a new attempt.",
                             success(200, "Stopped-plan recovery view.", "RecoveryView"), params=(rid,)),
        },
        "/v1/devices/{id}/recovery-key": {
            "put": operation("registerRecoveryProviderKey", "Schema v5–v6. Pin unique public key for active "
                             "device; identical replay preserves timestamp. Key replacement/reuse or "
                             "missing active agent conflicts. Neither verifies snapshot nor clears fence.",
                             {**success(201, "Key registered.", "KeyView"),
                              **success(200, "Identical key already pinned.", "KeyView")},
                             params=(device,), body="KeyInput"),
        },
        "/v1/rollouts/{id}/recovery/challenges": {
            "post": operation("issueRecoveryChallenge", "Schema v5–v6. Require exact uncertain stopped "
                              "task, active agent and pinned provider key. New 300-second nonce or exact "
                              "still-live replay; expired challenge can be renewed. Never changes fence.",
                              {**success(201, "Challenge issued.", "Challenge"),
                               **success(200, "Current live challenge replay.", "Challenge")},
                              params=(rid,), body="ChallengeInput"),
        },
        "/v1/rollouts/{id}/recovery/health-challenges": {
            "post": operation("issueRecoveryHealthChallenge", "Explicit v6 only. Admin revalidates prior exact proof, uncertain stopped task and unique active enrolment. Fresh 120-second nonce or current live replay, rejected after a verified health receipt.",
                              {**success(201, "Health challenge issued.", "HealthChallenge"),
                               **success(200, "Exact still-live health challenge.", "HealthChallenge")},
                              params=(rid,), body="ChallengeInput"),
        },
        "/v1/agent/recovery-health-proofs": {
            "post": operation("acceptRecoveryHealthProof", "Explicit v6 only. Actual HTTPS, exact active agent and enrolment pinned at issue, fresh nonce, prior signature and exact restored-root observation. Receipt is one-use and always fence_cleared=false. The stock agent submits a separately signed proof once, with an explicit grant and pinned CA.",
                              success(201, "Health proof accepted; fence retained.", "ProofReceipt"),
                              body="HealthProof", role="agent", https=True),
        },
        "/v1/agent/recovery-proofs": {
            "post": operation("acceptRecoveryProof", "Schema v5–v6. Only the active agent for the bound "
                              "task; verify exact current challenge, provider signature, time and "
                              "semantic restoration observation. Successful receipt always "
                              "fence_cleared=false, proof replay conflicts. Actual HTTPS is mandatory "
                              "before authorization or body parsing; stock agent uses a pinned CA.",
                              success(201, "Recovery proof accepted without fence clearance.", "ProofReceipt"),
                              body="Proof", role="agent", https=True),
        },
        "/v1/rollouts/{id}/recovery/proofs/{task_id}": {
            "get": operation("inspectRecoveryProof", "Schema v5–v6. Read previously accepted proof after "
                             "reverification using stored acceptance time, provider key and current "
                             "exact uncertain task. Does not expose signature or permit new work.",
                             success(200, "Verified recovery receipt.", "VerifiedProofView"), params=(rid, task)),
        },
    }
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Stratum experimental rollout and recovery API (draft)",
            "version": "0.1.0-draft",
            "description": "Current explicit schema v2–v6 rollout and recovery protocol, not a "
                           "production snapshot or rollback provider. No operation clears the recovery "
                           "fence. Use configured HTTPS; ordinary developer HTTP is restricted to "
                           "loopback. Examples are illustrative, not actual snapshots or signatures.",
        },
        "servers": [{"url": "https://stratum.example:8092",
                     "description": "Configured HTTPS server and pinned CA."}],
        "security": [{"bearerAuth": []}],
        "paths": paths,
        "components": {
            "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer",
                                              "bearerFormat": "64 hex characters",
                                              "description": "Send exactly one Authorization field; repetition returns 401."}},
            "parameters": {
                "RolloutId": {"name": "id", "in": "path", "required": True, "schema": ref("Identifier")},
                "Stage": {"name": "stage", "in": "path", "required": True, "schema": ref("StageName")},
                "DeviceId": {"name": "id", "in": "path", "required": True, "schema": ref("Identifier")},
                "TaskId": {"name": "task_id", "in": "path", "required": True, "schema": integer(1)},
            },
            "responses": responses,
            "schemas": schemas_for_rollout(),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    generated = json.dumps(generate(), indent=2, ensure_ascii=False) + "\n"
    if args.check:
        if OUT.read_text() != generated:
            raise SystemExit("rollout-draft.openapi.json is stale; regenerate with tools/generate-rollout-api.py")
        print("PASS: generated rollout API draft is current")
    else:
        OUT.write_text(generated)
        print(OUT.relative_to(ROOT))


if __name__ == "__main__":
    main()
