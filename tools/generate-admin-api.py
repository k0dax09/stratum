#!/usr/bin/env python3
"""Generate the foundational Stratum HTTP interface draft (OpenAPI 3.1)."""
import argparse
import json
from pathlib import Path

from openapi_common import (
    arr, enum, error, integer, json_response, nullable, obj, param, query, ref,
    resp, scalar, schema_closure, string,
)

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs/public/api/admin-draft.openapi.json"
MANAGED = ROOT / "docs/public/api/modules-draft.openapi.json"


def shared_schemas(names):
    """Copy exactly the managed DTOs needed by generic dispatch."""
    source = json.loads(MANAGED.read_text())["components"]["schemas"]
    return schema_closure(source, names)


def action(kind, **fields):
    return obj({"type": {"type": "string", "const": kind}, **fields})


def roster_condition(kinds, roster):
    return {
        "if": {"properties": {"action": {"properties": {"type": {"enum": kinds}}}},
               "required": ["action"]},
        "then": {"properties": {"expected_devices": roster},
                 "required": ["expected_devices"]},
    }


def schemas_for_admin():
    schemas = shared_schemas(("Identifier", "ModuleId", "PackageName", "RpmVersion",
                              "SignedRelease", "ReleasePin", "ModuleInput",
                              "ScriptRelease", "ScriptInput", "Signature"))
    identifier = ref("Identifier")
    token = ref("Token")
    at = nullable(integer())
    last_seen = {**at, "description": "Persisted heartbeat; idle polls coalesce writes for up to 10 seconds, while issued leases and accepted reports update exact time. Not a live connectivity guarantee."}
    schemas.update({
        "Error": obj({"error": string(minLength=1)}),
        "Token": string(pattern="^[0-9A-Fa-f]{64}$",
                        description="64 hex characters; credentials are never public examples."),
        "GroupList": arr(identifier, unique=True),
        "GroupInput": obj({"id": identifier}, examples=[{"id": "lab"}]),
        "DeviceInput": obj({"id": identifier, "group": identifier, "token": token},
                           description="Administrator supplies a fresh unique device credential."),
        "OperatorInput": obj({"id": identifier, "group": identifier, "token": token,
                              "role": enum("operator", "viewer")}),
        "DeviceSummary": obj({"id": identifier, "last_seen_at": last_seen},
                             examples=[{"id": "pc-a", "last_seen_at": None}]),
        "DeviceList": arr(ref("DeviceSummary")),
        "DeviceDetail": obj({
            "id": identifier, "group": identifier, "last_seen_at": last_seen,
            "last_known_os": nullable(string(
                description="Stored successful OS report detail, not an authoritative live reading.")),
            "last_inventory": {
                "description": "Parsed JSON from the latest applied inventory task, or null. "
                               "The server does not require an object or validate every field.",
            },
        }, examples=[{"id": "pc-a", "group": "lab", "last_seen_at": None,
                      "last_known_os": None, "last_inventory": None}]),
        "PackageCatalog": obj({"packages": arr(ref("PackageName"), 0, 8, True)},
                              examples=[{"packages": ["bash", "coreutils"]}],
                              description="Sorted unique names, at most eight. Empty clears the group list."),
        "InvitationInput": obj({"device": identifier, "group": identifier,
                                "ttl_seconds": integer(1, 86400)},
                               examples=[{"device": "pc-a", "group": "lab", "ttl_seconds": 600}]),
        "ReissueInput": obj({"ttl_seconds": integer(1, 86400)},
                            examples=[{"ttl_seconds": 600}]),
        "Invitation": obj({"token": token}, description="Confidential one-time enrollment token."),
        "EnrollInput": obj({"token": token}, description="New device credential supplied by the agent."),
        "SignedScript": obj({"script": ref("ScriptRelease"), "signature": ref("Signature")}),
        "OrdinaryRoster": arr(identifier, 1, unique=True),
        "PackagePin": obj({"name": ref("ExactPackageName"), "version": ref("ExactPackageVersion")}),
        "ExactPackageName": string(pattern="^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,126}[A-Za-z0-9])?$"),
        "ExactPackageVersion": string(pattern="^[A-Za-z0-9][A-Za-z0-9._+:~-]{0,127}$"),
        "SnapshotId": string(pattern="^[0-9A-Fa-f]{32}$"),
        "SnapshotTarget": obj({"device_id": identifier, "snapshot_id": ref("SnapshotId")}),
        "PackageUpdatePin": obj({
            "name": ref("ExactPackageName"), "from_version": ref("ExactPackageVersion"),
            "version": ref("ExactPackageVersion"), "snapshot_id": ref("SnapshotId"),
        }, description="From and target versions must differ; snapshot receipt must be exact."),
        "PackageGroupUpdatePin": obj({
            "name": ref("ExactPackageName"), "from_version": ref("ExactPackageVersion"),
            "version": ref("ExactPackageVersion"), "targets": arr(ref("SnapshotTarget"), 1, 200, True),
        }, description="Device IDs and snapshot IDs (case-insensitive) must be unique; "
                       "device targets must match the exact group roster."),
    })
    module_id = ref("ModuleId")
    release = ref("SignedRelease")
    pin = ref("ReleasePin")
    packages = arr(ref("PackageName"), 1, 8, True)
    variants = [
        action("module_install", release=release),
        action("module_replace", release=release, previous=pin, restore=scalar("boolean")),
        action("module_remove", id=module_id, previous=pin),
        action("module_status", id=module_id),
        action("module_invoke", release=release, input=ref("ModuleInput")),
        action("script_run", script=ref("SignedScript"), input=ref("ScriptInput")),
        action("device_label", label=string(minLength=1, maxLength=80,
                                            description="Maximum 80 UTF-8 bytes, no control characters, not blank.")),
        action("os_release"),
        action("inventory"),
        action("package_check", package=ref("PackageName")),
        action("package_assess", package=ref("PackageName"), desired_version=ref("RpmVersion")),
        action("package_list_check", packages=packages),
        action("package_list_install", packages=packages),
        action("package_list_install_exact", packages=arr(ref("PackagePin"), 1, 8, True)),
        action("package_update_exact", update=ref("PackageUpdatePin")),
        action("package_update_group_exact", update=ref("PackageGroupUpdatePin")),
    ]
    # These signatures and digests are illustrative syntax only, not valid
    # signed artifacts or credentials.
    signed_example = {
        "release": schemas["ModuleRelease"]["examples"][0], "signature": "cd" * 64,
    }
    script_example = {
        "script": {"id": "probe-script", "version": "1.0.0", "engine": "bash",
                   "schema": "ping", "publisher": "lab", "author": "Example",
                   "license": "Apache-2.0", "permissions": [], "size": 64, "sha256": "ab" * 32},
        "signature": "ef" * 64,
    }
    previous = {"version": "3.0.0", "sha256": "ef" * 32}
    update = {"name": "bash", "from_version": "5.2.14-alt1", "version": "5.2.15-alt1"}
    schemas["Action"] = {
        "oneOf": variants,
        "description": "All current typed task actions. The server additionally checks cross-field "
                       "constraints, signature/catalog trust, permissions, exact group contents and "
                       "agent compatibility. A schema-valid request does not authorize execution. "
                       "Example signatures and digests are illustrative, not usable artifacts.",
        "examples": [
            {"type": "module_install", "release": signed_example},
            {"type": "module_replace", "release": signed_example, "previous": previous, "restore": False},
            {"type": "module_remove", "id": "probe", "previous": previous},
            {"type": "module_status", "id": "probe"},
            {"type": "module_invoke", "release": signed_example,
             "input": {"kind": "read_report", "inventory": True, "os_release": False, "packages": []}},
            {"type": "script_run", "script": script_example, "input": {"kind": "ping"}},
            {"type": "device_label", "label": "Class A"},
            {"type": "os_release"},
            {"type": "inventory"},
            {"type": "package_check", "package": "bash"},
            {"type": "package_assess", "package": "bash", "desired_version": "5.2.15-alt1"},
            {"type": "package_list_check", "packages": ["bash"]},
            {"type": "package_list_install", "packages": ["bash"]},
            {"type": "package_list_install_exact", "packages": [{"name": "bash", "version": "5.2.15-alt1"}]},
            {"type": "package_update_exact", "update": {**update, "snapshot_id": "11" * 16}},
            {"type": "package_update_group_exact", "update": {
                **update, "targets": [{"device_id": "pc-a", "snapshot_id": "11" * 16},
                                     {"device_id": "pc-b", "snapshot_id": "22" * 16}]}},
        ],
    }
    fields = {"group": identifier, "action": ref("Action"),
              "expected_devices": nullable(ref("OrdinaryRoster"))}
    managed_kinds = [variant["properties"]["type"]["const"] for variant in variants[:6]]
    schemas["TaskDispatch"] = obj(
        fields, ["group", "action"],
        description="Omitted/null roster means use current group only for ordinary actions. "
                    "When supplied, it must equal the current group (order-independent), "
                    "or the original batch on idempotent retry. Managed actions and exact update "
                    "require an explicit roster. Typed package lists must match group catalog.",
        allOf=[
            roster_condition(managed_kinds, arr(identifier, 1, 64, True)),
            roster_condition(["package_update_exact"], arr(identifier, 1, 1, True)),
            roster_condition(["package_update_group_exact"], arr(identifier, 1, 200, True)),
        ],
        examples=[
            {"group": "lab", "action": {"type": "inventory"}},
            {"group": "lab", "action": {"type": "package_check", "package": "bash"},
             "expected_devices": ["pc-a"]},
            {"group": "lab", "action": {"type": "module_status", "id": "probe"},
             "expected_devices": ["pc-a"]},
        ],
    )
    # Retain the original small package-check schema for earlier draft clients.
    schemas["PackageDispatch"] = obj(
        {**fields, "action": action("package_check", package=ref("PackageName"))},
        ["group", "action"])
    schemas.update({
        "Batch": obj({"batch_id": integer(1), "task_ids": arr(integer(1), 1, unique=True)},
                     examples=[{"batch_id": 42, "task_ids": [51]}]),
        "Task": obj({
            "id": integer(1), "batch_id": integer(1), "device": identifier,
            "action": {"type": "object", "required": ["type"],
                       "properties": {"type": string()}, "additionalProperties": True,
                       "description": "Stored typed action projected per device; group update "
                                      "becomes a single-device exact update. See Action."},
            "status": enum("queued", "leased", "applied", "failed"),
            "attempt": integer(), "lease_until": at,
            "detail": nullable(string(description="Raw report string or null; may encode typed JSON.")),
        }, examples=[{
            "id": 51, "batch_id": 42, "device": "pc-a", "action": {"type": "inventory"},
            "status": "failed", "attempt": 0, "lease_until": None,
            "detail": "cancelled before first claim",
        }]),
        "TaskList": arr(ref("Task"), 0, 200),
        "AuditRecord": obj({"id": integer(1), "actor": string(), "event": string(),
                            "object": string(), "attempt": nullable(integer()), "at": integer()},
                           examples=[{"id": 1, "actor": "admin", "event": "group.created",
                                      "object": "lab", "attempt": None, "at": 123}]),
        "AuditList": arr(ref("AuditRecord"), 0, 200),
        "AssignedAction": {
            "allOf": [ref("Action"),
                      {"not": {"properties": {"type": {"const": "package_update_group_exact"}}}}],
            "description": "A single device's action. Aggregate update targets are projected "
                           "to package_update_exact, never shared with other devices.",
        },
        "Assignment": obj({"id": integer(1), "attempt": integer(1), "lease_until": integer(),
                           "action": ref("AssignedAction")},
                          examples=[{"id": 51, "attempt": 1, "lease_until": 130,
                                     "action": {"type": "inventory"}}]),
        "Report": obj({"attempt": integer(1), "outcome": enum("applied", "failed"),
                       "detail": string(maxLength=4096,
                           description="At most 4096 UTF-8 bytes, raw text or typed JSON string. "
                                       "Successful managed receipts also undergo action-specific validation.")},
                      examples=[{"attempt": 1, "outcome": "failed", "detail": "fixture error"}]),
    })
    return schemas


def generate():
    schemas = schemas_for_admin()
    responses = {
        "Unauthorized": {**error("Missing or invalid bearer credential."),
                         "headers": {"WWW-Authenticate": {"schema": {"const": "Bearer"}}}},
        "Forbidden": error("Role, group scope or HTTPS transport denied."),
        "BadRequest": error("Invalid request, identifier, query or payload.", text=True),
        "NotFound": error("Requested group, device, batch or catalog entry not found."),
        "Conflict": error("Conflicting identifier, credential, roster, catalog, or current state."),
        "Unavailable": error("Required catalog or runtime data unavailable."),
        "Internal": error("Internal storage or verification error."),
        "InvalidJson": {"description": "JSON does not deserialize to the declared request.",
                        "content": {"text/plain": {"schema": string()}}},
        "BodyTooLarge": {"description": "Request exceeds its body limit.",
                         "content": {"text/plain": {"schema": string()}}},
        "UnsupportedMedia": {"description": "Request must be application/json.",
                             "content": {"text/plain": {"schema": string()}}},
    }
    invitation_response = json_response("Confidential invitation created.", ref("Invitation"))
    invitation_response["headers"] = {"Cache-Control": {"schema": {"const": "no-store"}}}

    def operation(id_, role, description, success, *, params=(), body=None, errors=(),
                  https=False):
        status = {**success, "401": resp("Unauthorized"), "403": resp("Forbidden"),
                  "500": resp("Internal")}
        if body:
            status.update({"413": resp("BodyTooLarge"), "415": resp("UnsupportedMedia"),
                           "422": resp("InvalidJson")})
        status.update({str(code): resp(name) for code, name in errors})
        result = {
            "operationId": id_, "description": description, "x-stratum-role": role,
            "x-stratum-requires-https": https, "responses": status,
        }
        if params:
            result["parameters"] = list(params)
        if body:
            result["requestBody"] = {
                "required": True, "content": {"application/json": {"schema": ref(body)}}}
        return result

    group = param("Group")
    device = param("DeviceId")
    batch = param("BatchId")
    bad = (400, "BadRequest")
    missing = (404, "NotFound")
    conflict = (409, "Conflict")
    unavailable = (503, "Unavailable")

    def read(id_, description, schema, *, params=(), errors=(bad, missing)):
        return operation(id_, "group-reader", description,
                         {"200": json_response("Group-scoped response.", ref(schema))},
                         params=params, errors=errors)

    def capability(name, description):
        return {"name": name, "in": "header", "required": False,
                "schema": {"type": "string", "const": "1"}, "description": description}

    def created(id_, description, body):
        return operation(id_, "admin", description, {"201": {"description": "Created."}},
                         body=body, errors=(bad, missing, conflict))

    paths = {
        "/v1/groups": {
            "get": read("listGroups", "Admin sees all groups; operator/viewer sees only its group.",
                        "GroupList", errors=()),
            "post": created("createGroup", "Create a globally unique group ID.", "GroupInput"),
        },
        "/v1/devices": {
            "get": read("listDevices", "Devices in the specified group, sorted by ID.",
                        "DeviceList", params=(group,)),
            "post": created("registerDevice", "Register a device and its fresh credential.",
                            "DeviceInput"),
        },
        "/v1/devices/{id}": {
            "get": read("getDevice", "Historical device card; inventory is not live attestation.",
                        "DeviceDetail", params=(device, group)),
        },
        "/v1/devices/{id}/key": {
            "delete": operation("revokeDeviceKey", "admin",
                                "Revoke the current credential; repeated revocation is harmless.",
                                {"204": {"description": "Key revoked."}}, params=(device,),
                                errors=(bad, missing)),
        },
        "/v1/devices/{id}/key/reissue": {
            "post": operation("issueReplacementInvitation", "admin",
                              "Require revoked device; preserve identity/group and invalidate "
                              "superseded unredeemed invitations.",
                              {"201": invitation_response}, params=(device,), body="ReissueInput",
                              errors=(bad, missing, conflict)),
        },
        "/v1/invitations": {
            "post": operation("createInvitation", "admin",
                              "Issue a short-lived token for enrollment of an unregistered device.",
                              {"201": invitation_response}, body="InvitationInput",
                              errors=(bad, missing, conflict)),
        },
        "/v1/operators": {
            "post": created("registerOperator", "Register one scoped operator or viewer credential.",
                            "OperatorInput"),
        },
        "/v1/packages": {
            "get": read("getPackageCatalog", "Canonical package list scoped to group.",
                        "PackageCatalog", params=(group,)),
            "put": operation("replacePackageCatalog", "group-writer",
                             "Replace group package list with normalized unique names. "
                             "Does not install packages or assign actions.",
                             {"200": json_response("Normalized list.", ref("PackageCatalog"))},
                             params=(group,), body="PackageCatalog", errors=(bad, missing)),
        },
        "/v1/tasks": {
            "get": read("listTasks", "Ascending IDs after cursor, up to 200; recent=true gives "
                        "five descending. Optional exact batch or device filter.",
                        "TaskList", params=(group, param("After"), query("batch_id", integer(1)),
                                           query("device", ref("Identifier")),
                                           query("recent", scalar("boolean")))),
            "post": operation("dispatchTask", "group-writer-or-admin",
                              "Operator may dispatch ordinary actions in own group. All managed "
                              "module/script types require admin, actual HTTPS and exact roster. "
                              "Reuse idempotency key only for the same action, group and roster. "
                              "A receipt proves queue acceptance, not execution. Optional bounded artifact verification "
                              "can return 503 before queue mutation; retry the same request/key.",
                              {"201": json_response("New batch.", ref("Batch")),
                               "200": json_response("Exact idempotent batch replay.", ref("Batch"))},
                              params=(param("IdempotencyKey"),), body="TaskDispatch",
                              errors=(bad, missing, conflict, unavailable), https="conditional"),
        },
        "/v1/batches/{id}/cancel": {
            "post": operation("cancelBatch", "group-writer",
                              "Atomically cancel only a batch before any claim. Tasks receive "
                              "failed/attempt=0 with a cancellation detail; exact repeated "
                              "cancellation returns the same receipt. Already issued task blocks cancellation.",
                              {"200": json_response("Cancelled or already cancelled.", ref("Batch"))},
                              params=(batch, group), errors=(bad, missing, conflict)),
        },
        "/v1/events": {
            "get": read("listEvents", "Group audit ordered by ID, at most 200 after cursor.",
                        "AuditList", params=(group, param("After"))),
        },
        "/v1/agent/enroll": {
            "post": operation("enrollAgent", "invitation-holder",
                              "Authenticate with a one-time invitation bearer (not admin). Actual "
                              "HTTPS required. Body supplies the fresh device credential; identical "
                              "successful redemption can be replayed under the same active key.",
                              {"201": {"description": "Device enrolled or credential reissued."},
                               "200": {"description": "Identical accepted redemption."}},
                              body="EnrollInput", errors=(bad, missing, conflict), https=True),
        },
        "/v1/agent/claim": {
            "post": operation("claimTask", "agent",
                              "Device credential only. Claim the earliest eligible assigned task; "
                              "a live lease prevents duplicate delivery. 204 may mean no task, "
                              "live lease, incompatible capability, revoked trust or a stopped "
                              "rollout fence. Managed task delivery requires actual TLS. Capability "
                              "headers advertise fresh support only and never grant host permissions. Repeated capability headers return 400 before a lease is issued. Optional bounded "
                              "artifact policy requires the retry capability for install/replace/script, not other actions. "
                              "Lease: 30 seconds ordinary, 150 seconds managed and package-list checks, "
                              "1800 seconds installation/exact update. No request body.",
                              {"200": json_response("Single-device assignment.", ref("Assignment")),
                               "204": {"description": "No assignment currently available."}},
                              params=(
                                  capability("x-stratum-module-install", "Native managed install support."),
                                  capability("x-stratum-script-run", "Signed automation source support."),
                                  capability("x-stratum-module-lifecycle", "Lifecycle/status/invoke support."),
                                  capability("x-stratum-module-read-report", "Read-report wire support."),
                                  capability("x-stratum-module-service-report", "Read-only service observation support."),
                                  capability("x-stratum-artifact-retry", "Can defer temporary artifact fetch failure before execution; required for artifact claims when the optional bounded transfer policy is active."),
                              ), errors=(bad,), https="conditional"),
        },
        "/v1/agent/tasks/{id}/report": {
            "post": operation("reportTask", "agent",
                              "Only the task's active device credential and current live attempt. "
                              "An identical terminal report is acknowledged again without another "
                              "audit event. Different attempt, outcome or detail after completion "
                              "conflicts. Other devices cannot report; invalid managed applied "
                              "receipts are rejected. Managed task reports require actual TLS "
                              "even for identical replay.",
                              {"204": {"description": "Report accepted or exact terminal replay."}},
                              params=(param("TaskId"),), body="Report", errors=(bad, missing, conflict),
                              https="conditional"),
        },
    }
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Stratum foundational administrator and enrollment API (draft)",
            "version": "0.1.0-draft",
            "description": "Current registry, group package catalog, typed task queue, audit and "
                           "credential lifecycle and agent claim/report. Not a stable production API or authorization boundary. "
                           "The managed modules draft covers dedicated catalog routes. Rollout and recovery "
                           "are described by a separate contract. Use HTTPS; ordinary developer HTTP "
                           "is loopback-only. All example identities are synthetic.",
        },
        "servers": [{"url": "https://stratum.example:8092",
                     "description": "Use your configured server and trusted CA."}],
        "security": [{"bearerAuth": []}],
        "paths": paths,
        "components": {
            "securitySchemes": {"bearerAuth": {
                "type": "http", "scheme": "bearer", "bearerFormat": "64 hex characters",
                "description": "Credential role depends on the operation; enrollment uses an invitation. Send exactly one Authorization field; repetition returns 401.",
            }},
            "parameters": {
                "Group": query("group", ref("Identifier"), True, "Explicit device group."),
                "After": query("after", integer(), description="Exclusive ID cursor; default zero."),
                "DeviceId": {"name": "id", "in": "path", "required": True, "schema": ref("Identifier")},
                "BatchId": {"name": "id", "in": "path", "required": True, "schema": integer(1)},
                "TaskId": {"name": "id", "in": "path", "required": True, "schema": integer(1)},
                "IdempotencyKey": {
                    "name": "Idempotency-Key", "in": "header", "required": True,
                    "schema": ref("Identifier"), "description": "Unique per authenticated actor and request. Send exactly one field; repetition returns 400.",
                },
            },
            "responses": responses,
            "schemas": schemas,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    generated = json.dumps(generate(), indent=2, ensure_ascii=False) + "\n"
    if args.check:
        if OUT.read_text() != generated:
            raise SystemExit("admin-draft.openapi.json is stale; regenerate with tools/generate-admin-api.py")
        print("PASS: generated admin API draft is current")
    else:
        OUT.write_text(generated)
        print(OUT.relative_to(ROOT))


if __name__ == "__main__":
    main()
