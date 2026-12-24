#!/usr/bin/env python3
"""Review offline catalog/agent trust plans for one explicit candidate policy.

This only compares supplied snapshots. It cannot authenticate a device, check
live state, grant permissions, apply a policy, or authorize a rollout.
"""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_REPORT_BYTES = 512 * 1024
MAX_ROSTER = 256
MAX_CATALOG_RELEASES = 64
MAX_AGENT_RECORDS = 256
DIGEST = re.compile(r"[0-9a-f]{64}")
ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
VERSION = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._+-]{0,62}[A-Za-z0-9])?")
VERIFY_REASONS = ("candidate_publisher_not_trusted", "candidate_key_rejects_signature")
REVOKED = "candidate_explicitly_revoked"
REPORT_FIELDS = {
    "checked", "unverifiable", "current_policy_sha256", "current_file_sha256",
    "candidate_policy_sha256", "items",
}
ITEM_FIELDS = {
    "id", "version", "publisher", "sha256", "signed_sha256", "current_revoked",
    "verification_status", "verification_reason", "reason",
}


class ReviewError(ValueError):
    """Invalid or unsafe input; never include the supplied raw data."""


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReviewError("duplicate JSON field")
        result[key] = value
    return result


def reject_constant(_value):
    raise ReviewError("invalid numeric report field")


def bounded_int(raw):
    # Only small record counts are numeric in these report contracts.
    if len(raw) > 6:
        raise ReviewError("oversized numeric report field")
    return int(raw)


def read_json(path):
    # O_NONBLOCK avoids waiting on a FIFO. Check actual open file before read.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_REPORT_BYTES:
            raise ReviewError("unsafe or oversized report file")
        raw = stream.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ReviewError("oversized report")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=reject_constant, parse_float=reject_constant,
                          parse_int=bounded_int)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ReviewError("invalid report JSON") from error


def exact_fields(value, fields):
    if not isinstance(value, dict) or set(value) != fields:
        raise ReviewError("unexpected report fields")


def check_count(value, actual):
    if type(value) is not int or value != actual:
        raise ReviewError("inconsistent report count")


def valid_item(item, catalog):
    exact_fields(item, ITEM_FIELDS | ({"status"} if catalog else {"state", "policy_use_status"}))
    if (not matches(ID, item["id"]) or not matches(ID, item["publisher"])
            or not matches(VERSION, item["version"]) or ".." in item["version"]
            or not matches(DIGEST, item["sha256"]) or not matches(DIGEST, item["signed_sha256"])
            or type(item["current_revoked"]) is not bool):
        raise ReviewError("invalid release identity")
    verification_reason, reason = item["verification_reason"], item["reason"]
    if verification_reason is not None and verification_reason not in VERIFY_REASONS:
        raise ReviewError("invalid verification reason")
    expected_verification = "unverifiable" if verification_reason else "verified"
    if item["verification_status"] != expected_verification:
        raise ReviewError("inconsistent verification status")
    if reason not in (verification_reason, REVOKED):
        raise ReviewError("inconsistent candidate policy reason")
    key = "status" if catalog else "policy_use_status"
    allowed = "compatible" if catalog else "allowed_by_policy"
    if item[key] != ("blocked" if reason else allowed):
        raise ReviewError("inconsistent candidate policy status")
    if not catalog and item["state"] not in ("installed", "removed"):
        raise ReviewError("invalid agent storage state")


def validate_plan(doc, *, catalog):
    fields = ({"status", "affected", "catalog_verification_compatible"} if catalog else
              {"policy_blocked", "store_verification_compatible"})
    exact_fields(doc, REPORT_FIELDS | fields)
    if not matches(DIGEST, doc["candidate_policy_sha256"]):
        raise ReviewError("candidate policy digest required")
    current, current_file = doc["current_policy_sha256"], doc["current_file_sha256"]
    if not ((current is None and current_file is None)
            or (matches(DIGEST, current) and matches(DIGEST, current_file))):
        raise ReviewError("invalid current policy digest pair")
    items = doc["items"]
    limit = MAX_CATALOG_RELEASES if catalog else MAX_AGENT_RECORDS
    if not isinstance(items, list) or len(items) > limit:
        raise ReviewError("too many release records")
    seen = set()
    for item in items:
        valid_item(item, catalog)
        identity = (item["id"], item["version"]) if catalog else item["id"]
        if identity in seen:
            raise ReviewError("duplicate release record")
        seen.add(identity)
    blocked = sum(i["reason"] is not None for i in items)
    unverifiable = sum(i["verification_reason"] is not None for i in items)
    check_count(doc["checked"], len(items))
    check_count(doc["affected"] if catalog else doc["policy_blocked"], blocked)
    check_count(doc["unverifiable"], unverifiable)
    compatible = doc["catalog_verification_compatible"] if catalog else doc["store_verification_compatible"]
    if type(compatible) is not bool or compatible != (unverifiable == 0):
        raise ReviewError("inconsistent verification compatibility")
    if catalog and doc["status"] != ("blocked" if blocked else "compatible"):
        raise ReviewError("inconsistent catalog status")
    return items, blocked, unverifiable


def finding(item, alignment=None):
    result = {k: item[k] for k in ("id", "version", "publisher", "sha256", "signed_sha256",
                                  "reason", "verification_reason", "current_revoked")}
    if alignment is not None:
        result.update(state=item["state"], catalog_alignment=alignment)
    return result


def summary(doc, blocked, unverifiable, findings):
    return {"checked": doc["checked"], "policy_blocked": blocked,
            "unverifiable": unverifiable, "current_policy_sha256": doc["current_policy_sha256"],
            "findings": findings}


def read_inputs(candidate, roster_path, catalog_path, agents_dir):
    if not matches(DIGEST, candidate):
        raise ReviewError("expected a lowercase candidate policy SHA-256")
    try:
        roster, catalog = read_json(roster_path), read_json(catalog_path)
    except OSError as error:
        raise ReviewError("cannot read roster or catalog report") from error
    if (not isinstance(roster, list) or not 1 <= len(roster) <= MAX_ROSTER
            or not all(matches(ID, device) for device in roster)
            or len(set(roster)) != len(roster)):
        raise ReviewError("roster must contain unique valid device IDs (1..256)")
    if not agents_dir.is_dir():
        raise ReviewError("agent reports directory required")
    if not isinstance(catalog, dict) or catalog.get("candidate_policy_sha256") != candidate:
        raise ReviewError("catalog report does not match expected candidate policy")
    return sorted(roster), catalog


def review(candidate, roster_path, catalog_path, agents_dir):
    roster, catalog = read_inputs(candidate, roster_path, catalog_path, agents_dir)
    items, blocked, unverifiable = validate_plan(catalog, catalog=True)
    catalog_by_id = {(i["id"], i["version"]): i for i in items}
    catalog_view = summary(catalog, blocked, unverifiable, [
        finding(i) for i in sorted(items, key=lambda i: (i["id"], i["version"]))
        if i["reason"] is not None
    ])
    devices = []
    counts = {"expected": len(roster), "valid": 0, "missing": 0,
              "invalid": 0, "candidate_mismatch": 0}
    total_unverifiable = unverifiable
    manual_review = blocked > 0
    for device in roster:
        record = {"id": device}
        try:
            doc = read_json(agents_dir / f"{device}.json")
            records, policy_blocked, invalid_signature = validate_plan(doc, catalog=False)
        except FileNotFoundError:
            record["status"] = "missing"
        except (OSError, ReviewError):
            record["status"] = "invalid"
        else:
            if doc["candidate_policy_sha256"] != candidate:
                record.update(status="candidate_mismatch",
                              candidate_policy_sha256=doc["candidate_policy_sha256"])
            else:
                alignment_counts = {"exact": 0, "absent": 0, "different": 0}
                findings = []
                for i in sorted(records, key=lambda i: (i["id"], i["version"])):
                    catalog_item = catalog_by_id.get((i["id"], i["version"]))
                    if catalog_item is None:
                        alignment = "absent"
                    elif all(i[k] == catalog_item[k] for k in ("publisher", "sha256", "signed_sha256")):
                        alignment = "exact"
                    else:
                        alignment = "different"
                    alignment_counts[alignment] += 1
                    if i["reason"] is not None or alignment != "exact":
                        findings.append(finding(i, alignment))
                record.update(status="valid", catalog_alignment=alignment_counts,
                              **summary(doc, policy_blocked, invalid_signature, findings))
                total_unverifiable += invalid_signature
                manual_review |= bool(policy_blocked or alignment_counts["absent"] or alignment_counts["different"])
        counts[record["status"]] += 1
        devices.append(record)
    if counts["valid"] != counts["expected"]:
        status, code = "incomplete", 2
    elif total_unverifiable:
        status, code = "verification_blocked", 2
    elif manual_review:
        status, code = "review_required", 3
    else:
        status, code = "complete", 0
    return {"status": status, "candidate_policy_sha256": candidate, "catalog": catalog_view,
            "roster": counts, "devices": devices,
            "scope": "offline snapshots only; not device attestation, execution permission or approval"}, code


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--roster", type=Path, required=True)
    parser.add_argument("--catalog-plan", type=Path, required=True)
    parser.add_argument("--agent-plans-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result, code = review(args.candidate_sha256, args.roster, args.catalog_plan, args.agent_plans_dir)
    except ReviewError as error:
        print(f"trust review: {error}", file=sys.stderr)
        return 1
    json.dump(result, sys.stdout, sort_keys=True, indent=2)
    print()
    return code


if __name__ == "__main__":
    sys.exit(main())
