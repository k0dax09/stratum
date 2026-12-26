#!/usr/bin/env python3
"""Run an explicitly approved, staged ALT package installation."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import sys
import tempfile
import time
from urllib.parse import urlencode, urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request
import uuid

STAGES = ("test", "pilot", "production")
IDENT = re.compile(r"[A-Za-z0-9_-]{1,64}")
PACKAGE = re.compile(r"[A-Za-z0-9](?:[-_A-Za-z0-9]{0,126}[A-Za-z0-9])?")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~:-]{0,127}")


def need(condition, message):
    if not condition:
        raise ValueError(message)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Api:
    def __init__(self, base, token, cafile):
        parts = urlsplit(base)
        need(parts.scheme == "https" and parts.hostname and not parts.username
             and not parts.password and parts.path in ("", "/")
             and not parts.query and not parts.fragment, "expected an HTTPS server origin")
        self.base = base.rstrip("/")
        self.token = token
        # Match the configured server transport in the stock agent and CLI.
        self.opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(
            context=ssl.create_default_context(cafile=cafile)))

    def __call__(self, path, *, group=None, after=None, body=None, key=None):
        params = {k: v for k, v in {"group": group, "after": after}.items() if v is not None}
        headers = {"Authorization": "Bearer " + self.token}
        if body is not None:
            headers.update({"Idempotency-Key": key, "Content-Type": "application/json"})
        url = self.base + path + ("?" + urlencode(params) if params else "")
        with self.opener.open(Request(url, data=None if body is None else
                                      json.dumps(body).encode(), headers=headers), timeout=15) as r:
            data = r.read(2_000_001)
            need(len(data) <= 2_000_000, "oversized API response")
            return json.loads(data)


def validate(plan):
    versions = plan["versions"]
    need(1 <= len(versions) <= 8 and all(PACKAGE.fullmatch(k) and isinstance(v, str)
         and v.strip() for k, v in versions.items()), "invalid packages or versions")
    groups, all_devices = set(), set()
    for stage in STAGES:
        item = plan[stage]
        group, ids = item["group"], item["devices"]
        need(IDENT.fullmatch(group) and group not in groups, "invalid/repeated group")
        need(isinstance(ids, list) and 1 <= len(ids) <= 200
             and all(IDENT.fullmatch(d) for d in ids)
             and len(set(ids)) == len(ids) and not set(ids) & all_devices,
             "invalid/repeated device targets")
        groups.add(group)
        all_devices.update(ids)


def check_heartbeat_age(devices, max_age, now):
    for d in devices:
        age = now - d["last_seen_at"] if type(d["last_seen_at"]) is int else float("inf")
        need(-5 <= age <= max_age, "offline or missing heartbeat: " + d["id"])


def check_devices(api, group, ids, max_age):
    devices = api("/v1/devices", group=group)
    need(len(devices) == len(ids) and {d["id"] for d in devices} == set(ids),
         "registered devices differ from frozen plan")
    check_heartbeat_age(devices, max_age, time.time())
    return devices


def check_tasks(api, group, ids, action, versions, receipt):
    batch, expected = receipt["batch_id"], receipt["task_ids"]
    need(type(batch) is int and batch > 0 and isinstance(expected, list)
         and len(expected) == len(ids) and len(set(expected)) == len(ids)
         and all(type(i) is int and i > 0 for i in expected), "invalid batch receipt")
    rows = api("/v1/tasks", group=group, after=min(expected) - 1)
    rows = [r for r in rows if r["batch_id"] == batch or r["id"] in expected]
    need(len(rows) == len(ids) and {r["id"] for r in rows} == set(expected)
         and {r["device"] for r in rows} == set(ids), "missing or unexpected task/device")
    for row in rows:
        device = row["device"]
        need(row["batch_id"] == batch and row["action"] == project_action(action, device),
             "task scope/action mismatch: " + device)
        need(row["status"] == "applied", device + ": " + row["status"])
        reports = json.loads(row["detail"])
        need(isinstance(reports, list) and len(reports) == len(versions)
             and {r["package"] for r in reports} == set(versions)
             and all(r["installed"] is True and "error" not in r
                     and r["version"] == versions[r["package"]] for r in reports),
             "version not confirmed: " + device)


def update_snapshot_map(plan):
    snapshots = plan.get("snapshots")
    need(isinstance(snapshots, dict) and set(snapshots) == set(STAGES),
         "update requires snapshot targets for all stages")
    per_stage, all_receipts = {}, set()
    for stage in STAGES:
        ids = plan[stage]["devices"]
        supplied = snapshots[stage]
        if isinstance(supplied, str):
            need(len(ids) == 1, "legacy snapshot requires one device per stage and snapshot")
            supplied = {ids[0]: supplied}
        need(isinstance(supplied, dict) and set(supplied) == set(ids),
             "snapshot targets differ from frozen device set")
        for receipt in supplied.values():
            need(isinstance(receipt, str) and re.fullmatch(r"[0-9a-fA-F]{32}", receipt),
                 "invalid snapshot ID")
            need(receipt.lower() not in all_receipts, "update requires distinct snapshot IDs")
            all_receipts.add(receipt.lower())
        per_stage[stage] = supplied
    return per_stage


def project_action(action, device):
    if action["type"] != "package_update_group_exact":
        return action
    update = action["update"]
    matches = [t["snapshot_id"] for t in update["targets"] if t["device_id"] == device]
    need(len(matches) == 1, "snapshot target missing or duplicated")
    return {"type": "package_update_exact", "update": {
        "name": update["name"], "from_version": update["from_version"],
        "version": update["version"], "snapshot_id": matches[0]}}


def stage_action(state, stage):
    plan, versions = state["plan"], state["plan"]["versions"]
    if state.get("exact_update") is True:
        from_versions = plan.get("from_versions")
        need(len(versions)==1 and isinstance(from_versions,dict) and set(from_versions)==set(versions), "update requires exactly one source and target pin")
        snapshots = update_snapshot_map(plan)[stage]
        name = next(iter(versions))
        old, new = from_versions[name], versions[name]
        need(isinstance(old,str) and VERSION.fullmatch(old) and VERSION.fullmatch(new) and old!=new, "invalid update source or target version")
        pin = {"name":name,"from_version":old,"version":new}
        if len(snapshots) == 1:
            return {"type":"package_update_exact","update":{**pin,"snapshot_id":next(iter(snapshots.values()))}}
        return {"type":"package_update_group_exact","update":{**pin,"targets":[
            {"device_id":device,"snapshot_id":snapshots[device]} for device in sorted(snapshots)]}}
    if state.get("exact_install") is True:
        need(all(VERSION.fullmatch(v) for v in versions.values()), "invalid exact version")
        return {"type": "package_list_install_exact", "packages": [
            {"name": name, "version": versions[name]} for name in sorted(versions)]}
    return {"type": "package_list_install", "packages": sorted(versions)}


def invalidate(state, reason):
    need(isinstance(reason, str) and 1 <= len(reason.strip()) <= 256 and not any(ord(c)<32 or ord(c)==127 for c in reason), "invalid stop reason")
    state.setdefault("invalidated", {"reason":reason.strip(), "at":time.time()})


def probe_previous(api,state,save,previous,stage,max_age):
    # An earlier applied update is historical. A new read-only batch is required
    # before opening the next stage, including recovery after a lost response.
    target=state["plan"][previous]
    versions=state["plan"]["versions"]
    action={"type":"package_list_check","packages":sorted(versions)}
    probes=state.setdefault("fresh_probes",{}).setdefault(stage,{})
    record=probes.get(previous,{})
    now=time.time()
    age=now-record.get("created_at",0)
    if not record or not 0<=age<=max_age:
        record={"key":uuid.uuid4().hex,"created_at":now}
        probes[previous]=record
        save()
    if "receipt" not in record:
        record["receipt"]=api("/v1/tasks",body={"group":target["group"],"action":action,"expected_devices":sorted(target["devices"])},key=record["key"])
        save()
    check_tasks(api,target["group"],target["devices"],action,versions,record["receipt"])
    need(0<=time.time()-record["created_at"]<=max_age,"fresh verification expired; repeat submit")
    return record["created_at"]


def step(api, state, save, stage, submit, max_age):
    need(not state.get("invalidated"), "rollout invalidated; review and initialize a new plan")
    plan, stages = state["plan"], state["stages"]
    versions = plan["versions"]
    action = stage_action(state, stage)
    observed_devices, verified_probes = [], []
    for previous in STAGES[:STAGES.index(stage)]:
        record = stages.get(previous, {})
        need(record.get("verified") is True, previous + " is not verified")
        target = plan[previous]
        observed_devices.extend(check_devices(api, target["group"], target["devices"], max_age))
        check_tasks(api, target["group"], target["devices"], stage_action(state, previous), versions, record["receipt"])
        if state.get("exact_update") is True and submit and "receipt" not in stages.get(stage,{}):
            verified_probes.append(probe_previous(api,state,save,previous,stage,max_age))
    group, ids = plan[stage]["group"], sorted(plan[stage]["devices"])
    observed_devices.extend(check_devices(api, group, ids, max_age))
    if stage not in stages:
        need(submit, "not submitted; use submit with explicit stage approval")
        stages[stage] = {"key": uuid.uuid4().hex}
        save()
    record = stages[stage]
    if "receipt" not in record:
        need(submit, "no receipt; repeat the same approved submit to recover")
        # A later API request or fsync of the idempotency key can outlive an
        # earlier prerequisite. Recheck all observations at the last local
        # point before sending any new mutation; retry retains the same key.
        now = time.time()
        need(all(0 <= now - created_at <= max_age for created_at in verified_probes),
             "fresh verification expired; repeat submit")
        check_heartbeat_age(observed_devices, max_age, now)
        record["receipt"] = api("/v1/tasks", body={"group": group, "action": action,
                                                "expected_devices": ids}, key=record["key"])
        save()
    if submit:
        return "submitted; run check to verify"
    check_tasks(api, group, ids, action, versions, record["receipt"])
    record["verified"] = True
    save()
    return "verified"


def persist(path, obj):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as out:
            json.dump(obj, out, indent=2)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
        folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def bind_operator(state, token, save):
    fingerprint = hashlib.sha256(token.encode("ascii")).hexdigest()
    if "operator_fingerprint" not in state:
        state["operator_fingerprint"] = fingerprint
        save()
    else:
        need(state["operator_fingerprint"] == fingerprint,
             "retry requires the same operator credential used for this rollout")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON key in rollout plan or state")
        result[key] = value
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--state", type=Path, required=True)
    sub = p.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init")
    init.add_argument("plan", type=Path)
    init.add_argument("--server", required=True)
    init.add_argument("--ca-cert")
    mode=init.add_mutually_exclusive_group()
    mode.add_argument("--exact", action="store_true", help="use exact-version action; requires a configured local helper")
    mode.add_argument("--update", action="store_true", help="use exact update with distinct per-device snapshot receipts; experimental helper required")
    for command in ("submit", "check"):
        c = sub.add_parser(command)
        c.add_argument("stage", choices=STAGES)
        c.add_argument("--max-heartbeat-age", type=int, default=120)
        if command == "submit":
            c.add_argument("--approve", choices=STAGES, required=True)
    stop = sub.add_parser("invalidate",help="freeze this local rollout before restore; does not cancel server tasks")
    stop.add_argument("--reason",required=True)
    args = p.parse_args()
    path = args.state.resolve()
    try:
        fd = os.open(str(path) + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        with os.fdopen(fd, "r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.command == "init":
                need(not path.exists(), "state already exists")
                plan = json.loads(args.plan.read_text(), object_pairs_hook=unique_object)
                validate(plan)
                if args.update: stage_action({"plan":plan,"exact_update":True}, "test")
                persist(path, {"plan": plan, "server": args.server,
                               "ca": str(Path(args.ca_cert).resolve()) if args.ca_cert else None,
                               "exact_install": args.exact, "exact_update": args.update, "stages": {}})
                print("initialized; no tasks submitted")
                return
            if args.command == "invalidate":
                data=json.loads(path.read_text(), object_pairs_hook=unique_object)
                validate(data["plan"])
                invalidate(data,args.reason)
                persist(path,data)
                print("rollout invalidated; existing server tasks not cancelled")
                return
            if args.command == "submit":
                need(args.approve == args.stage, "approval must name this exact stage")
            need(1 <= args.max_heartbeat_age <= 120, "heartbeat limit must be 1..120 seconds")
            data = json.loads(path.read_text(), object_pairs_hook=unique_object)
            validate(data["plan"])
            token = os.environ["STRATUM_TOKEN"]
            need(re.fullmatch(r"[A-Fa-f0-9]{64}", token), "invalid STRATUM_TOKEN")
            api = Api(data["server"], token, data["ca"])
            save = lambda: persist(path, data)
            if args.command == "submit" or "operator_fingerprint" in data:
                bind_operator(data, token, save)
            print(step(api, data, save, args.stage,
                       args.command == "submit", args.max_heartbeat_age))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        p.exit(1, f"rollout stopped: {exc}\n")


if __name__ == "__main__":
    main()
