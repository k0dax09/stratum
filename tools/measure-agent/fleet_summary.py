#!/usr/bin/env python3
"""Validate and aggregate JSONL logs from fleet-local.py (local diagnosis only)."""
import argparse
import json
import math
from pathlib import Path
import re
import statistics

from fleet_metrics import SCALES
from fleet_context import validate_context, valid_token

STAGES = ("connected", "idle", "first_batch", "half_offline", "rejoined", "complete")
METRICS = ("server_cpu_pct_one_core", "server_rss_median_kib", "server_pss_median_kib",
           "server_write_bytes_delta", "server_syscw_delta", "server_wchar_delta",
           "sqlite_wal_size_before", "sqlite_wal_size_after",
           "agent_rss_median_kib", "agent_pss_median_kib", "all_agents_pss_sum_kib")
SCOPE = ("Same-host Linux loopback HTTPS/SQLite; not a physical fleet, ALT p11 VM "
         "or PostgreSQL acceptance. Agent PSS shares executable pages on this host; "
         "write_bytes is kernel filesystem accounting, not physical SSD wear.")


def number(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("invalid diagnostic metric")
    return value


def count(value, expected):
    if type(value) is not int or value != expected:
        raise ValueError("inconsistent diagnostic count")


def binary_pair(connected):
    """Accept legacy one-hash logs and explicit role hashes without ambiguity."""
    if "server_sha256" in connected or "agent_sha256" in connected:
        server, agent = connected["server_sha256"], connected["agent_sha256"]
        if "binary_sha256" in connected and not (server == agent == connected["binary_sha256"]):
            raise ValueError("inconsistent legacy and role fingerprints")
    else:
        server = agent = connected["binary_sha256"]
    if any(not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value)
           for value in (server, agent)):
        raise ValueError("invalid binary fingerprint")
    return server, agent


def diagnostic_metadata(connected):
    fields = {"diagnostic_schema", "series", "run_id", "context"}
    present = fields.intersection(connected)
    if not present:
        return None
    if present != fields or type(connected["diagnostic_schema"]) is not int or connected["diagnostic_schema"] != 2:
        raise ValueError("invalid diagnostic metadata")
    series, run_id = connected["series"], connected["run_id"]
    if not valid_token(run_id) or (series is not None and not valid_token(series)):
        raise ValueError("invalid diagnostic run or series token")
    return series, run_id, validate_context(connected["context"])


def read_run(path):
    path = Path(path)
    if path.stat().st_size > 1024 * 1024:
        raise ValueError("diagnostic log exceeds size limit")
    try:
        rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        if any(not isinstance(row, dict) for row in rows) or tuple(r["stage"] for r in rows) != STAGES:
            raise ValueError("incomplete or unordered diagnostic stages")
        connected, idle, first, offline, rejoin, complete = rows
        agents = connected["agents"]
        if type(agents) is not int or agents not in SCALES:
            raise ValueError("unsupported diagnostic fleet size")
        for row in rows:
            count(row["agents"], agents)
        binary = binary_pair(connected)
        samples = idle["samples"]
        if type(samples) is not int or samples not in (16, 31):
            raise ValueError("unexpected diagnostic sample count")
        window = 2 * (samples - 1)
        elapsed = number(idle["seconds"])
        if not window - .5 <= elapsed <= window + 3:
            raise ValueError("unexpected diagnostic idle duration")
        count(first["applied"], agents)
        count(offline["applied"], agents // 2)
        count(offline["queued"], agents // 2)
        count(rejoin["applied"], agents)
        count(complete["tasks"], 2 * agents)
        if rejoin["idempotent_replay"] is not True or complete["exactly_once_audit"] is not True:
            raise ValueError("missing exact audit or replay verification")
        metrics = {name: number(idle[name]) for name in METRICS}
        metrics.update(first_batch_seconds=number(first["seconds"]),
                       half_offline_seconds=number(offline["seconds"]),
                       rejoin_seconds=number(rejoin["seconds"]))
        return binary, window, agents, metrics, diagnostic_metadata(connected)
    except (KeyError, TypeError, OverflowError) as error:
        raise ValueError("malformed diagnostic log") from error


def aggregate(paths, required_runs=None):
    if required_runs is not None and (type(required_runs) is not int or required_runs <= 0):
        raise ValueError("required runs must be positive")
    files, binaries, windows, scales = set(), set(), set(), {}
    run_ids, contexts, series_ids, versions = set(), set(), set(), set()
    for path in paths:
        path = Path(path)
        metadata = path.stat()
        identity = metadata.st_dev, metadata.st_ino
        if identity in files:
            raise ValueError("duplicate diagnostic log")
        files.add(identity)
        binary, window, agents, metrics, diagnostic = read_run(path)
        versions.add(diagnostic is not None)
        if diagnostic is not None:
            series, run_id, context = diagnostic
            if run_id in run_ids:
                raise ValueError("duplicated diagnostic run ID (including copied logs)")
            run_ids.add(run_id)
            series_ids.add(series)
            contexts.add(json.dumps(context,sort_keys=True,separators=(",",":")))
        binaries.add(binary)
        windows.add(window)
        scales.setdefault(agents, []).append(metrics)
    if len(binaries) != 1 or len(windows) != 1:
        raise ValueError("provide logs with one server/agent binary pair and one sampling duration")
    if len(versions) != 1 or len(contexts)>1 or len(series_ids)>1:
        raise ValueError("provide one diagnostic metadata version, context and series")
    if required_runs is not None and any(len(rows) != required_runs for rows in scales.values()):
        raise ValueError("unexpected repetition count")
    server, agent = next(iter(binaries))
    hashes = {"server_sha256": server, "agent_sha256": agent}
    if server == agent:
        hashes["binary_sha256"] = server
    observed = ({"diagnostic_schema":2,"series":next(iter(series_ids)),
                 "context":json.loads(next(iter(contexts))),"run_ids":sorted(run_ids)}
                if contexts else {"diagnostic_schema":1,"context":None})
    return {"scope": SCOPE, **hashes, **observed,
            "seconds_per_idle_window": next(iter(windows)),
            "inventory_tasks": sum(2 * n * len(rows) for n, rows in scales.items()),
            "scales": {str(n): {"runs": len(rows),
                               "medians": {k: number(statistics.median(row[k] for row in rows)) for k in rows[0]}}
                       for n, rows in sorted(scales.items())}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", nargs="+", type=Path)
    parser.add_argument("--required-runs", type=int, help="exact repetitions per observed scale")
    args = parser.parse_args()
    try:
        result = aggregate(args.logs, args.required_runs)
    except (ValueError, OSError, OverflowError) as error:
        parser.exit(1, f"fleet summary: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
