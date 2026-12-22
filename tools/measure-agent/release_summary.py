#!/usr/bin/env python3
"""Summarize completed two-guest A3 logs; refuse partial runs."""
import json
import math
from pathlib import Path
import re
from statistics import median
import sys

PHASES = ("idle_poll", "poll_with_jobs")

def require(condition, message):
    if not condition:
        raise ValueError(message)

def summarize(agent, server):
    for log in (agent, server):
        require(re.findall(r"A3_RELEASE_EXIT=(\S+)", log) == ["0"] and
                log.count("reboot: Power down") == 1 and
                "A3_RELEASE_FAIL=" not in log and "Kernel panic" not in log,
                "guest did not complete successfully")
    require(re.findall(r"A3_SERVER_IDLE: applied=(\d+)", server) == ["0"], "idle workload not verified")
    require(re.findall(r"A3_SERVER_LOAD: run=(\d+) applied=(\d+)", server) ==
            [(str(n), "6") for n in range(1, 4)], "load workload not verified")
    rows = {}
    pids = set()
    peaks = []
    for line in re.findall(r"A3_MEASURE: ([^\r\n]+)", agent):
        entries = [item.split("=", 1) for item in line.split()]
        fields = dict(entries)
        require(len(entries) == len(fields), "duplicate measurement field")
        key = fields.pop("phase"), int(fields.pop("run"))
        require(key not in rows, "duplicate window")
        pids.add(int(fields.pop("pid")))
        elapsed = float(fields.pop("elapsed_seconds"))
        cpu = float(fields.pop("cpu_percent_one_core"))
        ints = {k: int(v) for k,v in fields.items()}
        require(58 <= elapsed <= 63 and math.isfinite(cpu) and cpu >= 0
                and set(ints) == {"rss_start_kib","rss_end_kib","lifetime_peak_rss_kib","rx_bytes","tx_bytes"}
                and all(n >= 0 for n in ints.values()), "invalid measurement")
        peaks.append(ints["lifetime_peak_rss_kib"])
        rows[key] = dict(elapsed=elapsed, cpu=cpu, **ints)
    require(list(rows) == [(p,n) for p in PHASES for n in range(1,4)] and
            len(pids) == 1 and peaks == sorted(peaks), "missing/reordered window or agent restart")
    output = {}
    for phase in PHASES:
        samples = [rows[phase,n] for n in range(1,4)]
        rss = [s[k] for s in samples for k in ("rss_start_kib","rss_end_kib")]
        output[phase] = {
            "cpu_median_percent": median(s["cpu"] for s in samples),
            "rss_endpoint_range_kib": [min(rss), max(rss)],
            "lifetime_peak_rss_kib": max(s["lifetime_peak_rss_kib"] for s in samples),
            "traffic_median_bytes_per_second": median((s["rx_bytes"]+s["tx_bytes"])/s["elapsed"] for s in samples),
            "rx_total_bytes": sum(s["rx_bytes"] for s in samples),
            "tx_total_bytes": sum(s["tx_bytes"] for s in samples),
            "jobs_applied": 0 if phase == "idle_poll" else 18,
        }
    return output

if __name__ == "__main__":
    try:
        print(json.dumps(summarize(*(Path(p).read_text(errors="replace") for p in sys.argv[1:])), indent=2))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"measurement not verified: {exc}")
