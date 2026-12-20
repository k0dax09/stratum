#!/usr/bin/env python3
"""Sample CPU time and resident memory of an existing Linux PID."""
import argparse
from dataclasses import dataclass
import math
import os
from pathlib import Path
import time


@dataclass(frozen=True)
class Sample:
    ticks: int
    start_ticks: int
    rss_pages: int


def parse_stat(line):
    # comm can contain spaces, ')' and newlines; the last ')' ends the field.
    prefix, separator, suffix = line.rpartition(")")
    fields = suffix.split()
    if not separator or "(" not in prefix or len(fields) < 22:
        raise ValueError("malformed /proc/PID/stat")
    if fields[0] in {"Z", "X", "x"}:
        raise ValueError("process has exited")
    user, system, start, rss = (int(fields[i]) for i in (11, 12, 19, 21))
    if min(user, system, start, rss) < 0:
        raise ValueError("negative counter in /proc/PID/stat")
    return Sample(user + system, start, rss)


def summarize(first, last, elapsed, hz, page_size):
    if first.start_ticks != last.start_ticks:
        raise ValueError("PID was reused during sampling")
    if elapsed <= 0 or last.ticks < first.ticks:
        raise ValueError("sampling counters are inconsistent")
    cpu = 100 * (last.ticks - first.ticks) / hz / elapsed
    return cpu, first.rss_pages * page_size // 1024, last.rss_pages * page_size // 1024


def read_sample(path):
    before = time.monotonic()
    sample = parse_stat(path.read_text(encoding="utf-8", errors="replace"))
    return sample, (before + time.monotonic()) / 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pid", type=int, help="PID of the running Stratum agent")
    parser.add_argument("--seconds", type=float, default=10, help="sample interval (default: 10)")
    args = parser.parse_args()
    if args.pid <= 0 or not math.isfinite(args.seconds) or args.seconds <= 0:
        parser.error("pid and sampling interval must be positive; interval must be finite")
    path = Path("/proc") / str(args.pid) / "stat"
    try:
        hz = os.sysconf("SC_CLK_TCK")
        page_size = os.sysconf("SC_PAGESIZE")
        first, start = read_sample(path)
        time.sleep(args.seconds)
        last, end = read_sample(path)
        elapsed = end - start
        cpu, rss_start, rss_end = summarize(first, last, elapsed, hz, page_size)
    except (OSError, ValueError, OverflowError) as exc:
        parser.exit(1, f"measurement failed: {exc}\n")
    print(
        f"pid={args.pid} elapsed_seconds={elapsed:.3f} "
        f"cpu_percent_one_core={cpu:.3f} rss_start_kib={rss_start} rss_end_kib={rss_end}"
    )


if __name__ == "__main__":
    main()
