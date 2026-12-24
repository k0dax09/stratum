"""Nonidentifying, bounded context for same-series diagnostic comparisons."""
import hashlib
import os
from pathlib import Path
import platform
import re
import sys

KEYS = {"arch", "kernel", "python", "affinity_cpus", "page_size", "clock_ticks",
        "mem_total_kib", "cpu_quota", "memory_limit", "method_sha256"}
TOKEN = re.compile(r"[0-9a-f]{32}")
DIGEST = re.compile(r"[0-9a-f]{64}")


def valid_token(value):
    return isinstance(value, str) and TOKEN.fullmatch(value) is not None


def positive(value):
    return type(value) is int and 0 < value < 2**63


def validate_context(value):
    if not isinstance(value, dict) or set(value) != KEYS:
        raise ValueError("invalid diagnostic context fields")
    for key in ("arch", "kernel", "python"):
        if not isinstance(value[key], str) or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,80}", value[key]):
            raise ValueError("invalid diagnostic context label")
    if not all(positive(value[key]) for key in ("affinity_cpus", "page_size", "clock_ticks", "mem_total_kib")):
        raise ValueError("invalid diagnostic context counter")
    if not isinstance(value["method_sha256"], str) or DIGEST.fullmatch(value["method_sha256"]) is None:
        raise ValueError("invalid diagnostic method fingerprint")
    quota = value["cpu_quota"]
    if quota is not None:
        if not isinstance(quota, str) or not re.fullmatch(r"(max|[1-9][0-9]{0,18}) [1-9][0-9]{0,18}", quota):
            raise ValueError("invalid diagnostic CPU quota")
    memory = value["memory_limit"]
    if memory is not None and memory != "max" and not positive(memory):
        raise ValueError("invalid diagnostic memory limit")
    return value


def cgroup_limits():
    # Only the visible root cgroup v2 applies here. A nested or absent
    # hierarchy is explicitly unknown rather than scanning sensitive paths.
    try:
        if Path("/proc/self/cgroup").read_text().strip() != "0::/":
            return None, None
    except OSError:
        return None, None
    try:
        quota = " ".join(Path("/sys/fs/cgroup/cpu.max").read_text().split())
    except OSError:
        quota = None
    try:
        memory = Path("/sys/fs/cgroup/memory.max").read_text().strip()
        memory = "max" if memory == "max" else int(memory)
    except (OSError, ValueError):
        memory = None
    return quota, memory


def method_digest():
    # Fixed algorithm source files only; independent of checkout path and
    # timestamps. A changed sampling method must not share a comparison.
    digest = hashlib.sha256()
    root = Path(__file__).resolve().parent
    for name in ("fleet-local.py", "fleet_context.py", "fleet_metrics.py", "measure_agent.py"):
        with (root / name).open("rb") as source:
            content = source.read(1024 * 1024 + 1)
        if len(content) > 1024 * 1024:
            raise ValueError("diagnostic source exceeds fingerprint bound")
        digest.update(name.encode("ascii") + b"\0")
        digest.update(hashlib.sha256(content).digest())
    return digest.hexdigest()


def capture():
    mem = [line.split() for line in Path("/proc/meminfo").read_text().splitlines()
           if line.startswith("MemTotal:")]
    if len(mem) != 1 or len(mem[0]) != 3 or mem[0][2] != "kB":
        raise ValueError("invalid diagnostic total memory")
    quota, memory = cgroup_limits()
    return validate_context({
        "arch": platform.machine(), "kernel": platform.release(),
        "python": ".".join(str(n) for n in sys.version_info[:3]),
        "affinity_cpus": len(os.sched_getaffinity(0)),
        "page_size": os.sysconf("SC_PAGE_SIZE"), "clock_ticks": os.sysconf("SC_CLK_TCK"),
        "mem_total_kib": int(mem[0][1]), "cpu_quota": quota, "memory_limit": memory,
        "method_sha256": method_digest(),
    })
