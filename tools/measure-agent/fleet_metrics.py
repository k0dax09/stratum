"""Bounded same-host diagnostic resource sampling helpers."""
import re

SCALES = (16, 32, 64, 128)
IO_COUNTERS = ("write_bytes", "syscw", "wchar")
MIN_AVAILABLE_KIB = 512 * 1024


def select_binaries(default, *, binary=None, server=None, agent=None):
    """Either one existing executable for both roles or an explicit pair."""
    if server is not None or agent is not None:
        if server is None or agent is None or binary is not None:
            raise ValueError("use --binary alone or both --server-binary and --agent-binary")
        return server, agent
    selected = default if binary is None else binary
    return selected, selected


def parse_available(text):
    rows = [line.split() for line in text.splitlines() if line.startswith("MemAvailable:")]
    if (len(rows) != 1 or len(rows[0]) != 3 or rows[0][2] != "kB"
            or not re.fullmatch(r"[0-9]+", rows[0][1])):
        raise ValueError("missing or malformed MemAvailable counter")
    return int(rows[0][1])


def required_available_kib(agents):
    if type(agents) is not int or agents not in SCALES:
        raise ValueError("unsupported diagnostic fleet size")
    # Conservative fixture allocation headroom, not a product RAM estimate.
    return MIN_AVAILABLE_KIB + agents * 20 * 1024


def parse_io(text):
    observed = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if key not in IO_COUNTERS:
            continue
        value = value.strip()
        if not sep or key in observed or not re.fullmatch(r"[0-9]+", value):
            raise ValueError("malformed process I/O counter")
        observed[key] = int(value)
    if set(observed) != set(IO_COUNTERS):
        raise ValueError("missing process I/O counters")
    return observed


def io_delta(first, last):
    if set(first) != set(IO_COUNTERS) or set(last) != set(IO_COUNTERS):
        raise ValueError("missing process I/O counters")
    if any(type(values[key]) is not int or values[key] < 0
           for values in (first, last) for key in IO_COUNTERS):
        raise ValueError("invalid process I/O counter")
    delta = {key: last[key] - first[key] for key in IO_COUNTERS}
    if any(value < 0 for value in delta.values()):
        raise ValueError("process I/O counters moved backwards")
    return delta
