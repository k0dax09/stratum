"""Classify a completed, trusted QEMU fixture log; never operates on disks."""
import pathlib
import re
import sys

def choose(log):
    statuses = re.findall(r"D3_UPDATE_QEMU_EXIT=(\S+)", log)
    checks = re.findall(r"D3_POSTCHECK=(\S+)", log)
    update = "PASS: signed exact update 1.0 to 2.0 with provider receipt"
    shutdown = "reboot: Power down"
    if (
        log.count(update) != 1
        or log.count(shutdown) != 1
        or "D3_UPDATE_FAIL=" in log
        or "Kernel panic" in log
        or not log.index(update) < log.find("D3_POSTCHECK=") < log.find("D3_UPDATE_QEMU_EXIT=") < log.index(shutdown)
    ):
        raise ValueError("incomplete or failed QEMU fixture")
    if statuses == ["0"] and checks == ["healthy"]:
        return "retain"
    if statuses == ["42"] and checks == ["failed"]:
        return "restore"
    raise ValueError("ambiguous QEMU postcheck; do not recover automatically")

if __name__ == "__main__":
    try:
        print(choose(pathlib.Path(sys.argv[1]).read_text(errors="replace")))
    except (OSError, ValueError) as error:
        sys.exit(str(error))
