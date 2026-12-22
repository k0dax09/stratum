"""Host-side protocol example (requires Python interpreter)."""
import sys
from stratum_module_sdk import read_ping, write_pong

write_pong(sys.stdout.buffer, read_ping(sys.stdin.buffer, "probe"))
