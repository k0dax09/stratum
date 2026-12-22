"""Host-side protocol example, no package queries or side effects."""
import sys
from stratum_module_sdk import read_assessment, write_verdict

write_verdict(sys.stdout.buffer, read_assessment(sys.stdin.buffer))
