import os
from pathlib import Path
import subprocess
import sys
import unittest

from measure_agent import parse_stat, summarize


class AgentMeasurement(unittest.TestCase):
    def fixture(self, user, system, start, rss):
        # Numeric fields 4...24; the comm field contains spaces and ')'.
        values = [0] * 21
        for field, value in [(14,user),(15,system),(22,start),(24,rss)]:
            values[field - 4] = value
        return "42 (agent ) worker) S " + " ".join(map(str, values))

    def test_cpu_and_memory_units(self):
        first = parse_stat(self.fixture(10, 2, 111, 3))
        last = parse_stat(self.fixture(20, 7, 111, 4))
        result = summarize(first, last, 1.5, 100, 4096)
        self.assertEqual(result, (10.0, 12, 16))

    def test_pid_reuse_and_counter_reset_are_rejected(self):
        first = parse_stat(self.fixture(10, 2, 111, 3))
        for fields in [(20, 7, 112, 4), (1, 2, 111, 4)]:
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                summarize(first, parse_stat(self.fixture(*fields)), 1, 100, 4096)

    def test_malformed_and_zombie_are_rejected(self):
        for line in ["broken", self.fixture(10, 2, 111, 3).replace(") S ", ") Z ")]:
            with self.subTest(line=line), self.assertRaises(ValueError):
                parse_stat(line)

    def test_live_existing_pid(self):
        script = Path(__file__).with_name("measure_agent.py")
        result = subprocess.run(
            [sys.executable, str(script), str(os.getpid()), "--seconds", "0.05"],
            check=True, text=True, capture_output=True)
        self.assertIn(f"pid={os.getpid()}", result.stdout)
        self.assertIn("cpu_percent_one_core=", result.stdout)
        self.assertIn("rss_end_kib=", result.stdout)

    def test_cli_rejects_bad_input(self):
        script = Path(__file__).with_name("measure_agent.py")
        for args in [["0"], [str(os.getpid()), "--seconds", "nan"]]:
            result = subprocess.run(
                [sys.executable, str(script), *args], capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main()
