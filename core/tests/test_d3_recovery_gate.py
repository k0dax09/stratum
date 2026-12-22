"""Offline QEMU test harness; does not authorize recovery of real hosts."""
import pathlib
import subprocess
import sys
import tempfile
import unittest

GATE = pathlib.Path(__file__).with_name("d3_recovery_gate.py")
UPDATE = "[  20.0] case: PASS: signed exact update 1.0 to 2.0 with provider receipt, nonroot client, idempotent retry\n"
SHUTDOWN = "[  30.0] reboot: Power down\n"

class RecoveryGateTests(unittest.TestCase):
    def decide(self, content):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "serial.log"
            path.write_text(content)
            return subprocess.run([sys.executable, str(GATE), str(path)], capture_output=True, text=True)

    def test_success_retains_updated_overlay(self):
        result = self.decide(UPDATE + "D3_POSTCHECK=healthy\nD3_UPDATE_QEMU_EXIT=0\n" + SHUTDOWN)
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "retain"))

    def test_explicit_failed_postcheck_requests_restore(self):
        result = self.decide(UPDATE + "D3_POSTCHECK=failed\nD3_UPDATE_QEMU_EXIT=42\n" + SHUTDOWN)
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "restore"))

    def test_ambiguous_or_incomplete_evidence_never_restores(self):
        for content in [
            UPDATE + "D3_POSTCHECK=failed\nD3_UPDATE_QEMU_EXIT=42\n",
            "D3_POSTCHECK=failed\nD3_UPDATE_QEMU_EXIT=42\n" + SHUTDOWN,
            UPDATE + "D3_POSTCHECK=failed\nD3_UPDATE_QEMU_EXIT=1\n" + SHUTDOWN,
            UPDATE + "D3_POSTCHECK=healthy\nD3_POSTCHECK=failed\nD3_UPDATE_QEMU_EXIT=42\n" + SHUTDOWN,
            UPDATE + "D3_POSTCHECK=failed\nD3_UPDATE_QEMU_EXIT=0\nD3_UPDATE_QEMU_EXIT=42\n" + SHUTDOWN,
            "D3_POSTCHECK=failed\n" + UPDATE + "D3_UPDATE_QEMU_EXIT=42\n" + SHUTDOWN,
            UPDATE + "D3_POSTCHECK=failed\nD3_UPDATE_QEMU_EXIT=42\nKernel panic\n" + SHUTDOWN,
        ]:
            with self.subTest(content=content):
                result = self.decide(content)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

if __name__ == "__main__":
    unittest.main()
