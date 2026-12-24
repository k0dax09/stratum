"""Both offline signers must keep new files inside caller-controlled staging."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from staging import write_release

SDK = Path(__file__).resolve().parent


class StagingContainment(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="staging-containment-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.key = self.root / "publisher.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", self.key],
                       check=True, capture_output=True, timeout=10)
        self.source = self.root / "source"
        self.source.write_text("fixture", encoding="utf-8")

    def pack(self, kind, output):
        flags = ["--platform", "linux-x86_64-python3"] if kind == "module" else ["--engine", "bash"]
        tool = SDK / ("pack_release.py" if kind == "module" else "pack_script.py")
        return subprocess.run([sys.executable, tool, "--id", "probe", "--version", "1.0",
                               "--schema", "ping", "--publisher", "lab", "--author", "Fixture",
                               "--license", "Apache-2.0", "--artifact", self.source, "--key", self.key,
                               "--output", output, *flags],
                              capture_output=True, text=True, timeout=15)

    def test_symlink_root_and_id_and_ancestor_rejected(self):
        for kind in ("module", "script"):
            for scenario in ("root", "id", "ancestor"):
                with self.subTest(kind=kind, scenario=scenario):
                    case = self.root / f"{kind}-{scenario}"
                    case.mkdir()
                    external = case / "outside"
                    external.mkdir()
                    marker = external / "marker"
                    marker.write_text("untouched")
                    output = case / "staging"
                    if scenario == "root":
                        output.symlink_to(external, target_is_directory=True)
                    elif scenario == "id":
                        output.mkdir()
                        (output / "probe").symlink_to(external, target_is_directory=True)
                    else:
                        (case / "redirect").symlink_to(external, target_is_directory=True)
                        output = case / "redirect" / "staging"
                    result = self.pack(kind, output)
                    self.assertNotEqual(result.returncode, 0, "followed staging symlink")
                    self.assertEqual(list(external.iterdir()), [marker])
                    self.assertEqual(marker.read_text(), "untouched")

    def test_new_nested_staging_and_exact_modes_no_overwrite(self):
        for kind in ("module", "script"):
            with self.subTest(kind=kind):
                output = self.root / kind / "nested" / "staging"
                result = self.pack(kind, output)
                self.assertEqual(result.returncode, 0, result.stderr)
                directory = output / "probe" / "1.0"
                module = kind == "module"
                artifact = directory / ("module" if module else "script")
                metadata = directory / ("release.json" if module else "script.json")
                self.assertEqual(artifact.stat().st_mode & 0o777, 0o700 if module else 0o600)
                self.assertEqual(metadata.stat().st_mode & 0o777, 0o600)
                self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
                saved = {p.name:p.read_bytes() for p in directory.iterdir()}
                self.assertNotEqual(self.pack(kind, output).returncode, 0)
                self.assertEqual({p.name:p.read_bytes() for p in directory.iterdir()}, saved)

    def test_partial_write_failure_only_cleans_own_new_version(self):
        output = self.root / "partial"
        parent = output / "probe"
        parent.mkdir(parents=True)
        marker = parent / "existing"
        marker.write_text("untouched")
        # A real filesystem error after the first successfully created file.
        with self.assertRaises(OSError):
            write_release(output, "probe", "1.0",
                          {"first": (b"test", 0o600), "x" * 300: (b"test", 0o600)})
        self.assertEqual(list(parent.iterdir()), [marker])
        self.assertEqual(marker.read_text(), "untouched")

    def test_existing_version_symlink_never_traversed(self):
        for kind in ("module", "script"):
            with self.subTest(kind=kind):
                output = self.root / f"{kind}-version"
                (output / "probe").mkdir(parents=True)
                outside = self.root / f"{kind}-outside"
                outside.mkdir()
                version = output / "probe/1.0"
                version.symlink_to(outside, target_is_directory=True)
                self.assertNotEqual(self.pack(kind, output).returncode, 0)
                self.assertTrue(version.is_symlink())
                self.assertEqual(list(outside.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
