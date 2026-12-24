#!/usr/bin/env python3
"""Regression tests for compatibility aliases after Python writes bytecode."""
import tempfile
import unittest
from pathlib import Path

from check_layout import validate


class LayoutTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)
        self.canonical = self.root / "tests" / "alt-p11"
        self.canonical.mkdir(parents=True)
        self.aliases = self.root / "core" / "tests"
        self.aliases.mkdir(parents=True)
        source = self.canonical / "scenario.py"
        source.write_text("pass\n")
        (self.aliases / source.name).symlink_to(source)

    def test_generated_bytecode_is_not_a_canonical_test(self):
        cache = self.canonical / "__pycache__"
        cache.mkdir()
        (cache / "scenario.cpython-312.pyc").write_bytes(b"cache")
        (self.canonical / "old.pyc").write_bytes(b"cache")
        self.assertEqual(validate(self.root), 1)

    def test_real_source_still_requires_alias(self):
        (self.canonical / "unaliased.py").write_text("pass\n")
        with self.assertRaisesRegex(ValueError, "missing or incorrect compatibility alias"):
            validate(self.root)

    def test_stale_alias_still_rejected(self):
        (self.aliases / "stale.py").symlink_to(self.canonical / "scenario.py")
        with self.assertRaisesRegex(ValueError, "unexpected compatibility alias"):
            validate(self.root)


if __name__ == "__main__":
    unittest.main()
