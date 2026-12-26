"""Dependency inventory: deterministic graph and exact upstream text fixtures."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import dependency_inventory as inventory

SOURCE = "registry+https://example.invalid/index"
KEY = "a" * 64
TARGET = "x86_64-unknown-linux-gnu"


class DependencyInventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="dependency-inventory-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)

    def fixture(self, location, *, missing=False, symlink=False, bad_lock=False):
        location.mkdir()
        root_id = str(location / "core")
        sdk_id = str(location / "sdk")
        specs = [
            (root_id, "stratum-core", None, "AGPL-3.0-only"),
            (sdk_id, "stratum-module-sdk", None, "Apache-2.0"),
            ("normal", "one", SOURCE, "MIT OR Apache-2.0"),
            ("build", "two", SOURCE, "BSD-3-Clause"),
            ("dev", "dev-only", SOURCE, "MIT"),
        ]
        packages = []
        lock = "version = 4\n"
        for package_id, name, source, license in specs:
            root = location / name
            root.mkdir()
            (root / "Cargo.toml").write_text("# synthetic manifest")
            license_file = None
            if name == "one":
                (root / "LICENSE-MIT").write_bytes(b"Exact upstream text\n")
                (root / "nested").mkdir()
                (root / "nested/NOTICE").write_bytes(b"Nested notice\n")
                (root / "legal").mkdir()
                (root / "legal/custom.txt").write_bytes(b"Custom notice\n")
                license_file = "legal/custom.txt"
                if symlink:
                    (root / "LICENSE-injected").symlink_to(location / "stratum-core/Cargo.toml")
            elif name == "two" and not missing:
                (root / "COPYING").write_bytes(b"Another license\n")
            packages.append({"id": package_id, "name": name, "version": "1.0.0",
                             "source": source, "license": None if missing and name == "two" else license,
                             "license_file": license_file, "manifest_path": str(root / "Cargo.toml")})
            if not (bad_lock and name == "one"):
                lock += f'\n[[package]]\nname = "{name}"\nversion = "1.0.0"\n'
                if source:
                    lock += f'source = "{source}"\nchecksum = "{KEY}"\n'
        lock_path = location / "Cargo.lock"
        lock_path.write_text(lock)

        def edge(pkg, *kinds):
            return {"pkg": pkg, "dep_kinds": [{"kind": k, "target": None} for k in kinds]}

        metadata = {"packages": packages, "workspace_members": [root_id, sdk_id],
                    "resolve": {"nodes": [
                        {"id": root_id, "deps": [edge(sdk_id, None), edge("normal", None),
                                                 edge("build", "build"), edge("dev", "dev")]},
                        {"id": sdk_id, "deps": [edge("normal", None)]},
                        {"id": "normal", "deps": [edge("build", None)]},
                        {"id": "build", "deps": []}, {"id": "dev", "deps": []},
                    ]}}
        return metadata, lock_path

    def generate(self, location, output, **kwargs):
        metadata, lock = self.fixture(location, **kwargs)
        return inventory.generate(metadata, lock, TARGET, output)

    def test_nondev_graph_exact_notice_bytes_and_declared_license(self):
        out = self.base / "output"
        report = self.generate(self.base / "first", out)
        names = {row["name"]: row for row in report["packages"]}
        self.assertEqual(set(names), {"stratum-core", "stratum-module-sdk", "one", "two"})
        self.assertEqual(names["one"]["license"], "MIT OR Apache-2.0")
        self.assertEqual(names["one"]["checksum"], KEY)
        self.assertEqual(names["one"]["source"], SOURCE)
        self.assertFalse(names["one"]["review_needed"])
        self.assertEqual(names["stratum-core"]["kind"], "workspace")
        files = names["one"]["notices"]
        self.assertEqual({Path(row["path"]).name for row in files},
                         {"LICENSE-MIT", "NOTICE", "custom.txt"})
        for row in files:
            path = out / row["path"]
            self.assertFalse(Path(row["path"]).is_absolute())
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), row["sha256"])
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        payload = (out / "DEPENDENCIES.json").read_text()
        self.assertNotIn(str(self.base), payload)
        self.assertEqual(inventory.verify(out), report)

    def test_agent_inventory_records_explicit_feature_and_cannot_be_mistaken_for_server(self):
        metadata, lock = self.fixture(self.base / "agent-source")
        out = self.base / "agent-inventory"
        report = inventory.generate(metadata, lock, TARGET, out, features=["agent-binary"])
        self.assertEqual(report["features"], ["agent-binary"])
        self.assertEqual(inventory.verify(out, features=["agent-binary"]), report)
        with self.assertRaises(ValueError):
            inventory.verify(out)
        with self.assertRaises(ValueError):
            inventory.generate(metadata, lock, TARGET, self.base / "bad", features=["agent-binary", "postgres-storage"])

    def test_deterministic_independent_location_and_no_overwrite(self):
        first, second = self.base / "out1", self.base / "out2"
        self.generate(self.base / "first", first)
        self.generate(self.base / "second", second)
        def tree(directory):
            return {str(p.relative_to(directory)): p.read_bytes() for p in directory.rglob("*") if p.is_file()}
        self.assertEqual(tree(first), tree(second))
        previous = tree(first)
        metadata, lock = self.fixture(self.base / "third")
        with self.assertRaises(FileExistsError):
            inventory.generate(metadata, lock, TARGET, first)
        self.assertEqual(tree(first), previous)

    def test_missing_license_or_notice_is_explicit_review(self):
        out = self.base / "out"
        report = self.generate(self.base / "first", out, missing=True)
        package = next(row for row in report["packages"] if row["name"] == "two")
        self.assertIsNone(package["license"])
        self.assertEqual(package["notices"], [])
        self.assertTrue(package["review_needed"])
        self.assertEqual(inventory.verify(out), report)

    def test_unsafe_notice_and_unmatched_lock_fail_before_output(self):
        for error in ("symlink", "bad_lock"):
            with self.subTest(error=error):
                output = self.base / f"out-{error}"
                with self.assertRaises(ValueError):
                    self.generate(self.base / error, output, **{error: True})
                self.assertFalse(output.exists())

    def test_credentialed_source_not_written_to_inventory(self):
        data, lock = self.fixture(self.base / "private-source")
        source = "registry+https://user:secret@example.invalid/index"
        for package in data["packages"]:
            if package.get("source") == SOURCE:
                package["source"] = source
        lock.write_text(lock.read_text().replace(SOURCE, source))
        output = self.base / "private-output"
        with self.assertRaisesRegex(ValueError, "credentials"):
            inventory.generate(data, lock, TARGET, output)
        self.assertFalse(output.exists())

    def test_verifier_rejects_changed_missing_extra_and_traversal(self):
        out = self.base / "out"
        report = self.generate(self.base / "first", out)
        row = next(row for row in report["packages"] if row["name"] == "one")
        path = out / row["notices"][0]["path"]
        original = path.read_bytes()
        path.write_bytes(b"modified")
        with self.assertRaises(ValueError):
            inventory.verify(out)
        path.unlink()
        with self.assertRaises(ValueError):
            inventory.verify(out)
        path.write_bytes(original)
        (out / "unexpected").write_text("extra")
        with self.assertRaises(ValueError):
            inventory.verify(out)
        (out / "unexpected").unlink()
        row["notices"][0]["path"] = "../outside"
        (out / "DEPENDENCIES.json").write_text(json.dumps(report))
        with self.assertRaises(ValueError):
            inventory.verify(out)


if __name__ == "__main__":
    unittest.main()
