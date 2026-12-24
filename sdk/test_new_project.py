"""Local author project creation: contract and no-overwrite regressions."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

SDK = Path(__file__).resolve().parent
TOOL = SDK / "new_project.py"
CLEAN_ENV = {k: v for k, v in os.environ.items() if not k.startswith("STRATUM_")}


class NewProjectTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="scaffold-test-")
        self.addCleanup(self.temp.cleanup)
        self.parent = Path(self.temp.name)
        self.output = self.parent / "project with spaces"

    def create(self, *, output=None, kind="module", language="python3", schema="ping",
               module_id="custom-probe", version="1.2.3", publisher="example",
               author='Example "Author" — автор', license_id="Apache-2.0",
               permissions=()):
        output = output or self.output
        command = [sys.executable, TOOL, "--kind", kind, "--language", language,
                   "--schema", schema, "--id", module_id, "--version", version,
                   "--publisher", publisher, "--author", author, "--license", license_id,
                   "--output", output]
        for permission in permissions:
            command += ["--permission", permission]
        return subprocess.run(command, capture_output=True, text=True, timeout=10, env=CLEAN_ENV)

    def manifest(self, output=None):
        return tomllib.loads(((output or self.output) / "manifest.toml").read_text())

    def test_python_ping_starter_has_exact_custom_id_and_toml(self):
        result = self.create()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.manifest(), dict(id="custom-probe", version="1.2.3",
            schema="ping", publisher="example", author='Example "Author" — автор',
            license="Apache-2.0", platform="linux-x86_64-python3"))
        self.assertIn('"custom-probe"', (self.output / "main.py").read_text())
        self.assertTrue((self.output / "LICENSE-SDK").is_file())
        self.assertIn("pack_release.py", (self.output / "README.md").read_text())
        self.assertEqual(sorted(p.name for p in self.output.iterdir()),
                         [".gitignore", "LICENSE-SDK", "README.md", "main.py", "manifest.toml"])

    def test_go_and_rust_declare_only_relative_local_sdk_dependency(self):
        for language, source in (("go", "main.go"), ("rust", "src/main.rs")):
            with self.subTest(language=language):
                output = self.parent / language
                result = self.create(output=output, language=language)
                self.assertEqual(result.returncode, 0, result.stderr)
                text = (output / source).read_text()
                self.assertIn('"custom-probe"', text)
                self.assertEqual(self.manifest(output)["platform"], "linux-x86_64-static")
                if language == "go":
                    declaration = (output / "go.mod").read_text()
                    dependency = next(line for line in declaration.splitlines()
                                      if line.startswith("replace stratum.local/module-sdk => "))
                    dep = json.loads(dependency.split(" => ", 1)[1])
                    self.assertFalse(Path(dep).is_absolute())
                    self.assertEqual((output / dep).resolve(), (SDK / "go").resolve())
                else:
                    declaration = tomllib.loads((output / "Cargo.toml").read_text())
                    dep = declaration["dependencies"]["stratum-module-sdk"]["path"]
                    self.assertFalse(Path(dep).is_absolute())
                    self.assertEqual((output / dep).resolve(), SDK.resolve())
                    self.assertIn("workspace", declaration)

    def test_scripts_have_separate_manifest_and_pack_tool(self):
        for language, file in (("bash", "main.sh"), ("lua54", "main.lua")):
            with self.subTest(language=language):
                output = self.parent / language
                result = self.create(output=output, kind="script", language=language)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.manifest(output), dict(id="custom-probe", version="1.2.3",
                    schema="ping", publisher="example", author='Example "Author" — автор',
                    license="Apache-2.0", engine=language))
                self.assertIn("custom-probe", (output / file).read_text())
                self.assertIn("pack_script.py", (output / "README.md").read_text())
                self.assertNotIn("pack_release.py", (output / "README.md").read_text())

    def test_read_report_requires_explicit_permissions_and_exact_manifest(self):
        missing = self.create(schema="read_report")
        self.assertNotEqual(missing.returncode, 0)
        self.assertFalse(self.output.exists())
        result = self.create(schema="read_report", permissions=("inventory.read", "service.read"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.manifest()["permissions"], ["inventory.read", "service.read"])
        self.assertIn('"custom-probe"', (self.output / "main.py").read_text())

    def test_invalid_inputs_do_not_create_any_project(self):
        cases = [
            dict(module_id="../escape"), dict(module_id="os_release"), dict(module_id="os-release"),
            dict(version="bad..version"), dict(publisher="bad/publisher"), dict(author=" bad"),
            dict(author="bad\x01author"), dict(license_id="not a token"),
            dict(kind="module", language="bash"), dict(kind="module", language="lua54"),
            dict(kind="script", language="python3"), dict(kind="script", language="go"),
            dict(kind="script", language="bash", schema="read_report", permissions=("inventory.read",)),
            dict(permissions=("inventory.read",)),
            dict(schema="read_report", permissions=("service.read", "inventory.read")),
            dict(schema="read_report", permissions=("inventory.read", "inventory.read")),
            dict(schema="read_report", permissions=("package.write",)),
            dict(kind="script", language="lua54", permissions=("inventory.read",)),
        ]
        for case in cases:
            with self.subTest(case=case):
                result = self.create(**case)
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertFalse(self.output.exists())
                self.assertEqual(list(self.parent.iterdir()), [])

    def test_existing_directory_file_and_symlink_are_untouched(self):
        self.output.mkdir()
        marker = self.output / "marker"
        marker.write_text("existing")
        result = self.create()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(marker.read_text(), "existing")
        self.assertEqual(list(self.output.iterdir()), [marker])
        existing = self.parent / "file"
        existing.write_text("sentinel")
        self.assertNotEqual(self.create(output=existing).returncode, 0)
        self.assertEqual(existing.read_text(), "sentinel")
        link = self.parent / "link"
        link.symlink_to(self.output, target_is_directory=True)
        self.assertNotEqual(self.create(output=link).returncode, 0)
        self.assertTrue(link.is_symlink())
        self.assertEqual(list(self.output.iterdir()), [marker])

    def test_symlinked_parent_or_ancestor_does_not_create_outside_project(self):
        outside = self.parent / "outside"
        outside.mkdir()
        marker = outside / "marker"
        marker.write_text("preserve")
        nested = outside / "nested"
        nested.mkdir()
        alias = self.parent / "alias"
        alias.symlink_to(outside, target_is_directory=True)
        for output in (alias / "project", alias / "nested" / "project"):
            with self.subTest(output=output):
                result = self.create(output=output)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(output.exists())
        self.assertEqual(marker.read_text(), "preserve")
        self.assertEqual(sorted(p.name for p in outside.iterdir()), ["marker", "nested"])
        self.assertEqual(list(nested.iterdir()), [])
        self.assertTrue(alias.is_symlink())

    def test_partial_write_error_only_removes_own_project(self):
        from new_project import write_new_project
        marker = self.parent / "marker"
        marker.write_text("preserve")
        with self.assertRaises(OSError):
            write_new_project(self.output, {"src/main.rs": "test", "x" * 300: "not written"})
        self.assertFalse(self.output.exists())
        self.assertEqual(marker.read_text(), "preserve")
        self.assertEqual(list(self.parent.iterdir()), [marker])

    def test_deterministic_starter_and_missing_parent_refusal(self):
        first = self.parent / "one"
        second = self.parent / "two"
        self.assertEqual(self.create(output=first, language="rust").returncode, 0)
        self.assertEqual(self.create(output=second, language="rust").returncode, 0)
        def contents(root):
            return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}
        self.assertEqual(contents(first), contents(second))
        absent = self.parent / "absent" / "child"
        self.assertNotEqual(self.create(output=absent).returncode, 0)
        self.assertFalse(absent.parent.exists())


if __name__ == "__main__":
    unittest.main()
