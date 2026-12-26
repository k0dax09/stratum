#!/usr/bin/env python3
"""CI selection must never silently treat an unknown change as irrelevant."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

from ci_selection import classify, changed_paths, gate, JOBS, LEAF_MODULES

ALL = frozenset(JOBS)
CORE = frozenset(("rust", "sdk", "api", "package", "agent-package", "measure"))

class SelectionTests(unittest.TestCase):
    def test_documentation_does_not_build_core(self):
        self.assertEqual(classify(["docs/en/guide/status.md"]), {"docs", "site"})
        self.assertEqual(classify(["README.md", "README.ru.md"]), {"docs"})
        self.assertEqual(classify(["tools/measure-agent/evidence/2026-12-26/native-alt.md"]), {"docs"})
        self.assertEqual(classify(["docs/.vitepress/theme/style.css"]), {"docs", "site"})

    def test_archives_share_license_inputs(self):
        self.assertEqual(classify(["LICENSE"]), {"docs", "package", "agent-package"})
        self.assertEqual(classify(["docs/LICENSE"]), {"docs", "site", "package", "agent-package"})
        self.assertEqual(classify(["sdk/LICENSE"]), CORE | {"docs"})

    def test_measurement_source_runs_only_its_own_tests(self):
        self.assertEqual(classify(["tools/measure-agent/fleet_compare.py"]), {"measure", "docs"})
        self.assertEqual(classify(["tools/measure-agent/alt-p11-release-case.sh"]), {"measure", "docs"})
        self.assertEqual(classify(["tools/measure-agent/new-unknown.bin"]), ALL)

    def test_module_leaf_changes_keep_every_consumer_but_skip_unrelated_jobs(self):
        for name in ["capacity-report", "service-health", "package-checklist", "maintenance-readiness", "alt-platform-report"]:
            for source in ("src/main.rs", "tests/contract.rs"):
                self.assertEqual(classify([f"modules/{name}/{source}"]), {"rust", "sdk", "package", "docs"})
            self.assertEqual(classify([f"modules/{name}/Cargo.toml"]), CORE | {"docs"})
        self.assertEqual(classify(["modules/probe/probe.py"]), CORE | {"docs"})

    def test_leaf_module_dependency_boundary(self):
        root = Path(__file__).resolve().parents[1]
        leaves = {root / Path(path).parent.parent for path in LEAF_MODULES}
        names = {tomllib.loads((leaf / "Cargo.toml").read_text())["package"]["name"] for leaf in leaves}
        lock = tomllib.loads((root / "Cargo.lock").read_text())
        self.assertEqual(len(names), 5)
        for package in lock["package"]:
            deps = {item.split()[0] for item in package.get("dependencies", [])}
            self.assertFalse(deps & names, f"{package['name']} depends on a selectively tested leaf module")
        self.assertTrue(all((root / path).is_file() for path in LEAF_MODULES))

    def test_shared_and_unknown_inputs_force_full(self):
        for path in ["docs/public/api/admin-draft.openapi.json", ".github/workflows/core.yml", "tools/ci_selection.py", "unrecognized/file", "tools/measure-agent/evidence/not-prose.py", "docs/unrecognized.py"]:
            with self.subTest(path=path):
                self.assertEqual(classify([path]), ALL)
        self.assertEqual(classify(None), ALL)
        self.assertEqual(classify([]), {"docs"})

    def test_known_core_inputs_do_not_rebuild_site(self):
        for path in ["Cargo.lock", "core/src/lib.rs", "sdk/python/stratum.py", "modules/x/src/main.rs", "deploy/install.sh", "tests/integration/admin-api.py"]:
            self.assertEqual(classify([path]), CORE | {"docs"})

    def test_mixed_changes_use_union(self):
        self.assertEqual(classify(["README.md", "LICENSE", "docs/guide/status.md"]), {"docs", "site", "package", "agent-package"})

    def test_gate_rejects_false_skips_or_invalid_selection(self):
        selected = {job: "false" for job in CORE}
        results = {job: "skipped" for job in CORE}
        gate("success", selected, results, CORE)
        with self.assertRaises(ValueError):
            gate("failure", selected, results, CORE)
        for bad in ("", "True", None):
            with self.assertRaises(ValueError):
                gate("success", dict(selected, rust=bad), results, CORE)
        with self.assertRaises(ValueError):
            gate("success", dict(selected, rust="true"), results, CORE)
        with self.assertRaises(ValueError):
            gate("success", selected, dict(results, rust="failure"), CORE)
        gate("success", dict(selected, rust="true"), dict(results, rust="success"), CORE)

class GitTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Test")
        (self.root / "core.txt").write_text("a")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], text=True).strip()

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "change")
        return self.git("rev-parse", "HEAD")

    def test_push_includes_both_rename_paths_and_all_commits(self):
        (self.root / "core.txt").rename(self.root / "README.md")
        self.commit()
        (self.root / "two\nlines.md").write_text("a")
        head = self.commit()
        self.assertEqual(set(changed_paths(self.root, "push", "refs/heads/main", self.base, head)), {"core.txt", "README.md", "two\nlines.md"})

    def test_selector_command_emits_every_boolean(self):
        (self.root / "README.md").write_text("a")
        head = self.commit()
        output = self.root / "github-output"
        environment = dict(os.environ, EVENT_NAME="push", EVENT_REF="refs/heads/main",
                           BASE_SHA=self.base, HEAD_SHA=head, GITHUB_OUTPUT=str(output))
        script = Path(__file__).with_name("ci_selection.py").resolve()
        subprocess.run([sys.executable, str(script), "select"], cwd=self.root,
                       env=environment, check=True, capture_output=True)
        self.assertEqual(dict(line.split("=") for line in output.read_text().splitlines()),
                         {job: str(job == "docs").lower() for job in JOBS})

    def test_complete_diff_more_than_github_path_limit(self):
        for index in range(350):
            (self.root / f"doc-{index:03}.md").write_text("a")
        head = self.commit()
        paths = changed_paths(self.root, "push", "refs/heads/main", self.base, head)
        self.assertEqual(len(paths), 350)

    def test_pr_merge_diff_includes_deleted_file(self):
        self.git("checkout", "-qb", "feature")
        (self.root / "core.txt").unlink()
        self.commit()
        self.git("checkout", "-q", "main")
        self.git("merge", "--no-ff", "-qm", "merge", "feature")
        head = self.git("rev-parse", "HEAD")
        self.assertEqual(changed_paths(self.root, "pull_request", "refs/pull/1/merge", self.base, head), ["core.txt"])

    def test_missing_refs_tag_manual_or_non_ancestor_force_full(self):
        for event, ref, base in [("push", "refs/tags/v1", self.base), ("workflow_dispatch", "refs/heads/main", self.base), ("push", "refs/heads/main", "0"*40), ("push", "refs/heads/main", "x"), ("pull_request", "refs/pull/1/merge", self.base), ("unknown", "refs/heads/main", self.base)]:
            with self.subTest(event=event, ref=ref, base=base):
                self.assertIsNone(changed_paths(self.root, event, ref, base, self.base))
        self.git("checkout", "-qb", "divergent")
        (self.root / "other").write_text("a")
        other = self.commit()
        self.assertIsNone(changed_paths(self.root, "push", "refs/heads/main", other, self.base))

if __name__ == "__main__":
    unittest.main()
