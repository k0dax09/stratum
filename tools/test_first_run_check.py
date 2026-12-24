"""Offline first-run profile CLI: synthetic private configurations only."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CHECK = Path(__file__).with_name("first-run-check.py")
DEPLOY = CHECK.parents[1] / "deploy"
TOKEN = "a" * 64
PASSWORD = "b" * 64


class FirstRunCheck(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.path = Path(self.scratch.name) / "server.env"
        self.pg = (DEPLOY / "server.env.example").read_text().replace(
            "STRATUM_CORE_ADMIN_TOKEN=\n", f"STRATUM_CORE_ADMIN_TOKEN={TOKEN}\n"
        ).replace("STRATUM_CORE_PG_PASSWORD=\n", f"STRATUM_CORE_PG_PASSWORD={PASSWORD}\n")
        self.sqlite = (DEPLOY / "server.sqlite.env.example").read_text().replace(
            "STRATUM_CORE_ADMIN_TOKEN=\n", f"STRATUM_CORE_ADMIN_TOKEN={TOKEN}\n"
        ).replace("# STRATUM_CORE_TLS_", "STRATUM_CORE_TLS_")

    def check(self, content=None, *args, ok=False):
        if content is not None:
            self.path.write_text(content)
            self.path.chmod(0o600)
        result = subprocess.run([sys.executable, str(CHECK), str(self.path), *args],
                                capture_output=True, text=True, timeout=5)
        output = result.stdout + result.stderr
        self.assertNotIn(TOKEN, output)
        self.assertNotIn(PASSWORD, output)
        self.assertEqual(result.returncode, 0 if ok else 2, output)
        if ok:
            self.assertNotIn("rejected", output)
            self.assertIn("configuration_only", output)
        else:
            self.assertIn("configuration rejected:", output)
        return output

    def test_default_pg_and_explicit_sqlite(self):
        self.check(self.pg, ok=True)
        self.check(self.sqlite)
        self.check(self.sqlite, "--profile", "sqlite-lab", ok=True)
        self.check(self.pg, "--profile", "sqlite-lab")

    def test_unconfigured_and_missing_tls(self):
        self.check((DEPLOY / "server.env.example").read_text())
        self.check(self.sqlite.replace("STRATUM_CORE_TLS_KEY=", "# STRATUM_CORE_TLS_KEY="),
                   "--profile", "sqlite-lab")

    def test_refuses_noninitial_and_ambiguous_values(self):
        for addition in ("STRATUM_CORE_MODULE_IMPORT=1\n",
                         "STRATUM_CORE_BACKEND=postgres\n",
                         "STRATUM_CORE_ADMIN_TOKEN=$(echo secret)\n",
                         "UNKNOWN=untrusted\n",
                         "# continuation \\" + "\n"):
            with self.subTest(addition=addition):
                self.check(self.pg + addition)
        for previous, replacement in (("127.0.0.1:8092", "0.0.0.0:8092"),
                                      ("/run/stratum-pg", "/tmp/other"),
                                      ("stratum_app", "postgres"),
                                      (PASSWORD, TOKEN),
                                      (PASSWORD, "short")):
            self.check(self.pg.replace(previous, replacement))

    def test_actual_staged_template_and_nonmutation(self):
        stage = self.path.parent / "fresh-staging"
        stage.mkdir(mode=0o700)
        fixture = self.path.parent / "fake-core"
        fixture.write_text("#!/bin/sh\nexit 0\n")
        fixture.chmod(0o700)
        env = dict(os.environ, DESTDIR=str(stage), STRATUM_INSTALL_BINARY=str(fixture))
        subprocess.run(["bash", str(DEPLOY / "install.sh"), "server"], env=env,
                       check=True, capture_output=True, timeout=5)
        self.path = stage / "etc/stratum/server.env"
        original = self.path.read_bytes()
        self.assertEqual(original, (DEPLOY / "server.env.example").read_bytes())
        self.check()
        self.assertEqual(original, self.path.read_bytes())
        self.check(self.pg, ok=True)
        self.assertEqual(self.pg.encode(), self.path.read_bytes())
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_private_regular_path_and_bounds(self):
        self.path.write_text(self.pg)
        self.path.chmod(0o644)
        self.check()
        self.path.chmod(0o600)
        target = self.path.with_name("original")
        self.path.rename(target)
        self.path.symlink_to(target)
        self.check()
        self.path.unlink()
        os.link(target, self.path)
        self.check()
        self.path.unlink()
        self.check(self.pg + "#" + "a" * 17000)
        self.check(self.pg.replace("\n", "\r\n"))
        self.check(self.pg.replace(TOKEN, TOKEN + '"'))


if __name__ == "__main__":
    unittest.main()
