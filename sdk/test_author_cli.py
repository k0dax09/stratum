"""Author entrypoint: interactive, noninteractive and offline signing."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

SDK = Path(__file__).resolve().parent
TOOL = SDK / "stratum_module.py"
ENV = {k: v for k, v in os.environ.items() if not k.startswith("STRATUM_")}


class AuthorCliTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="stratum-author-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.project = self.root / "my-module"
        self.project.mkdir()

    def command(self, *args, input=None, project=None):
        return subprocess.run([sys.executable, TOOL, *args], cwd=project or self.project,
                              input=input, text=True, capture_output=True, env=ENV, timeout=15)

    def init(self, *args, project=None):
        return self.command("init", "--non-interactive", "--language", "python3", "--schema", "ping",
                            "--id", "probe", "--publisher", "lab", "--author", "Автор",
                            "--title", "Lab probe", "--description", "A tiny test module",
                            *args, project=project)

    def document(self, name, project=None):
        return tomllib.loads(((project or self.project) / name).read_text(encoding="utf-8"))

    def test_interactive_new_project_with_git_origin(self):
        git = self.project / ".git"
        git.mkdir()
        (git / "config").write_text('[remote "origin"]\n url = git@github.com:example/probe.git\n')
        # language, id, version, publisher, author, license, schema, title, description, repo
        result = self.command("init", input="\nprobe\n\nlab\nAuthor\n\n\nProbe title\nUseful description\n\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["schema"], "ping")
        self.assertEqual(self.document("manifest.toml")["platform"], "linux-x86_64-python3")
        self.assertEqual(self.document("registry-card.toml"), {"title": "Probe title",
            "description": "Useful description", "source_repo": "https://github.com/example/probe"})
        self.assertTrue((self.project / "main.py").is_file())
        self.assertEqual((git / "config").read_text(), '[remote "origin"]\n url = git@github.com:example/probe.git\n')

    def test_noninteractive_metadata_only_preserves_existing_code(self):
        original = self.project / "main.py"
        original.write_text("# hand-written\n")
        self.assertNotEqual(self.init().returncode, 0)
        self.assertFalse((self.project / "manifest.toml").exists())
        result = self.init("--manifest-only", "--source-repo", "https://example.org/team/probe.git")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(original.read_text(), "# hand-written\n")
        self.assertEqual(self.document("registry-card.toml")["source_repo"], "https://example.org/team/probe")
        before = {p.name:p.read_bytes() for p in self.project.iterdir()}
        self.assertNotEqual(self.init("--manifest-only").returncode, 0)
        self.assertEqual({p.name:p.read_bytes() for p in self.project.iterdir()}, before)

    def test_interactive_existing_code_requires_explicit_metadata_only_confirmation(self):
        code = self.project / "custom.rs"
        code.write_text("// preserve\n")
        self.assertNotEqual(self.command("init", input="no\n").returncode, 0)
        self.assertEqual(list(self.project.iterdir()), [code])
        result = self.command("init", input="yes\nrust\nprobe\n\nlab\nAuthor\n\n\nProbe\nDescription\n-\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.document("manifest.toml")["platform"], "linux-x86_64-static")
        self.assertEqual(code.read_text(), "// preserve\n")
        self.assertEqual(set(p.name for p in self.project.iterdir()), {"custom.rs","manifest.toml","registry-card.toml"})

    def test_credentials_and_invalid_metadata_never_written(self):
        git = self.project / ".git"
        git.mkdir()
        secret = "private-token-fixture"
        (git / "config").write_text(f'[remote "origin"]\n url = https://{secret}@github.com/lab/mod.git\n')
        result = self.init()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(secret, result.stdout + result.stderr)
        self.assertNotIn("source_repo", self.document("registry-card.toml"))
        other = self.root / "other"
        other.mkdir()
        for flags in [
            ("--source-repo", f"https://{secret}@example.org/team/mod"),
            ("--source-repo", "file:///tmp/mod"),
            ("--source-repo", "https://127.0.0.1/team/mod"),
            ("--source-repo", "https://bad_host.example/team/mod"),
            ("--source-repo", "https://example.org/team/mod?secret=bad"),
            ("--description", "bad\x01description"),
            ("--schema", "read_report"),
            ("--id", "../escape"),
        ]:
            with self.subTest(flags=flags):
                result = self.init(*flags, project=other)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(list(other.iterdir()), [])
                self.assertNotIn(secret, result.stdout + result.stderr)
        result = self.init("--schema", "read_report", "--permission", "service.read",
                           "--permission", "inventory.read", project=other)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.document("manifest.toml", other)["permissions"], ["inventory.read", "service.read"])

    def test_existing_collision_symlink_and_aborted_prompt(self):
        sentinel = self.project / "registry-card.toml"
        sentinel.write_text("sentinel")
        self.assertNotEqual(self.init("--manifest-only").returncode, 0)
        self.assertEqual(sentinel.read_text(), "sentinel")
        self.assertFalse((self.project / "manifest.toml").exists())
        sentinel.unlink()
        outside = self.root / "outside"
        outside.write_text("untouched")
        sentinel.symlink_to(outside)
        self.assertNotEqual(self.init("--manifest-only").returncode, 0)
        self.assertEqual(outside.read_text(), "untouched")
        self.assertFalse((self.project / "manifest.toml").exists())
        sentinel.unlink()
        self.assertNotEqual(self.command("init", input="\n").returncode, 0)
        self.assertEqual(list(self.project.iterdir()), [])

    def test_explicit_new_directory_and_symlink_refusal(self):
        new = self.root / "new-project"
        result = self.init("--directory", str(new))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((new / "main.py").is_file())
        alias = self.root / "alias"
        outside = self.root / "outside-dir"
        outside.mkdir()
        alias.symlink_to(outside, target_is_directory=True)
        self.assertNotEqual(self.init("--directory", str(alias)).returncode, 0)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertNotEqual(self.command("init", "--non-interactive").returncode, 0)
        self.assertEqual(list(self.project.iterdir()), [])

    def test_pack_python_signed_artifact_and_key_separation(self):
        self.assertEqual(self.init().returncode, 0)
        key = self.root / "publisher.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key],
                       check=True, capture_output=True, timeout=10)
        package = self.root / "output.stratummod"
        result = self.command("pack", "--key", str(key), "--output", str(package), "--build-python")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["package"], str(package))
        sealed = package.read_bytes()
        envelope = json.loads(sealed)
        self.assertEqual(envelope["signed_release"]["release"]["id"], "probe")
        self.assertNotIn("title", envelope["signed_release"]["release"])
        self.assertEqual(set(envelope), {"artifact_base64", "signed_release"})
        self.assertNotIn(b"PRIVATE KEY", sealed)
        # Independently verify that the package's publisher signature covers
        # canonical release bytes, not the separate registry card.
        from pack_release import canonical
        message = self.root / "message"
        signature = self.root / "signature"
        public = self.root / "public.pem"
        message.write_bytes(canonical(envelope["signed_release"]["release"]))
        signature.write_bytes(bytes.fromhex(envelope["signed_release"]["signature"]))
        subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", public],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", public,
                        "-in", message, "-sigfile", signature], check=True, capture_output=True)
        target = Path(os.environ.get("CARGO_TARGET_DIR", SDK.parent / "core/target"))
        binary = Path(os.environ.get("STRATUM_CORE_BIN", target / "debug/stratum-core"))
        if binary.is_file():
            verified = subprocess.run([binary, "module-package-envelope", package],
                                      capture_output=True, timeout=10, check=True)
            self.assertEqual(verified.stdout, sealed)
        else:
            self.fail("build stratum-core or set STRATUM_CORE_BIN for actual package validator")
        self.assertNotEqual(self.command("pack", "--key", str(key), "--output", str(package), "--build-python").returncode, 0)
        self.assertEqual(package.read_bytes(), sealed)
        linked = self.project / "linked.pem"
        linked.symlink_to(key)
        self.assertNotEqual(self.command("pack", "--key", str(linked), "--output", str(self.root / "linked.stratummod"), "--build-python").returncode, 0)
        inside = self.project / "unsafe.pem"
        inside.write_bytes(key.read_bytes())
        blocked = self.root / "blocked.stratummod"
        self.assertNotEqual(self.command("pack", "--key", str(inside), "--output", str(blocked), "--build-python").returncode, 0)
        self.assertFalse(blocked.exists())

    def test_signing_key_never_becomes_module_artifact(self):
        self.assertEqual(self.init("--manifest-only").returncode, 0)
        key = self.root / "publisher.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key],
                       check=True, capture_output=True)
        alias = self.project / "alias.py"
        os.link(key, alias)
        copy = self.project / "copy.py"
        copy.write_bytes(b"# accidental content\n" + key.read_bytes().replace(b"\n", b"\r\n"))
        for artifact in (key, alias, copy):
            for mode in ("author", "legacy", "package"):
                with self.subTest(artifact=artifact.name, mode=mode):
                    output = self.root / ("leak.stratummod" if mode != "legacy" else "leak-directory")
                    if mode == "author":
                        command = self.command("pack", "--key", str(key), "--artifact", str(artifact),
                                               "--output", str(output))
                    else:
                        command = subprocess.run([sys.executable, SDK / "pack_release.py",
                            "--artifact", artifact, "--key", key, "--manifest", self.project / "manifest.toml",
                            "--output" if mode == "legacy" else "--package", output],
                            capture_output=True, text=True, timeout=15)
                    try:
                        self.assertNotEqual(command.returncode, 0, "private key accepted as artifact")
                        self.assertFalse(output.exists())
                        self.assertNotIn("PRIVATE KEY-----", command.stdout + command.stderr)
                    finally:
                        # Keep the temporary negative fixture isolated even on the red run.
                        if output.is_dir():
                            import shutil
                            shutil.rmtree(output)
                        elif output.exists():
                            output.unlink()

    def test_pack_existing_artifact_is_exact_and_no_implicit_build(self):
        self.assertEqual(self.init("--manifest-only").returncode, 0)
        key = self.root / "publisher.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key], check=True, capture_output=True)
        output = self.root / "existing.stratummod"
        self.assertNotEqual(self.command("pack", "--key", str(key), "--output", str(output)).returncode, 0)
        self.assertFalse(output.exists())
        artifact = self.project / "built.py"
        artifact.write_text("print('fixture')\n")
        result = self.command("pack", "--key", str(key), "--artifact", str(artifact), "--output", str(output))
        self.assertEqual(result.returncode, 0, result.stderr)
        import base64
        self.assertEqual(base64.b64decode(json.loads(output.read_bytes())["artifact_base64"]), artifact.read_bytes())


    def project_files(self):
        return {p.relative_to(self.project).as_posix():
                ("link", str(p.readlink())) if p.is_symlink() else
                ("dir", None) if p.is_dir() else ("file", p.read_bytes())
                for p in self.project.rglob("*")}

    def test_check_python_matches_exact_later_signed_package_without_writes_or_execution(self):
        self.assertEqual(self.init("--source-repo", "https://example.org/team/probe.git").returncode, 0)
        (self.project / "main.py").write_text("from pathlib import Path\nPath('executed').write_text('bad')\n")
        before = self.project_files()
        result = self.command("check", "--build-python")
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["signature"], "not_signed")
        self.assertEqual(receipt["publisher_policy"], "not_checked")
        self.assertEqual(receipt["server_admission"], "not_checked")
        self.assertEqual(receipt["publication"], "not_published")
        self.assertEqual(receipt["registry_card_status"], "validated_unsigned")
        self.assertEqual(receipt["registry_card"], self.document("registry-card.toml"))
        self.assertNotIn("artifact_base64", receipt)
        self.assertNotIn("public_key", receipt)
        from pack_release import canonical
        self.assertEqual(receipt["unsigned_release_sha256"], hashlib.sha256(canonical(receipt["release"])).hexdigest())
        self.assertEqual(before, self.project_files())
        self.assertFalse((self.project / "executed").exists())

        # The explicit reviewed release pin is checked before the real key signs.
        key = self.root / "publisher.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key],
                       check=True, capture_output=True, timeout=10)
        package = self.root / "reviewed.stratummod"
        packed = self.command("pack", "--build-python", "--key", str(key), "--output", str(package),
                              "--expected-unsigned-release-sha256", receipt["unsigned_release_sha256"])
        self.assertEqual(packed.returncode, 0, packed.stderr)
        sealed = json.loads(package.read_bytes())
        self.assertEqual(sealed["signed_release"]["release"], receipt["release"])
        self.assertEqual(before, self.project_files())
        target = Path(os.environ.get("CARGO_TARGET_DIR", SDK.parent / "core/target"))
        binary = Path(os.environ.get("STRATUM_CORE_BIN", target / "debug/stratum-core"))
        public_key = json.loads(packed.stdout)["public_key"]
        verified = subprocess.run([binary, "module-package-inspect", package,
                                   "--publisher", "lab", "--public-key", public_key],
                                  capture_output=True, timeout=10, text=True, check=True)
        inspection = json.loads(verified.stdout)
        self.assertEqual(inspection["release"], receipt["release"])
        self.assertEqual(inspection["signature_verification"], "verified_against_supplied_key")
        self.assertEqual(inspection["publisher_policy"], "not_checked")

    def test_pack_receipt_matches_exact_file_and_native_inspector(self):
        self.assertEqual(self.init().returncode, 0)
        key = self.root / "publisher.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key],
                       check=True, capture_output=True, timeout=10)
        package = self.root / "receipt.stratummod"
        result = self.command("pack", "--build-python", "--key", str(key), "--output", str(package))
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        raw = package.read_bytes()
        self.assertEqual(report.get("package_sha256"), hashlib.sha256(raw).hexdigest())
        self.assertEqual(report.get("package_size"), len(raw))
        self.assertEqual(report["publication"], "not_published")
        target = Path(os.environ.get("CARGO_TARGET_DIR", SDK.parent / "core/target"))
        binary = Path(os.environ.get("STRATUM_CORE_BIN", target / "debug/stratum-core"))
        verified = subprocess.run([binary, "module-package-inspect", package,
                                   "--publisher", "lab", "--public-key", report["public_key"]],
                                  capture_output=True, timeout=10, text=True, check=True)
        inspection = json.loads(verified.stdout)
        self.assertEqual(report["package_sha256"], inspection["package_sha256"])
        self.assertEqual(report["package_size"], inspection["package_size"])
        self.assertEqual(inspection["signature_verification"], "verified_against_supplied_key")

    def test_check_explicit_default_missing_and_linked_artifacts(self):
        self.assertEqual(self.init("--manifest-only").returncode, 0)
        card = self.project / "registry-card.toml"
        card.unlink() # Direct-install authors don't need a registry submission card.
        result = self.command("check")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(result.stdout)
        build = self.project / "build"
        build.mkdir()
        artifact = build / "module"
        artifact.write_bytes(b"print('reviewed')\n")
        before = self.project_files()
        result = self.command("check")
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(result.stdout)
        self.assertIsNone(receipt["registry_card"])
        self.assertEqual(receipt["registry_card_status"], "not_provided")
        self.assertEqual(receipt["release"]["sha256"], hashlib.sha256(artifact.read_bytes()).hexdigest())
        alternate = self.root / "other.py"
        alternate.write_bytes(b"print('other')\n")
        result = self.command("check", "--artifact", str(alternate))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["release"]["sha256"], hashlib.sha256(alternate.read_bytes()).hexdigest())
        symlink = self.root / "alias.py"
        symlink.symlink_to(alternate)
        result = self.command("check", "--artifact", str(symlink))
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(result.stdout)
        self.assertEqual(before, self.project_files())

        # Non-Python build must also enforce same exact platform/shape and ambiguity checks.
        manifest = self.project / "manifest.toml"
        manifest.write_text(manifest.read_text().replace("linux-x86_64-python3", "linux-x86_64-static"))
        result = self.command("check", "--artifact", str(artifact))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("static Linux x86_64 ELF", result.stderr)
        result = self.command("check", "--build-python")
        self.assertNotEqual(result.returncode, 0)
        target = self.project / "target/x86_64-unknown-linux-gnu/release/stratum-authored-module"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"other fixture")
        result = self.command("check")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("specify --artifact", result.stderr)

    def test_check_malformed_or_linked_registry_card_never_outputs_secrets(self):
        self.assertEqual(self.init().returncode, 0)
        valid = self.command("check", "--build-python")
        self.assertEqual(valid.returncode, 0, valid.stderr)
        card = self.project / "registry-card.toml"
        secret = "private-token-fixture"
        for content in [
            f'title="Probe"\nsource_repo="https://{secret}@example.org/team/probe"\n',
            'title="Probe"\nunknown="field"\n',
            'title=["not a string"]\n',
            'description="' + 'x'*17000 + '"\n',
        ]:
            with self.subTest(content=content[:35]):
                card.write_text(content)
                before = self.project_files()
                result = self.command("check", "--build-python")
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)
                self.assertNotIn(secret, result.stdout + result.stderr)
                self.assertEqual(before, self.project_files())
        card.unlink()
        outside = self.root / "external-card"
        outside.write_text('title="still external"\n')
        card.symlink_to(outside)
        before = self.project_files()
        result = self.command("check", "--build-python")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(result.stdout)
        self.assertEqual(before, self.project_files())
        self.assertEqual(outside.read_text(), 'title="still external"\n')

    def test_check_refuses_malformed_and_linked_manifest_and_oversized_artifact(self):
        self.assertEqual(self.init().returncode, 0)
        valid = self.command("check", "--build-python")
        self.assertEqual(valid.returncode, 0, valid.stderr)
        manifest = self.project / "manifest.toml"
        original = manifest.read_text()
        for content in [
            original + '\nunknown = "field"\n',
            original.replace('id = "probe"', 'id = "../escape"'),
            original.replace('schema = "ping"', 'schema = "read_report"'),
        ]:
            with self.subTest(content=content[-40:]):
                manifest.write_text(content)
                before = self.project_files()
                result = self.command("check", "--build-python")
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)
                self.assertEqual(before, self.project_files())
        manifest.unlink()
        outside = self.root / "manifest.toml"
        outside.write_text(original)
        manifest.symlink_to(outside)
        result = self.command("check", "--build-python")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(result.stdout)
        self.assertEqual(outside.read_text(), original)
        manifest.unlink()
        manifest.write_text(original)
        oversized = self.root / "oversized.py"
        with oversized.open("wb") as output:
            output.truncate(8*1024*1024+1)
        result = self.command("check", "--artifact", str(oversized))
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(result.stdout)

    def test_pack_pinned_release_rejects_changed_metadata_or_artifact_before_reading_key(self):
        self.assertEqual(self.init("--manifest-only").returncode, 0)
        artifact = self.project / "ready.py"
        artifact.write_bytes(b"print('reviewed')\n")
        result = self.command("check", "--artifact", str(artifact))
        self.assertEqual(result.returncode, 0, result.stderr)
        pin = json.loads(result.stdout)["unsigned_release_sha256"]
        output = self.root / "out.stratummod"
        absent_key = self.root / "not-present.pem"
        def pack(expect):
            return self.command("pack", "--artifact", str(artifact), "--key", str(absent_key),
                                "--output", str(output), "--expected-unsigned-release-sha256", expect)
        wrong = pack("0"*64)
        self.assertNotEqual(wrong.returncode, 0)
        self.assertIn("unsigned release digest mismatch", wrong.stderr)
        self.assertFalse(output.exists())
        malformed = pack("secret-malformed-token")
        self.assertNotEqual(malformed.returncode, 0)
        self.assertNotIn("secret-malformed-token", malformed.stderr)
        artifact.write_bytes(b"print('changed')\n")
        changed = pack(pin)
        self.assertNotEqual(changed.returncode, 0)
        self.assertIn("unsigned release digest mismatch", changed.stderr)
        self.assertFalse(output.exists())
        artifact.write_bytes(b"print('reviewed')\n")
        manifest = self.project / "manifest.toml"
        manifest.write_text(manifest.read_text().replace('author = "Автор"', 'author = "Changed"'))
        changed = pack(pin)
        self.assertNotEqual(changed.returncode, 0)
        self.assertIn("unsigned release digest mismatch", changed.stderr)
        self.assertFalse(output.exists())
        # A valid pin on current exact bytes should then proceed to key validation.
        refreshed = self.command("check", "--artifact", str(artifact))
        self.assertEqual(refreshed.returncode, 0, refreshed.stderr)
        self.assertNotEqual(pack(json.loads(refreshed.stdout)["unsigned_release_sha256"]).returncode, 0)
        self.assertFalse(output.exists())

if __name__ == "__main__":
    unittest.main()
