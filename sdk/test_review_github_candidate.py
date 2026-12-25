"""CLI acceptance tests for reviewing a downloaded candidate without network or publication."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest

import discover_github

SDK = Path(__file__).resolve().parent
CORE = Path(os.environ.get("STRATUM_CORE_BIN", Path(os.environ.get(
    "CARGO_TARGET_DIR", SDK.parent / "core/target")) / "debug/stratum-core"))


class CandidateReviewTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="stratum-candidate-review-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.key = self.root / "publisher.pem"
        self.artifact = self.root / "probe.py"
        self.package = self.root / "probe.stratummod"
        self.snapshot = self.root / "discovery.json"
        self.manifest = self.root / "catalog.toml"
        self.artifact.write_text("print('probe')\n")
        self.run_checked("openssl", "genpkey", "-algorithm", "Ed25519", "-out", self.key)
        public = self.run_checked("openssl", "pkey", "-in", self.key,
                                  "-pubout", "-outform", "DER")[-32:].hex()
        self.run_checked(sys.executable, SDK/"pack_release.py", "--artifact", self.artifact,
                         "--key", self.key, "--id", "probe", "--version", "1.0.0",
                         "--publisher", "lab", "--author", "Lab", "--license", "MIT",
                         "--schema", "ping", "--platform", "linux-x86_64-python3",
                         "--package", self.package)
        self.raw = self.package.read_bytes()
        self.digest = hashlib.sha256(self.raw).hexdigest()
        self.data = {"schema":1, "source":"github-public-topic", "topic":"stratum-modules",
                     "verification":"unverified", "total_matching_repositories":1,
                     "incomplete":False, "excluded_repositories":0, "repositories":[{
                         "repository":"alice/probe", "repository_url":"https://github.com/alice/probe",
                         "release":{"id":13,"tag":"v1.0.0"}, "status":"candidates",
                         "excluded_assets":0, "assets":[{
                             "id":17,"name":"probe.stratummod","size":len(self.raw),
                             "github_sha256":self.digest,"verification":"unverified",
                         }],
                     }]}
        self.write_snapshot()
        self.write_manifest(public)

    def run_checked(self, *args):
        return subprocess.run(list(map(str,args)), check=True, capture_output=True, timeout=20).stdout

    def write_snapshot(self):
        self.snapshot.write_text(json.dumps(self.data))

    def write_manifest(self, public):
        now = int(time.time())
        publishers = f'lab = "{public}"' if public is not None else ''
        self.manifest.write_text(f'registry_id="local"\nsequence=1\ngenerated_at={now-1}\n'
                                 f'expires_at={now+3600}\nreleases=[]\n[publishers]\n{publishers}\n')

    def run_review(self, *extra, release=13, asset=17, repo="alice/probe"):
        return subprocess.run([sys.executable, str(SDK/"review_github_candidate.py"),
                               "--discovery", str(self.snapshot), "--repository", repo,
                               "--release-id", str(release), "--asset-id", str(asset),
                               "--package", str(self.package), "--registry-manifest", str(self.manifest),
                               "--core-bin", str(CORE), *extra],
                              capture_output=True,text=True,timeout=30)

    def assert_refused(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("Traceback", result.stderr)

    def test_exact_signature_and_receipt_no_mutations(self):
        before = {p.name:p.read_bytes() for p in self.root.iterdir() if p.is_file()}
        result = self.run_review()
        self.assertEqual(result.returncode,0,result.stderr)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["status"],"verified_not_published")
        self.assertEqual(receipt["release"]["id"],"probe")
        self.assertEqual(receipt["release"]["version"],"1.0.0")
        self.assertEqual(receipt["release"]["publisher"],"lab")
        self.assertEqual(receipt["release"]["package_sha256"],self.digest)
        self.assertEqual(receipt["source"]["repository"],"alice/probe")
        self.assertEqual(receipt["source"]["asset_id"],17)
        self.assertEqual(receipt["signed_metadata"]["platform"],"linux-x86_64-python3")
        self.assertEqual(receipt["signed_metadata"]["permissions"],[])
        self.assertEqual(receipt["signed_metadata"]["schema"],"ping")
        self.assertNotIn("signature", receipt)
        self.assertEqual({p.name:p.read_bytes() for p in self.root.iterdir() if p.is_file()},before)

    def test_direct_discovery_snapshot_reviews_exact_signed_artifact(self):
        def request(path, *, allow_missing=False):
            if path == "/repos/alice/probe":
                self.assertFalse(allow_missing)
                return {"full_name":"alice/probe","private":False,"archived":False,
                        "fork":False,"disabled":False,"topics":["stratum-modules"]}
            self.assertEqual(path, "/repos/alice/probe/releases/latest")
            self.assertTrue(allow_missing)
            return {"id":13,"tag_name":"v1.0.0","draft":False,"prerelease":False,
                    "assets":[{"id":17,"name":"probe.stratummod","state":"uploaded",
                               "size":len(self.raw),"digest":"sha256:"+self.digest}]}
        self.data = discover_github.discover_repository(request, "alice/probe")
        self.write_snapshot()
        before = self.manifest.read_bytes()
        result = self.run_review("--format", "catalog-toml")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(tomllib.loads(result.stdout), {"releases":[
            {"package":"probe.stratummod","package_sha256":self.digest}]})
        self.assertEqual(self.manifest.read_bytes(), before)

    def test_catalog_toml_is_exact_reviewed_entry_and_builds_registry(self):
        nested = self.root / 'Проверено'
        nested.mkdir()
        package = nested / 'probe "1".stratummod'
        self.package.rename(package)
        self.package = package
        before = self.manifest.read_bytes()
        result = self.run_review("--format", "catalog-toml")
        self.assertEqual(result.returncode, 0, result.stderr)
        parsed = tomllib.loads(result.stdout)
        self.assertEqual(parsed, {"releases": [{
            "package": 'Проверено/probe "1".stratummod',
            "package_sha256": self.digest,
        }]})
        self.assertEqual(self.manifest.read_bytes(), before)
        self.assertEqual(package.read_bytes(), self.raw)
        self.manifest.write_text(before.decode().replace("releases=[]\n", "")
                                 + "\n" + result.stdout)
        with tempfile.TemporaryDirectory(prefix="registry-signing-key-") as keys:
            key = Path(keys)/"registry.pem"
            self.run_checked("openssl", "genpkey", "-algorithm", "Ed25519", "-out", key)
            out = self.root/"registry"
            self.run_checked(sys.executable, SDK/"build_registry.py",
                             "--manifest", self.manifest, "--key", key,
                             "--output", out, "--core-bin", CORE)
        self.assertEqual((out/"packages"/(self.digest+".stratummod")).read_bytes(), self.raw)

    def test_catalog_toml_does_not_emit_unverified_entries(self):
        self.write_manifest(None)
        self.assert_refused(self.run_review("--format", "catalog-toml"))

    def test_catalog_toml_rejects_control_characters_in_package_path(self):
        for name in ('probe\n[[releases]].stratummod', 'probe\x7f.stratummod'):
            with self.subTest(name=name):
                target = self.root/name
                self.package.rename(target)
                self.package = target
                result = self.run_review("--format", "catalog-toml")
                self.assert_refused(result)
                self.assertIn("control characters", result.stderr)

    def test_catalog_toml_requires_package_under_manifest_directory(self):
        folder = self.root/"registry-input"
        folder.mkdir()
        target = folder/self.manifest.name
        self.manifest.rename(target)
        self.manifest = target
        self.assert_refused(self.run_review("--format", "catalog-toml"))
        # The original JSON review still supports manually downloaded packages.
        result = self.run_review()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_digest_requires_independent_pin(self):
        self.data["repositories"][0]["assets"][0]["github_sha256"] = None
        self.write_snapshot()
        self.assert_refused(self.run_review())
        result = self.run_review("--expected-sha256", self.digest)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assert_refused(self.run_review("--expected-sha256", "0"*64))

    def test_changed_size_or_bytes_and_wrong_identity_refused(self):
        for kw in ({"release":99},{"asset":99},{"repo":"other/probe"}):
            self.assert_refused(self.run_review(**kw))
        self.assert_refused(self.run_review("--expected-sha256","a"*64))
        self.package.write_bytes(self.raw+b" ")
        self.assert_refused(self.run_review())

    def test_recomputed_github_digest_does_not_authorize_tampered_signature(self):
        package = json.loads(self.raw)
        sig = package["signed_release"]["signature"]
        package["signed_release"]["signature"] = ("1" if sig[0] == "0" else "0") + sig[1:]
        tampered = json.dumps(package,separators=(",",":")).encode()
        self.package.write_bytes(tampered)
        candidate = self.data["repositories"][0]["assets"][0]
        candidate["size"]=len(tampered)
        candidate["github_sha256"]=hashlib.sha256(tampered).hexdigest()
        self.write_snapshot()
        self.assert_refused(self.run_review())

    def test_reviewed_exact_package_can_enter_existing_signed_registry_workflow(self):
        reviewed=self.run_review()
        self.assertEqual(reviewed.returncode,0,reviewed.stderr)
        receipt=json.loads(reviewed.stdout)
        self.manifest.write_text(self.manifest.read_text().replace(
            "releases=[]", 'releases=[{package="probe.stratummod"}]'))
        with tempfile.TemporaryDirectory(prefix="registry-signing-key-") as keys:
            key=Path(keys)/"registry.pem"
            self.run_checked("openssl","genpkey","-algorithm","Ed25519","-out",key)
            out=self.root/"registry"
            result=self.run_checked(sys.executable,SDK/"build_registry.py","--manifest",self.manifest,
                                    "--key",key,"--output",out,"--core-bin",CORE)
        self.assertEqual(json.loads(result)["status"],"built_not_published")
        envelope=json.loads((out/"index-v1.json").read_bytes())
        index=json.loads(base64.b64decode(envelope["payload_base64"]))
        self.assertEqual(index["releases"],[receipt["release"]])
        self.assertEqual((out/"packages"/(self.digest+".stratummod")).read_bytes(),self.raw)

    def test_review_pin_prevents_substitution_by_another_valid_signed_package(self):
        reviewed = self.run_review()
        self.assertEqual(reviewed.returncode, 0, reviewed.stderr)
        digest = json.loads(reviewed.stdout)["release"]["package_sha256"]
        original_manifest = self.manifest.read_text()
        pinned_manifest = original_manifest.replace(
            "releases=[]", f'releases=[{{package="probe.stratummod",package_sha256="{digest}"}}]')
        self.manifest.write_text(pinned_manifest)
        with tempfile.TemporaryDirectory(prefix="registry-signing-key-") as keys:
            key = Path(keys)/"registry.pem"
            self.run_checked("openssl", "genpkey", "-algorithm", "ED25519", "-out", key)
            def build(output):
                return subprocess.run([sys.executable, SDK/"build_registry.py", "--manifest",
                                       self.manifest, "--key", key, "--output", output,
                                       "--core-bin", CORE], capture_output=True, text=True, timeout=30)

            good = self.root/"exact"
            result = build(good)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((good/"packages"/(digest+".stratummod")).read_bytes(), self.raw)

            replacement = self.root/"replacement.stratummod"
            self.artifact.write_text("print('different valid payload')\n")
            self.run_checked(sys.executable, SDK/"pack_release.py", "--artifact", self.artifact,
                             "--key", self.key, "--id", "probe", "--version", "1.0.0",
                             "--publisher", "lab", "--author", "Lab", "--license", "MIT",
                             "--schema", "ping", "--platform", "linux-x86_64-python3",
                             "--package", replacement)
            self.package.write_bytes(replacement.read_bytes())
            blocked = self.root/"blocked"
            result = build(blocked)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("package SHA-256 does not match review pin", result.stderr)
            self.assertFalse(blocked.exists())
            self.assertEqual(self.manifest.read_text(), pinned_manifest)

            # This is a different *valid* package from the same publisher, not
            # just a corrupted file that the existing signature check rejects.
            self.manifest.write_text(original_manifest.replace(
                "releases=[]", 'releases=[{package="probe.stratummod"}]'))
            legacy = self.root/"legacy"
            result = build(legacy)
            self.assertEqual(result.returncode, 0, result.stderr)
            new_digest = hashlib.sha256(replacement.read_bytes()).hexdigest()
            self.assertNotEqual(new_digest, digest)
            self.assertEqual((legacy/"packages"/(new_digest+".stratummod")).read_bytes(),
                             replacement.read_bytes())

            for invalid in ('""', '"not-a-hash"', '"'+digest.upper()+'"', '123'):
                with self.subTest(pin=invalid):
                    self.manifest.write_text(pinned_manifest.replace('"'+digest+'"', invalid))
                    result = build(self.root/"invalid")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse((self.root/"invalid").exists())

    def test_unknown_publisher_refused_even_with_valid_signature_and_digest(self):
        self.write_manifest(None)
        self.assert_refused(self.run_review())

    def test_ambiguous_selection_refused(self):
        self.data["repositories"][0]["assets"].append(dict(self.data["repositories"][0]["assets"][0]))
        self.write_snapshot()
        self.assert_refused(self.run_review())


if __name__ == "__main__":
    unittest.main()
