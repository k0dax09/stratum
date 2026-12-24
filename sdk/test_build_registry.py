"""Offline registry publisher contract, exact bytes and negative trust vectors."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

SDK = Path(__file__).resolve().parent
TOOL = SDK / "build_registry.py"
CORE = Path(os.environ.get("STRATUM_CORE_BIN", Path(os.environ.get("CARGO_TARGET_DIR", SDK.parent / "core/target")) / "debug/stratum-core"))


class BuildRegistryTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="registry-build-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.inputs = self.root / "inputs"
        self.inputs.mkdir()
        self.out = self.root / "static"
        self.manifest = self.inputs / "catalog.toml"
        self.publisher = self.root / "publisher.pem"
        self.registry = self.root / "registry.pem"
        for key in (self.publisher, self.registry):
            self.run_checked("openssl", "genpkey", "-algorithm", "Ed25519", "-out", key)
        self.publisher_public = self.public(self.publisher)
        self.package = self.inputs / "probe.stratummod"
        self.source = self.inputs / "probe.py"
        self.source.write_text("print('probe')\n")
        self.run_checked(sys.executable, SDK/"pack_release.py", "--artifact", self.source,
                         "--key", self.publisher, "--id", "probe", "--version", "1.0.0",
                         "--publisher", "lab", "--author", "Lab", "--license", "MIT",
                         "--schema", "ping", "--platform", "linux-x86_64-python3", "--package", self.package)
        self.card = self.inputs / "registry-card.toml"
        self.card.write_text('title="Проба"\ndescription="A reviewed module"\nsource_repo="https://github.com/lab/probe"\n')
        self.now = int(time.time())
        self.write_manifest()

    def run_checked(self,*args):
        return subprocess.run([str(arg) for arg in args], check=True, capture_output=True, timeout=15)

    def public(self,key):
        return self.run_checked("openssl","pkey","-in",key,"-pubout","-outform","DER").stdout[12:].hex()

    def write_manifest(self, *, public=None, sequence=7, generated=None, expires=None, release=None):
        generated = self.now-1 if generated is None else generated
        expires = self.now+600 if expires is None else expires
        self.manifest.write_text(f'registry_id="lab-index"\nsequence={sequence}\ngenerated_at={generated}\nexpires_at={expires}\n'
            f'[publishers]\nlab="{public or self.publisher_public}"\n'
            + (release if release is not None else '[[releases]]\npackage="probe.stratummod"\ncard="registry-card.toml"\n'))

    def build(self, *, output=None, key=None):
        return subprocess.run([sys.executable,TOOL,"--manifest",self.manifest,"--key",key or self.registry,
                               "--output",output or self.out,"--core-bin",CORE],
                              capture_output=True,text=True,timeout=20)

    def reject(self, **kwargs):
        result = self.build(**kwargs)
        self.assertNotEqual(result.returncode,0,result.stdout)
        self.assertFalse(self.out.exists())
        self.assertFalse(any(p.name.startswith(".stratum-registry-build-") for p in self.root.iterdir()))

    def test_exact_publishable_tree_and_independent_index_signature(self):
        result = self.build()
        self.assertEqual(result.returncode,0,result.stderr)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["registry_public_key"],self.public(self.registry))
        self.assertEqual(receipt["status"],"built_not_published")
        raw = self.package.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        self.assertEqual((self.out/"packages"/(digest+".stratummod")).read_bytes(),raw)
        envelope = json.loads((self.out/"index-v1.json").read_bytes())
        payload = base64.b64decode(envelope["payload_base64"],validate=True)
        parsed = json.loads(payload)
        self.assertEqual(parsed["sequence"],7)
        self.assertEqual(parsed["releases"],[{"id":"probe","version":"1.0.0","publisher":"lab",
            "package_sha256":digest,"package_size":len(raw),"artifact_sha256":hashlib.sha256(self.source.read_bytes()).hexdigest(),
            "title":"Проба","description":"A reviewed module","source_repo":"https://github.com/lab/probe"}])
        msg = self.root/"msg"
        sig = self.root/"sig"
        pub = self.root/"pub.pem"
        msg.write_bytes(b"STRATUM-MODULE-REGISTRY-V1\0"+payload)
        sig.write_bytes(bytes.fromhex(envelope["signature"]))
        self.run_checked("openssl","pkey","-in",self.registry,"-pubout","-out",pub)
        self.run_checked("openssl","pkeyutl","-verify","-rawin","-pubin","-inkey",pub,"-in",msg,"-sigfile",sig)
        self.assertEqual(sorted(p.name for p in self.out.iterdir()),["index-v1.json","packages"])
        before = (self.out/"index-v1.json").read_bytes()
        self.assertNotEqual(self.build().returncode,0)
        self.assertEqual((self.out/"index-v1.json").read_bytes(),before)

    def test_canonical_publisher_metadata_ignores_json_object_order(self):
        packet = json.loads(self.package.read_bytes())
        # Server accepts any object order, but V1 signature covers canonical order.
        self.package.write_text(json.dumps(packet,sort_keys=True,ensure_ascii=False))
        result = self.build()
        self.assertEqual(result.returncode,0,result.stderr)
        raw = self.package.read_bytes()
        self.assertEqual((self.out/"packages"/(hashlib.sha256(raw).hexdigest()+".stratummod")).read_bytes(),raw)

    def test_no_replace_when_output_appears_during_publish(self):
        from build_registry import stage_tree
        with self.assertRaises(OSError):
            with stage_tree(self.out) as write:
                write("index-v1.json",b"fixture")
                self.assertFalse(self.out.exists())
                self.out.mkdir()
                (self.out/"sentinel").write_text("keep")
        self.assertEqual((self.out/"sentinel").read_text(),"keep")
        self.assertEqual(list(self.out.iterdir()),[self.out/"sentinel"])
        self.assertFalse(any(p.name.startswith(".stratum-registry-build-") for p in self.root.iterdir()))

    def test_reject_bad_publisher_signature_wrong_key_and_same_registry_key(self):
        raw = self.package.read_bytes()
        packet = json.loads(raw)
        packet["signed_release"]["signature"] = "00"*64
        self.package.write_text(json.dumps(packet))
        self.reject()
        self.package.write_bytes(raw)
        self.write_manifest(public=self.public(self.registry))
        self.reject()
        self.write_manifest()
        self.reject(key=self.publisher)

    def test_reject_tampered_package_duplicate_release_and_malformed_card(self):
        raw = self.package.read_bytes()
        packet = json.loads(raw)
        packet["artifact_base64"] = base64.b64encode(b"tampered bytes").decode()
        self.package.write_text(json.dumps(packet))
        self.reject()
        self.package.write_bytes(raw)
        duplicate = raw.replace(b'"artifact_base64":',b'"artifact_base64":"Zg==","artifact_base64":',1)
        self.package.write_bytes(duplicate)
        self.reject()
        self.package.write_bytes(raw)
        self.write_manifest(release='[[releases]]\npackage="probe.stratummod"\n[[releases]]\npackage="probe.stratummod"\n')
        self.reject()
        self.write_manifest()
        self.card.write_text('title="probe"\nsource_repo="https://token@example.org/lab/probe"\n')
        self.reject()
        self.card.write_text('title="probe"\nextra="unknown"\n')
        self.reject()

    def test_reject_expired_future_excess_lifetime_sequence_and_symlinks(self):
        for kwargs in ({"sequence":0},{"sequence":9007199254740992},{"generated":self.now+10},
                       {"generated":self.now-10,"expires":self.now-1},{"expires":self.now+8*86400}):
            self.write_manifest(**kwargs)
            self.reject()
        self.write_manifest()
        alias = self.inputs/"alias.stratummod"
        alias.symlink_to(self.package)
        self.write_manifest(release='[[releases]]\npackage="alias.stratummod"\n')
        self.reject()
        self.write_manifest()
        external = self.root/"external"
        external.mkdir()
        alias_dir = self.root/"redirect"
        alias_dir.symlink_to(external,target_is_directory=True)
        self.reject(output=alias_dir/"static")
        self.assertEqual(list(external.iterdir()),[])
        self.out.symlink_to(external,target_is_directory=True)
        self.assertNotEqual(self.build().returncode,0)
        self.assertEqual(list(external.iterdir()),[])
if __name__ == "__main__":
    unittest.main()
