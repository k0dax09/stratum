import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import build_script
import pack_release
import pack_script as pack

ROOT = Path(__file__).resolve().parent


class ScriptPackTests(unittest.TestCase):
    def metadata(self, **changes):
        options = dict(id="probe", version_id="1.0.0", engine="bash", schema="ping",
                       publisher="lab", author="Автор", license_id="AGPL-3.0-only", data=b"echo hello")
        options.update(changes)
        return pack.metadata(**options)

    def test_shape_and_domain(self):
        script = self.metadata()
        self.assertEqual(list(script), ["id", "version", "engine", "schema", "publisher",
                         "author", "license", "permissions", "size", "sha256"])
        self.assertEqual(script["permissions"], [])
        self.assertTrue(pack.canonical(script).startswith(b"STRATUM-SCRIPT-RELEASE-V1\0"))
        self.assertFalse(pack.canonical(script).startswith(pack_release.DOMAIN))
        self.assertIn('Автор'.encode(), pack.canonical(script))
        self.assertEqual(self.metadata(engine="lua54")["engine"],"lua54")

    def test_invalid_metadata(self):
        for changes in (dict(engine="python3"),dict(id="../bad"),dict(id="os_release"),
                        dict(version_id="1..2"),dict(schema="os_release"),dict(author=" A"),
                        dict(publisher="invalid/path"),dict(data=b""),dict(data=b"\0"),
                        dict(data=b"\xff"),dict(data=b"x"*(pack.MAX_SCRIPT+1))):
            with self.subTest(fields=list(changes)), self.assertRaises(ValueError):
                self.metadata(**changes)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required")
    def test_cli_bounded_regular_script_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = root / "key.pem"
            subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
            artifact = root / "script"
            artifact.write_bytes(b"echo hello")
            manifest = ROOT / "examples/scripts/probe-bash.toml"
            fifo = root / "fifo"
            os.mkfifo(fifo)
            fifo_alias = root / "fifo-alias"
            fifo_alias.symlink_to(fifo)
            large_manifest = root / "large.toml"
            large_manifest.write_bytes(manifest.read_bytes() + b"\n#" + b"x" * (64 * 1024))
            large_artifact = root / "large-script"
            large_artifact.write_bytes(b"x" * (pack.MAX_SCRIPT + 1))
            def call(a, m, output):
                return subprocess.run([sys.executable, ROOT / "pack_script.py",
                    "--key", key, "--artifact", a, "--manifest", m, "--output", output],
                    capture_output=True, timeout=2)
            for a, m in ((fifo, manifest), (fifo_alias, manifest), (artifact, fifo),
                         (artifact, large_manifest), (large_artifact, manifest)):
                with self.subTest(artifact=a.name, manifest=m.name):
                    output = root / f"out-{a.name}-{m.name}"
                    result = call(a, m, output)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(output.exists())
            alias = root / "artifact-alias"
            alias.symlink_to(artifact)
            manifest_alias = root / "manifest-alias"
            manifest_alias.symlink_to(manifest)
            result = call(alias, manifest_alias, root / "out-alias")
            self.assertEqual(result.returncode, 0, result.stderr)
            destination = Path(json.loads(result.stdout)["directory"])
            self.assertEqual((destination / "script").read_bytes(), artifact.read_bytes())

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required")
    def test_cli_refuses_accidental_signing_key_in_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = root / "key.pem"
            subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
            original = key.read_bytes()
            for engine, manifest in (("bash", "probe-bash.toml"), ("lua54", "probe-lua.toml")):
                for data in (original, b"# accidental copy\n" + original.replace(b"\n", b" ")):
                    with self.subTest(engine=engine, size=len(data)):
                        artifact = root / "script"
                        artifact.write_bytes(data)
                        output = root / f"output-{engine}-{len(data)}"
                        result = subprocess.run([sys.executable, ROOT/"pack_script.py",
                            "--key", key, "--artifact", artifact,
                            "--manifest", ROOT/"examples/scripts"/manifest,
                            "--output", output], capture_output=True, timeout=15)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(b"contains the signing key", result.stderr)
                        self.assertFalse(output.exists())
                        self.assertEqual(key.read_bytes(), original)
                        self.assertNotIn(original, result.stdout + result.stderr)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required")
    def test_cli_signature_and_domain_separation(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            root = Path(tmp)
            key, public = root/"key.pem", root/"pub.pem"
            subprocess.run(["openssl","genpkey","-algorithm","Ed25519","-out",key],check=True)
            subprocess.run(["openssl","pkey","-in",key,"-pubout","-out",public],check=True)
            for engine, suffix in (("bash","sh"),("lua54","lua")):
                with self.subTest(engine=engine):
                    binary = root / engine
                    binary.write_text(build_script.assemble(engine, (ROOT/"examples/scripts"/("probe."+suffix)).read_text()))
                    command = [sys.executable,ROOT/"pack_script.py","--key",key,"--artifact",binary,
                               "--manifest",ROOT/"examples/scripts"/("probe-"+("lua" if engine=="lua54" else "bash")+".toml"),
                               "--output",root/("out-"+engine)]
                    result = json.loads(subprocess.check_output(command))
                    destination = Path(result["directory"])
                    signed = json.loads((destination/"script.json").read_text())
                    self.assertEqual((destination/"script").read_bytes(),binary.read_bytes())
                    self.assertEqual(signed["script"]["engine"],engine)
                    self.assertEqual(set(signed),{"script","signature"})
                    message, signature = root/"message",root/"signature"
                    signature.write_bytes(bytes.fromhex(signed["signature"]))
                    verify = ["openssl","pkeyutl","-verify","-rawin","-pubin","-inkey",public,
                              "-in",message,"-sigfile",signature]
                    message.write_bytes(pack.canonical(signed["script"]))
                    self.assertEqual(subprocess.run(verify,capture_output=True).returncode,0)
                    message.write_bytes(pack_release.DOMAIN+pack.canonical(signed["script"])[len(pack.DOMAIN):])
                    self.assertNotEqual(subprocess.run(verify,capture_output=True).returncode,0)
                    self.assertNotEqual(subprocess.run(command,capture_output=True).returncode,0)
                    self.assertEqual(signed,json.loads((destination/"script.json").read_text()))


if __name__ == "__main__":
    unittest.main()
