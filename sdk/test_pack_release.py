import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import tracemalloc

import pack_release as pack

ROOT = Path(__file__).resolve().parent


def elf():
    # Structural fixture only; never executed.
    data = bytearray(128)
    data[:7] = b"\x7fELF\x02\x01\x01"
    for offset, kind, value in ((16,"H",2),(18,"H",62),(20,"I",1),
                                (32,"Q",64),(52,"H",64),(54,"H",56),
                                (56,"H",1),(64,"I",1)):
        struct.pack_into("<" + kind, data, offset, value)
    return bytes(data)


class PackTests(unittest.TestCase):
    def test_max_static_package_retains_exact_bytes_with_bounded_encoding_memory(self):
        # Exact maximum-sized structural ELF; never execute the fixture.
        data = elf().ljust(pack.MAX_ARTIFACT, b"x")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key, destination = root / "key.pem", root / "probe.stratummod"
            subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key],
                           check=True, capture_output=True, timeout=10)
            args = argparse.Namespace(id="probe", version="1.0.0", schema="read_report",
                                      publisher="test", author='Юникод \" /', license="Apache-2.0",
                                      platform="linux-x86_64-static", permission=["inventory.read"],
                                      key=key, package=destination)
            tracemalloc.start()
            try:
                receipt = pack.pack_bytes(args, data)
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            raw = destination.read_bytes()
            signed = json.loads(raw)["signed_release"]
            expected = (json.dumps(dict(signed_release=signed,
                                        artifact_base64=base64.b64encode(data).decode("ascii")),
                                   ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            self.assertEqual(raw, expected)
            self.assertEqual(receipt["package_sha256"], hashlib.sha256(expected).hexdigest())
            self.assertEqual(receipt["package_size"], len(expected))
            # Payload was allocated before tracing. Allow two encoded buffers
            # plus headroom, but not redundant full JSON text/UTF-8 copies.
            self.assertLess(peak, 27 * 1024 * 1024)

    def test_package_receipt_contains_exact_digest_and_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifact, key, package = root / "probe", root / "key.pem", root / "probe.stratummod"
            artifact.write_bytes(elf())
            subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key],
                           check=True, capture_output=True, timeout=10)
            result = subprocess.check_output([sys.executable, ROOT / "pack_release.py",
                "--artifact", artifact, "--key", key, "--package", package,
                "--manifest", ROOT / "examples/manifests/probe.toml"], timeout=15)
            report = json.loads(result)
            raw = package.read_bytes()
            self.assertEqual(report.get("package_sha256"), hashlib.sha256(raw).hexdigest())
            self.assertEqual(report.get("package_size"), len(raw))

    def test_pack_rejects_non_regular_and_oversized_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifact, key = root / "probe", root / "key.pem"
            artifact.write_bytes(elf())
            subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key],
                           check=True, capture_output=True, timeout=10)
            manifest = ROOT / "examples/manifests/probe.toml"
            fifo = root / "pipe"
            os.mkfifo(fifo)
            alias = root / "link"
            alias.symlink_to(fifo)
            large = root / "large.toml"
            large.write_bytes(manifest.read_bytes() + b"\n#" + b"x" * (64 * 1024))
            for bad_artifact, bad_manifest in (
                (fifo, manifest), (alias, manifest), (artifact, fifo),
                (artifact, large),
            ):
                with self.subTest(artifact=bad_artifact.name, manifest=bad_manifest.name):
                    package = root / (bad_artifact.name + "-" + bad_manifest.name + ".stratummod")
                    try:
                        result = subprocess.run([sys.executable, ROOT / "pack_release.py",
                            "--artifact", bad_artifact, "--key", key, "--package", package,
                            "--manifest", bad_manifest], capture_output=True, timeout=2)
                    except subprocess.TimeoutExpired:
                        self.fail("pack_release blocked on a non-regular input")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(package.exists())
            # The legacy entrypoint accepts explicitly selected regular inputs
            # through existing symlinks, including the compatibility SDK path.
            good_alias = root / "regular-link"
            good_alias.symlink_to(artifact)
            manifest_alias = root / "manifests"
            manifest_alias.symlink_to(manifest.parent, target_is_directory=True)
            package = root / "valid.stratummod"
            result = subprocess.run([sys.executable, ROOT / "pack_release.py",
                "--artifact", good_alias, "--key", key, "--package", package,
                "--manifest", manifest_alias / manifest.name], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(package.read_bytes())["artifact_base64"],
                             base64.b64encode(elf()).decode("ascii"))

    def test_contract_shape(self):
        release = pack.metadata(id="probe", version_id="1.0.0", schema="ping",
                                publisher="lab", author="Автор", license_id="AGPL-3.0-only", data=elf())
        self.assertEqual(list(release), ["id", "version", "protocol", "schema",
                         "platform", "publisher", "author", "license",
                         "permissions", "size", "sha256"])
        self.assertIn('"author":"Автор"'.encode(), pack.canonical(release))
        self.assertTrue(pack.canonical(release).startswith(pack.DOMAIN))
        for bad in ("os_release", "os-release", "../escape", ""):
            with self.assertRaises(ValueError):
                pack.metadata(id=bad, version_id="1", schema="ping", publisher="lab",
                              author="author", license_id="GPL", data=elf())

    def test_static_native_shape(self):
        self.assertTrue(pack.static_elf(elf()))
        dynamic = bytearray(elf())
        struct.pack_into("<I", dynamic, 64, 3)
        for bad in (b"#!/bin/sh\n", elf()[:64], bytes(dynamic), b"x" * (pack.MAX_ARTIFACT + 1)):
            self.assertFalse(pack.static_elf(bad))

    def test_read_report_declares_only_explicit_read_capabilities(self):
        data = b"print('report')\n"
        fields = dict(id="report", version_id="1.0", schema="read_report", publisher="lab", author="Lab", license_id="AGPL-3.0-only", data=data, platform="linux-x86_64-python3")
        assert pack.metadata(**fields, permissions=["inventory.read", "package.read"])["permissions"] == ["inventory.read", "package.read"]
        assert pack.metadata(**fields, permissions=["service.read"])["permissions"] == ["service.read"]
        for permissions in ([], ["root.shell"], ["service.write"], ["package.read", "inventory.read"], ["inventory.read", "inventory.read"]):
            with self.assertRaises(ValueError): pack.metadata(**fields, permissions=permissions)
    def test_script_platform_shape(self):
        body = 'print("Привет")'.encode()
        for platform in pack.PLATFORMS[1:]:
            release = pack.metadata(id="probe", version_id="1.0.0", schema="ping",
                                    publisher="lab", author="Author", license_id="GPL",
                                    data=body, platform=platform)
            self.assertEqual(release["platform"], platform)
            self.assertEqual(release["size"], len(body))
            for bad in (b"", b"abc\0def", b"\xff", b"x" * (pack.MAX_SCRIPT + 1)):
                with self.subTest(platform=platform, size=len(bad)), self.assertRaises(ValueError):
                    pack.metadata(id="probe", version_id="1", schema="ping", publisher="lab",
                                  author="Author", license_id="GPL", data=bad, platform=platform)
        for unsupported in ("unknown", "linux-x86_64-bash", "linux-x86_64-lua54"):
            with self.subTest(platform=unsupported), self.assertRaises(ValueError):
                pack.metadata(id="probe", version_id="1", schema="ping", publisher="lab",
                              author="Author", license_id="GPL", data=body, platform=unsupported)

    @unittest.skipUnless(os.environ.get("STRATUM_TEST_BUNDLE_FIXTURE") and shutil.which("go")
                         and shutil.which("openssl"), "optional compiled core fixture + Go + OpenSSL")
    def test_real_static_go_against_core(self):
        fixture = Path(os.environ["STRATUM_TEST_BUNDLE_FIXTURE"]).resolve()
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            root = Path(tmp)
            key, binary = root / "key.pem", root / "probe"
            subprocess.run(["go","build","-trimpath","-o",binary,"./cmd/probe"],
                           cwd=ROOT / "go", check=True, env=dict(os.environ, CGO_ENABLED="0",
                           GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off"))
            subprocess.run(["openssl","genpkey","-algorithm","Ed25519","-out",key],check=True)
            result = subprocess.check_output([sys.executable,ROOT / "pack_release.py",
                      "--artifact",binary,"--key",key,"--output",root / "catalog",
                      "--manifest",ROOT / "examples/manifests/probe.toml"])
            record = json.loads(result)
            directory = Path(record["directory"])
            signed = json.loads((directory/"release.json").read_text())
            envelope = dict(release=signed,publisher=record["publisher"],public_key=record["public_key"])
            verified = subprocess.run([fixture,directory/"module"],input=json.dumps(envelope).encode(),
                                      capture_output=True,check=True)
            self.assertEqual(json.loads(verified.stdout),signed["release"])
            request = b'{"id":"probe","protocol":1,"schema":"ping","payload":"ping"}'
            response = subprocess.check_output([directory/"module"],input=request)
            self.assertEqual(json.loads(response)["payload"],"pong")

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required")
    def test_read_report_toml_signs_capabilities(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            root = Path(tmp)
            key, artifact = root / "key.pem", root / "report.py"
            artifact.write_bytes(b"print('fixture')\n")
            subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
            result = subprocess.check_output([sys.executable, ROOT / "pack_release.py", "--artifact", artifact,
                    "--key", key, "--output", root / "out", "--manifest", ROOT / "examples/manifests/health-report.toml"])
            record = json.loads(result)
            directory = Path(record["directory"])
            signed = json.loads((directory / "release.json").read_text())
            self.assertEqual(signed["release"]["permissions"], ["inventory.read", "os_release.read", "package.read"])
            self.assertEqual(signed["release"]["schema"], "read_report")
            if os.environ.get("STRATUM_TEST_BUNDLE_FIXTURE"):
                envelope = dict(release=signed, publisher=record["publisher"], public_key=record["public_key"])
                subprocess.run([Path(os.environ["STRATUM_TEST_BUNDLE_FIXTURE"]).resolve(), directory / "module"],
                               input=json.dumps(envelope).encode(), capture_output=True, check=True)
                signed["release"]["permissions"].pop()
                envelope["release"] = signed
                self.assertNotEqual(subprocess.run([Path(os.environ["STRATUM_TEST_BUNDLE_FIXTURE"]).resolve(), directory / "module"],
                                    input=json.dumps(envelope).encode(), capture_output=True).returncode, 0)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required")
    def test_service_report_manifest_signs_exact_read_capability(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            root = Path(tmp)
            key, artifact = root / "key.pem", root / "report.py"
            artifact.write_bytes(b"print('fixture')\n")
            subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
            result = subprocess.check_output([sys.executable, ROOT / "pack_release.py", "--artifact", artifact,
                    "--key", key, "--output", root / "out", "--manifest", ROOT / "examples/manifests/health-report-services.toml"])
            record = json.loads(result)
            directory = Path(record["directory"])
            signed = json.loads((directory / "release.json").read_text())
            self.assertEqual(signed["release"]["permissions"], ["inventory.read", "os_release.read", "package.read", "service.read"])
            self.assertEqual(signed["release"]["version"], "4.0.0")
            if os.environ.get("STRATUM_TEST_BUNDLE_FIXTURE"):
                envelope = dict(release=signed, publisher=record["publisher"], public_key=record["public_key"])
                subprocess.run([Path(os.environ["STRATUM_TEST_BUNDLE_FIXTURE"]).resolve(), directory / "module"],
                               input=json.dumps(envelope).encode(), capture_output=True, check=True)
                signed["release"]["permissions"][-1] = "service.write"
                self.assertNotEqual(subprocess.run([Path(os.environ["STRATUM_TEST_BUNDLE_FIXTURE"]).resolve(), directory / "module"],
                               input=json.dumps(envelope).encode(), capture_output=True).returncode, 0)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required")
    def test_single_package_sign_verify_exclusive(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            root = Path(tmp)
            key, pub, artifact = root/"key.pem", root/"pub.pem", root/"fixture"
            artifact.write_bytes(elf())
            subprocess.run(["openssl","genpkey","-algorithm","Ed25519","-out",key],check=True)
            subprocess.run(["openssl","pkey","-in",key,"-pubout","-out",pub],check=True)
            package = root/"probe.stratummod"
            cmd = [sys.executable, ROOT/"pack_release.py", "--artifact", artifact,
                   "--key", key, "--manifest", ROOT/"examples/manifests/probe.toml"]
            result = json.loads(subprocess.check_output([*cmd,"--package",package]))
            self.assertEqual(Path(result["package"]),package)
            self.assertNotIn("directory",result)
            raw=package.read_bytes()
            envelope=json.loads(raw)
            self.assertEqual(set(envelope),{"signed_release","artifact_base64"})
            self.assertEqual(envelope["artifact_base64"],base64.b64encode(elf()).decode("ascii"))
            self.assertEqual(package.stat().st_mode & 0o777,0o600)
            signed=envelope["signed_release"]
            message, signature=root/"message",root/"signature"
            message.write_bytes(pack.canonical(signed["release"]))
            signature.write_bytes(bytes.fromhex(signed["signature"]))
            subprocess.run(["openssl","pkeyutl","-verify","-rawin","-pubin","-inkey",pub,
                            "-in",message,"-sigfile",signature],check=True,capture_output=True)
            other=root/"another.stratummod"
            other.symlink_to(package)
            alias=root/"parent-link";alias.symlink_to(root,target_is_directory=True)
            for invalid in (package,other,alias/"new.stratummod",root/"missing"/"new.stratummod",root/"wrong.zip"):
                self.assertNotEqual(subprocess.run([*cmd,"--package",invalid],capture_output=True).returncode,0)
            self.assertNotEqual(subprocess.run([*cmd,"--package",root/"dual.stratummod","--output",root/"dir"],capture_output=True).returncode,0)
            self.assertEqual(package.read_bytes(),raw)
            self.assertFalse((root/"new.stratummod").exists())
            self.assertFalse((root/"missing").exists())
            self.assertFalse((root/"dual.stratummod").exists())
            self.assertFalse(any(p.name.startswith(".stratummod-") for p in root.iterdir()))

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required")
    def test_cli_sign_verify_and_refuse_overwrite(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            root = Path(tmp)
            key = root / "key.pem"
            pub = root / "pub.pem"
            binary = root / "fixture"
            binary.write_bytes(elf())
            subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
            subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", pub], check=True)
            cmd = [sys.executable, ROOT / "pack_release.py", "--artifact", binary,
                   "--key", key, "--output", root / "out", "--manifest", ROOT / "examples/manifests/probe.toml"]
            result = subprocess.run(cmd, check=True, capture_output=True)
            directory = Path(json.loads(result.stdout)["directory"])
            signed = json.loads((directory / "release.json").read_text())
            self.assertEqual((directory / "module").read_bytes(), elf())
            message = root / "message"
            signature = root / "signature"
            message.write_bytes(pack.canonical(signed["release"]))
            signature.write_bytes(bytes.fromhex(signed["signature"]))
            verify = ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub,
                      "-in", message, "-sigfile", signature]
            self.assertEqual(subprocess.run(verify, capture_output=True).returncode, 0)
            message.write_bytes(message.read_bytes() + b"x")
            self.assertNotEqual(subprocess.run(verify, capture_output=True).returncode, 0)
            previous = (directory / "release.json").read_bytes()
            self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
            self.assertEqual(previous, (directory / "release.json").read_bytes())


if __name__ == "__main__":
    unittest.main()
