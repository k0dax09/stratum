"""Pure wire/package tests for native fixture inputs, never a native claim."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

REPO=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(REPO/"tests/integration"))
spec=importlib.util.spec_from_file_location("service_fixture", REPO/"tests/alt-p11/rollout/alt-p11-service-operations-e2e.py")
service=importlib.util.module_from_spec(spec);spec.loader.exec_module(service)


class FixtureContracts(unittest.TestCase):
    def test_signed_root_policy_exact_nine_lines(self):
        result=service.signed_policy_bytes("ab"*32,"11"*16,"pc-lab","22"*16,100,10)
        self.assertEqual(result.splitlines(),[b"schema\t2",b"uid\t611",
            b"unit\tstratum-service-control-fixture.service\tstart,stop,restart",
            b"key\t"+b"ab"*32,b"epoch\t"+b"11"*16,b"device\tpc-lab",b"group\tlab",
            b"boot\t"+b"22"*16,b"anchor\t100\t10"])
        self.assertTrue(result.endswith(b"\n"))
        self.assertIn(b"device\tpc-loss\n",service.signed_policy_bytes("ab"*32,"11"*16,"pc-loss","22"*16,100,10))
        for args in (("0"*64,"11"*16,"pc-lab","22"*16,100,10),
                     ("ab"*32,"11"*16,"other","22"*16,100,10),
                     ("ab"*32,"11"*16,"pc-lab","22"*16,-1,10)):
            with self.assertRaises(AssertionError):service.signed_policy_bytes(*args)

    def test_actual_sdk_single_file_equals_existing_fixture_signed_metadata(self):
        # Structural static ELF fixture only; NEVER execute it.
        data=bytearray(128);data[:7]=b"\x7fELF\x02\x01\x01"
        for offset,kind,value in ((16,"H",2),(18,"H",62),(20,"I",1),(32,"Q",64),
                                   (52,"H",64),(54,"H",56),(56,"H",1),(64,"I",1)):
            struct.pack_into("<"+kind,data,offset,value)
        with tempfile.TemporaryDirectory(prefix="candidate-package-test-") as directory:
            root=Path(directory)
            module=root/"module";module.write_bytes(data)
            key=root/"issuer.pem";public=root/"issuer.pub"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",key],check=True)
            subprocess.run(["openssl","pkey","-in",key,"-pubout","-out",public],check=True)
            out=root/"rc.stratummod"
            subprocess.run([sys.executable,REPO/"sdk/pack_release.py","--id","package-assess","--version","1.0.0",
                            "--publisher","stratum-lab","--author","Laboratory","--license","AGPL-3.0-only",
                            "--schema","package_assess","--platform","linux-x86_64-static","--artifact",module,
                            "--key",key,"--package",out],check=True,capture_output=True)
            packet=json.loads(out.read_text())
            fixture=dict(id="package-assess",version="1.0.0",protocol=1,schema="package_assess",
                         platform="linux-x86_64-static",publisher="stratum-lab",author="Laboratory",
                         license="AGPL-3.0-only",permissions=[],size=len(data),sha256=hashlib.sha256(data).hexdigest())
            message=root/"message"
            message.write_bytes(b"STRATUM-MODULE-RELEASE-V1\x00"+json.dumps(fixture,separators=(",",":"),ensure_ascii=False).encode())
            signature=subprocess.check_output(["openssl","pkeyutl","-sign","-rawin","-inkey",key,"-in",message])
            self.assertEqual(packet["signed_release"],dict(release=fixture,signature=signature.hex()))
            self.assertEqual(base64.b64decode(packet["artifact_base64"],validate=True),data)
            sig=root/"signature";sig.write_bytes(signature)
            args=["openssl","pkeyutl","-verify","-rawin","-pubin","-inkey",public,"-in",message,"-sigfile",sig]
            self.assertEqual(subprocess.run(args,capture_output=True).returncode,0)
            sig.write_bytes(bytes([signature[0]^1])+signature[1:])
            self.assertNotEqual(subprocess.run(args,capture_output=True).returncode,0)


if __name__=="__main__":unittest.main()
