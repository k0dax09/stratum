"""Run the same SDK vectors against Bash and Lua, plus standalone script builds."""
import json
import os
import sys
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import build_script

ROOT = Path(__file__).resolve().parent


class ScriptTests(unittest.TestCase):
    def verify_vectors(self, language):
        if not shutil.which(language):
            self.skipTest(language + " not available")
        if language == "bash" and not shutil.which("jq"):
            self.skipTest("jq not available")
        vectors = json.loads((ROOT / "conformance/vectors.json").read_text())
        for case in vectors:
            with self.subTest(name=case["name"]):
                kind = case["kind"]
                if language == "lua":
                    cmd = ["lua", "-e", f'local s=dofile("lua/sdk.lua"); s.run("{kind}","probe")']
                else:
                    cmd = ["bash", "-c", 'source bash/sdk.sh; stratum_reply "$1" probe', "sdk", kind]
                result = subprocess.run(cmd, cwd=ROOT, input=case["input"].encode(), capture_output=True)
                self.assertEqual(result.returncode == 0, case["valid"], result.stderr)
                if not case["valid"]:
                    self.assertEqual(result.stdout, b"")
                    continue
                response = json.loads(result.stdout)
                if kind == "ping":
                    self.assertEqual(response, dict(id="probe", protocol=1, schema="ping", payload="pong"))
                elif kind == "os_release":
                    request = json.loads(case["input"])
                    self.assertEqual(response, dict(id=request["id"], version_id=request.get("version_id")))
                else:
                    self.assertEqual(response, case["verdict"])

    def test_bash_vectors(self):
        self.verify_vectors("bash")

    def test_lua_vectors(self):
        self.verify_vectors("lua")

    def test_build_cli_bounded_input_and_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fifo = root / "fifo"
            os.mkfifo(fifo)
            large = root / "oversized"
            large.write_bytes(b"x" * (1024 * 1024 + 1))
            full = root / "full"
            full.write_bytes(b"x" * (1024 * 1024))
            def call(source, output):
                return subprocess.run([sys.executable, ROOT / "build_script.py",
                    "--language", "bash", "--source", source, "--output", output],
                    capture_output=True, timeout=2)
            for source in (fifo, large, full):
                with self.subTest(source=source.name):
                    output = root / f"out-{source.name}"
                    result = call(source, output)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(output.exists())
            source = root / "body"
            source.write_bytes(b"echo hello\r\n")
            alias = root / "alias"
            alias.symlink_to(source)
            output = root / "out-alias"
            result = call(alias, output)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(output.read_text(), build_script.assemble("bash", "echo hello\n"))

    def test_standalone_examples(self):
        for language, executable, suffix in (("bash","bash","sh"), ("lua54","lua","lua"), ("python3","python3","py")):
            if not shutil.which(executable) or (language=="bash" and not shutil.which("jq")):
                continue
            for name, request, expected in (
                ("probe", b'{"id":"probe","protocol":1,"schema":"ping","payload":"ping"}',
                 dict(id="probe", protocol=1, schema="ping", payload="pong")),
                ("package-assess", b'{"package":"bash","desired_version":"1-alt1","observation":{"state":"missing"}}',
                 "missing"),
            ):
                with self.subTest(language=language, name=name), tempfile.TemporaryDirectory(dir=ROOT) as tmp:
                    output = Path(tmp) / "module"
                    body = (ROOT / "examples/scripts" / (name + "." + suffix)).read_text()
                    output.write_text(build_script.assemble(language, body))
                    result = subprocess.run([executable, output], cwd=tmp, input=request, capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout), expected)

    def test_service_report_example_observes_only_requested_services(self):
        body = (ROOT / "examples/scripts/read-report.py").read_text()
        request = {"id": "health-report", "protocol": 1, "schema": "read_report",
                   "inventory": None, "os_release": None, "packages": [],
                   "services": [{"name": "sshd.service", "state": "active"},
                                {"name": "unused.service", "state": "inactive"}]}
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            output = Path(tmp) / "module.py"
            output.write_text(build_script.assemble("python3", body))
            result = json.loads(subprocess.check_output(["python3", output], input=json.dumps(request).encode()))
            metrics = {metric["name"]: metric["value"] for metric in result["metrics"]}
            self.assertEqual(metrics["services_observed"], 2)
            self.assertEqual(metrics["services_active"], 1)
            self.assertEqual(result["status"], "warning")
            request.pop("services")
            request["os_release"] = {"id": "altlinux", "version_id": None}
            legacy = json.loads(subprocess.check_output(["python3", output], input=json.dumps(request).encode()))
            self.assertFalse(any(metric["name"].startswith("services_") for metric in legacy["metrics"]))
            self.assertEqual(legacy["status"], "ok")

    def test_malformed_and_oversized_frames(self):
        request = b'{"id":"probe","protocol":1,"schema":"ping","payload":"ping"}'
        for command in (["bash","-c","source bash/sdk.sh; stratum_reply ping probe"],
                        ["lua","-e",'dofile("lua/sdk.lua").run("ping","probe")']):
            if not shutil.which(command[0]) or (command[0]=="bash" and not shutil.which("jq")):
                continue
            for data, valid in ((request.ljust(512,b" "),True),(request.ljust(513,b" "),False),
                                (request+b"\0",False),(request+b"\xff",False),
                                (request.replace(b'"protocol":1', b'"protocol":1.0'),False),
                                (request.replace(b'"protocol":1', b'"protocol":1e0'),False)):
                with self.subTest(command=command[0],data=data[-24:]):
                    result=subprocess.run(command,cwd=ROOT,input=data,capture_output=True)
                    self.assertEqual(result.returncode==0, valid, result.stderr)


if __name__ == "__main__":
    unittest.main()
