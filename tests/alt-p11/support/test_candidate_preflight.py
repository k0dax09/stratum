"""Synthetic file/process tests; never QEMU, package installation or systemd."""
import hashlib
import io
import sys
from contextlib import redirect_stdout
from unittest.mock import patch
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import struct
import shutil
import re
import shlex
import signal
import time
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("candidate", HERE/"candidate-preflight.py")
candidate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="stratum-candidate-test-")
        self.addCleanup(self.temp.cleanup)
        self.repo=Path(self.temp.name).resolve()
        self.target=self.repo/"core/target/inputs";self.target.mkdir(parents=True)
        self.target.chmod(0o700)
        subprocess.run(["git","init","-q",self.repo],check=True)
        (self.repo/".gitignore").write_text("/core/target/\n")
        subprocess.run(["git","-C",self.repo,"add",".gitignore"],check=True)
        subprocess.run(["git","-C",self.repo,"-c","user.name=Fixture","-c","user.email=fixture@invalid",
                        "commit","-qm","fixture"],check=True)
        self.commit=subprocess.check_output(["git","-C",self.repo,"rev-parse","HEAD"],text=True).strip()
        self.elf=b"\x7fELF\x02\x01\x01"+b"\0"*9+b"\x02\x00\x3e\x00"+b"\0"*44
        self.kernel=bytearray(1024);self.kernel[0x202:0x206]=b"HdrS"
        self.seed=bytearray(4096);self.seed[1080:1082]=b"\x53\xef"
        self.early=b"\x1f\x8b"+"synthetic initrd".encode()
        self.artifacts={}
        for key,data in (("core",self.elf),("helper",self.elf),("service_seed",self.seed),
                         ("kernel",self.kernel),("early",self.early)):
            self.add_file(key,data)
        self.manifest={"schema":1,"commit":self.commit,"profile":"service-lease-v2","artifacts":self.artifacts}
        self.path=self.target/"manifest.json"

    def add_file(self,key,data,name=None):
        path=self.target/(name or key);path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data);path.chmod(0o700 if key in ("core","helper") else 0o600)
        self.artifacts[key]={"path":str(path.relative_to(self.repo)),"size":len(data),
                             "sha256":hashlib.sha256(data).hexdigest()}
        return path

    def check(self):
        self.path.write_text(json.dumps(self.manifest));self.path.chmod(0o600)
        return candidate.validate(self.repo,self.path)

    def test_preflight_only_and_fixed_service_profile(self):
        result=self.check()
        self.assertEqual(result["commit"],self.commit)
        self.assertEqual(result["status"],"preflight_only")
        self.assertFalse(result["native_acceptance"])
        self.assertEqual(result["profile"],"service-lease-v2")

    def test_default_command_cannot_execute_and_record_is_explicit(self):
        self.target.chmod(0o700)
        recorded=self.target/"recorded.json"
        result=candidate.record(self.repo,recorded,"service-lease-v2",
                     [f"{k}={v['path']}" for k,v in self.artifacts.items()])
        self.assertEqual(result["status"],"pins_recorded_only")
        self.assertFalse(result["native_acceptance"])
        self.assertEqual(recorded.stat().st_mode&0o777,0o600)
        with self.assertRaises(candidate.Refused):
            candidate.record(self.repo,recorded,"service-lease-v2",
                             [f"{k}={v['path']}" for k,v in self.artifacts.items()])
        stdout=io.StringIO()
        with patch.object(candidate,"REPO",self.repo),patch.object(sys,"argv",
                ["candidate-preflight.py","--manifest",str(recorded)]),patch.object(candidate,"execute") as launch,redirect_stdout(stdout):
            self.assertEqual(candidate.main(),0)
            launch.assert_not_called()
        self.assertEqual(json.loads(stdout.getvalue())["status"],"preflight_only")
        runner,env=candidate.runner_plan(self.repo,candidate.validate(self.repo,recorded))
        self.assertTrue(str(runner).endswith("alt-p11-service-operations-e2e-qemu.sh"))
        self.assertEqual(env["STRATUM_ALT_SERVICE_LEASE_PROFILE"],"2")
        self.assertNotIn("STRATUM_CORE_TOKEN",env)

    def test_fixed_native_tool_path_resolves_system_sbin(self):
        paths = candidate.CLEAN["PATH"].split(":")
        self.assertEqual(paths, ["/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"])
        # The actual runner inherits this fixed path rather than ambient PATH.
        _, env = candidate.runner_plan(self.repo, self.check())
        self.assertEqual(env["PATH"], candidate.CLEAN["PATH"])
        for executable in ("debugfs", "blkid"):
            if Path("/usr/sbin", executable).is_file():
                self.assertIsNotNone(shutil.which(executable, path=env["PATH"]))

    def test_native_guest_timeout_commands_share_wrapper_process_group(self):
        # Execute the exact GNU timeout prefix from each checked-in native
        # launcher, replacing QEMU with a harmless sleep. A nested process
        # group would escape candidate-preflight's group termination.
        launchers = [
            HERE.parent/"modules/alt-p11-module-lifecycle-qemu.sh",
            HERE.parent/"rollout/alt-p11-service-operations-e2e-qemu.sh",
        ]
        for launcher in launchers:
            prefixes = re.findall(
                r"\b(timeout(?:\s+--[a-z-]+(?:=\w+)?)*\s+\d+)\s+qemu-system-x86_64",
                launcher.read_text(),
            )
            self.assertEqual(len(prefixes), 2 if "module-lifecycle" in launcher.name else 1)
            for n, prefix in enumerate(prefixes):
                with self.subTest(launcher=launcher.name, command=prefix):
                    ready = self.target/f"guest-{launcher.stem}-{n}.pid"
                    command = [*shlex.split(prefix), sys.executable, "-c",
                               "import os,sys,time; from pathlib import Path; "
                               "p=Path(sys.argv[1]); temp=p.with_suffix('.tmp'); "
                               "temp.write_text(str(os.getpid())); temp.replace(p); time.sleep(15)",
                               str(ready)]
                    wrapper = subprocess.Popen(["bash", "-c", '"$@" & wait', "fixture", *command],
                                               start_new_session=True)
                    child = None
                    try:
                        deadline = time.monotonic()+3
                        while not ready.exists() and time.monotonic()<deadline:
                            time.sleep(0.01)
                        self.assertTrue(ready.exists(), "synthetic guest did not start")
                        child = int(ready.read_text())
                        self.assertEqual(os.getpgid(child), wrapper.pid,
                                         "native guest escapes wrapper cancellation group")
                    finally:
                        if child is not None:
                            try:os.kill(child,signal.SIGKILL)
                            except ProcessLookupError:pass
                        try:os.killpg(wrapper.pid,signal.SIGKILL)
                        except ProcessLookupError:pass
                        wrapper.wait(timeout=3)

    def test_native_timeout_cleans_descendants_even_after_runner_exits(self):
        # The shell exits promptly on TERM but its child ignores TERM.
        # The timeout must finish the *group*, not only reap the shell.
        ready=self.target/"stubborn-child.pid"
        code=("import os,signal,sys,time; from pathlib import Path; "
              "signal.signal(signal.SIGTERM,signal.SIG_IGN); "
              "p=Path(sys.argv[1]); temp=p.with_suffix('.tmp'); "
              "temp.write_text(str(os.getpid())); temp.replace(p); time.sleep(15)")
        wrapper=subprocess.Popen(["bash","-c",'"$@" & wait',"fixture",
                                  sys.executable,"-c",code,str(ready)],
                                 start_new_session=True)
        child=None
        try:
            deadline=time.monotonic()+3
            while not ready.exists() and time.monotonic()<deadline:
                time.sleep(.01)
            self.assertTrue(ready.exists())
            child=int(ready.read_text())
            self.assertEqual(os.getpgid(child),wrapper.pid)
            self.assertEqual(candidate.wait_for_native_runner(wrapper,timeout=.05,grace=.1),124)
            self.assertIsNotNone(wrapper.returncode)
            # Adopted children may briefly remain zombies; a running child
            # cannot consume the isolated host's resources after cancellation.
            deadline=time.monotonic()+2
            while True:
                try:state=Path(f"/proc/{child}/stat").read_text().rsplit(")",1)[1].split()[0]
                except FileNotFoundError:break
                if state=="Z":break
                if time.monotonic()>=deadline:self.fail("live native guest escaped cancellation")
                time.sleep(.02)
        finally:
            if child is not None:
                try:os.kill(child,signal.SIGKILL)
                except ProcessLookupError:pass
            try:os.killpg(wrapper.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            wrapper.wait(timeout=3)

    def test_changed_artifact_and_stale_source_fail(self):
        self.check()
        (self.target/"helper").write_bytes(self.elf[:-1]+b"x")
        with self.assertRaises(candidate.Refused):self.check()
        (self.target/"helper").unlink()
        with self.assertRaises(candidate.Refused):self.check()
        self.add_file("helper",self.elf)
        self.manifest["commit"]="1"*40
        with self.assertRaises(candidate.Refused):self.check()
        self.manifest["commit"]=self.commit
        (self.repo/".gitignore").write_text("/core/target/\n# dirty")
        with self.assertRaises(candidate.Refused):self.check()

    def test_refuse_links_escape_wrong_type_and_extra_key(self):
        path=self.target/"helper";path.unlink();path.symlink_to(self.target/"core")
        with self.assertRaises(candidate.Refused):self.check()
        path.unlink();os.link(self.target/"core",path)
        with self.assertRaises(candidate.Refused):self.check()
        path.unlink();self.add_file("helper",b"not elf")
        with self.assertRaises(candidate.Refused):self.check()
        self.add_file("helper",self.elf)
        saved=self.artifacts["helper"]["path"]
        self.artifacts["helper"]["path"]=str(self.target/"helper")
        with self.assertRaises(candidate.Refused):self.check()
        self.artifacts["helper"]["path"]="core/target/../outside"
        with self.assertRaises(candidate.Refused):self.check()
        other=self.repo/"core/target/other.elf"
        other.write_bytes(self.elf);other.chmod(0o700)
        self.artifacts["helper"]["path"]=str(other.relative_to(self.repo))
        with self.assertRaises(candidate.Refused):self.check()
        self.artifacts["helper"]["path"]=saved
        self.manifest["artifacts"]["extra"]=self.artifacts["core"]
        with self.assertRaises(candidate.Refused):self.check()

    def module_inputs(self):
        self.artifacts.pop("helper");self.artifacts.pop("service_seed")
        for role in ("server","test","control"):
            self.add_file("seed_"+role,self.seed,"fleet/"+role+".ext4")
        # Structural static ELF fixture, never executed.
        data=bytearray(128);data[:7]=b"\x7fELF\x02\x01\x01"
        for offset,kind,value in ((16,"H",2),(18,"H",62),(20,"I",1),(32,"Q",64),
                                  (52,"H",64),(54,"H",56),(56,"H",1),(64,"I",1)):
            struct.pack_into("<"+kind,data,offset,value)
        for key in ("package_assess","rust_probe","go_report","rust_report"):
            self.add_file(key,data)
        runtime=self.target/"runtime/python3";runtime.mkdir(parents=True)
        source=runtime/"runtime.json";source.write_bytes(b"{}");source.chmod(0o600)
        # Exact canonical tree algorithm: path, type, mode, bytes, digest.
        records=[["runtime.json","file",384,2,hashlib.sha256(b"{}").hexdigest()]]
        digest=hashlib.sha256((json.dumps(records,separators=(",",":"),ensure_ascii=True)+"\n").encode()).hexdigest()
        self.artifacts["runtime"]={"path":str(runtime.relative_to(self.repo)),"size":2,"sha256":digest}
        self.manifest["profile"]="signed-module"
        return source

    def test_module_manifest_requires_exact_three_role_seeds_and_runtime_tree(self):
        source=self.module_inputs()
        self.assertEqual(self.check()["status"],"preflight_only")
        source.write_bytes(b"{ }")
        with self.assertRaises(candidate.Refused):self.check()


    def test_module_preflight_rejects_nonstatic_artifacts_even_with_matching_pin(self):
        self.module_inputs()
        for data in (self.elf, bytearray((self.target/"rust_probe").read_bytes())):
            if isinstance(data,bytearray):
                struct.pack_into("<I",data,64,3) # PT_INTERP
            self.add_file("go_report",data)
            with self.assertRaises(candidate.Refused):
                self.check()
            recorded=self.target/"invalid.json"
            with self.assertRaises(candidate.Refused):
                candidate.record(self.repo,recorded,"signed-module",
                                 [f"{k}={v['path']}" for k,v in self.artifacts.items()])
            self.assertFalse(recorded.exists())

    def test_record_module_requires_exact_role_names_and_valid_pins_round_trip(self):
        self.module_inputs()
        recorded=self.target/"recorded-modules.json"
        original=self.artifacts["seed_test"].copy()
        self.add_file("seed_test",self.seed,"fleet/wrong.ext4")
        def record():
            return candidate.record(self.repo,recorded,"signed-module",
                                    [f"{k}={v['path']}" for k,v in self.artifacts.items()])
        with self.assertRaises(candidate.Refused):
            record()
        self.assertFalse(recorded.exists())
        self.artifacts["seed_test"]=original
        result=record()
        self.assertEqual(result["status"],"pins_recorded_only")
        self.assertEqual(candidate.validate(self.repo,recorded)["status"],"preflight_only")
        self.assertFalse(candidate.validate(self.repo,recorded)["native_acceptance"])

    def test_record_refuses_artifact_alias_and_nonexecutable_native_binary(self):
        recorded=self.target/"refused.json"
        self.artifacts["helper"]=self.artifacts["core"].copy()
        with self.assertRaises(candidate.Refused):
            candidate.record(self.repo,recorded,"service-lease-v2",
                             [f"{k}={v['path']}" for k,v in self.artifacts.items()])
        self.assertFalse(recorded.exists())
        self.add_file("helper",self.elf).chmod(0o600)
        with self.assertRaises(candidate.Refused):
            candidate.record(self.repo,recorded,"service-lease-v2",
                             [f"{k}={v['path']}" for k,v in self.artifacts.items()])
        self.assertFalse(recorded.exists())


if __name__=="__main__":
    unittest.main()
