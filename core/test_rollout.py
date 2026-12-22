"""Regression tests with an in-process fake API; no package operations."""
import json
from pathlib import Path
import tempfile
import time
import unittest

import rollout


class RolloutTest(unittest.TestCase):
    def setUp(self):
        self.data = {"plan": {"versions": {"demo": "1.0"}, **{
            name: {"group": name, "devices": [name + "-pc"]}
            for name in rollout.STAGES}}, "stages": {}}
        self.posts = []
        self.outcome = "queued"
        self.version = "1.0"
        self.offline = False
        self.mismatch = None
        self.drop = False

    def api(self, path, **kw):
        group = kw.get("group")
        if path == "/v1/devices":
            return [{"id": group + "-pc", "last_seen_at":
                     None if self.offline else int(time.time())}]
        if "body" in kw:
            self.posts.append(kw)
            if self.drop:
                raise OSError("simulated lost response")
            i = rollout.STAGES.index(kw["body"]["group"]) + 1
            return {"batch_id": i, "task_ids": [i]}
        i = rollout.STAGES.index(group) + 1
        return [{"id": i, "batch_id": i, "device": self.mismatch or group + "-pc",
                 "status": self.outcome,
                 "action": next((p["body"]["action"] for p in reversed(self.posts) if p["body"]["group"]==group), {"type": "package_list_install", "packages": ["demo"]}),
                 "detail": json.dumps([{"package": "demo", "installed": True,
                                        "version": self.version}])}]

    def step(self, name, submit=False):
        return rollout.step(self.api, self.data, lambda: None, name, submit, 120)

    def test_gates_and_three_stages(self):
        with self.assertRaisesRegex(ValueError, "test is not verified"):
            self.step("pilot", True)
        for stage in rollout.STAGES:
            self.step(stage, True)
            self.assertEqual(self.posts[-1]["body"]["expected_devices"], [stage + "-pc"])
            self.outcome = "applied"
            self.assertEqual(self.step(stage), "verified")
        self.assertEqual(len(self.posts), 3)

    def test_exact_protocol_sends_version_before_operation(self):
        self.data["exact_install"] = True
        self.step("test", True)
        self.assertEqual(self.posts[-1]["body"]["action"], {
            "type": "package_list_install_exact",
            "packages": [{"name": "demo", "version": "1.0"}],
        })

    def test_update_exact_stage_uses_its_own_snapshot_and_rechecks_previous(self):
        self.data["exact_update"]=True
        self.data["plan"]["from_versions"]={"demo":"0.9"}
        self.data["plan"]["snapshots"]={name: str(i)*32 for i,name in enumerate(rollout.STAGES,1)}
        self.step("test",True)
        self.assertEqual(self.posts[-1]["body"]["action"], {
            "type":"package_update_exact", "update":{"name":"demo","from_version":"0.9","version":"1.0","snapshot_id":"1"*32}})
        self.outcome="applied"
        self.step("test")
        self.step("pilot",True)
        self.assertEqual(self.posts[-1]["body"]["action"]["update"]["snapshot_id"], "2"*32)

    def test_offline_stops_before_submit(self):
        self.offline = True
        with self.assertRaisesRegex(ValueError, "offline"):
            self.step("test", True)
        self.assertEqual(self.posts, [])

    def test_pending_failed_wrong_version_and_wrong_target_do_not_advance(self):
        self.step("test", True)
        for status in ("queued", "failed"):
            self.outcome = status
            with self.assertRaisesRegex(ValueError, status):
                self.step("test")
        self.outcome = "applied"
        self.version = "2.0"
        with self.assertRaisesRegex(ValueError, "version not confirmed"):
            self.step("test")
        self.version = "1.0"
        self.mismatch = "other-pc"
        with self.assertRaisesRegex(ValueError, "unexpected task/device"):
            self.step("test")
        self.assertFalse(self.data["stages"]["test"].get("verified"))
        self.assertEqual(len(self.posts), 1)

    def test_retry_uses_same_key_after_lost_response(self):
        self.drop = True
        with self.assertRaises(OSError):
            self.step("test", True)
        self.drop = False
        self.step("test", True)
        self.assertEqual(self.posts[0], self.posts[1])

    def test_later_stage_rechecks_previous_stage(self):
        self.step("test", True)
        self.outcome = "applied"
        self.step("test")
        self.version = "2.0"
        with self.assertRaisesRegex(ValueError, "version not confirmed"):
            self.step("pilot", True)
        self.assertEqual(len(self.posts), 1)

    def test_state_binds_operator_without_saving_token(self):
        with tempfile.TemporaryDirectory(dir=".") as d:
            path = Path(d) / "state.json"
            save = lambda: rollout.persist(path, self.data)
            rollout.bind_operator(self.data, "a"*64, save)
            self.assertNotIn("a"*64, path.read_text())
            rollout.bind_operator(self.data, "a"*64, save)
            with self.assertRaisesRegex(ValueError, "same operator credential"):
                rollout.bind_operator(self.data, "b"*64, save)


if __name__ == "__main__":
    unittest.main()
