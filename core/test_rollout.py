"""Regression tests with an in-process fake API; no package operations."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.request import ProxyHandler

import rollout


class RolloutTransportTest(unittest.TestCase):
    def test_configured_server_ignores_ambient_proxies(self):
        with patch.dict(os.environ, {
            "HTTPS_PROXY": "http://127.0.0.1:9",
            "ALL_PROXY": "http://127.0.0.1:9",
            "NO_PROXY": "",
        }, clear=True):
            api = rollout.Api("https://localhost:8443", "test-token", None)
            mappings = [h.proxies for h in api.opener.handlers
                        if isinstance(h, ProxyHandler)]
            self.assertFalse(any(mappings), mappings)


class RolloutTest(unittest.TestCase):
    def setUp(self):
        self.data = {"plan": {"versions": {"demo": "1.0"}, **{
            name: {"group": name, "devices": [name + "-pc"]}
            for name in rollout.STAGES}}, "stages": {}}
        self.posts = []
        self.receipts = {}
        self.probe_version = None
        self.probe_outcome = None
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
            key = kw["key"]
            if key not in self.receipts:
                i = len(self.receipts)+1
                self.receipts[key]=(i,kw["body"])
            if self.drop:
                raise OSError("simulated lost response")
            i,_ = self.receipts[key]
            return {"batch_id": i, "task_ids": [i]}
        rows=[]
        for i,body in self.receipts.values():
            if body["group"]!=group or i<=kw.get("after",0): continue
            is_probe=body["action"]["type"]=="package_list_check"
            version=self.probe_version if is_probe and self.probe_version is not None else self.version
            status=self.probe_outcome if is_probe and self.probe_outcome is not None else self.outcome
            rows.append({"id":i,"batch_id":i,"device":self.mismatch or group+"-pc","status":status,"action":body["action"],"detail":json.dumps([{"package":"demo","installed":True,"version":version}])})
        return rows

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

    def test_update_refuses_one_snapshot_for_multiple_devices(self):
        self.data["exact_update"]=True
        self.data["plan"]["from_versions"]={"demo":"0.9"}
        self.data["plan"]["snapshots"]={name: str(i)*32 for i,name in enumerate(rollout.STAGES,1)}
        self.data["plan"]["pilot"]["devices"].append("pilot-second")
        with self.assertRaisesRegex(ValueError, "one device per stage"):
            self.step("test", True)
        self.assertEqual(self.posts, [])

    def multi_snapshot_plan(self):
        self.data["exact_update"]=True
        self.data["plan"]["from_versions"]={"demo":"0.9"}
        self.data["plan"]["test"]["devices"]=["test-pc","test-second"]
        self.data["plan"]["snapshots"]={"test":{"test-pc":"1"*32,"test-second":"2"*32},"pilot":{"pilot-pc":"3"*32},"production":{"production-pc":"4"*32}}

    def test_group_update_projects_each_result_and_checks_previous_stage(self):
        self.multi_snapshot_plan()
        rows=[]
        submitted=[]
        def api(path, **kwargs):
            group=kwargs.get("group")
            if path=="/v1/devices":
                ids=self.data["plan"][group]["devices"]
                return [{"id":d,"last_seen_at":int(time.time())} for d in ids]
            if "body" in kwargs:
                body=kwargs["body"]
                submitted.append(body)
                batch=len(submitted)
                ids=[]
                for device in body["expected_devices"]:
                    action=body["action"]
                    if action["type"]=="package_update_group_exact":
                        u=action["update"]
                        receipt=next(t["snapshot_id"] for t in u["targets"] if t["device_id"]==device)
                        action={"type":"package_update_exact","update":{k:u[k] for k in ("name","from_version","version")} | {"snapshot_id":receipt}}
                    ident=len(rows)+1
                    ids.append(ident)
                    rows.append({"group":body["group"],"id":ident,"batch_id":batch,"device":device,"action":action,"status":"applied","detail":json.dumps([{"package":"demo","installed":True,"version":"1.0"}])})
                return {"batch_id":batch,"task_ids":ids}
            return [r for r in rows if r["group"]==group and r["id"]>kwargs.get("after",0)]
        def step(stage,submit=False):
            return rollout.step(api,self.data,lambda:None,stage,submit,120)
        step("test",True)
        self.assertEqual(submitted[0]["action"]["type"],"package_update_group_exact")
        self.assertEqual(len(rows),2)
        # An agent cannot satisfy the batch using a different receipt.
        rows[1]["action"]["update"]["snapshot_id"]="1"*32
        with self.assertRaisesRegex(ValueError,"scope/action mismatch"):
            step("test")
        rows[1]["action"]["update"]["snapshot_id"]="2"*32
        self.assertEqual(step("test"),"verified")
        step("pilot",True)
        self.assertEqual(submitted[1]["action"]["type"],"package_list_check")
        self.assertEqual(submitted[1]["expected_devices"],["test-pc","test-second"])
        self.assertEqual(submitted[2]["action"]["type"],"package_update_exact")

    def test_duplicate_snapshot_object_keys_are_rejected(self):
        with self.assertRaisesRegex(ValueError,"duplicate JSON key"):
            json.loads('{"test":{"pc-a":"x","pc-a":"y"}}', object_pairs_hook=rollout.unique_object)

    def test_group_update_rejects_incomplete_and_reused_receipts(self):
        self.multi_snapshot_plan()
        mapping=self.data["plan"]["snapshots"]["test"]
        mapping.pop("test-second")
        with self.assertRaisesRegex(ValueError,"snapshot targets"):
            rollout.stage_action(self.data,"test")
        mapping["test-second"]="1"*32
        with self.assertRaisesRegex(ValueError,"distinct snapshot"):
            rollout.stage_action(self.data,"test")

    def test_fresh_update_probe_detects_restored_old_version(self):
        self.data["exact_update"]=True
        self.data["plan"]["from_versions"]={"demo":"0.9"}
        self.data["plan"]["snapshots"]={name:str(i)*32 for i,name in enumerate(rollout.STAGES,1)}
        self.step("test",True)
        self.outcome="applied"
        self.step("test")
        # Historical successful update remains 1.0 while actual fresh observation is 0.9.
        self.probe_version="0.9"
        with self.assertRaisesRegex(ValueError,"version not confirmed"):
            self.step("pilot",True)
        self.assertEqual(self.posts[-1]["body"]["action"],{"type":"package_list_check","packages":["demo"]})
        self.assertFalse(any(p["body"]["group"]=="pilot" for p in self.posts))

    def test_expired_earlier_probe_blocks_production_before_dispatch(self):
        self.data["exact_update"]=True
        self.data["plan"]["from_versions"]={"demo":"0.9"}
        self.data["plan"]["snapshots"]={name:str(i)*32 for i,name in enumerate(rollout.STAGES,1)}
        now=[1000.0]
        slow_pilot=[False]

        def api(path, **kwargs):
            # The test-group probe passes at t=1000. Reading the next
            # group's roster consumes six seconds; its own probe is fresh.
            if slow_pilot[0] and path=="/v1/devices" and kwargs.get("group")=="pilot":
                now[0]+=6
                slow_pilot[0]=False
            return self.api(path, **kwargs)

        def step(stage, submit=False):
            return rollout.step(api,self.data,lambda:None,stage,submit,5)

        with patch.object(rollout.time,"time",side_effect=lambda:now[0]):
            step("test",True);self.outcome="applied";step("test")
            step("pilot",True);step("pilot")
            slow_pilot[0]=True
            with self.assertRaisesRegex(ValueError,"fresh verification expired"):
                step("production",True)
            self.assertFalse(any(post["body"]["group"]=="production" for post in self.posts))
            # A renewed probe permits retry of the exact same approved stage.
            saved_key=self.data["stages"]["production"]["key"]
            expired_probe=self.data["fresh_probes"]["production"]["test"]["key"]
            step("production",True)
            self.assertNotEqual(self.data["fresh_probes"]["production"]["test"]["key"],expired_probe)
            self.assertEqual(self.posts[-1]["key"],saved_key)
            self.assertEqual(self.posts[-1]["body"]["group"],"production")

    def test_expired_probe_after_target_roster_blocks_pilot_before_dispatch(self):
        self.data["exact_update"]=True
        self.data["plan"]["from_versions"]={"demo":"0.9"}
        self.data["plan"]["snapshots"]={name:str(i)*32 for i,name in enumerate(rollout.STAGES,1)}
        now=[1000.0]
        slow_target=[False]

        def api(path, **kwargs):
            if slow_target[0] and path=="/v1/devices" and kwargs.get("group")=="pilot":
                now[0]+=6
                slow_target[0]=False
            return self.api(path,**kwargs)

        with patch.object(rollout.time,"time",side_effect=lambda:now[0]):
            rollout.step(api,self.data,lambda:None,"test",True,5)
            self.outcome="applied"
            rollout.step(api,self.data,lambda:None,"test",False,5)
            slow_target[0]=True
            with self.assertRaisesRegex(ValueError,"fresh verification expired"):
                rollout.step(api,self.data,lambda:None,"pilot",True,5)
            self.assertFalse(any(post["body"]["group"]=="pilot" for post in self.posts))

    def test_heartbeat_expiring_during_key_persistence_blocks_dispatch(self):
        now=[1000.0]
        slow_save=[True]

        def save():
            if slow_save[0]:
                now[0]+=6
                slow_save[0]=False

        with patch.object(rollout.time,"time",side_effect=lambda:now[0]):
            with self.assertRaisesRegex(ValueError,"offline or missing heartbeat"):
                rollout.step(self.api,self.data,save,"test",True,5)
            self.assertEqual(self.posts,[])
            saved_key=self.data["stages"]["test"]["key"]
            rollout.step(self.api,self.data,save,"test",True,5)
            self.assertEqual(self.posts[-1]["key"],saved_key)

    def test_update_probe_retry_uses_same_request_until_verified(self):
        self.data["exact_update"]=True
        self.data["plan"]["from_versions"]={"demo":"0.9"}
        self.data["plan"]["snapshots"]={name:str(i)*32 for i,name in enumerate(rollout.STAGES,1)}
        self.step("test",True); self.outcome="applied"; self.step("test")
        self.probe_outcome="queued"
        with self.assertRaisesRegex(ValueError,"queued"): self.step("pilot",True)
        probe=self.posts[-1]
        self.probe_outcome="applied"
        self.step("pilot",True)
        probes=[p for p in self.posts if p["body"]["action"]["type"]=="package_list_check"]
        self.assertEqual(probes[0]["key"],probe["key"])
        self.assertEqual(len({p["key"] for p in probes}),1)
        self.assertEqual(self.posts[-1]["body"]["group"],"pilot")

    def test_invalidated_rollout_cannot_submit_even_with_successful_history(self):
        rollout.invalidate(self.data,"external snapshot restored")
        with self.assertRaisesRegex(ValueError,"invalidated"):
            self.step("test",True)
        self.assertEqual(self.posts,[])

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
