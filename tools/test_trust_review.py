"""Offline trust-impact report validation, no root, network or policy application."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

import trust_review as tr

CANDIDATE = "a" * 64
OTHER = "b" * 64
CURRENT = "c" * 64
FILE = "d" * 64


def item(kind, *, module="probe", version="1.0.0", signed="e" * 64,
         state="installed", revoked=False, verification_reason=None):
    reason = "candidate_explicitly_revoked" if revoked else verification_reason
    base = {"id": module, "version": version, "publisher": "lab", "sha256": "f" * 64,
            "signed_sha256": signed, "current_revoked": False,
            "verification_status": "unverifiable" if verification_reason else "verified",
            "verification_reason": verification_reason, "reason": reason}
    if kind == "catalog":
        return {**base, "status": "blocked" if reason else "compatible"}
    return {**base, "state": state, "policy_use_status": "blocked" if reason else "allowed_by_policy"}


def plan(kind, items, *, candidate=CANDIDATE, legacy=False):
    blocked = sum(i["reason"] is not None for i in items)
    unverifiable = sum(i["verification_reason"] is not None for i in items)
    doc = {"checked": len(items), "unverifiable": unverifiable,
           "current_policy_sha256": None if legacy else CURRENT,
           "current_file_sha256": None if legacy else FILE,
           "candidate_policy_sha256": candidate, "items": items}
    if kind == "catalog":
        return {**doc, "status": "blocked" if blocked else "compatible", "affected": blocked,
                "catalog_verification_compatible": not unverifiable}
    return {**doc, "policy_blocked": blocked, "store_verification_compatible": not unverifiable}


class TrustReviewTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.roster = self.root / "roster.json"
        self.catalog = self.root / "catalog.json"
        self.agents = self.root / "agents"
        self.agents.mkdir()
        self.put(self.roster, ["pc-1"])
        self.put(self.catalog, plan("catalog", [item("catalog")]))
        self.agent("pc-1", plan("agent", [item("agent")]))

    def tearDown(self):
        self.temp.cleanup()

    def put(self, path, value):
        path.write_text(json.dumps(value), encoding="utf-8")

    def agent(self, id, value):
        self.put(self.agents / f"{id}.json", value)

    def review(self):
        return tr.review(CANDIDATE, self.roster, self.catalog, self.agents)

    def test_complete_exact_match_and_legacy_current_policy(self):
        self.agent("pc-1", plan("agent", [item("agent")], legacy=True))
        result, code = self.review()
        self.assertEqual((result["status"], code), ("complete", 0))
        self.assertEqual(result["roster"], {"expected": 1, "valid": 1, "missing": 0,
                                           "invalid": 0, "candidate_mismatch": 0})
        self.assertEqual(result["devices"][0]["catalog_alignment"], {"exact": 1, "absent": 0, "different": 0})
        self.assertIsNone(result["devices"][0]["current_policy_sha256"])
        self.assertEqual(result["devices"][0]["findings"], [])

    def test_verified_revocation_is_review_required_not_unverifiable(self):
        self.put(self.catalog, plan("catalog", [item("catalog", revoked=True)]))
        self.agent("pc-1", plan("agent", [item("agent", revoked=True, state="removed")]))
        result, code = self.review()
        self.assertEqual((result["status"], code), ("review_required", 3))
        self.assertEqual(result["catalog"]["policy_blocked"], 1)
        self.assertEqual(result["catalog"]["unverifiable"], 0)
        self.assertEqual(result["devices"][0]["policy_blocked"], 1)
        self.assertEqual(result["devices"][0]["findings"][0]["state"], "removed")
        self.assertEqual(result["devices"][0]["findings"][0]["reason"], "candidate_explicitly_revoked")

    def test_missing_and_different_candidate_not_counted_as_valid(self):
        self.put(self.roster, ["pc-3", "pc-1", "pc-2"])
        self.agent("pc-2", plan("agent", [item("agent")], candidate=OTHER))
        result, code = self.review()
        self.assertEqual((result["status"], code), ("incomplete", 2))
        self.assertEqual([d["id"] for d in result["devices"]], ["pc-1", "pc-2", "pc-3"])
        self.assertEqual([d["status"] for d in result["devices"]], ["valid", "candidate_mismatch", "missing"])

    def test_retained_release_unverifiable_blocks_even_with_revocation(self):
        self.agent("pc-1", plan("agent", [item("agent", revoked=True, verification_reason="candidate_key_rejects_signature")]))
        result, code = self.review()
        self.assertEqual((result["status"], code), ("verification_blocked", 2))
        self.assertEqual(result["devices"][0]["unverifiable"], 1)
        self.assertEqual(result["devices"][0]["findings"][0]["verification_reason"], "candidate_key_rejects_signature")

    def test_catalog_alignment_separate_from_policy_verification(self):
        self.agent("pc-1", plan("agent", [item("agent", signed="1" * 64),
                                         item("agent", module="local", state="removed")]))
        result, code = self.review()
        self.assertEqual((result["status"], code), ("review_required", 3))
        device = result["devices"][0]
        self.assertEqual(device["unverifiable"], 0)
        self.assertEqual(device["catalog_alignment"], {"exact": 0, "absent": 1, "different": 1})
        self.assertEqual({f["catalog_alignment"] for f in device["findings"]}, {"absent", "different"})

    def test_invalid_counts_status_and_duplicate_record(self):
        for changed in (
            {"checked": True}, {"checked": 2}, {"store_verification_compatible": False},
            {"items": [item("agent"), item("agent", version="2.0.0")], "checked": 2},
            {"items": [{**item("agent"), "policy_use_status": "blocked"}]},
            {"items": [{**item("agent"), "state": "missing"}]},
            {"current_file_sha256": None},
        ):
            with self.subTest(changed=changed):
                self.agent("pc-1", {**plan("agent", [item("agent")]), **changed})
                result, code = self.review()
                self.assertEqual((result["status"], code), ("incomplete", 2))
                self.assertEqual(result["devices"][0]["status"], "invalid")

    def test_roster_and_catalog_require_exact_valid_input(self):
        for bad in ([], ["pc-1", "pc-1"], ["../secret"], ["a" * 65], [1], ["pc-1"] * 257):
            with self.subTest(bad=bad):
                self.put(self.roster, bad)
                with self.assertRaises(tr.ReviewError):
                    self.review()
        self.put(self.roster, ["pc-1"])
        self.put(self.catalog, plan("catalog", [item("catalog")], candidate=OTHER))
        with self.assertRaises(tr.ReviewError):
            self.review()
        self.put(self.catalog, {**plan("catalog", [item("catalog")]), "status": "blocked"})
        with self.assertRaises(tr.ReviewError):
            self.review()

    def test_invalid_files_not_followed_or_echoed(self):
        path = self.agents / "pc-1.json"
        target = self.root / "outside.json"
        self.put(target, plan("agent", [item("agent")]))
        original = target.read_bytes()
        path.unlink()
        path.symlink_to(target)
        result, code = self.review()
        self.assertEqual((result["devices"][0]["status"], code), ("invalid", 2))
        self.assertEqual(target.read_bytes(), original)
        path.unlink()
        path.write_bytes(b" " * (tr.MAX_REPORT_BYTES + 1))
        result, code = self.review()
        self.assertEqual((result["devices"][0]["status"], code), ("invalid", 2))
        path.write_text('{"checked":0,"checked":1}', encoding="utf-8")
        result, code = self.review()
        self.assertEqual((result["devices"][0]["status"], code), ("invalid", 2))
        path.write_text('{"checked":' + "9" * 5000 + "}", encoding="utf-8")
        result, code = self.review()
        self.assertEqual((result["devices"][0]["status"], code), ("invalid", 2))
        path.unlink()
        os.mkfifo(path)
        result, code = self.review()
        self.assertEqual((result["devices"][0]["status"], code), ("invalid", 2))
        path.unlink()

    def test_actual_rust_plan_serializer(self):
        log = os.environ.get("STRATUM_TEST_TRUST_REVIEW_LOG")
        if not log:
            self.skipTest("run via verify-local.sh for the Rust signed fixture")
        marker = "STRATUM_TRUST_REVIEW_FIXTURE:"
        lines = [line.split(marker, 1)[1] for line in Path(log).read_text().splitlines()
                 if marker in line]
        self.assertEqual(len(lines), 1)
        fixture = json.loads(lines[0])
        self.put(self.catalog, fixture["catalog"])
        self.agent("pc-1", fixture["agent"])
        result, code = tr.review(fixture["candidate"], self.roster, self.catalog, self.agents)
        self.assertEqual((result["status"], code), ("review_required", 3))
        self.assertEqual(result["catalog"]["checked"], 2)
        device = result["devices"][0]
        self.assertEqual(device["catalog_alignment"], {"exact": 2, "absent": 0, "different": 0})
        self.assertEqual(device["unverifiable"], 0)
        self.assertEqual(device["policy_blocked"], 1)
        self.assertEqual(device["findings"][0]["id"], "a-installed")
        self.assertEqual(device["findings"][0]["reason"], "candidate_explicitly_revoked")

    def test_cli_outputs_deterministic_summary_and_exit(self):
        argv = ["--candidate-sha256", CANDIDATE, "--roster", str(self.roster),
                "--catalog-plan", str(self.catalog), "--agent-plans-dir", str(self.agents)]
        outputs = []
        for _ in range(2):
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(tr.main(argv), 0)
            outputs.append(stdout.getvalue())
        self.assertEqual(outputs[0], outputs[1])
        self.put(self.roster, ["bad/path"])
        with contextlib.redirect_stdout(io.StringIO()) as stdout, contextlib.redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(tr.main(argv), 1)
        self.assertFalse(stdout.getvalue())
        self.assertNotIn("bad/path", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
