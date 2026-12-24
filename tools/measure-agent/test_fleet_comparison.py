"""Strict A/B diagnostic comparison; synthetic logs only."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from test_fleet_diagnostic import stages
import fleet_summary
import fleet_compare
import fleet_context

CONTEXT = {"arch":"x86_64", "kernel":"6.18.64", "python":"3.12.0",
           "affinity_cpus":9, "page_size":4096, "clock_ticks":100,
           "mem_total_kib":10206448, "cpu_quota":None, "memory_limit":None,
           "method_sha256":"c"*64}
SERIES = "a" * 32


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.index = 0

    def log(self, *, binary="1"*64, cpu=1.0, context=None, series=SERIES,
            run_id=None, agents=16, seconds=30, legacy=False):
        self.index += 1
        rows = stages(agents,binary=binary,value=cpu,seconds=seconds)
        if not legacy:
            rows[0].update(diagnostic_schema=2,series=series or None,
                           run_id=run_id or f"{self.index:032x}",
                           context=copy.deepcopy(context or CONTEXT))
        path=self.root/f"run-{self.index}.jsonl"
        path.write_text("".join(json.dumps(row)+"\n" for row in rows))
        return path

    def test_context_is_nonidentifying_and_strict(self):
        observed=fleet_context.capture()
        self.assertEqual(set(observed),set(CONTEXT))
        self.assertEqual(fleet_context.validate_context(observed),observed)
        for key,value in (("affinity_cpus",0),("page_size",True),
                          ("kernel","bad/path"),("cpu_quota","secret value"),
                          ("memory_limit",False),("method_sha256","bad")):
            with self.subTest(key=key),self.assertRaises(ValueError):
                fleet_context.validate_context({**CONTEXT,key:value})

    def test_matched_single_run_is_descriptive_only(self):
        old=self.log(cpu=0)
        new=self.log(binary="2"*64,cpu=.2)
        result=fleet_compare.compare([old],[new])
        self.assertEqual(result["series"],SERIES)
        self.assertEqual(result["context"],CONTEXT)
        self.assertEqual(result["baseline_sha256"],{"server":"1"*64,"agent":"1"*64})
        self.assertFalse(result["statistical_significance_claimed"])
        self.assertEqual(result["scales"]["16"]["runs_per_variant"],1)
        metric=result["scales"]["16"]["metrics"]["server_cpu_pct_one_core"]
        self.assertEqual(metric,{"baseline_median":0,"candidate_median":.2,
                                 "absolute_delta":.2,"relative_percent":None})

    def test_median_of_equal_repetitions_not_average(self):
        old=[self.log(cpu=v) for v in (1,3,100)]
        new=[self.log(binary="2"*64,cpu=v) for v in (2,4,8)]
        result=fleet_compare.compare(old,new,required_runs=3)
        metric=result["scales"]["16"]["metrics"]["server_cpu_pct_one_core"]
        self.assertEqual(metric["baseline_median"],3)
        self.assertEqual(metric["candidate_median"],4)
        self.assertEqual(metric["absolute_delta"],1)
        self.assertAlmostEqual(metric["relative_percent"],100/3)

    def test_refuses_legacy_context_window_scale_series_reps_and_copied_runs(self):
        old=self.log()
        context={**CONTEXT,"clock_ticks":250}
        for new in (self.log(binary="2"*64,legacy=True),
                    self.log(binary="2"*64,context=context),
                    self.log(binary="2"*64,context={**CONTEXT,"method_sha256":"d"*64}),
                    self.log(binary="2"*64,series="b"*32),
                    self.log(binary="2"*64,series=""),
                    self.log(binary="2"*64,agents=32),
                    self.log(binary="2"*64,seconds=60),
                    self.log(binary="2"*64,run_id="0"*31+"1")):
            with self.subTest(new=new),self.assertRaises(ValueError):
                fleet_compare.compare([old],[new])
        with self.assertRaises(ValueError):
            fleet_compare.compare([old,self.log()],[self.log(binary="2"*64)])

    def test_overflowed_median_is_rejected_not_serialized(self):
        logs=[self.log(cpu=1e308),self.log(cpu=1e308)]
        with self.assertRaises(ValueError):
            fleet_summary.aggregate(logs)

    def test_summary_rejects_copied_run_and_malformed_context_but_legacy_remains(self):
        old=self.log()
        copy_path=self.root/"copy.jsonl"
        copy_path.write_bytes(old.read_bytes())
        with self.assertRaises(ValueError):
            fleet_summary.aggregate([old,copy_path])
        malformed=self.log(context={**CONTEXT,"hostname":"should-not-be-accepted"})
        with self.assertRaises(ValueError):
            fleet_summary.aggregate([malformed])
        self.assertEqual(fleet_summary.aggregate([self.log(legacy=True)])["inventory_tasks"],32)
        # Never silently aggregate legacy logs with a versioned equivalent.
        with self.assertRaises(ValueError):
            fleet_summary.aggregate([old,self.log(legacy=True)])


if __name__ == "__main__":
    unittest.main()
