"""Bounded fleet memory/I/O sampling and deterministic log aggregation."""
import json
from pathlib import Path
import tempfile
import unittest

import fleet_metrics as metrics
import fleet_summary as summary

HASH = "a" * 64


def stages(n=32, *, binary=HASH, value=1.2, seconds=60):
    return [
        {"stage":"connected", "agents":n, "binary_sha256":binary},
        {"stage":"idle", "agents":n, "seconds":seconds + .01, "samples":seconds//2+1,
         "server_cpu_pct_one_core":value, "server_rss_median_kib":10000, "server_pss_median_kib":9900,
         "server_write_bytes_delta":20000, "server_syscw_delta":50, "server_wchar_delta":15000,
         "sqlite_wal_size_before":10000, "sqlite_wal_size_after":11000,
         "agent_rss_median_kib":7200, "agent_pss_median_kib":850, "all_agents_pss_sum_kib":n*850},
        {"stage":"first_batch", "agents":n, "applied":n, "seconds":3.2},
        {"stage":"half_offline", "agents":n, "applied":n//2, "queued":n//2, "seconds":2.5},
        {"stage":"rejoined", "agents":n, "applied":n, "seconds":.4, "idempotent_replay":True},
        {"stage":"complete", "agents":n, "tasks":2*n, "exactly_once_audit":True},
    ]


class FleetMetricsTests(unittest.TestCase):
    def test_mem_available_and_guard(self):
        self.assertEqual(metrics.parse_available("MemTotal: 1234 kB\nMemAvailable: 5000 kB\n"),5000)
        self.assertEqual(metrics.required_available_kib(128),512*1024+128*20*1024)
        for bad in ("MemTotal: 5 kB","MemAvailable: -1 kB","MemAvailable: 200 bytes",
                    "MemAvailable: 5 kB\nMemAvailable: 9 kB"):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                metrics.parse_available(bad)
        with self.assertRaises(ValueError):
            metrics.required_available_kib(129)

    def test_binary_selection_requires_exactly_one_mode(self):
        default = Path("release/core")
        normal = Path("normal")
        compact = Path("compact")
        self.assertEqual(metrics.select_binaries(default), (default, default))
        self.assertEqual(metrics.select_binaries(default, binary=normal), (normal, normal))
        self.assertEqual(metrics.select_binaries(default, server=compact, agent=normal),
                         (compact, normal))
        for kwargs in ({"server": compact}, {"agent": normal},
                       {"binary": normal, "server": compact, "agent": normal}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                metrics.select_binaries(default, **kwargs)

    def test_io_counters_and_delta(self):
        first=metrics.parse_io("rchar: 5\nwrite_bytes: 100\nsyscw: 4\nwchar: 70\n")
        last=metrics.parse_io("rchar: 7\nwrite_bytes: 180\nsyscw: 6\nwchar: 100\n")
        self.assertEqual(metrics.io_delta(first,last),{"write_bytes":80,"syscw":2,"wchar":30})
        for bad in ("write_bytes: 1\n","write_bytes: -1\nsyscw: 3\nwchar: 2",
                    "write_bytes: 1\nwrite_bytes: 1\nsyscw: 3\nwchar: 2"):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                metrics.parse_io(bad)
        with self.assertRaises(ValueError):
            metrics.io_delta(last,first)


class FleetSummaryTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="fleet-summary-")
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)

    def log(self,name,rows):
        p=self.root/name;p.write_text("".join(json.dumps(row)+"\n" for row in rows))
        return p

    def test_exact_valid_logs_medians_and_task_totals(self):
        logs=[self.log("a",stages(32,value=1)),
              self.log("b",stages(32,value=3)),
              self.log("c",stages(64,value=2)),
              self.log("d",stages(64,value=4))]
        result=summary.aggregate(logs,required_runs=2)
        self.assertEqual(result["binary_sha256"],HASH)
        self.assertEqual(result["seconds_per_idle_window"],60)
        self.assertEqual(result["inventory_tasks"],384)
        self.assertEqual(result["scales"]["32"]["runs"],2)
        self.assertEqual(result["scales"]["32"]["medians"]["server_cpu_pct_one_core"],2)
        self.assertEqual(result["scales"]["64"]["medians"]["server_cpu_pct_one_core"],3)

    def test_mixed_binary_window_duplicate_and_missing_repetitions_rejected(self):
        valid=self.log("a",stages())
        for other in (self.log("hash",stages(binary="b"*64)),self.log("window",stages(seconds=30)),valid):
            with self.subTest(other=other),self.assertRaises(ValueError):
                summary.aggregate([valid,other])
        with self.assertRaises(ValueError):
            summary.aggregate([valid],required_runs=2)

    def roles(self, server, agent, *, legacy=None):
        rows = stages()
        del rows[0]["binary_sha256"]
        rows[0].update(server_sha256=server, agent_sha256=agent)
        if legacy is not None:
            rows[0]["binary_sha256"] = legacy
        return rows

    def test_role_hashes_preserved_and_old_single_hash_compatible(self):
        old = self.log("old", stages())
        explicit = self.log("explicit", self.roles(HASH, HASH, legacy=HASH))
        result = summary.aggregate([old, explicit], required_runs=2)
        self.assertEqual(result["binary_sha256"], HASH)
        self.assertEqual(result["server_sha256"], HASH)
        self.assertEqual(result["agent_sha256"], HASH)
        compact = "b" * 64
        result = summary.aggregate([self.log("split", self.roles(compact, HASH))])
        self.assertNotIn("binary_sha256", result)
        self.assertEqual(result["server_sha256"], compact)
        self.assertEqual(result["agent_sha256"], HASH)

    def test_swapped_roles_partial_and_inconsistent_legacy_rejected(self):
        compact = "b" * 64
        valid = self.log("valid", self.roles(compact, HASH))
        with self.assertRaises(ValueError):
            summary.aggregate([valid, self.log("swapped", self.roles(HASH, compact))])
        for i, rows in enumerate((
            self.roles(compact, HASH, legacy=HASH),
            self.roles(HASH, HASH, legacy=compact),
            self.roles("x", HASH),
            self.roles(compact, None),
        )):
            with self.subTest(i=i), self.assertRaises(ValueError):
                summary.aggregate([self.log(f"bad-{i}", rows)])
        partial = stages()
        partial[0]["server_sha256"] = HASH
        with self.assertRaises(ValueError):
            summary.aggregate([self.log("partial", partial)])

    def test_invalid_stage_audit_counts_and_metrics_rejected(self):
        mutations=[
            lambda s:s.pop(2),
            lambda s:s[3].update(queued=9),
            lambda s:s[-1].update(exactly_once_audit=False),
            lambda s:s[-1].update(tasks=1),
            lambda s:s[1].update(server_cpu_pct_one_core=float("nan")),
            lambda s:s[1].update(server_write_bytes_delta=-1),
            lambda s:s[1].update(samples=16),
            lambda s:s[2].update(agents=64),
        ]
        for i,mutate in enumerate(mutations):
            data=stages();mutate(data)
            with self.subTest(i=i),self.assertRaises(ValueError):
                summary.aggregate([self.log(str(i),data)])


if __name__ == "__main__":
    unittest.main()
