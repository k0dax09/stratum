import unittest

from release_summary import summarize

def fixture():
    agent = []
    server = ["A3_SERVER_IDLE: applied=0"]
    for phase, peak in [("idle_poll", 12000), ("poll_with_jobs", 12500)]:
        for run in range(1, 4):
            agent.append(f"A3_MEASURE: phase={phase} run={run} pid=42 elapsed_seconds=60.0 cpu_percent_one_core={run / 10} rss_start_kib=11000 rss_end_kib=11500 lifetime_peak_rss_kib={peak} rx_bytes={100*run} tx_bytes={200*run}")
            if phase == "poll_with_jobs":
                server.append(f"A3_SERVER_LOAD: run={run} applied=6")
    return [*agent, "A3_RELEASE_EXIT=0", "reboot: Power down"], [*server, "A3_RELEASE_EXIT=0", "reboot: Power down"]

class ReleaseSummaryTest(unittest.TestCase):
    def test_median_and_ranges(self):
        a, s = fixture()
        result = summarize("\n".join(a), "\n".join(s))
        self.assertEqual(result["idle_poll"]["cpu_median_percent"], 0.2)
        self.assertEqual(result["poll_with_jobs"]["lifetime_peak_rss_kib"], 12500)
        self.assertEqual(result["idle_poll"]["traffic_median_bytes_per_second"], 10)
        self.assertEqual(result["poll_with_jobs"]["jobs_applied"], 18)

    def test_missing_duplicate_or_wrong_run_is_not_a_result(self):
        a, s = fixture()
        for bad_agent, bad_server in [
            (a[1:], s),
            ([a[0], *a], s),
            ([a[0].replace("pid=42", "pid=43"), *a[1:]], s),
            (a, s[:-1]),
            (a, [s[0], s[1].replace("applied=6", "applied=5"), *s[2:]]),
            ([a[0].replace("elapsed_seconds=60.0", "elapsed_seconds=10"), *a[1:]], s),
            ([a[0] + " rx_bytes=999", *a[1:]], s),
        ]:
            with self.subTest(agent=bad_agent,server=bad_server), self.assertRaises(ValueError):
                summarize("\n".join(bad_agent), "\n".join(bad_server))

if __name__ == "__main__":
    unittest.main()
