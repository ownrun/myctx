"""Regression tests for search measurements. No database or container engine required."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "postgres/benchmarks"))
import search


class SearchBenchmarks(unittest.TestCase):
    def test_alternates_and_discards_warmups(self):
        calls = []

        def worker(label):
            def request(command):
                if command.startswith("seed "):
                    return {"size": int(command.split()[1])}
                calls.append((label, command))
                return len(calls)
            return request

        with redirect_stdout(StringIO()):
            rows = search.measure({"base": worker("a"), "head": worker("b")}, [64], 2, 1, search.CASES["myctx-store"])
        self.assertEqual("".join(label for label, _ in calls[:6]), "baabba")
        self.assertEqual(rows["base"]["64 / full / keyword"], [3, 6])
        self.assertEqual(rows["head"]["64 / full / keyword"], [4, 5])
        self.assertEqual(len(rows["head"]), 6)

    def test_api_scenarios_use_real_caller_combinations(self):
        calls = []

        def worker(command):
            calls.append(command)
            return {"size": 64} if command.startswith("seed ") else command

        with redirect_stdout(StringIO()):
            rows = search.measure({"head": worker}, [64], 1, 0, search.CASES["myctx-api-tests"])
        self.assertEqual(calls, ["seed 64", "console full", "mcp full", "mcp restricted"])
        self.assertEqual(rows["head"]["64 / restricted / mcp"], ["mcp restricted"])
        self.assertEqual(len(rows["head"]), 3)

    def test_nearest_rank_and_transient_spills(self):
        stats = search.summarize([{"ms": n, "hits": n, "reads": 3, "temp": int(n == 1)}
                                  for n in range(20, 0, -1)])
        self.assertEqual(stats, {"median": 10.5, "p95": 19, "hits": 10.5, "reads": 3, "temp": 1})

    def test_warning_requires_both_thresholds(self):
        self.assertFalse(search.regression(10, 15))
        self.assertFalse(search.regression(100, 115))
        self.assertFalse(search.regression(100, 109))
        self.assertFalse(search.regression(100, 80))
        self.assertTrue(search.regression(100, 116))

    def test_tail_warning_does_not_fail_the_run(self):
        current = {"case": {"median": 100, "p95": 130, "temp": 8}}
        previous = {"case": {"median": 99, "p95": 110, "temp": 1}}
        with redirect_stdout(StringIO()) as log:
            report = search.report(current, previous, "Comparison", 20)
        self.assertIn("::warning::Search case p95", log.getvalue())
        self.assertIn("110.00 / 130.00 (+18.2%)", report)

    def test_history_requires_matching_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "history.json"
            self.assertEqual(search.load_history(path, "v1"), [])
            path.write_text('{"fingerprint":"v1","runs":[{"commit":"abc"}]}')
            self.assertEqual(search.load_history(path, "v2"), [])
            self.assertEqual(search.load_history(path, "v1"), [{"commit": "abc"}])

    def test_rolling_reference_excludes_old_runs(self):
        history = [{"cases": {"case": {"median": n}}} for n in range(10)]
        self.assertEqual(search.rolling_reference(history), {"case": {"median": 6}})
        self.assertEqual(search.rolling_reference([]), {})
