"""Regression tests for search measurements. No database or container engine required."""
from contextlib import nullcontext, redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import call, patch

import search_benchmarks as search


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
            rows = search.measure({"base": worker("a"), "head": worker("b")}, [64], 2, 1, "hybrid")
        self.assertEqual("".join(label for label, _ in calls[:6]), "baabba")
        self.assertEqual(rows["base"]["64 / console / hybrid"], [3, 6])
        self.assertEqual(rows["head"]["64 / console / hybrid"], [4, 5])
        self.assertEqual(len(rows["head"]), 3)

    def test_all_clients_run_in_each_server_mode(self):
        def request(command):
            return {"size": 64} if command.startswith("seed ") else command

        with patch.object(search, "worker", side_effect=lambda *_: nullcontext(request)) as start:
            with redirect_stdout(StringIO()):
                rows = search.run({"head": "binary"}, "docker", [64], 1, 0)
        modes = ("off", "fallback", "hybrid")
        self.assertEqual(start.call_args_list, [call("binary", "docker", mode) for mode in modes])
        self.assertEqual(rows["head"], {
            f"64 / {client} / {mode}": [client]
            for client in ("console", "mcp", "mcp-restricted") for mode in modes
        })

    def test_builds_use_same_profile_and_separate_targets(self):
        tree = Path("base-tree")
        target = search.ROOT / "target"
        with patch.object(search, "export_base") as export, patch.object(search, "build") as build:
            build.side_effect = ["current", "previous"]
            self.assertEqual(search.build_workers(tree, "dev", "abc"),
                             {"head": "current", "base": "previous"})
            export.assert_called_once_with("abc", tree)
            self.assertEqual(build.call_args_list, [
                call(search.ROOT, "dev", target), call(tree, "dev", target / "search-base"),
            ])

    def test_only_base_compile_failure_allows_head_only(self):
        error = subprocess.CalledProcessError(101, "cargo")
        with patch.object(search, "export_base"), patch.object(search, "build") as build:
            build.side_effect = ["current", error]
            with redirect_stdout(StringIO()) as log:
                binaries = search.build_workers(Path("base-tree"), "bench", "abc")
            self.assertEqual(binaries, {"head": "current"})
            self.assertIn("::warning::Base build failed", log.getvalue())
            build.side_effect = error
            with self.assertRaises(subprocess.CalledProcessError):
                search.build_workers(Path("base-tree"), "bench", "abc")

    def test_worker_failure_never_becomes_a_baseline(self):
        def broken(command):
            if command.startswith("seed "):
                return {"size": 64}
            raise RuntimeError("missing semantic evidence")

        with redirect_stdout(StringIO()), self.assertRaisesRegex(RuntimeError, "missing semantic"):
            search.measure({"base": broken}, [64], 1, 0, "fallback")

    def test_history_tracks_profile_and_toolchain(self):
        with patch.object(search, "output", return_value="rustc v1") as rustc:
            key = search.workload_fingerprint("bench", [64], 20)
            self.assertNotEqual(key, search.workload_fingerprint("dev", [64], 20))
            rustc.return_value = "rustc v2"
            self.assertNotEqual(key, search.workload_fingerprint("bench", [64], 20))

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
