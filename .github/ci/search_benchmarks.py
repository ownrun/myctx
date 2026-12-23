"""Build and compare authenticated search workers on isolated synthetic data."""
import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
import json
import math
import os
import platform
from pathlib import Path
import secrets
import shutil
from statistics import median
import subprocess
import tempfile
import time
import tomllib

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = Path("server/myctx-api-tests")
BENCH = PACKAGE / "benches/search.rs"
FIXTURE = PACKAGE / "benches/search_fixture.sql"
SIZES = (64, 512, 4096)
MODES = ("off", "fallback", "hybrid")
CLIENTS = ("console", "mcp", "mcp-restricted")
WARMUPS = 3
SAMPLES = 20
REFERENCE_NIGHTS = 7


def output(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def export_base(revision, tree):
    # Overlay only the benchmark. Keep each revision's application, support code and migrations.
    with subprocess.Popen(["git", "archive", revision], stdout=subprocess.PIPE, cwd=ROOT) as archive:
        subprocess.run(["tar", "-xm", "-C", tree], stdin=archive.stdout, check=True)
        if archive.wait():
            raise RuntimeError("cannot export benchmark base")
    for path in (BENCH, FIXTURE):
        (tree / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / path, tree / path)
    manifest = tree / PACKAGE / "Cargo.toml"
    targets = tomllib.loads(manifest.read_text()).get("bench", [])
    if not any(target["name"] == "search" for target in targets):
        with manifest.open("a") as file:
            file.write('\n[[bench]]\nname = "search"\nharness = false\n')


def build(tree, profile, target):
    messages = output("cargo", "bench", "--locked", "--profile", profile, "-p", PACKAGE.name,
                      "--bench", "search", "--no-run", "--message-format=json-render-diagnostics",
                      "--target-dir", target, cwd=tree)
    return next(Path(m["executable"]) for m in map(json.loads, messages.splitlines())
                if m.get("executable") and m["target"]["name"] == "search")


def build_workers(tree, profile, base):
    target = ROOT / "target"
    binaries = {"head": build(ROOT, profile, target)}
    if base:
        export_base(base, tree)
        try:
            binaries["base"] = build(tree, profile, target / "search-base")
        except subprocess.CalledProcessError:
            print("::warning::Base build failed with the current benchmark. Reporting head only.")
    return binaries


def postgres_image():
    # Use the exact same pinned PostgreSQL and pgvector as the integration suites.
    compose = ROOT / "examples/compose.postgres.yaml"
    image, = [line.split("image:", 1)[1].strip() for line in compose.read_text().splitlines()
              if line.strip().startswith("image:")]
    return "docker.io/" + image


@contextmanager
def worker(executable, engine, mode):
    password = secrets.token_hex(16)
    container = output(engine, "run", "-d", "--rm", "-p", "127.0.0.1::5432",
                       "-e", "POSTGRES_PASSWORD", postgres_image(), "postgres",
                       "-c", "shared_preload_libraries=pg_stat_statements",
                       env={**os.environ, "POSTGRES_PASSWORD": password})
    try:
        port = output(engine, "port", container, "5432/tcp").rsplit(":", 1)[1]
        for _ in range(60):
            if not subprocess.run([engine, "exec", container, "pg_isready", "-q", "-h",
                                   "127.0.0.1", "-U", "postgres"]).returncode:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("benchmark database failed to start")
        url = f"postgresql://postgres:{password}@127.0.0.1:{int(port)}/postgres"
        with subprocess.Popen([executable, "--worker", mode], text=True, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, env={**os.environ, "MYCTX_TEST_ADMIN_URL": url}) as proc:
            def request(command):
                print(command, file=proc.stdin, flush=True)
                reply = proc.stdout.readline()
                if not reply:
                    raise RuntimeError(f"worker exited during {command}")
                return json.loads(reply)

            yield request
            proc.stdin.close()
            if proc.wait():
                raise RuntimeError("worker cleanup failed")
    finally:
        subprocess.run([engine, "rm", "-f", "-v", container], check=True, stdout=subprocess.DEVNULL)


def measure(workers, sizes, samples, warmups, mode):
    results = {label: {} for label in workers}
    for size in sizes:
        for request in workers.values():
            if request(f"seed {size}") != {"size": size}:
                raise ValueError("fixture not loaded")
        for client in CLIENTS:
            case = f"{size} / {client} / {mode}"
            print(f"Measuring {case}", flush=True)
            for i in range(-warmups, samples):
                order = list(workers) if i % 2 == 0 else list(reversed(workers))
                for label in order:
                    sample = workers[label](client)
                    if i >= 0:
                        results[label].setdefault(case, []).append(sample)
    return results


def run(binaries, engine, sizes, samples, warmups):
    results = {label: {} for label in binaries}
    for mode in MODES:
        # Search mode is server configuration. Use a fresh server and database per mode.
        with ExitStack() as stack:
            workers = {k: stack.enter_context(worker(v, engine, mode)) for k, v in binaries.items()}
            for label, cases in measure(workers, sizes, samples, warmups, mode).items():
                results[label].update(cases)
    return results


def summarize(samples):
    runs = sorted(s["ms"] for s in samples)
    return {
        "median": median(runs),
        "p95": runs[math.ceil(0.95 * len(runs)) - 1],
        "hits": median(s["hits"] for s in samples),
        "reads": median(s["reads"] for s in samples),
        "temp": max(s["temp"] for s in samples),
    }


def regression(base, current):
    return current - base > 5 and current * 100 > base * 115


def rolling_reference(history):
    if not history:
        return {}
    return {
        case: {metric: median(run["cases"][case][metric] for run in history[-REFERENCE_NIGHTS:])
               for metric in values}
        for case, values in history[-1]["cases"].items()
    }


def report(current, reference, description, samples):
    rows = ["## Search performance", "", description, "",
            f"{samples} measurements per case. Latency in ms. Median shared buffer hits and reads, "
            "maximum temporary blocks written. Values show reference / current when available.",
            "", "| Documents / client / embedding mode | Median | p95 | Hits | Reads | Temp | Warning |",
            "|---|---:|---:|---:|---:|---:|---|"]
    for case, metrics in current.items():
        previous = reference.get(case)
        warnings = []
        cells = [case]
        for key, value in metrics.items():
            cell = f"{value:.2f}" if key in ("median", "p95") else f"{value:g}"
            if previous:
                old = previous[key]
                if key in ("median", "p95"):
                    cell = f"{old:.2f} / {cell}"
                    if old:
                        cell += f" ({(value / old - 1):+.1%})"
                    if regression(old, value):
                        warnings.append(key)
                else:
                    cell = f"{old:g} / {cell}"
            cells.append(cell)
        if warnings:
            print(f"::warning::Search {case} {', '.join(warnings)} increased by over 15% and 5 ms")
        cells.append(", ".join(warnings))
        rows.append("| " + " | ".join(cells) + " |")
    return "\n".join(rows) + "\n"


def load_history(path, fingerprint):
    if path and path.exists():
        previous = json.loads(path.read_text())
        if previous["fingerprint"] == fingerprint:
            return previous["runs"]
    return []


def workload_fingerprint(profile, sizes, samples):
    key = hashlib.sha256()
    for path in (ROOT / BENCH, ROOT / FIXTURE, Path(__file__), ROOT / ".github/workflows/search-benchmarks.yml"):
        key.update(path.read_bytes())
    for src in ("postgres/src", "server/myctx-test-support/src", "server/myctx-api-tests/src"):
        for path in sorted((ROOT / src).rglob("*.rs")):
            key.update(path.read_bytes())
    runner = (platform.system(), platform.machine())
    key.update(str((output("rustc", "-Vv", cwd=ROOT), runner, postgres_image(), profile, sizes, samples)).encode())
    return key.hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", default="bench", help="Cargo profile for both revisions")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--base", help="Git revision to compare on the same machine")
    group.add_argument("--history", type=Path, help="Previous nightly history.json")
    parser.add_argument("--quick", action="store_true", help="Smoke test with a small fixture")
    parser.add_argument("--engine", choices=["docker", "podman"],
                        default="docker" if shutil.which("docker") else "podman")
    args = parser.parse_args()
    head = output("git", "rev-parse", "HEAD", cwd=ROOT)
    base = output("git", "rev-parse", "--verify", "--end-of-options", args.base + "^{commit}", cwd=ROOT) if args.base else None
    sizes, count, warmups = (SIZES[:1], 2, 1) if args.quick else (SIZES, SAMPLES, WARMUPS)
    fingerprint = workload_fingerprint(args.profile, sizes, count)
    with tempfile.TemporaryDirectory() as directory:
        binaries = build_workers(Path(directory), args.profile, base)
        raw = run(binaries, args.engine, sizes, count, warmups)

    current = {case: summarize(values) for case, values in raw["head"].items()}
    history = load_history(args.history, fingerprint)
    if "base" in raw:
        reference = {case: summarize(values) for case, values in raw["base"].items()}
        description = f"Alternating `{base[:12]}` and `{head[:12]}` on one runner."
    elif base:
        reference = {}
        description = f"Head only at `{head[:12]}`. Base `{base[:12]}` failed to build. No comparison."
    else:
        reference = rolling_reference(history)
        nights = min(REFERENCE_NIGHTS, len(history))
        description = f"Baseline for `{head[:12]}`."
        if nights == 1:
            description = f"Comparing `{head[:12]}` with the previous nightly run."
        elif nights:
            description = f"Comparing `{head[:12]}` with the median of {nights} previous nights."
    summary = report(current, reference, description + f" Cargo profile `{args.profile}`.", count)
    stamp = datetime.now(timezone.utc).isoformat()
    history.append({"commit": head, "time": stamp, "cases": current})
    directory = ROOT / "target/search-results"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "summary.md").write_text(summary)
    (directory / "history.json").write_text(json.dumps({"fingerprint": fingerprint, "runs": history[-30:]}))
    (directory / "samples.json").write_text(json.dumps({
        "head": head, "base": base, "time": stamp, "profile": args.profile, "image": postgres_image(),
        "fingerprint": fingerprint, "samples": raw, "reference": reference,
    }))
    print(summary)


if __name__ == "__main__":
    main()
