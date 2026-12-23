"""Run by the search Cargo bench target. Only synthetic inputs reach the workers."""
import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import shutil
from statistics import median
import subprocess
import tempfile
import time
import tomllib

ROOT = Path(__file__).resolve().parents[2]
SUPPORT = Path("postgres/benchmarks/search_support.rs")
FIXTURE = Path("postgres/benchmarks/search_fixture.sql")
SIZES = (64, 512, 4096)
CASES = {
    "myctx-store": [(mode, caller) for caller in ("full", "restricted")
                    for mode in ("keyword", "semantic", "hybrid")],
    "myctx-api-tests": [("console", "full"), ("mcp", "full"), ("mcp", "restricted")],
}
WARMUPS = 3
SAMPLES = 20
REFERENCE_NIGHTS = 7


def output(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def drivers(package):
    return (Path("server") / package / "benches/search.rs", SUPPORT, FIXTURE)


def build_base(revision, profile, tree, package):
    # Use this revision's driver and data with the base's application and migrations.
    # Keep its target directory separate so neither binary can overwrite the other.
    with subprocess.Popen(["git", "archive", revision], stdout=subprocess.PIPE) as archive:
        subprocess.run(["tar", "-xm", "-C", tree], stdin=archive.stdout, check=True)
        if archive.wait():
            raise RuntimeError("cannot export benchmark base")
    for path in drivers(package):
        (tree / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / path, tree / path)
    manifest = tree / "server" / package / "Cargo.toml"
    targets = tomllib.loads(manifest.read_text()).get("bench", [])
    if not any(target["name"] == "search" for target in targets):
        with manifest.open("a") as file:
            file.write('\n[[bench]]\nname = "search"\nharness = false\n')
    messages = output("cargo", "bench", "--locked", "--profile", profile, "-p", package,
                      "--bench", "search", "--no-run", "--message-format=json-render-diagnostics",
                      "--target-dir", ROOT / "target/search-base", cwd=tree)
    return next(Path(m["executable"]) for m in map(json.loads, messages.splitlines())
                if m.get("executable") and m["target"]["name"] == "search")


def postgres_image():
    # Use the exact same pinned PostgreSQL and pgvector as the integration suites.
    compose = ROOT / "examples/compose.postgres.yaml"
    image, = [line.split("image:", 1)[1].strip() for line in compose.read_text().splitlines()
              if line.strip().startswith("image:")]
    return "docker.io/" + image


@contextmanager
def worker(executable, engine):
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
        with subprocess.Popen([executable, "--worker"], text=True, stdin=subprocess.PIPE,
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
        subprocess.run([engine, "rm", "-f", "-v", container], check=True)


def measure(workers, sizes, samples, warmups, cases):
    results = {label: {} for label in workers}
    for size in sizes:
        for request in workers.values():
            if request(f"seed {size}") != {"size": size}:
                raise ValueError("fixture not loaded")
        for mode, caller in cases:
            case = f"{size} / {caller} / {mode}"
            print(f"Measuring {case}", flush=True)
            for i in range(-warmups, samples):
                order = list(workers) if i % 2 == 0 else list(reversed(workers))
                for label in order:
                    sample = workers[label](f"{mode} {caller}")
                    if i >= 0:
                        results[label].setdefault(case, []).append(sample)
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
            "", "| Documents / caller / case | Median | p95 | Hits | Reads | Temp | Warning |",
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("package", choices=CASES)
    parser.add_argument("worker", type=Path)
    parser.add_argument("profile")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--base", help="Git revision to compare on the same machine")
    group.add_argument("--history", type=Path, help="Previous nightly history.json")
    parser.add_argument("--quick", action="store_true", help="Smoke test with a small fixture")
    parser.add_argument("--engine", choices=["docker", "podman"],
                        default="docker" if shutil.which("docker") else "podman")
    args = parser.parse_args()
    head = output("git", "rev-parse", "HEAD")
    base = output("git", "rev-parse", "--verify", "--end-of-options", args.base + "^{commit}") if args.base else None
    sizes, count, warmups = (SIZES[:1], 2, 1) if args.quick else (SIZES, SAMPLES, WARMUPS)
    with ExitStack() as stack:
        binaries = {}
        if base:
            tree = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            binaries["base"] = build_base(base, args.profile, tree, args.package)
        binaries["head"] = args.worker
        workers = {k: stack.enter_context(worker(v, args.engine)) for k, v in binaries.items()}
        raw = measure(workers, sizes, count, warmups, CASES[args.package])

    # Reset history when the workload, measurement code or database image changes.
    key = hashlib.sha256()
    for path in (*drivers(args.package), Path(__file__)):
        key.update(path.read_bytes())
    key.update(str((postgres_image(), args.profile, sizes, count)).encode())
    fingerprint = key.hexdigest()
    current = {case: summarize(values) for case, values in raw["head"].items()}
    history = load_history(args.history, fingerprint)
    if base:
        reference = {case: summarize(values) for case, values in raw["base"].items()}
        description = f"Alternating `{base[:12]}` and `{head[:12]}` on one runner."
    else:
        reference = rolling_reference(history)
        nights = min(REFERENCE_NIGHTS, len(history))
        description = f"Baseline for `{head[:12]}`."
        if nights == 1:
            description = f"Comparing `{head[:12]}` with the previous nightly run."
        elif nights:
            description = f"Comparing `{head[:12]}` with the median of {nights} previous nights."
    summary = report(current, reference, description + f" Package `{args.package}`, profile `{args.profile}`.", count)
    stamp = datetime.now(timezone.utc).isoformat()
    history.append({"commit": head, "time": stamp, "cases": current})
    directory = ROOT / "target/search-results" / args.package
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
