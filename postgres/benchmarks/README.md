# Search benchmarks

Run from the repository root with Python 3.11 or later, Git, tar, and Docker or Podman.
The command creates disposable PostgreSQL containers on loopback using the
[project image](../../examples/compose.postgres.yaml). It needs no existing
database, credentials, or embedding service.

```sh
cargo bench --locked -p myctx-store --bench search -- --base origin/main
```

Omit `--base origin/main` for a single run. Add `--quick` after `--` for a
smoke test. For a faster local build, add `--profile dev` before `--`.
Use a clean checkout when recording results. The current side
includes local changes and uses HEAD as its label. The base is a temporary
export of the requested commit with the same benchmark driver and fixture.
Each side builds its own store and runs its own migrations. Comparisons
require a compatible store API and fixture schema on both sides.

## What the numbers mean

The [driver](../../server/myctx-store/benches/search.rs) times the store
call through the final preview read. The [fixture](search_fixture.sql)
grows in stages. Each stage tests full access and an agent limited to
selected documents, with these queries.

- Keyword search uses `repo review` with embeddings off.
- Semantic search uses `nebula`, a keyword miss that triggers embedding
  fallback. Its latency includes the keyword miss.
- Hybrid search uses `repo review` with concurrent keyword and vector
  ranking, followed by fusion.

A loopback encoder returns a fixed vector. This keeps HTTP and parsing
costs in the measurement while excluding provider latency. The driver
checks visibility, hit counts and expected file evidence so a failed
semantic branch cannot masquerade as a speedup. The individual SQL files
in this directory help isolate which stage changed.

The [coordinator](search.py) discards warmups and alternates which
revision runs first. It reports median and nearest-rank p95 latency.
PostgreSQL statement counters show shared buffer hits, blocks read into
shared buffers (possibly from the OS cache), and temporary blocks written.
Runner load can affect latency. Check the raw samples and
repeat a comparison before drawing conclusions from a warning.

## CI and history

The [workflow](../../.github/workflows/search-benchmarks.yml) compares the
PR merge commit with its base on the same runner. Warnings are advisory.
A broken fixture or incorrect result fails the benchmark. The existing
[workload assertions](../../server/myctx-store/tests/indexing/workload.rs)
remain in the required PostgreSQL tests.

Nightly runs compare each metric against its median over recent successful
scheduled runs. A change to the benchmark code, workload, profile or
database image starts a new series. The first run establishes a baseline.
Download the `search-results` artifact or look in `target/search-results/`
locally for the summary, raw samples and rolling history. To reproduce the
nightly comparison, pass `--history /path/to/history.json` after `--`.
