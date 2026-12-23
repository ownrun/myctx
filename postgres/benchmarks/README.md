# Search benchmarks

Run from the repository root with Python 3.11 or later, Git, tar, and Docker or Podman.
The command creates disposable PostgreSQL containers on loopback using the
[project image](../../examples/compose.postgres.yaml). It needs no existing
database, credentials, or embedding service.

```sh
cargo bench --locked -p myctx-api-tests --bench search -- --base origin/main
cargo bench --locked -p myctx-store --bench search -- --base origin/main
```

Omit `--base origin/main` for a single run. Add `--quick` after `--` for a
smoke test. For a faster local build, add `--profile dev` before `--`.
Use a clean checkout when recording results. The current side
includes local changes and uses HEAD as its label. The base is a temporary
export of the requested commit with the same benchmark driver and fixture.
Each side builds its own code and runs its own migrations. Comparisons
require compatible Rust interfaces and fixture schemas on both sides.

## What the numbers mean

Both suites use the same growing [synthetic dataset](search_fixture.sql).

The [API benchmark](../../server/myctx-api-tests/benches/search.rs) sends
`repo review` through the [application router](../../server/myctx-api-tests/src/lib.rs)
over loopback HTTP. It measures a signed-in Console request and MCP
`search_documents` calls from two clients of the same account. Both have the
same read scopes. The Console restricts one client to selected documents.
Each request uses hybrid search and the endpoint's default first page.

Timing includes request authentication, database work, response serialization
and client JSON decoding. Login, token issuance, grant setup and browser
rendering are outside the measurement. The Console also computes facets and
vault counts. Page sizes and work differ across scenarios, so compare each
case with its own baseline.

The [store benchmark](../../server/myctx-store/benches/search.rs) times the
direct store call through the final preview read. It tests full and restricted
access with these queries.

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
The `search-results` artifact and local `target/search-results/` directory
contain a subdirectory per package with its summary, raw samples and rolling
history. To reproduce the nightly comparison, pass the corresponding
`--history /path/to/history.json` after `--`.
