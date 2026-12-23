# Search benchmarks

Run the [Rust benchmark](search/main.rs) from the repository root with
Cargo, Git and Docker or Podman. Each revision gets a disposable PostgreSQL
container on loopback using the [project image](../../../examples/compose.postgres.yaml).
Each search mode uses a fresh database in that container. No external
embedding service or existing credentials are needed.

```sh
cargo bench --locked -p myctx-api-tests --bench search -- --base origin/main
```

Omit `--base origin/main` for a single run. Use `--engine podman` to select
Podman when Docker is also installed. These commands run a smoke test and
the reporting tests, respectively.

```sh
cargo bench --locked --profile dev -p myctx-api-tests --bench search -- --quick
cargo test --locked -p myctx-api-tests --test search_benchmark
```

Use the standard bench or dev profile. Keep a clean checkout when recording
results. The current side includes local changes and uses HEAD as its label.

## What is measured

The [Rust worker](search/scenarios.rs) makes authenticated requests through the
[application router](../src/lib.rs) over loopback HTTP. Each stage grows the
[synthetic dataset](search/fixture.sql) and exercises the default first page
for a signed-in Console user and two MCP clients of the same account. Both
clients have the same read scopes. The Console restricts one to selected
documents. It also fetches facets and vault counts for its own page.

Only fallback and hybrid modes enroll the user, start the local encoder
and load [synthetic vectors](search/vectors.sql). Passage counts vary by
document and file. The first chunk of each source clears the similarity
threshold. Scores vary by document to give both revisions the same ranking
inputs. Use these measurements to study retrieval cost and access checks. They do
not measure relevance quality.

- With embeddings off, `repo review` exercises keyword ranking.
- In fallback mode, `nebula` misses the keyword index and triggers semantic
  search. Timing includes the keyword miss.
- In hybrid mode, `repo review` runs keyword and semantic ranking concurrently
  and combines their results.

Timing includes request authentication, database work, response serialization
and client JSON decoding. Setup, sign-in, token issuance, indexing and browser
rendering are outside the measurement. A loopback encoder returns a fixed
vector, so the measurement excludes external provider latency. The worker
checks encoder calls, page contents, access restrictions and match evidence
before accepting each sample. Compare each case with its own baseline.
Use the [manual SQL probes](../../../postgres/benchmarks/) to isolate individual stages.

## Comparisons and history

The [workflow](../../../.github/workflows/search-benchmarks.yml) compares the
PR merge commit with its base. The coordinator builds the same Rust worker
and SQL dataset against each revision's application, test helpers and
migrations with the same Cargo profile. The base comparison also requires tar.
The base uses a temporary source tree and separate build directory. If the base fails to compile with the
current benchmark, the report warns and shows head measurements alone.
Head build errors, setup failures and incorrect results fail the run.

After warmup, the coordinator alternates which revision runs first. It
reports median and nearest-rank p95 latency, median PostgreSQL shared buffer
hits and reads, and peak temporary blocks written. Reads may come from the
OS cache. Timing warnings are advisory. Repeat comparisons before drawing
conclusions about a regression. The [workload assertions](../../myctx-store/tests/indexing/workload.rs)
remain in the required PostgreSQL tests.

Scheduled runs compare each metric with its median over recent successful
nights. Changes to the benchmark, test helpers, workflow, compiler, profile,
platform or database image start a new series. Runner load still varies.
Download the `search-results` artifact or look in `target/search-results/`
for the summary, raw samples and rolling history. Pass
`--history /path/to/history.json` after `--` to replay a nightly comparison locally
with a matching environment.
