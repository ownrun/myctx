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
the fixture, case and reporting tests, respectively.

```sh
cargo bench --locked --profile dev -p myctx-api-tests --bench search -- --quick
cargo test --locked -p myctx-api-tests --test search_benchmark
```

Use the standard bench or dev profile. Keep a clean checkout when recording
results. The current side includes local changes and uses HEAD as its label.

## Workloads

The [workflow](../../../.github/workflows/search-benchmarks.yml) uses
`representative` for PR comparisons and `growth` for nightly history. Select
`stress` manually for a larger run. Each invocation uses one size. To smoke
test a larger workload locally, run

```sh
cargo bench --locked --profile dev -p myctx-api-tests --bench search -- --workload growth --quick
```

The [Rust generator](search/corpus.rs) repeats a deterministic block of
fictional documents. Most have no files. A few parents hold most attachments
and long extracted pages. Body lengths and attachment counts vary independently
so a narrow selection still includes both text and file work. Common body
matches grow with the corpus. The selected client keeps the same grant at
every size.

The first block contains three unique lookups. They distinguish the two ways
a reader can gain access and check that private content stays private.

| Lookup | Where the term appears | Expected result for the shared client |
|---|---|---|
| `moonquartz` | End of a long extracted page | One parent through the circle alone |
| `lunarledger` | Filename | One parent through a direct grant alone |
| `cobaltfinch` | Private note and archived copies | No results, while the owner sees one active note |

The corpus also includes documents with both grants and documents with
neither. Each parent can appear only once.

The worker [loads the blocks](search/fixture.sql) in bounded transactions
and runs `VACUUM (ANALYZE)` on the search tables. It checks the
[database counts](search/stats.sql) before measuring.
The report includes the actual distribution by mode. Only fallback and
hybrid runs enroll users and load [synthetic vectors](search/vectors.sql)
into pgvector for document passages, filenames and extracted pages.
The highest ordinary similarity scores belong to a different owner.
Extra blocks add qualifying candidates below the first block's best hits.
The same documents must win in the same order for `nebula` at every size.
A second query direction isolates many passages of a single document.

## What is measured

The [Rust worker](search/scenarios.rs) sends authenticated requests through
the [application router](../src/lib.rs) over loopback HTTP. The Console
requests the first page with facets and file counts. MCP clients use equal
read scopes. The owner has a full client and a client limited through the
Console to selected documents. Another user has circle and direct access.
A third owns only text documents.

The [cases and expected results](search/cases.rs) cover these paths.

- With embeddings off, `repo review` matches both terms without an exact
  phrase. The worker also checks the unique lookups, a common word and a miss.
  The `log` query matches every extracted page on the most file-heavy
  parents in the first block. It checks individual files, deduplication
  and the Console tag count. The matching set stays fixed as unrelated
  files grow. Searches matching a growing share of all extracted pages
  can hit the application timeout and are outside this comparison.
- In fallback mode, a keyword hit skips the encoder. A keyword miss triggers
  semantic search and counts toward latency. The `quasar` query must yield
  a single parent even when hundreds of its passages qualify.
- In hybrid mode, `repo review` combines concurrent keyword and semantic
  ranking. Both terms occur only in document bodies, so a file match proves
  the semantic branch contributed. The text-only owner has no matching keywords.

Timing includes request authentication, database work, response
serialization and client JSON decoding. Setup, sign-in, token issuance,
indexing and browser rendering are outside the measurement. A deterministic
loopback encoder excludes external provider latency. The benchmark measures
retrieval cost. It cannot assess relevance. The worker checks encoder calls,
page contents, access restrictions and match evidence before accepting each
sample. Compare each case with its own baseline. Use the [manual SQL
probes](../../../postgres/benchmarks/) to isolate individual stages.

## Comparisons and history

PR checks compare the merge commit with its base. The coordinator builds the
same Rust worker and SQL dataset against each revision's application, test
helpers and migrations with the same Cargo profile. The base comparison also
requires tar. The base uses a temporary source tree and separate build
directory. If the base fails during build, setup, measurement or cleanup,
the coordinator logs the failure, discards all base samples and warns that
the report covers only the head revision. A head failure fails the run.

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
