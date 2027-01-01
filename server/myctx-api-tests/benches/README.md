# Search benchmark

The [benchmark](search/main.rs) sends authenticated Console and MCP requests
through the application over loopback HTTP to show whether a change made
them slower. It covers search, the document and file lists, related documents
and saving a long note. It needs a disposable PostgreSQL cluster using the
[project image](../../../self-hosting/docker/docker-compose.yml) with
`shared_preload_libraries=pg_stat_statements`, and its administrator URL in
`MYCTX_TEST_ADMIN_URL`.

```sh
cargo bench --locked -p myctx-api-tests --bench search
```

Add `--docs 400 --samples 2` for a smoke test. To compare two checkouts, pass
`--save /tmp/base.json` in the first and `--baseline /tmp/base.json` in the
second. The [workflow](../../../.github/workflows/search-benchmarks.yml) does
this for a branch and the commit of `main` that it started from. It copies the
benchmark into that base revision, so both revisions answer the same requests.
If it does not compile there, the base revision runs its own benchmark.

The workflow never starts by itself. Start it for a change that can make these
requests slower, such as one of a query, an index or an access rule:

```sh
gh workflow run search-benchmarks.yml --ref <branch>
```

The [fixture](search/fixture.sql) owns the data. Most documents have few
files and a small tail holds most attached files and long extracted pages.
The encoder is a local stub, so results exclude provider latency and say
nothing about relevance.

Before timing a case, the benchmark checks its hit count and best match type
to confirm the query took the intended path. The table shows the medians of the
latency, the shared blocks touched and the temporary blocks written. The run
fails if a request touches over 10% more shared blocks than in the base
revision, for example because it no longer uses an index. A clearly slower
request only raises a warning, because time varies more between runs of the
same code.

Run it again before you look for the reason, because the blocks of
"Save / Long note" can also differ between runs. If the rise is intended, say
why in the pull request.

## Where checks belong

- Results, permissions and match evidence belong in the API and SQL tests.
- A performance fix needs a test that counts the unnecessary work, next to the query. The helpers are in
  [`workload.rs`](../../../crates/myctx-database/src/workload.rs).
- Add a case here only for a search path that no existing case covers.
