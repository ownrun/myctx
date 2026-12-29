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
this for pull requests that change the code or the main rules behind the
measured requests. It copies the benchmark into the base revision, so both
revisions answer the same requests. If it does not compile there, the base
revision runs its own benchmark.
Start it manually after other changes, or to try another size.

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

If the rise is intended, say why in the pull request. The check is not required
to merge.

## Where checks belong

- Results, permissions and match evidence belong in the API and SQL tests.
- A performance fix needs a [workload test](../../myctx-search/tests/indexing/workload.rs)
  that counts the unnecessary work.
- Add a case here only for a search path that no existing case covers.
