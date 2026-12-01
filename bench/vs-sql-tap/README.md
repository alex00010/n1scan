# n1scan vs sql-tap: detection benchmark

Nine small query patterns, run once each through both tools against the demo
database (`testdata/demo.sql`: 2,000 authors, 200,000 posts) on PostgreSQL 18.1,
with node-postgres as the client. The scenarios are in [`scen.mjs`](scen.mjs).
I wrote them myself, so they may favour the cases n1scan was built for; the
script is here so anyone can add a case or rerun it.

- n1scan: v0.2.0 and the v0.3 detector with lineage, default flags; rerun with v0.8.0 on 1 Dec 2026 with the same answers in all nine.
- [sql-tap](https://github.com/proto-tap/sql-tap): commit `d26d3f1` (23 Nov 2026, v0.5.0, still its latest commit on 1 Dec),
  built from source (run on 29 Nov 2026). Its `sql-tap` client needed a small
  patch to build on Windows (`Setpgid`/`Kill` in `run.go`); `sql-tapd` built
  unchanged. sql-tap waits 11 s between alerts, so scenarios were spaced out.

| Scenario | What the code does | n1scan | sql-tap |
|---|---|---|---|
| `n1` | one `SELECT … WHERE author_id = $1` per author, 20 authors | N+1, 20 executions, with the parent query and a `CREATE INDEX` suggestion | N+1 (16 of 20 counted), no parent or index |
| `fixed` | one `= ANY($1)` query | clean | clean |
| `dup` | the same query with the same value 10 times | not an N+1 (reported only with `--duplicates`) | reported as N+1 |
| `small` | 3 repetitions | clean | clean |
| `pool` | the N+1 spread over a 4-connection pool | v0.2.0: split into 4 bursts per connection (largest 5). v0.3: N+1 with the parent proven across connections | N+1 |
| `load` | 60 independent lookups on a pool (normal traffic, not an N+1) | v0.2.0: false positive. v0.3: not an N+1 (no parent, overlapping requests: `parallel`) | false positive |
| `insert` | 20 single-row INSERTs in a loop | reported as `batchable` (does not fail `--ci` unless `--fail-kinds batchable`) | not reported (SELECT only) |
| `two` | two different loop bodies per author | both N+1, each with parent and index | both N+1 |
| `paced` | the loop pauses 300 ms per iteration (longer than `--gap`) | v0.2.0: not reported. v0.3: N+1, 12 executions, parent proven | not reported |

What this shows, without spin:

- n1scan gives more context per finding (parent query, index) and does not
  call identical repeated queries an N+1.
- Both catch the N+1 spread over a pool by default (n1scan since v0.3, by
  tracing the loop's values back to the parent's rows on another connection;
  v0.2.0 needed `--scope global`).
- With v0.2.0 both tools flagged independent parallel lookups (`load`) as an
  N+1 and both missed loops paced slower than their window. The v0.3 detector
  fixes both by matching the loop's parameters against the parent's result
  rows (lineage); sql-tap at `d26d3f1` still has both problems.
- Things not measured here: MySQL/TiDB (sql-tap only), web UI (sql-tap only),
  Windows binaries (n1scan only), proxy latency of sql-tap, slow queries (both
  report them; n1scan adds an index suggestion).

## Rerun

```sh
# demo database
psql "$ADMIN_URL" -c "CREATE DATABASE n1demo" && psql "$ADMIN_URL/n1demo" -f testdata/demo.sql
(cd clients/node && npm ci)
export DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/n1demo?sslmode=disable

# n1scan
for m in n1 fixed dup small pool load insert two paced; do
  n1scan run --report out/n1scan_$m.json -- node bench/vs-sql-tap/scen.mjs $m
done

# sql-tap (daemon in another terminal):
#   sql-tapd --driver=postgres --listen=127.0.0.1:5434 --upstream=127.0.0.1:5432 --grpc=127.0.0.1:9091
for m in n1 fixed dup small pool load insert two paced; do
  DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5434/n1demo?sslmode=disable \
    sql-tap run -format=json -out=out/tap_$m.json 127.0.0.1:9091 -- node bench/vs-sql-tap/scen.mjs $m
  sleep 11
done
```
