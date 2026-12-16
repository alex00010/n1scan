# Contributing

Thanks for looking. Issues and pull requests are welcome; small focused PRs are easiest to review.

**New here?** Pick an issue labelled `good first issue`, leave a comment saying you are on it, and open a draft PR early if you want feedback. You can expect a first reply within two days. Every contributor is credited in the release notes.

## Layout

| Path | What |
|---|---|
| `cmd/n1scan` | CLI: `run`, `diff`, `demo`, `mcp`, the CI gate and budgets |
| `internal/pgwire` | reading protocol frames (no interpretation beyond what we need) |
| `internal/proxy` | the proxy and the per-connection protocol tracker |
| `internal/fingerprint` | SQL normalisation, redaction, statement splitting, sqlcommenter tags |
| `internal/lineage` | hashed result samples and parameter values; proves a loop's parent |
| `internal/detect` | bursts and their kind (n+1, batchable, parallel, pagination, duplicate) |
| `internal/explain` | read-only EXPLAIN and index suggestions |
| `internal/report`, `internal/tui` | text, JSON and Markdown output, report documents, diff; the live screen |
| `internal/config` | `.n1scan.yaml` query budgets |
| `internal/pgfake` | an in-process PostgreSQL (simple and extended query protocol) for the demo and for tests |
| `clients/` | real-driver test matrix (Go, Node, Python, psql) |
| `eval/` | scenarios with a known answer and the precision/recall gate |
| `bench/` | benchmark against sql-tap and proxy overhead |
| `examples/` | demo apps |

## Rules of the road

1. **Never break traffic.** Anything that inspects messages must tolerate garbage, and the proxy must keep forwarding bytes even when decoding fails. New decoding code needs a fuzz target or table tests with malformed input.
2. **No writes to the user's database.** EXPLAIN only, never ANALYZE, always in a READ ONLY transaction with a timeout.
3. **Loopback by default.** Don't change defaults that would expose query text on the network.

## Running the tests

Unit tests, and the proxy tests that run against `internal/pgfake`, need nothing:

```sh
go test ./...
go run ./cmd/n1scan demo
```

Integration tests need a PostgreSQL 16+ server with the demo schema. With Docker:

```sh
docker compose up -d
export N1SCAN_TEST_UPSTREAM=127.0.0.1:55432 N1SCAN_TEST_PASSWORD=postgres
export N1SCAN_TEST_DSN=postgres://postgres:postgres@127.0.0.1:55432/n1demo
go test -race ./...
```

Without Docker, load `testdata/demo.sql` and `testdata/explain.sql` into a database called `n1demo` and point the variables at it.

The client matrix runs every driver/ORM scenario straight and through the proxy:

```sh
go build -o n1scan ./cmd/n1scan
(cd clients/node && npm ci && npx prisma generate)
(cd clients/prisma7 && npm ci && npx prisma generate)
(cd clients/go && go build -o goclient .)
python -m venv clients/python/.venv && clients/python/.venv/bin/pip install "psycopg[binary]" sqlalchemy asyncpg django
node clients/matrix.mjs
```

Add a client by writing a script that takes `n1` or `ok`, reads `DATABASE_URL`, and prints `RESULT <authors> <posts>`, then add one line to `clients/matrix.mjs`.

The same matrix runs in CI on PostgreSQL 13-17, CockroachDB and YugabyteDB. With Docker, `clients/compat-db.sh postgres-13` (or `cockroachdb`, `yugabytedb`) starts one of them with the demo schema and prints the variables to export; `MATRIX_OUT=MATRIX-RESULTS-COCKROACHDB.md` keeps the results in their own file.

The detection-quality gate runs every scenario in `eval/scenarios.mjs` through n1scan and checks the answer (needs the same database; CI fails below precision 0.95 or recall 0.90):

```sh
N1SCAN_TEST_DSN=postgres://postgres:postgres@127.0.0.1:55432/n1demo?sslmode=disable node eval/run.mjs --gate
```

A false positive or a missed N+1 you hit in a real app is the most useful contribution there is: add it to `eval/scenarios.mjs` with its expected answer in `eval/run.mjs`, even if the detector does not pass it yet.

## Add your ORM

n1scan names the ORM behind an N+1 and phrases the fix in its API when one of the packs in `internal/hints/rules/` recognises the SQL. A pack is one YAML file:

```yaml
id: sequelize
name: Sequelize
maintainer: your-github-name
docs: https://sequelize.org/docs/v6/advanced-association-concepts/eager-loading/
tags:                         # optional: regexps on the comment's key=value tags
  - '^framework=sequelize'
detect:                       # regexps on the repeated query's SQL
  - 'FROM "\w+" AS "\w+" WHERE'
fix: >-
  load the association with the parent: {{.Parent}}.findAll({ include: {{.Child}} })
verified: clients/node/sequelize.mjs   # where the SQL in your test came from
```

`{{.Child}}`, `{{.Parent}}` and `{{.FK}}` are the child table, the parent table and the filtered column, read from the SQL. Then add a case with the **real SQL your ORM sends** (run your app through `n1scan run --json --show-values` to see it) to `TestRecognisesRealORMOutput` in `internal/hints/hints_test.go`, and make sure the packs that exist do not match it (when one does, give it a `reject:` list of regexps for SQL it never writes, or give yours a `tags` rule; if the SQL is truly ambiguous, naming no ORM beats naming the wrong one). A client-matrix entry for the ORM (see above) is the best place for that SQL to come from. Your GitHub name stays in the `maintainer` field.

## Commit style

Imperative subject line, under 72 characters, body explaining why. Run `gofmt` and `go vet` before pushing.
