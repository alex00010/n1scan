# Contributing

Thanks for looking. Issues and pull requests are welcome; small focused PRs are easiest to review.

**New here?** Pick an issue labelled `good first issue`, leave a comment saying you are on it, and open a draft PR early if you want feedback. You can expect a first reply within two days. Every contributor is credited in the release notes.

## Layout

| Path | What |
|---|---|
| `cmd/n1scan` | CLI: flags, `run` subcommand, output selection |
| `internal/pgwire` | reading protocol frames (no interpretation beyond what we need) |
| `internal/proxy` | the proxy and the per-connection protocol tracker |
| `internal/fingerprint` | SQL normalisation and statement splitting |
| `internal/detect` | burst / N+1 detection |
| `internal/explain` | read-only EXPLAIN and index suggestions |
| `internal/report`, `internal/tui` | text/JSON output and the live screen |
| `clients/` | real-driver test matrix (Go, Node, Python, psql) |
| `examples/` | demo apps |

## Rules of the road

1. **Never break traffic.** Anything that inspects messages must tolerate garbage, and the proxy must keep forwarding bytes even when decoding fails. New decoding code needs a fuzz target or table tests with malformed input.
2. **No writes to the user's database.** EXPLAIN only, never ANALYZE, always in a READ ONLY transaction with a timeout.
3. **Loopback by default.** Don't change defaults that would expose query text on the network.

## Running the tests

Unit tests need nothing:

```sh
go test ./...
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

## Commit style

Imperative subject line, under 72 characters, body explaining why. Run `gofmt` and `go vet` before pushing.
