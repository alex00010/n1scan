# n1scan

[![CI](https://github.com/alex00010/n1scan/actions/workflows/ci.yml/badge.svg)](https://github.com/alex00010/n1scan/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/alex00010/n1scan)](https://github.com/alex00010/n1scan/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Good first issues](https://img.shields.io/github/issues/alex00010/n1scan/good%20first%20issue?label=good%20first%20issues&color=7057ff)](https://github.com/alex00010/n1scan/labels/good%20first%20issue)

**Find N+1 queries by watching your app's PostgreSQL traffic. One binary, no code changes, any language or ORM.**

n1scan is a small local proxy. Point your app at it instead of at Postgres; it forwards every byte unchanged and tells you, live, when the same query shape runs again and again with different values (the N+1 pattern). For each one it runs a read-only `EXPLAIN` and suggests the index that would make it cheap.

<!-- demo GIF: docs/demo.gif (see docs/demo/README.md) -->
![n1scan live screen](docs/demo.gif)

```text
$ n1scan run -- npm run demo
N+1 01:50:05 conn 1: same query 5+ times in 31.6ms
    SELECT COUNT(*) AS "_count$_all" FROM (SELECT "public"."posts"."id" FROM "public"."posts" WHERE "public"."posts"."author_id" = $1 OFFSET $2) AS "sub"
    after: SELECT "public"."authors"."id", "public"."authors"."name" FROM "public"."authors" WHERE 1=1 ORDER BY "public"."authors"."id" ASC LIMIT $1 OFFSET $2
    params: 1, 0 … 5, 0
    index: CREATE INDEX CONCURRENTLY ON public.posts (author_id);
    sequential scan on public.posts (~200000 rows) filtering on author_id, run once per repetition
slow: 50 authors in 417 ms

n1scan summary: 51 queries on 1 connections in 930.6ms

  1. N+1  50 executions in 1 burst(s), largest 50, 252.2ms spent
     select count(*) as "_count$_all" from(select "public"."posts"."id" from "public"."posts" where "public"."posts"."author_id" = ? offset ?) as "sub"
     after: SELECT "public"."authors"."id", "public"."authors"."name" FROM "public"."authors" WHERE 1=1 ORDER BY "public"."authors"."id" ASC LIMIT $1 OFFSET $2
     index: CREATE INDEX CONCURRENTLY ON public.posts (author_id);
```

`after:` is the statement that ran on the same connection just before the loop started, usually the "1" of the N+1: the query whose rows your code iterates over. It is the quickest way to find the loop in your code.

That is real output from the [Prisma example](examples/prisma-blog): a loop of `prisma.post.count()` calls that looks harmless in code. With the suggested index the same endpoint went from ~370 ms to ~118 ms on a laptop; the real fix (`include: { _count: … }`) makes it one query.

## Why

N+1 queries are individually fast, so slow-query logs and `auto_explain` never show them. ORM-specific detectors exist (Bullet for Rails, nplusone for Django, debug toolbars), but each one covers one framework and runs inside your process. APM tools catch them in production, after your users did.

n1scan sits on the wire, so it works the same for Prisma, Drizzle, SQLAlchemy, Django, pgx, psycopg, raw SQL, or anything else that speaks the PostgreSQL protocol, and it can fail your CI build when a test suite introduces an N+1.

## Install

Download a binary for Linux, macOS or Windows from the [Releases page](https://github.com/alex00010/n1scan/releases), or with Go 1.25+:

```sh
go install github.com/alex00010/n1scan/cmd/n1scan@latest
```

## Use

### Wrap a command (easiest)

```sh
export DATABASE_URL=postgres://me:secret@localhost:5432/app
n1scan run -- npm test          # or: pytest, go test ./..., rails test, ...
```

`run` starts the proxy, rewrites `$DATABASE_URL` for the child process so it connects through n1scan, and prints a report when the command exits. Use `--env NAME` if your app reads another variable.

### In CI

```sh
n1scan run --ci -- npm test
```

Exits with status 1 when an N+1 pattern was found (and the command itself succeeded). Add `--json` for machine-readable output.

A minimal GitHub Actions workflow with a Postgres service, installed from source, looks like this:

```yaml
name: n1scan

on: [pull_request]

jobs:
  n1scan:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:18
        env:
          POSTGRES_PASSWORD: postgres
        ports: ["5432:5432"]
        options: >-
          --health-cmd pg_isready --health-interval 2s --health-timeout 5s --health-retries 20
    env:
      DATABASE_URL: postgres://postgres:postgres@127.0.0.1:5432/app?sslmode=disable
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: '1.25'
      - name: Install n1scan
        run: go install github.com/alex00010/n1scan/cmd/n1scan@latest
      - name: Run the suite under n1scan
        run: n1scan run --ci -- npm test
```

`run` rewrites `$DATABASE_URL` for the child process and also uses it for the read-only `EXPLAIN` that produces index suggestions, so no `--dsn` is needed here. Point the app at another variable with `--env NAME`.

### Live screen

```sh
n1scan --dsn postgres://me:secret@localhost:5432/app
# then point the app at 127.0.0.1:5433 with sslmode=disable
```

The live screen shows findings (worst first), the selected finding's first/last parameters and index suggestion, and a stream of recent queries with latency bars. `q` quits, `p` pauses, `c` clears. Without a terminal (or with `--log`) it prints plain lines instead.

### Options

| Flag | Default | Meaning |
|---|---|---|
| `--listen` | `127.0.0.1:5433` | where the proxy listens (loopback only unless `--allow-remote`) |
| `--upstream` | from `--dsn` | the real server, `host:port` |
| `--dsn` | | connection string of the real server; enables index suggestions |
| `--upstream-ssl` | from `--dsn` | `disable`, `prefer`, `require`, `verify-full` |
| `--threshold` | `5` | repetitions of one query shape that count as N+1 |
| `--gap` | `200ms` | longest pause between repetitions in one burst |
| `--scope` | `conn` | group per connection, or `global` (catches N+1 spread over a pool) |
| `--duplicates` | off | also report identical queries repeated with identical values |
| `--ignore` | | regexp on the normalised query; repeatable |
| `--min-rows` | `1000` | only suggest indexes on tables at least this big |
| `--no-explain` | off | never run EXPLAIN |
| `--json` / `--json-queries` | off | JSON lines on stdout (findings, suggestions, summary; optionally every query) |
| `--ci` | off | exit 1 if any N+1 was found |

## How it works

1. **Proxy.** n1scan answers the client's SSL request with "no", so local clients talk plain text to it, and opens its own connection to the server (with TLS if the server wants it). Every message is forwarded unchanged; decoding happens on a copy. If decoding ever fails, the connection falls back to raw byte copying: n1scan should never be the reason a query fails.
2. **Protocol tracking.** Simple queries (`Q`, split at top-level semicolons) and the extended protocol (`Parse`/`Bind`/`Execute`/`Sync`, including pipelining and errors in the middle of a pipeline) are matched with the server's `CommandComplete`/`ErrorResponse`/`ReadyForQuery` to get each statement's text, parameters and duration.
3. **Fingerprints.** Literals and `$n` placeholders become `?`, `IN (…)` and `VALUES` lists collapse, comments (including sqlcommenter tags) and whitespace disappear. `WHERE id = 1` and `WHERE id = 42` get the same fingerprint.
4. **Bursts.** When one fingerprint runs `--threshold` times on the same connection with no pause longer than `--gap`, and with more than one distinct set of values, it is an N+1. The statement that ran on that connection right before the burst, skipping sibling loop bodies (posts and comments fetched per author), is reported as its parent.
5. **Suggestions.** n1scan opens a separate connection, starts a `READ ONLY` transaction with a 2 s `statement_timeout`, and runs `EXPLAIN (FORMAT JSON, VERBOSE, GENERIC_PLAN)` (PostgreSQL 16+ for parameterised queries; never `ANALYZE`, so the query is not executed). A sequential scan with an equality/range filter on a big table without a matching index becomes a `CREATE INDEX CONCURRENTLY` suggestion.

Overhead measured with `pgbench -S` on a Windows laptop, server and proxy on the same machine: about +0.03 ms per query for one client (0.035 → 0.067 ms), zero failed transactions in simple, extended and prepared modes.

## Tested clients

Every client runs an N+1 loop and a fixed version, straight to Postgres and through `n1scan run --json`; results must be identical, the loop must be reported with the right index, and the fixed version must not be reported. Both with plain-text and TLS upstream connections ([results](clients/MATRIX-RESULTS.md), [TLS](clients/MATRIX-RESULTS-TLS.md)):

| Go | Node | Python | Other |
|---|---|---|---|
| pgx, database/sql + pgx, lib/pq | node-postgres, postgres.js, Prisma 6 (Rust engine), Prisma 7 (adapter-pg), Drizzle | psycopg 3, SQLAlchemy 2, asyncpg, Django | psql (libpq) |

Run it yourself: `node clients/matrix.mjs` (see [CONTRIBUTING.md](CONTRIBUTING.md)).

## Compared with

| | Works for any stack | No code changes | Finds N+1 | Suggests index | Local / CI |
|---|---|---|---|---|---|
| **n1scan** | yes (wire protocol) | yes | yes | yes | yes |
| ORM-specific detectors (Bullet, nplusone, debug toolbars) | one framework each | add a library | yes | no | yes |
| `pg_stat_statements` | yes | server extension | shows totals, not bursts | no | server-wide |
| `auto_explain` / slow-query log | yes | server config | no (each query is fast) | no | server-wide |
| APM N+1 detection | per-language SDK | add an SDK | yes | varies | production |

## Limitations (honest list)

- PostgreSQL only (MySQL is a wanted contribution).
- The app must connect to n1scan without TLS (`sslmode=disable`; `run` does this for you). The leg to the server can use TLS, but SCRAM channel binding (`SCRAM-SHA-256-PLUS`) cannot work across a proxy, so n1scan removes it from the server's offer; a client configured with `channel_binding=require` will refuse to connect.
- Unix-socket connections are not supported; use TCP.
- Index suggestions only cover sequential scans with simple column filters; expressions such as `lower(email) = $1` are skipped.
- Parameterised queries are explained with `GENERIC_PLAN`, which needs PostgreSQL 16 or newer.
- Batched queries spread over many pooled connections are grouped per connection by default; use `--scope global` if your app's loop hops between connections.

## Security

n1scan sees every query and parameter, so by default it refuses to listen on anything but loopback. `EXPLAIN` runs in a read-only transaction with a timeout and only for single `SELECT`/`WITH` statements without data-modifying parts. Nothing is sent anywhere; there is no telemetry.

## Contributing

n1scan is young and contributions are very welcome: pick a [good first issue](https://github.com/alex00010/n1scan/labels/good%20first%20issue), add your ORM or framework to the [client matrix](clients/MATRIX-RESULTS.md), or tell us which client it misses in [Discussions](https://github.com/alex00010/n1scan/discussions). `docker compose up` starts the Postgres the tests expect; see [CONTRIBUTING.md](CONTRIBUTING.md) for the rest. Issues and pull requests get an answer within two days.

## License

MIT
