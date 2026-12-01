# Draft issues for launch

Ready to paste into GitHub. Labels in brackets. Items marked DONE shipped already; published ones are on GitHub as issues. Each one is scoped so a new contributor can finish it in an evening or a weekend.

**How to publish them (account safety):** do not create them all at once. Launch day: 1, 2, 3, 5, 7, 10, 16, 18 (eight issues). Then two or three a week, preferably right after someone asks "how can I help?". Keep about ten open `good first issue`s at any time and close or rewrite any that go stale.

---

## 1. `--report FILE`: write the final summary as Markdown  [good first issue, output]  — DONE in v0.2.0

`n1scan run` prints a summary to the terminal. For CI it would help to write it as a Markdown file that can be posted as a PR comment or added to `$GITHUB_STEP_SUMMARY`.

- Add a `--report path.md` flag to both modes.
- Reuse `report.Summary.Entries()`; one section per finding with the fingerprint in a code block and the index DDL if any.
- Test: golden file in `internal/report/testdata`.

## 2. GitHub Actions example in the README  [good first issue, docs]  — DONE in v0.1.0, PR #10

Show a minimal workflow: Postgres service, `go install …/n1scan@latest`, `n1scan run --ci -- npm test`. Bonus: append the summary to `$GITHUB_STEP_SUMMARY` (depends on #1).

## 3. Expression index suggestions for `lower(col) = $1`  [good first issue, explain]  — DONE in v0.3.0

`explain.FilterColumns` skips function calls on the column side. For the common `lower(email) = $1` case, suggest `CREATE INDEX CONCURRENTLY ON t (lower(email));`.

- Recognise a single function call with one column argument.
- Table tests in `internal/explain/explain_test.go`.

## 4. Show the call count in the terminal title  [good first issue, tui]

Set the terminal window title to `n1scan: 3 N+1` while the live screen runs (`tea.SetWindowTitle`). Clear it on exit.

## 5. `--ignore-file .n1scanignore`  [good first issue, detect]

Read one regexp per line (with `#` comments) and merge with `--ignore`. Look for `.n1scanignore` in the working directory by default.

## 6. Detect "SELECT then INSERT/UPDATE in a loop" as a batching hint  [enhancement, detect]

Today non-SELECT repetitions are reported as N+1 too. Give repeated `INSERT … VALUES (…)` / `UPDATE … WHERE id = ?` bursts their own kind (`batchable`) and a hint ("use a multi-row INSERT / UPDATE … FROM (VALUES …)").

## 7. Report where the burst came from (application_name, client address)  [good first issue, output]

`event.Query` already has `App`. Add the client's remote address to `event.Finding` and show `app@addr` in text and TUI output, so you can tell which service in a docker-compose setup is responsible.

## 8. Homebrew tap and Scoop bucket  [good first issue, packaging]

Uncomment the `brews:` and `scoops:` sections in `.goreleaser.yaml`, create the two repositories, and document `brew install` / `scoop install` in the README.

## 9. Docker image  [good first issue, packaging]

A `FROM scratch` image with the static binary, published by GoReleaser (`dockers:` section). Document `docker run --network host` for Linux and `host.docker.internal` for macOS/Windows.

## 10. Keyboard shortcut to copy the index DDL  [good first issue, tui]

In the live screen, `y` copies the selected finding's `CREATE INDEX` statement to the clipboard (OSC 52 via `github.com/aymanbagabas/go-osc52`, already a dependency).

## 11. Explain parameterised queries on PostgreSQL < 16  [enhancement, explain]  — DONE in v0.3.0

`GENERIC_PLAN` needs 16+. For older servers, when the captured parameters are in text format, run `PREPARE n1scan_x AS …; EXPLAIN EXECUTE n1scan_x(…)` inside the read-only transaction and `DEALLOCATE` afterwards.

## 12. MySQL support (design discussion)  [help wanted, discussion]

The detector, fingerprints and outputs are protocol-agnostic. Sketch what a `internal/mysqlwire` package would need (handshake, COM_QUERY, COM_STMT_PREPARE/EXECUTE, OK/ERR packets) and how to choose the protocol (`--protocol mysql` or by port).

## 13. Fuzz the tracker with recorded sessions  [testing]

Record real client/server byte streams (pgx, Prisma, psycopg) into `testdata/sessions/*.bin`, replay them through `tracker` in a test, and add a fuzz target that mutates them. Goal: the tracker never panics and never loses sync on valid streams.

## 14. `--sample` mode for busy staging environments  [enhancement]

Only decode a fraction of connections (e.g. `--sample 0.1`), forwarding the rest raw, to keep overhead negligible when pointing n1scan at a shared staging app.

## 15. Group findings by request when the app sends a trace id  [enhancement, detect]  — DONE in v0.3.0

Many apps add sqlcommenter comments (`/*traceparent='00-…'*/`). The fingerprinter already strips them; capture the trace id first and use it as the burst key when present, so N+1 is detected per HTTP request even across pooled connections.

## 16. Add Sequelize to the client matrix  [good first issue, testing]

Add `clients/node/sequelize.mjs` with the usual `n1`/`ok` scenarios (`findAll` + per-row `getPosts()` vs. `include`), and one line in `clients/matrix.mjs`. Sequelize uses `pg` underneath, so it should pass as is; the point is to prove it.

## 17. Add TypeORM to the client matrix  [good first issue, testing]

Same as #16 with TypeORM (lazy relation in a loop vs. `relations: [...]`).

## 18. Add Kysely and Knex to the client matrix  [good first issue, testing]

Query builders users often pair with raw loops. One script each, plus the matrix lines.

## 19. Add Ruby on Rails (pg gem) to the client matrix  [help wanted, testing]

A tiny ActiveRecord script (`Author.limit(20).each { |a| a.posts.to_a }` vs. `includes(:posts)`). Needs Ruby in CI (`ruby/setup-ruby`).

## 20. Add Laravel / PDO pgsql to the client matrix  [help wanted, testing]

Eloquent lazy loading vs. `with('posts')`. PDO uses the extended protocol with emulated or native prepares; test both (`PDO::ATTR_EMULATE_PREPARES`).

## 21. Add Java (JDBC, Hibernate) to the client matrix  [help wanted, testing]

pgJDBC switches to server-side prepared statements after 5 executions (`prepareThreshold`), exactly the N+1 threshold; a good test of the tracker.

## 22. Add Rust (sqlx, tokio-postgres) to the client matrix  [help wanted, testing]

Two small binaries in `clients/rust`, built in CI.

## 23. Add .NET (Npgsql + EF Core) to the client matrix  [help wanted, testing]

EF Core lazy loading proxies vs. `Include()`. Npgsql pipelines aggressively, which exercises the extended-protocol queue.

## 24. Django example app  [good first issue, docs, examples]

`examples/django-blog` mirroring the Prisma example: a view with a lazy-loading loop, a fixed view with `prefetch_related`, and a README with the one-minute walkthrough.

## 25. SQLAlchemy / FastAPI example app  [good first issue, docs, examples]

`examples/fastapi-blog` with `lazy="select"` vs. `selectinload`.

## 26. `n1scan version` should print the Go version and commit  [good first issue, cli]

Use `runtime/debug.ReadBuildInfo()` so `go install` builds report something useful too (today they say `dev`).

## 27. Colour bars by percentile instead of max  [good first issue, tui]

One slow outlier flattens every other latency bar in the live screen (see the demo GIF). Scale bars by the 95th percentile of the visible queries and cap at full width.

## 28. Show queries per second as a sparkline  [good first issue, tui]

Replace the `q/s` number with a 30-second sparkline in the header.

## 29. `--output-dir` to save one JSON report per `n1scan run`  [enhancement, output]

Useful for comparing runs before and after a fix (`n1scan diff old.json new.json` could follow).

## 30. Warn when the client asked for TLS  [good first issue, proxy]

When a client sends `SSLRequest` and then disconnects right after our `N`, log a one-line hint: "your client requires TLS; use sslmode=disable or prefer when connecting to n1scan".

## 31. Detect "SELECT *" on wide tables in a burst  [enhancement, detect]

When a burst selects every column of a table with many columns, suggest selecting only what is used. Needs the column count from `pg_attribute` via the explain connection.

## 32. Benchmark in CI  [enhancement, testing]

Run `pgbench -S` direct vs. through the proxy for 10 s in CI and fail if overhead per query regresses by more than 2x. Publish the numbers in the job summary.

## 33. Windows and macOS CI jobs  [help wanted, ci]  — DONE in v0.2.0

Unit tests on `windows-latest` and `macos-latest` (no Postgres service there; the integration tests already skip without it).

## 34. Translate the README quick start  [good first issue, docs]

Spanish, Portuguese, Chinese, Japanese… one file per language under `docs/i18n/`, linked from the README.

## 35. Record a demo with a real-world app  [help wanted, docs]

Run n1scan against an open-source app you know (e.g. a Django or Rails sample project), and write up what it found in `docs/case-studies/`.
