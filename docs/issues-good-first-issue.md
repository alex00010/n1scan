# Draft issues for launch

Ready to paste into GitHub. Labels in brackets. Each one is scoped so a new contributor can finish it in an evening or a weekend.

---

## 1. `--report FILE`: write the final summary as Markdown  [good first issue, output]

`n1scan run` prints a summary to the terminal. For CI it would help to write it as a Markdown file that can be posted as a PR comment or added to `$GITHUB_STEP_SUMMARY`.

- Add a `--report path.md` flag to both modes.
- Reuse `report.Summary.Entries()`; one section per finding with the fingerprint in a code block and the index DDL if any.
- Test: golden file in `internal/report/testdata`.

## 2. GitHub Actions example in the README  [good first issue, docs]

Show a minimal workflow: Postgres service, `go install …/n1scan@latest`, `n1scan run --ci -- npm test`. Bonus: append the summary to `$GITHUB_STEP_SUMMARY` (depends on #1).

## 3. Expression index suggestions for `lower(col) = $1`  [good first issue, explain]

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

## 11. Explain parameterised queries on PostgreSQL < 16  [enhancement, explain]

`GENERIC_PLAN` needs 16+. For older servers, when the captured parameters are in text format, run `PREPARE n1scan_x AS …; EXPLAIN EXECUTE n1scan_x(…)` inside the read-only transaction and `DEALLOCATE` afterwards.

## 12. MySQL support (design discussion)  [help wanted, discussion]

The detector, fingerprints and outputs are protocol-agnostic. Sketch what a `internal/mysqlwire` package would need (handshake, COM_QUERY, COM_STMT_PREPARE/EXECUTE, OK/ERR packets) and how to choose the protocol (`--protocol mysql` or by port).

## 13. Fuzz the tracker with recorded sessions  [testing]

Record real client/server byte streams (pgx, Prisma, psycopg) into `testdata/sessions/*.bin`, replay them through `tracker` in a test, and add a fuzz target that mutates them. Goal: the tracker never panics and never loses sync on valid streams.

## 14. `--sample` mode for busy staging environments  [enhancement]

Only decode a fraction of connections (e.g. `--sample 0.1`), forwarding the rest raw, to keep overhead negligible when pointing n1scan at a shared staging app.

## 15. Group findings by request when the app sends a trace id  [enhancement, detect]

Many apps add sqlcommenter comments (`/*traceparent='00-…'*/`). The fingerprinter already strips them; capture the trace id first and use it as the burst key when present, so N+1 is detected per HTTP request even across pooled connections.
