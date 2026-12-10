---
name: n1scan
description: Find and fix N+1 queries in an app that uses PostgreSQL, and prove the fix by measuring the real queries before and after. Use when the user mentions N+1 queries, too many queries, slow list pages or endpoints, ORM eager loading (Prisma include, Django select_related/prefetch_related, SQLAlchemy selectinload, ActiveRecord includes, GORM Preload, Drizzle with), query counts in tests, or wants a CI check that blocks new N+1 queries.
---

# n1scan: find N+1 queries and verify the fix

n1scan is a local PostgreSQL proxy. `n1scan run -- CMD` starts it, points the
connection string in `$DATABASE_URL` at it, runs CMD, and reports repeated
query shapes: `n+1` (same query, different values, in a burst),
`batchable` (one INSERT/UPDATE/DELETE per row) and `duplicate` (same values).
It measures; you write the fix. It counts queries, not milliseconds, so
results are stable across runs. Values are redacted in all output.

## Install

Use whichever works: `npx n1scan`, `uvx n1scan`, `go install github.com/alex00010/n1scan/cmd/n1scan@latest`,
or a binary from https://github.com/alex00010/n1scan/releases. `n1scan demo` shows
what a finding looks like without any database.

If the `n1scan_scan` and `n1scan_diff` MCP tools are available (plugin or
`n1scan mcp`), use them for steps 2, 5 and 6; they run the same commands and
return the report paths and the verdict.

When the slow page is in staging or production and there is no command to
run, ask for a PostgreSQL log covering the slow period with every statement
logged (`log_min_duration_statement = 0`) and run `n1scan logs FILE` (or the
`n1scan_logs` MCP tool). It finds the same loops without a proxy; the parent
it shows is the statement just before the loop, not a proven one. Then fix and
verify locally with the protocol below.

Reports also list `slow` findings: query shapes with an execution of 100 ms
or more (`--slow`), with an index proposal when there is one. A log with the
usual `log_min_duration_statement` (e.g. 250ms) is enough for those. Treat
an index as a proposal for the user, and do not count a slow query that went
away between two runs as fixed unless the cause changed: timings vary.

## Protocol

1. Pick a command that exercises the code path and reads `DATABASE_URL`
   (a test file, a script that calls the endpoint). If the app reads another
   variable, add `--env NAME`.
   Rails in development: turn caching on first (`bin/rails dev:cache`, which
   creates `tmp/caching-dev.txt`), or lookups that production serves from
   the cache (`Setting` reads on the `settings` table, `Rails.cache.fetch`
   blocks) show up as N+1 loops that production does not have. If findings
   say `reports#index` for two different controllers, add
   `:namespaced_controller` to `config.active_record.query_log_tags`.
2. Measure before changing anything:
   `n1scan run --report /tmp/n1-before.json -- <command>`
   If it says "no queries went through the proxy", the command did not use
   the rewritten variable: fix that first; nothing was measured.
3. Read the report: each finding has the repeated query, the parent query
   whose rows the loop iterates over (`after:` / `parent_sql`; "parent
   proven" when the values match), a `fix` line (in the ORM's API when it
   recognises Prisma, Django, SQLAlchemy, Drizzle or Rails) and, when EXPLAIN
   is possible, a suggested index. To hand the results to a person, add
   `--report n1scan.html` too: one self-contained page they can open.
4. Fix the loop in the ORM, not with raw SQL, when possible:
   - Prisma: `include: { relation: true }` or a second query with `where: { id: { in: ids } }`
   - Django: `select_related` (FK, one-to-one) / `prefetch_related` (many)
   - SQLAlchemy 2: `selectinload` / `joinedload` (add `.unique()` for joined collections)
   - Rails: `includes` / `preload`; Laravel: `with()`
   - GORM: `Preload`; Drizzle: relational `with:` or `inArray`
   - Hibernate/JPA: `JOIN FETCH` or `@EntityGraph` (not `FetchType.EAGER`)
   - `batchable` writes: one multi-row INSERT, `unnest`, or COPY.
   Treat any suggested index as a proposal for the user, never apply it.
5. Measure again with the same command:
   `n1scan run --report /tmp/n1-after.json -- <command>`
6. Compare: `n1scan diff /tmp/n1-before.json /tmp/n1-after.json`
   - exit 0: no new findings. Report "verified" with the numbers it prints
     (for example "fixed: 51 -> 2 executions, queries 312 -> 263").
   - exit 1: the change added a finding. Fix it before finishing.
   - exit 2: not verified (no queries captured, different commands, or the
     command failed). Say so; do not claim the fix works.

## Rules

- Never raise thresholds, add `--ignore` patterns, edit a baseline file or
  `.n1scan.yaml` budgets, or change `--fail-kinds` to make a check pass. If a finding is a false
  positive, explain why to the user and let them decide.
- Never claim a fix from reading the code alone; the diff is the proof.
- Keep `--show-values` off unless the user asks: it prints query parameters.

## CI

```yaml
- uses: alex00010/n1scan@v0.9.0
  with:
    command: npm test
    baseline: n1scan.baseline.json   # created on first run; commit it
```

Fails the job only on N+1 queries that are not in the baseline, and posts
the report as one pull request comment (needs `pull-requests: write`).
