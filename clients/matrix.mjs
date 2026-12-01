#!/usr/bin/env node
// Runs every client scenario twice: straight to PostgreSQL and through
// `n1scan run --json`. Checks that the proxy changes nothing for the client,
// that the N+1 scenario is reported (with an index suggestion) and that the
// fixed scenario is not.
//
// Usage: N1SCAN_TEST_DSN=postgres://user:pw@127.0.0.1:5432/n1demo node clients/matrix.mjs [filter]
// The database must contain testdata/demo.sql.
import { spawnSync } from "node:child_process";
import { existsSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const win = process.platform === "win32";
const bin = process.env.N1SCAN_BIN || join(root, win ? "n1scan.exe" : "n1scan");
const dsn = process.env.N1SCAN_TEST_DSN;
if (!dsn) {
  console.error("set N1SCAN_TEST_DSN");
  process.exit(2);
}
const py = process.env.N1SCAN_PYTHON || join(here, "python", ".venv", win ? "Scripts/python.exe" : "bin/python");
const psql = process.env.PSQL || "psql";
const goClient = join(here, "go", win ? "goclient.exe" : "goclient");
const filter = process.argv[2] || "";

const n1sql = Array.from({ length: 20 }, (_, i) => `SELECT id, title FROM posts WHERE author_id = ${i + 1};`).join(" ");
const oksql = "SELECT id, title FROM posts WHERE author_id IN (1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20);";

const clients = [
  { name: "psql", lang: "C (libpq)", cmd: (m) => [psql, ["-X", "-q", "-tA", "-v", "ON_ERROR_STOP=1", "-c", m === "n1" ? n1sql : oksql, "{DSN}"]], result: (out) => `RESULT 20 ${out.trim().split(/\r?\n/).filter(Boolean).length}` },
  { name: "pgx", lang: "Go", cmd: (m) => [goClient, ["pgx", m]] },
  { name: "database/sql + pgx", lang: "Go", cmd: (m) => [goClient, ["stdlib", m]] },
  { name: "lib/pq", lang: "Go", cmd: (m) => [goClient, ["pq", m]] },
  { name: "node-postgres", lang: "Node", cmd: (m) => ["node", [join(here, "node", "pg.mjs"), m]] },
  { name: "postgres.js", lang: "Node", cmd: (m) => ["node", [join(here, "node", "postgresjs.mjs"), m]] },
  { name: "Prisma 6", lang: "Node", cmd: (m) => ["node", [join(here, "node", "prisma.mjs"), m]] },
  { name: "Prisma 7 (adapter-pg)", lang: "Node", cmd: (m) => ["node", [join(here, "prisma7", "prisma7.ts"), m], join(here, "prisma7")] },
  { name: "Drizzle", lang: "Node", cmd: (m) => ["node", [join(here, "node", "drizzle.mjs"), m]] },
  { name: "psycopg 3", lang: "Python", cmd: (m) => [py, [join(here, "python", "psycopg3.py"), m]] },
  { name: "SQLAlchemy 2", lang: "Python", cmd: (m) => [py, [join(here, "python", "sqlalchemy_orm.py"), m]] },
  { name: "asyncpg", lang: "Python", cmd: (m) => [py, [join(here, "python", "asyncpg_client.py"), m]] },
  { name: "Django", lang: "Python", cmd: (m) => [py, [join(here, "python", "django_orm.py"), m], join(here, "python")] },
];

// The local test server uses a self-signed certificate; node-postgres treats
// sslmode=require as verify-full, so let Node accept it (test runs only).
const testEnv = /sslmode=require/.test(dsn) ? { NODE_TLS_REJECT_UNAUTHORIZED: "0", NODE_NO_WARNINGS: "1" } : {};

function run(exe, args, env, cwd) {
  const r = spawnSync(exe, args, { env: { ...process.env, ...testEnv, ...env }, cwd, encoding: "utf8", timeout: 120000 });
  return { code: r.status, out: r.stdout || "", err: (r.stderr || "") + (r.error ? String(r.error) : "") };
}

function resultLine(c, out) {
  if (c.result) return c.result(out);
  const m = out.match(/RESULT \d+ \d+/);
  return m ? m[0] : null;
}

const rows = [];
let failures = 0;
for (const c of clients) {
  if (filter && !c.name.toLowerCase().includes(filter.toLowerCase())) continue;
  for (const mode of ["n1", "ok"]) {
    const [exe, rawArgs, cwd] = c.cmd(mode);
    if (exe === goClient && !existsSync(goClient)) {
      rows.push({ c, mode, status: "SKIP", note: "build clients/go first" });
      continue;
    }
    const sub = (args, url) => args.map((a) => (a === "{DSN}" ? url : a));
    const t0 = Date.now();
    const direct = run(exe, sub(rawArgs, dsn), { DATABASE_URL: dsn }, cwd);
    const tDirect = Date.now() - t0;
    // through the proxy: n1scan rewrites $DATABASE_URL; psql gets it via a shell-free wrapper
    const proxArgs = c.name === "psql" ? ["run", "--json", "--", process.execPath, join(here, "envexec.mjs"), exe, ...rawArgs] : ["run", "--json", "--", exe, ...rawArgs];
    const t1 = Date.now();
    const prox = run(bin, proxArgs, { DATABASE_URL: dsn }, cwd);
    const tProx = Date.now() - t1;

    const problems = [];
    const want = resultLine(c, direct.out);
    // in --json mode the child's stdout is sent to stderr
    const got = resultLine(c, prox.err.split(/\r?\n/).filter((l) => !l.startsWith("{")).join("\n"));
    if (direct.code !== 0) problems.push(`direct run failed (${direct.code}): ${direct.err.slice(0, 300)}`);
    if (prox.code !== 0) problems.push(`proxied run failed (${prox.code}): ${prox.err.slice(0, 300)}`);
    if (want && got !== want) problems.push(`result differs: direct "${want}" proxied "${got}"`);
    if (!want) problems.push("no RESULT line from direct run");

    let summary = null;
    const suggestions = [];
    for (const line of prox.out.split(/\r?\n/)) {
      if (!line.startsWith("{")) continue;
      const ev = JSON.parse(line);
      if (ev.type === "summary") summary = ev.data;
      if (ev.type === "suggestion") suggestions.push(ev.data.suggestion);
    }
    let note = "";
    if (!summary) problems.push("no summary event");
    else {
      const hits = (summary.entries || []).filter((e) => e.kind === "n+1");
      if (mode === "n1") {
        const posts = hits.find((e) => /posts/.test(e.fingerprint) && e.executions >= 20);
        if (!posts) problems.push(`N+1 not reported: ${JSON.stringify(summary.entries)}`);
        else {
          const ddl = posts.suggestion && posts.suggestion.ddl;
          if (!ddl || !/posts \(author_id\)/.test(ddl)) problems.push(`no index suggestion (got ${JSON.stringify(posts.suggestion)})`);
          // the "1" of the N+1 is the authors query (psql sends only the loop body)
          if (c.name !== "psql" && !/from\s+"?(public"?\.)?"?authors/i.test(posts.parent_sql || "")) problems.push(`parent query not found (got ${JSON.stringify(posts.parent_sql)})`);
          const lin = posts.lineage ? `lineage ${posts.lineage.matched}/${posts.lineage.of} (${posts.lineage.column})` : "no lineage";
          note = `${posts.executions}× ${ddl || ""} · ${lin}`;
        }
        if (hits.length > 1) problems.push(`extra findings: ${hits.map((h) => h.fingerprint).join(" | ")}`);
      } else if (hits.length) problems.push(`false positive: ${hits.map((h) => h.fingerprint).join(" | ")}`);
      else note = `${summary.queries} queries, clean`;
    }
    const status = problems.length ? "FAIL" : "PASS";
    if (problems.length) failures++;
    rows.push({ c, mode, status, note: problems.length ? problems.join("; ") : note, tDirect, tProx });
    console.log(`${status}  ${c.name.padEnd(20)} ${mode}  ${problems.length ? problems.join("; ") : note}`);
  }
}

const md = [
  "| Client | Language | Scenario | Result | Direct ms | Via n1scan ms | Notes |",
  "|---|---|---|---|---|---|---|",
  ...rows.map((r) => `| ${r.c.name} | ${r.c.lang} | ${r.mode === "n1" ? "N+1 loop" : "fixed (1-2 queries)"} | ${r.status} | ${r.tDirect ?? ""} | ${r.tProx ?? ""} | ${String(r.note).replace(/\|/g, "\\|")} |`),
];
const outName = process.env.MATRIX_OUT || "MATRIX-RESULTS.md";
if (!filter) writeFileSync(join(here, outName), `# Client matrix\n\nGenerated by \`node clients/matrix.mjs\` on ${new Date().toISOString().slice(0, 10)} (${process.platform}, connection string \`${dsn.replace(/:[^:@/]*@/, ":***@")}\`). Timings include process start-up.\n\n${md.join("\n")}\n`);
console.log(failures ? `\n${failures} failure(s)` : "\nall passed");
process.exit(failures ? 1 : 0);
