#!/usr/bin/env node
// Runs every client scenario straight against PostgreSQL (no proxy) and then
// reads the server's own log with `n1scan logs`. Checks that the N+1 scenario
// is found in the log (with the parent statement and an index suggestion) and
// that the fixed scenario is not.
//
// The server must log every statement, e.g. started with
//   -c log_min_duration_statement=0        (default log_line_prefix '%m [%p] ')
// and N1SCAN_PG_LOG must point to the file it writes (stderr / pg_ctl -l).
//
// Usage: N1SCAN_TEST_DSN=postgres://user:pw@127.0.0.1:5432/n1demo \
//        N1SCAN_PG_LOG=/path/to/postgresql.log node clients/logs-matrix.mjs [filter]
import { spawnSync } from "node:child_process";
import { closeSync, existsSync, mkdtempSync, openSync, readSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const win = process.platform === "win32";
const bin = process.env.N1SCAN_BIN || join(root, win ? "n1scan.exe" : "n1scan");
const dsn = process.env.N1SCAN_TEST_DSN;
const pglog = process.env.N1SCAN_PG_LOG;
if (!dsn || !pglog) {
  console.error("set N1SCAN_TEST_DSN and N1SCAN_PG_LOG");
  process.exit(2);
}
const py = process.env.N1SCAN_PYTHON || join(here, "python", ".venv", win ? "Scripts/python.exe" : "bin/python");
const psql = process.env.PSQL || "psql";
const goClient = join(here, "go", win ? "goclient.exe" : "goclient");
const filter = process.argv[2] || "";
const tmp = mkdtempSync(join(tmpdir(), "n1scan-logs-"));

const n1sql = Array.from({ length: 20 }, (_, i) => `SELECT id, title FROM posts WHERE author_id = ${i + 1};`).join(" ");
const oksql = "SELECT id, title FROM posts WHERE author_id IN (1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20);";

const clients = [
  { name: "psql", lang: "C (libpq)", cmd: (m) => [psql, ["-X", "-q", "-tA", "-v", "ON_ERROR_STOP=1", "-c", m === "n1" ? n1sql : oksql, "{DSN}"]] },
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

function run(exe, args, env, cwd) {
  const r = spawnSync(exe, args, { env: { ...process.env, ...env }, cwd, encoding: "utf8", timeout: 120000 });
  return { code: r.status, out: r.stdout || "", err: (r.stderr || "") + (r.error ? String(r.error) : "") };
}

function sleep(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

// the bytes the server appended to its log since `from`
function logSince(from) {
  sleep(400); // let the server flush its last lines
  const end = statSync(pglog).size;
  const buf = Buffer.alloc(end - from);
  const fd = openSync(pglog, "r");
  readSync(fd, buf, 0, buf.length, from);
  closeSync(fd);
  return buf;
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
    const args = rawArgs.map((a) => (a === "{DSN}" ? dsn : a));
    const from = statSync(pglog).size;
    const direct = run(exe, args, { DATABASE_URL: dsn }, cwd);
    const file = join(tmp, `${c.name.replace(/[^a-z0-9]+/gi, "_")}-${mode}.log`);
    writeFileSync(file, logSince(from));
    const scan = run(bin, ["logs", "--json", "--dsn", dsn, file], {}, root);

    const problems = [];
    if (direct.code !== 0) problems.push(`client failed (${direct.code}): ${direct.err.slice(0, 300)}`);
    if (scan.code !== 0) problems.push(`n1scan logs failed (${scan.code}): ${scan.err.slice(0, 300)}`);
    let summary = null;
    for (const line of scan.out.split(/\r?\n/)) {
      if (!line.startsWith("{")) continue;
      const ev = JSON.parse(line);
      if (ev.type === "summary") summary = ev.data;
    }
    let note = "";
    if (!summary) problems.push("no summary event");
    else {
      const hits = (summary.entries || []).filter((e) => e.kind === "n+1");
      if (mode === "n1") {
        const posts = hits.find((e) => /posts/.test(e.fingerprint) && e.executions >= 20);
        if (!posts) problems.push(`N+1 not found in the log: ${JSON.stringify(summary.entries)}`);
        else {
          const ddl = posts.suggestion && posts.suggestion.ddl;
          if (!ddl || !/posts \(author_id\)/.test(ddl)) problems.push(`no index suggestion (got ${JSON.stringify(posts.suggestion)})`);
          if (c.name !== "psql" && !/from\s+"?(public"?\.)?"?authors/i.test(posts.parent_sql || "")) problems.push(`parent query not found (got ${JSON.stringify(posts.parent_sql)})`);
          note = `${posts.executions}× from ${summary.queries} logged statements · ${ddl || ""}`;
        }
        if (hits.length > 1) problems.push(`extra findings: ${hits.map((h) => h.fingerprint).join(" | ")}`);
      } else if (hits.length) problems.push(`false positive: ${hits.map((h) => h.fingerprint).join(" | ")}`);
      else note = `${summary.queries} logged statements, clean`;
    }
    const status = problems.length ? "FAIL" : "PASS";
    if (problems.length) failures++;
    rows.push({ c, mode, status, note: problems.length ? problems.join("; ") : note });
  }
}

const out = [
  "| Client | Language | Scenario | Result | Notes |",
  "|---|---|---|---|---|",
  ...rows.map((r) => `| ${r.c.name} | ${r.c.lang} | ${r.mode === "n1" ? "N+1 loop" : "fixed (IN)"} | ${r.status} | ${r.note.replace(/\|/g, "\\|")} |`),
].join("\n");
console.log(out);
if (!filter) writeFileSync(join(here, "MATRIX-RESULTS-LOGS.md"), `# n1scan logs: client matrix\n\nEach client talks straight to PostgreSQL (no proxy); the server logs every statement (\`log_min_duration_statement = 0\`, default \`log_line_prefix\`), and \`n1scan logs\` reads that log. Generated by \`node clients/logs-matrix.mjs\`.\n\n${out}\n`);
process.exit(failures ? 1 : 0);
