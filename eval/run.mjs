#!/usr/bin/env node
// Detection-quality evaluation. Runs every scenario in eval/scenarios.mjs
// through `n1scan run --report` against a real PostgreSQL with the demo
// database, compares the N+1 findings with the known answer and prints
// precision and recall. Writes eval/RESULTS.md.
//
//   N1SCAN_TEST_DSN=postgres://postgres:postgres@127.0.0.1:5432/n1demo?sslmode=disable node eval/run.mjs
//   options: --gate (exit 1 below precision 0.95 or recall 0.90), --no-write, -- <extra n1scan flags>
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const win = process.platform === "win32";
const bin = process.env.N1SCAN_BIN || join(root, win ? "n1scan.exe" : "n1scan");
const dsn = process.env.N1SCAN_TEST_DSN;
if (!dsn) {
  console.error("set N1SCAN_TEST_DSN to the demo database");
  process.exit(2);
}
const args = process.argv.slice(2);
const gate = args.includes("--gate");
const write = !args.includes("--no-write");
const extra = args.includes("--") ? args.slice(args.indexOf("--") + 1) : [];

// expected N+1 findings per scenario; `proof` marks loops whose parent query
// is on the wire, so lineage should name it
const cases = [
  { name: "n1", why: "one query per author", n1: [{ re: /from posts where author_id = \?$/, proof: true }] },
  { name: "fixed", why: "one batched query (= ANY)", n1: [] },
  { name: "dataloader", why: "one batched query (IN list)", n1: [] },
  { name: "dup", why: "same query, same value", n1: [] },
  { name: "small", why: "3 repetitions, below the threshold", n1: [] },
  { name: "pool", why: "the loop on a 4-connection pool (Promise.all)", n1: [{ re: /from posts where author_id = \?$/, proof: true }] },
  { name: "load", why: "60 independent requests on a pool", n1: [] },
  { name: "load-mixed", why: "30 independent requests, two lookups each", n1: [] },
  { name: "insert", why: "one INSERT per row (batchable)", n1: [], other: "batchable" },
  { name: "update", why: "one UPDATE per row (batchable)", n1: [], other: "batchable" },
  { name: "two", why: "two loop bodies per author", n1: [{ re: /select id, title from posts where author_id/, proof: true }, { re: /select count\(\*\) from posts/, proof: true }] },
  { name: "nested", why: "posts per author, then the author of each post", n1: [{ re: /from posts where author_id/, proof: true }, { re: /from authors where id = \?$/ }] },
  { name: "paced", why: "the loop pauses 300 ms per item", n1: [{ re: /from posts where author_id = \?$/, proof: true }] },
  { name: "slow", why: "each repeated query takes 250 ms", n1: [{ re: /pg_sleep/, proof: true }] },
  { name: "no-parent", why: "ids from code, no parent query", n1: [{ re: /from posts where author_id = \?$/ }] },
  { name: "tests-rollback", why: "lookups in separate tests that roll back", n1: [] },
  { name: "noise", why: "health checks and SET/SHOW", n1: [] },
  { name: "pagination", why: "keyset pagination, 8 pages", n1: [] },
  { name: "traced-fanout", why: "one traced request fans its loop out over a pool", n1: [{ re: /from posts where author_id = \?$/, route: "/api/orders/:id" }] },
  { name: "traced-requests", why: "30 independent traced requests, one lookup each", n1: [] },
];

const tmp = mkdtempSync(join(tmpdir(), "n1eval-"));
let tp = 0, fp = 0, fn = 0, proofWanted = 0, proofGot = 0;
const rows = [];
for (const c of cases) {
  const out = join(tmp, c.name + ".json");
  const r = spawnSync(bin, ["run", "--no-explain", "--report", out, ...extra, "--", process.execPath, join(here, "scenarios.mjs"), c.name], {
    env: { ...process.env, DATABASE_URL: dsn },
    encoding: "utf8",
    timeout: 120000,
  });
  if (r.status !== 0) {
    console.error(`${c.name}: n1scan exited ${r.status}\n${r.stderr}`);
    process.exit(2);
  }
  const doc = JSON.parse(readFileSync(out, "utf8"));
  const found = doc.findings.filter((f) => f.kind === "n+1");
  const used = new Set();
  const notes = [];
  for (const e of c.n1) {
    const hit = found.find((f, i) => !used.has(i) && e.re.test(f.fingerprint) && used.add(i));
    if (hit) {
      tp++;
      if (e.route && hit.route !== e.route) notes.push(`route ${JSON.stringify(hit.route)} instead of ${e.route}`);
      if (e.proof) {
        proofWanted++;
        if (hit.lineage) proofGot++;
        else notes.push("parent not proven");
      }
    } else {
      fn++;
      notes.push(`missed ${e.re}`);
    }
  }
  found.forEach((f, i) => {
    if (!used.has(i)) {
      fp++;
      notes.push(`false N+1: ${f.fingerprint}`);
    }
  });
  if (c.other && !doc.findings.some((f) => f.kind === c.other)) notes.push(`no ${c.other} finding`);
  const ok = !notes.some((n) => n.startsWith("missed") || n.startsWith("false"));
  rows.push({ c, ok, notes, kinds: doc.findings.map((f) => f.kind + (f.lineage ? " (proven)" : "")).join(", ") || "none" });
  console.log(`${ok ? "PASS" : "FAIL"}  ${c.name.padEnd(15)} ${notes.join("; ")}`);
}

const precision = tp + fp ? tp / (tp + fp) : 1;
const recall = tp + fn ? tp / (tp + fn) : 1;
const summary = `precision ${precision.toFixed(2)} (${tp}/${tp + fp}), recall ${recall.toFixed(2)} (${tp}/${tp + fn}), parent proven ${proofGot}/${proofWanted}`;
console.log("\n" + summary);

if (write) {
  const md = [
    "# Detection quality",
    "",
    `Generated by \`node eval/run.mjs\` on ${new Date().toISOString().slice(0, 10)} (${process.platform}, n1scan default flags${extra.length ? " plus `" + extra.join(" ") + "`" : ""}). Each scenario in [scenarios.mjs](scenarios.mjs) runs once against PostgreSQL through \`n1scan run\`; only \`n+1\` findings count for precision and recall.`,
    "",
    `**${summary}**`,
    "",
    "| Scenario | What the code does | Expected N+1 | Reported | Result |",
    "|---|---|---|---|---|",
    ...rows.map((r) => `| \`${r.c.name}\` | ${r.c.why} | ${r.c.n1.length} | ${r.kinds} | ${r.ok ? "pass" : "FAIL"}${r.notes.length ? ": " + r.notes.join("; ").replace(/\|/g, "\\|") : ""} |`),
    "",
  ].join("\n");
  writeFileSync(join(here, "RESULTS.md"), md);
}
if (gate && (precision < 0.95 || recall < 0.9)) {
  console.error("below the gate (precision 0.95, recall 0.90)");
  process.exit(1);
}
