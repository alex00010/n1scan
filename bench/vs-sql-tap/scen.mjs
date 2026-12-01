// Benchmark scenarios for n1scan and sql-tap. Each mode runs one query
// pattern against the demo database (testdata/demo.sql) through
// node-postgres, using $DATABASE_URL.
//   node bench/vs-sql-tap/scen.mjs <n1|fixed|dup|small|pool|load|insert|two|paced>
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, "..", "..", "clients", "node", "x.js"));
const pg = require("pg");
const mode = process.argv[2];
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: mode === "pool" || mode === "load" ? 4 : 1 });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const q = (s, p) => pool.query(s, p);
const { rows: authors } = await q("SELECT id, name FROM authors ORDER BY id LIMIT 20");
if (mode === "n1") {
  for (const a of authors) await q("SELECT id, title FROM posts WHERE author_id = $1", [a.id]);
} else if (mode === "fixed") {
  await q("SELECT id, title, author_id FROM posts WHERE author_id = ANY($1)", [authors.map((a) => a.id)]);
} else if (mode === "dup") {
  for (let i = 0; i < 10; i++) await q("SELECT id, title FROM posts WHERE author_id = $1", [7]);
} else if (mode === "small") {
  for (const a of authors.slice(0, 3)) await q("SELECT id, title FROM posts WHERE author_id = $1", [a.id]);
} else if (mode === "pool") {
  await Promise.all(authors.map((a) => q("SELECT id, title FROM posts WHERE author_id = $1", [a.id])));
} else if (mode === "load") {
  // 60 independent short "requests" on a pool, one lookup each: not an N+1
  await Promise.all(Array.from({ length: 60 }, (_, i) => q("SELECT id, title FROM posts WHERE id = $1", [1000 + i * 37])));
} else if (mode === "insert") {
  await q("CREATE TABLE IF NOT EXISTS ins_t (v int)");
  for (let i = 0; i < 20; i++) await q("INSERT INTO ins_t (v) VALUES ($1)", [i]);
} else if (mode === "two") {
  // two loop bodies per author with different shapes
  for (const a of authors.slice(0, 10)) {
    await q("SELECT id, title FROM posts WHERE author_id = $1", [a.id]);
    await q("SELECT count(*) FROM posts WHERE author_id = $1", [a.id]);
  }
} else if (mode === "paced") {
  for (const a of authors.slice(0, 12)) {
    await q("SELECT id, title FROM posts WHERE author_id = $1", [a.id]);
    await sleep(300);
  }
} else {
  console.error("unknown mode", mode);
  process.exit(2);
}
await pool.end();
console.log("done", mode);
