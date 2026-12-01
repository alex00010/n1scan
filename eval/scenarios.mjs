// Query patterns with a known answer, for the evaluation suite (eval/run.mjs).
// Each scenario runs against the demo database (testdata/demo.sql) through
// node-postgres, using $DATABASE_URL:
//   node eval/scenarios.mjs <name>
// The expected findings for each name live in eval/run.mjs.
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, "..", "clients", "node", "x.js"));
const pg = require("pg");

const name = process.argv[2];
const pooled = ["pool", "load", "load-mixed", "traced-fanout", "traced-requests"].includes(name);
// sqlcommenter comment for one request (W3C traceparent + route)
const hex = (n, seed) => Array.from({ length: n }, (_, i) => ((seed * 7 + i * 13) % 16).toString(16)).join("");
const tag = (seed, route) => ` /*route='${encodeURIComponent(route)}',traceparent='00-${hex(32, seed + 1)}-${hex(16, seed + 3)}-01'*/`;
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: pooled ? 4 : 1 });
const q = (s, p) => pool.query(s, p);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const authors = async (n = 20) => (await q("SELECT id, name FROM authors ORDER BY id LIMIT $1", [n])).rows;

const scenarios = {
  // classic loop: one query per author
  async n1() {
    for (const a of await authors()) await q("SELECT id, title FROM posts WHERE author_id = $1", [a.id]);
  },
  // the fix: one batched query
  async fixed() {
    const ids = (await authors()).map((a) => a.id);
    await q("SELECT id, title, author_id FROM posts WHERE author_id = ANY($1)", [ids]);
  },
  // dataloader-style batching with an IN list
  async dataloader() {
    const ids = (await authors()).map((a) => a.id);
    await q(`SELECT id, title FROM posts WHERE author_id IN (${ids.map((_, i) => "$" + (i + 1)).join(",")})`, ids);
  },
  // the same query with the same value: a cache miss, not an N+1
  async dup() {
    for (let i = 0; i < 10; i++) await q("SELECT id, title FROM posts WHERE author_id = $1", [7]);
  },
  // below the threshold
  async small() {
    for (const a of await authors(3)) await q("SELECT id, title FROM posts WHERE author_id = $1", [a.id]);
  },
  // the loop runs on a 4-connection pool with Promise.all
  async pool() {
    const list = await authors();
    await Promise.all(list.map((a) => q("SELECT id, title FROM posts WHERE author_id = $1", [a.id])));
  },
  // 60 independent requests, one lookup each, on a pool: normal traffic
  async load() {
    await Promise.all(Array.from({ length: 60 }, (_, i) => q("SELECT id, title FROM posts WHERE id = $1", [1000 + i * 37])));
  },
  // independent requests that each run two different lookups
  async "load-mixed"() {
    await Promise.all(
      Array.from({ length: 30 }, async (_, i) => {
        await q("SELECT id, name FROM authors WHERE id = $1", [100 + i]);
        await q("SELECT id, title FROM posts WHERE id = $1", [5000 + i * 11]);
      })
    );
  },
  // one INSERT per row: batchable, not an N+1
  async insert() {
    await q("CREATE TABLE IF NOT EXISTS ins_t (v int)");
    for (let i = 0; i < 20; i++) await q("INSERT INTO ins_t (v) VALUES ($1)", [i]);
  },
  // one UPDATE per row
  async update() {
    await q("CREATE TABLE IF NOT EXISTS upd_t (id int primary key, v int)");
    await q("INSERT INTO upd_t SELECT g, 0 FROM generate_series(1, 20) g ON CONFLICT DO NOTHING");
    for (let i = 1; i <= 20; i++) await q("UPDATE upd_t SET v = v + 1 WHERE id = $1", [i]);
  },
  // two different loop bodies per author
  async two() {
    for (const a of await authors(10)) {
      await q("SELECT id, title FROM posts WHERE author_id = $1", [a.id]);
      await q("SELECT count(*) FROM posts WHERE author_id = $1", [a.id]);
    }
  },
  // nested loops: posts per author, then the author of each post again
  async nested() {
    for (const a of await authors(5)) {
      const { rows } = await q("SELECT id, author_id FROM posts WHERE author_id = $1 ORDER BY id LIMIT 4", [a.id]);
      for (const p of rows) await q("SELECT id, name FROM authors WHERE id = $1", [p.author_id]);
    }
  },
  // the loop pauses 300 ms per item (work between queries): still an N+1
  async paced() {
    for (const a of await authors(12)) {
      await q("SELECT id, title FROM posts WHERE author_id = $1", [a.id]);
      await sleep(300);
    }
  },
  // each repeated query is slow (250 ms): still an N+1
  async slow() {
    for (const a of await authors(6)) await q("SELECT id, title, pg_sleep(0.25) FROM posts WHERE author_id = $1 LIMIT 1", [a.id]);
  },
  // ids come from code (or a cache), not from a query on the wire
  async "no-parent"() {
    for (let id = 300; id < 320; id++) await q("SELECT id, title FROM posts WHERE author_id = $1", [id]);
  },
  // four tests, each looks up 3 rows inside a transaction and rolls back
  async "tests-rollback"() {
    const client = await pool.connect();
    for (let t = 0; t < 4; t++) {
      await client.query("BEGIN");
      for (let i = 0; i < 3; i++) await client.query("SELECT id, title FROM posts WHERE author_id = $1", [t * 10 + i + 1]);
      await client.query("ROLLBACK");
    }
    client.release();
  },
  // health checks and session setup repeated
  async noise() {
    for (let i = 0; i < 20; i++) {
      await q("SELECT 1");
      await q("SET application_name = 'eval'");
      await q("SHOW server_version");
    }
  },
  // one traced request fans its loop out over the pool (Promise.all), ids from code
  async "traced-fanout"() {
    const t = tag(1, "/api/orders/:id");
    await Promise.all(Array.from({ length: 12 }, (_, i) => q("SELECT id, title FROM posts WHERE author_id = $1" + t, [400 + i])));
  },
  // 30 independent traced requests, one lookup each
  async "traced-requests"() {
    await Promise.all(Array.from({ length: 30 }, (_, i) => q("SELECT id, title FROM posts WHERE id = $1" + tag(100 + i, "/api/posts/:id"), [7000 + i * 13])));
  },
  // keyset pagination over a big table: sequential pages, not an N+1
  async pagination() {
    let last = 0;
    for (let i = 0; i < 8; i++) {
      const { rows } = await q("SELECT id, title FROM posts WHERE id > $1 ORDER BY id LIMIT 100", [last]);
      last = rows[rows.length - 1].id;
    }
  },
};

if (!scenarios[name]) {
  console.error("unknown scenario", name, "- one of:", Object.keys(scenarios).join(", "));
  process.exit(2);
}
await scenarios[name]();
await pool.end();
console.log("done", name);
