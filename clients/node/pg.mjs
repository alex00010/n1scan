// node-postgres (pg) scenario. Usage: node pg.mjs n1|ok
import pg from "pg";
const mode = process.argv[2];
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 4 });
const { rows: authors } = await pool.query("SELECT id, name FROM authors ORDER BY id LIMIT 20");
let total = 0;
if (mode === "n1") {
  for (const a of authors) {
    const { rows } = await pool.query("SELECT id, title FROM posts WHERE author_id = $1", [a.id]);
    total += rows.length;
  }
} else {
  const { rows } = await pool.query("SELECT id, title, author_id FROM posts WHERE author_id = ANY($1)", [authors.map((a) => a.id)]);
  total = rows.length;
}
// also exercise the simple protocol and a transaction
await pool.query("BEGIN; SELECT 1; COMMIT");
console.log(`RESULT ${authors.length} ${total}`);
await pool.end();
