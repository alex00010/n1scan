// postgres.js (porsager/postgres) scenario. Usage: node postgresjs.mjs n1|ok
import postgres from "postgres";
const mode = process.argv[2];
const sql = postgres(process.env.DATABASE_URL, { max: 4 });
const authors = await sql`SELECT id, name FROM authors ORDER BY id LIMIT 20`;
let total = 0;
if (mode === "n1") {
  for (const a of authors) {
    const rows = await sql`SELECT id, title FROM posts WHERE author_id = ${a.id}`;
    total += rows.length;
  }
} else {
  const rows = await sql`SELECT id, title, author_id FROM posts WHERE author_id IN ${sql(authors.map((a) => a.id))}`;
  total = rows.length;
}
console.log(`RESULT ${authors.length} ${total}`);
await sql.end();
