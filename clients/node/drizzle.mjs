// Drizzle ORM over node-postgres. Usage: node drizzle.mjs n1|ok
import { drizzle } from "drizzle-orm/node-postgres";
import { pgTable, serial, integer, text } from "drizzle-orm/pg-core";
import { eq, inArray, asc } from "drizzle-orm";
import pg from "pg";
const authorsT = pgTable("authors", { id: serial("id").primaryKey(), name: text("name") });
const postsT = pgTable("posts", { id: serial("id").primaryKey(), authorId: integer("author_id"), title: text("title") });
const mode = process.argv[2];
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 4 });
const db = drizzle(pool);
const authors = await db.select().from(authorsT).orderBy(asc(authorsT.id)).limit(20);
let total = 0;
if (mode === "n1") {
  for (const a of authors) {
    const rows = await db.select().from(postsT).where(eq(postsT.authorId, a.id));
    total += rows.length;
  }
} else {
  const rows = await db.select().from(postsT).where(inArray(postsT.authorId, authors.map((a) => a.id)));
  total = rows.length;
}
console.log(`RESULT ${authors.length} ${total}`);
await pool.end();
