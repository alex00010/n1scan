// Prisma 7 (driver adapter over node-postgres). Usage: node prisma7.ts n1|ok
import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "./generated/prisma/client.ts";

const mode = process.argv[2];
const prisma = new PrismaClient({ adapter: new PrismaPg({ connectionString: process.env.DATABASE_URL }) });
let authors: { id: number; posts?: unknown[] }[];
let total = 0;
if (mode === "n1") {
  authors = await prisma.author.findMany({ take: 20, orderBy: { id: "asc" } });
  for (const a of authors) {
    const posts = await prisma.post.findMany({ where: { author_id: a.id } });
    total += posts.length;
  }
} else {
  const rows = await prisma.author.findMany({ take: 20, orderBy: { id: "asc" }, include: { posts: true } });
  authors = rows;
  total = rows.reduce((n, a) => n + a.posts.length, 0);
}
console.log(`RESULT ${authors.length} ${total}`);
await prisma.$disconnect();
