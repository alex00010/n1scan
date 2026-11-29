// Prisma ORM (Rust query engine) scenario. Usage: node prisma.mjs n1|ok
import { PrismaClient } from "@prisma/client";
const mode = process.argv[2];
const prisma = new PrismaClient();
let authors, total = 0;
if (mode === "n1") {
  authors = await prisma.author.findMany({ take: 20, orderBy: { id: "asc" } });
  for (const a of authors) {
    const posts = await prisma.post.findMany({ where: { author_id: a.id } });
    total += posts.length;
  }
} else {
  authors = await prisma.author.findMany({ take: 20, orderBy: { id: "asc" }, include: { posts: true } });
  total = authors.reduce((n, a) => n + a.posts.length, 0);
}
console.log(`RESULT ${authors.length} ${total}`);
await prisma.$disconnect();
