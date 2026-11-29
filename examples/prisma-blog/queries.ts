import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "./generated/prisma/client.ts";

export const prisma = new PrismaClient({
  adapter: new PrismaPg({ connectionString: process.env.DATABASE_URL }),
});

// The innocent-looking version: one query for the authors, then one COUNT per
// author. With 50 authors that is 51 round trips, each a sequential scan of
// 200,000 posts because posts.author_id has no index.
// Only used when recording the demo GIF, so viewers can see the loop happen.
const pause = Number(process.env.DEMO_PAUSE_MS ?? 0);

export async function authorsSlow() {
  const authors = await prisma.author.findMany({ take: 50, orderBy: { id: "asc" } });
  const out = [];
  for (const a of authors) {
    const posts = await prisma.post.count({ where: { author_id: a.id } });
    out.push({ id: a.id, name: a.name, posts });
    if (pause) await new Promise((r) => setTimeout(r, pause));
  }
  return out;
}

// The fix: let Prisma fetch the counts together with the authors.
export async function authorsFast() {
  const authors = await prisma.author.findMany({
    take: 50,
    orderBy: { id: "asc" },
    include: { _count: { select: { posts: true } } },
  });
  return authors.map((a) => ({ id: a.id, name: a.name, posts: a._count.posts }));
}
