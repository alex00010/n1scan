"""asyncpg scenario. Usage: python asyncpg_client.py n1|ok"""
import asyncio
import os
import sys


async def main():
    import asyncpg

    conn = await asyncpg.connect(os.environ["DATABASE_URL"])
    authors = await conn.fetch("SELECT id, name FROM authors ORDER BY id LIMIT 20")
    total = 0
    if sys.argv[1] == "n1":
        for a in authors:
            total += len(await conn.fetch("SELECT id, title FROM posts WHERE author_id = $1", a["id"]))
    else:
        total = len(await conn.fetch("SELECT id, title FROM posts WHERE author_id = ANY($1::int[])", [a["id"] for a in authors]))
    await conn.executemany("SELECT $1::int", [(i,) for i in range(3)])
    await conn.close()
    print(f"RESULT {len(authors)} {total}")


asyncio.run(main())
