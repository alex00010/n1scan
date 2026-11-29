"""psycopg 3 scenario. Usage: python psycopg3.py n1|ok"""
import os
import sys

import psycopg

mode = sys.argv[1]
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    authors = conn.execute("SELECT id, name FROM authors ORDER BY id LIMIT 20").fetchall()
    total = 0
    if mode == "n1":
        for a in authors:
            total += len(conn.execute("SELECT id, title FROM posts WHERE author_id = %s", (a[0],)).fetchall())
    else:
        ids = [a[0] for a in authors]
        total = len(conn.execute("SELECT id, title FROM posts WHERE author_id = ANY(%s)", (ids,)).fetchall())
    # server-side prepared statements kick in after 5 executions; exercise them
    # (kept below the N+1 threshold so only the posts loop is reported)
    for i in range(4):
        conn.execute("SELECT %s::int AS prepared", (i,), prepare=True)
    # pipeline mode
    with conn.pipeline():
        for i in range(3):
            conn.execute("SELECT %s::int AS pipelined", (i,))
print(f"RESULT {len(authors)} {total}")
