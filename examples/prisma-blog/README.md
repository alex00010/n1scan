# Prisma blog example

A 60-line Prisma 7 API with a classic N+1: list 50 authors, then count each author's posts in a loop. The `posts.author_id` column has no index, so every one of those 50 counts scans 200,000 rows.

Needs Node 22.18+ (runs TypeScript natively), Docker (or any PostgreSQL 16+), and the `n1scan` binary on your PATH.

```sh
docker compose up -d                       # PostgreSQL with 2,000 authors and 200,000 posts
export DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/blog
npm install                                # also runs prisma generate
n1scan run -- npm run demo                 # the slow version: N+1 reported, index suggested
n1scan run --ci -- npm run demo:fast       # the fixed version: clean, exit code 0
```

On Windows PowerShell use `$env:DATABASE_URL = "postgres://postgres:postgres@127.0.0.1:5432/blog"`.

To watch it live instead, start the API through the proxy and hit it:

```sh
n1scan run -- npm start                    # in one terminal
curl localhost:3000/authors                # N+1
curl localhost:3000/authors/fast           # fixed
```

Then try the suggestion and run the slow demo again:

```sh
docker compose exec db psql -U postgres blog -c "CREATE INDEX CONCURRENTLY ON public.posts (author_id);"
```

What to look at in the code: [`queries.ts`](queries.ts), `authorsSlow` versus `authorsFast`.
