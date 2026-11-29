# Recording the demo GIF

The GIF is rendered from the real live screen, fed by real traffic from `examples/prisma-blog`:

```sh
# database with testdata/demo.sql loaded, Prisma example installed (npm install)
go run ./docs/demo/record --dsn postgres://postgres:postgres@127.0.0.1:5432/blog > docs/demo/frames.json
python docs/demo/render.py docs/demo/frames.json docs/demo.gif --font /path/to/mono.ttf --bold-font /path/to/mono-bold.ttf
```

The recorder sets `DEMO_PAUSE_MS=40` so the slow loop pauses 40 ms between iterations and the screen has time to show it building up; query timings shown are still the real ones.
