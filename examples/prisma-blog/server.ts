// Tiny blog API. GET /authors is slow (N+1), GET /authors/fast is fixed.
import { createServer } from "node:http";
import { authorsFast, authorsSlow } from "./queries.ts";

const port = Number(process.env.PORT ?? 3000);
createServer(async (req, res) => {
  try {
    const started = performance.now();
    let body: unknown;
    if (req.url === "/authors") body = await authorsSlow();
    else if (req.url === "/authors/fast") body = await authorsFast();
    else {
      res.writeHead(404).end("try /authors or /authors/fast\n");
      return;
    }
    res.writeHead(200, { "content-type": "application/json", "server-timing": `db;dur=${(performance.now() - started).toFixed(1)}` });
    res.end(JSON.stringify(body));
  } catch (err) {
    console.error(err);
    res.writeHead(500).end(String(err));
  }
}).listen(port, "127.0.0.1", () => console.log(`blog API on http://127.0.0.1:${port}  (GET /authors, GET /authors/fast)`));
