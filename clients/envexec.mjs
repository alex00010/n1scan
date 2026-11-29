// Runs a command, replacing the argument "{DSN}" with $DATABASE_URL.
// Lets the matrix pass the proxied URL to tools such as psql that do not read
// DATABASE_URL themselves.
import { spawnSync } from "node:child_process";
const [exe, ...args] = process.argv.slice(2);
const r = spawnSync(exe, args.map((a) => (a === "{DSN}" ? process.env.DATABASE_URL : a)), { stdio: "inherit" });
process.exit(r.status ?? 1);
