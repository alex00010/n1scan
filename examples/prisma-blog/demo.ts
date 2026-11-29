// One-shot demo: calls the slow and the fast endpoint logic once each.
// Run it through n1scan:  n1scan run -- npm run demo
import { authorsFast, authorsSlow, prisma } from "./queries.ts";

const which = process.argv[2] ?? "slow";
const t0 = performance.now();
const rows = which === "fast" ? await authorsFast() : await authorsSlow();
console.log(`${which}: ${rows.length} authors in ${(performance.now() - t0).toFixed(0)} ms`);
await prisma.$disconnect();
