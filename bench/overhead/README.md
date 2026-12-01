# Proxy overhead

`pgbench -S` (read-only, one primary-key lookup per transaction) against
PostgreSQL 18.1, directly and through n1scan (`--no-explain`, default
redaction). Windows 11 laptop, server, proxy and pgbench on the same machine,
a 1,000,000-row `pgbench_accounts`. 10 s per run, three interleaved rounds,
median of the three. pgbench reports the average latency per transaction.

Measured on 1 Dec 2026, n1scan v0.1.0 and v0.3.0 (v0.3.0 hashes the first
rows of every result for lineage).

| Protocol | Clients | Direct | v0.1.0 | v0.3.0 |
|---|---:|---:|---:|---:|
| simple | 1 | 0.111 ms | +15 µs | +35 µs |
| extended | 1 | 0.096 ms | +23 µs | +38 µs |
| prepared | 1 | 0.056 ms | +27 µs | +54 µs |
| simple | 16 | 0.289 ms | +219 µs | +282 µs |
| extended | 16 | 0.291 ms | +248 µs | +313 µs |
| prepared | 16 | 0.212 ms | +303 µs | +265 µs |

No failed transactions in any run.

What this means:

- One connection pays tens of microseconds per query. A query over a real
  network takes 1-5 ms, and a test suite rarely runs on more than a few
  connections at once.
- With 16 busy connections on one laptop, latency through the proxy roughly
  doubles. That was already true in v0.1.0; it comes from the extra loopback
  hop and from work shared by all connections (one lock around the detector
  and the summary). Spreading that work is an open improvement, and n1scan
  is not meant to sit in front of production traffic.
- Where the 16-client cost comes from: three more interleaved rounds compared
  full n1scan with a build that forwards bytes through the same proxy code but
  runs no analysis at all. Both averaged about 0.52 ms against 0.29 ms
  direct. A CPU profile of the full build under that load spends 54% in
  socket writes and 11% in reads (Windows system calls), and about 5% in
  n1scan's own work (fingerprints, redaction, detector, lineage). So the
  cost is the extra hop, not the analysis.
- Run-to-run noise on a laptop is large (the direct 16-client numbers ranged
  from 0.27 to 0.38 ms), so treat differences under ~20 µs as noise.

## Rerun

```sh
pgbench -i -s 10 bench
n1scan --log --no-explain --listen 127.0.0.1:5439 --upstream 127.0.0.1:5432 &
for mode in simple extended prepared; do for c in 1 16; do
  pgbench -h 127.0.0.1 -p 5432 -S -M $mode -c $c -j $c -T 10 -n bench   # direct
  pgbench -h 127.0.0.1 -p 5439 -S -M $mode -c $c -j $c -T 10 -n bench   # through n1scan
done; done
```
