# Security

n1scan handles database traffic, so please report anything that could expose data, write to a database, or make the proxy forward something different from what the client sent.

Report privately through GitHub's "Report a vulnerability" button (Security tab) rather than a public issue. You should get an answer within a week.

## What n1scan promises

- **Traffic is forwarded unchanged.** Decoding happens on a copy; if it fails, the connection falls back to copying bytes.
- **Values stay out of the output.** Literals, bound parameters and quoted parts of server errors are replaced with `?` in the terminal, the live screen, JSON and reports unless `--show-values` is passed. Identifiers and SQL comments (such as sqlcommenter tags) are kept. A literal value that survives redaction is a security bug.
- **No writes to your database.** Index suggestions use `EXPLAIN` without `ANALYZE` in a `READ ONLY` transaction with a statement timeout; nothing is created.
- **Loopback only by default.** The proxy refuses non-loopback addresses unless `--allow-remote` is passed.
- **Nothing leaves the machine.** No telemetry, no network access besides the database (and, for the npm/PyPI launchers and the GitHub Action, downloading the release binary from GitHub and checking its SHA-256).

## Trust model of `n1scan mcp`

The MCP server runs the commands a connected coding agent asks it to run (`n1scan_scan` takes a shell command), with the permissions of the user who started it. It is meant for a local agent session you control, like a terminal; do not expose it to untrusted clients.
