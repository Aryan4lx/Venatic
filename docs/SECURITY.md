# Security model

Venatic is a single-user local tool. The dashboard binds to `127.0.0.1` and has
no user accounts, roles or TLS. It is not intended to be exposed on a network.

## Assets and trust boundaries

- Imported host, event, inventory and log data can be sensitive. Datasets and
  models live in the local SQLite database; nothing is uploaded by the server.
- The browser talks to the loopback HTTP server. Requests are untrusted input:
  `Host`, `Origin`, `Sec-Fetch-Site`, headers, query strings and bodies are all
  validated at the server boundary.
- Local file paths used by the CLI and the server-path import endpoints are
  trusted only as far as the operating-system user running `venatic` is
  trusted. The inventory import rejects directories and files above 50 MB.
- Optional LLM briefings are disabled unless configured. Endpoints must be
  loopback unless `THREATHUNT_LLM_ALLOW_REMOTE=1` is explicitly set; that flag
  sends findings JSON off the machine.
- Dependencies are pinned in `package-lock.json`; production dependencies are
  checked with `npm audit --omit=dev`.

## Controls

- **Network exposure and DNS rebinding:** the server listens on loopback only
  and rejects any `Host` header other than `127.0.0.1` or `localhost` with the
  exact serving port.
- **Cross-origin writes:** non-GET/HEAD/OPTIONS requests are rejected with
  `403` when `Sec-Fetch-Site` is present and not `same-origin`/`none`, or when
  an `Origin` header is present and is not `http://127.0.0.1:<port>` or
  `http://localhost:<port>` (no credentials, no other port, not `null`). This
  guard runs before password authentication.
- **Optional shared password:** `--password` or `VENATIC_PASSWORD` protects
  `/api/*` with the `x-venatic-token` header. Comparison uses SHA-256 digests
  and `timingSafeEqual`. The app shell still loads so the UI can prompt. Plain
  loopback HTTP does not encrypt traffic; do not use the password as a
  substitute for TLS on an exposed interface.
- **Browser hardening:** HTML responses carry a Content-Security-Policy with a
  SHA-256 hash for the single inline app script and no `unsafe-eval`; scripts
  and Chart.js are served locally. API/error responses use
  `default-src 'none'`. All responses include `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a restrictive
  `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin` and
  `Cross-Origin-Resource-Policy: same-origin`.
- **Request and staging limits:** JSON bodies are capped at 2 MB and larger
  requests receive `413` with code `payload_too_large`. Staged uploads enforce
  a finite per-request size cap (default 512 MB), reject control characters,
  dot-only and traversal names, and stay inside the staging root. Staging
  conflicts return `409` instead of overwriting.
- **Path handling:** staged files are reduced to a basename and checked to be
  inside the staging root; cleanup refuses non-staged paths; inventory imports
  require a regular file at most 50 MB.
- **Dependency audit:** production dependencies are audited with
  `npm audit --omit=dev` (currently zero known vulnerabilities). `csv-parse` is
  pinned to `>=7.0.3` for the prototype-pollution fix in that line.
- **LLM boundary:** live LLM calls use a configured loopback endpoint by
  default and abort after 120 seconds; remote endpoints require an explicit
  opt-in environment variable.

## Residual risks and non-goals

- Without `VENATIC_PASSWORD`, any local process or user that can reach
  `127.0.0.1:8422` can use the API. Local malware running as the same user can
  read the database and imported files directly; the dashboard is not a
  sandbox.
- Datasets, backups and models are stored unencrypted at rest. Protect the
  machine and database file with operating-system permissions and backups.
- The server-path import endpoints can read files the server process can read;
  they are intended for the same trusted local user, not as a file-serving API.
- `style-src` allows `'unsafe-inline'` because the app generates inline style
  attributes for bars, charts and layout. Script execution is still restricted
  to self plus the app-script hash.
- Inline event handlers and untrusted HTML injection are avoided in the app;
  any future UI code that inserts server data into HTML must continue to escape
  it.
- Remote LLM use is opt-in and deliberately leaves the machine; review what
  findings data is sent before enabling `THREATHUNT_LLM_ALLOW_REMOTE=1`.

## Reporting a vulnerability

Report security issues privately through GitHub Security Advisories:
https://github.com/Aryan4lx/Venatic/security/advisories/new - do not open a
public issue with reproduction data or private logs.

- **Supported versions:** the latest 0.2.x release. Pre-1.0 releases get fixes
  on the current minor only.
- **Response expectations:** best-effort acknowledgement within 7 days, and a
  fix or documented mitigation for confirmed high-severity issues targeted
  within 30 days. This is a single-maintainer local tool with no paid support
  or bug bounty.
