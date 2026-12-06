# Venatic feature map

What the app does, where each behavior lives, and what a verification must
exercise. Layout: CLI `src/index.ts` (commander), dashboard server
`src/web/server.ts` (single node:http server, all routes inline), dashboard UI
`src/web/app.html` (single-file app shell), storage `src/store.ts` (node:sqlite,
tables `tenants`, `datasets`, `hosts`, `events`, `assets`), analysis modules one
file each (`beaconing`, `fft`, `gaps`, `hunts`, `ml`, `ensemble`, ...).

Db location: `~/.threathunt/threathunt.db` (override `--db`). Staging area for
browser uploads lives under the db dir (root enforced by `inStageRoot`,
`STAGE_CAP_MB_DEFAULT` caps staged file size).

## Data model

Two dataset kinds:

- `dns` - hostname/count baselines, imported from CSV (`dns-csv`) or the CLI.
  Diffed pairwise: `added` / `removed` / `changed` / `unchanged`.
- `events` - connection records (`src_ip`, `dst_ip`, `dst_port`, `proto`,
  `duration_ms`, `bytes_sent`, `bytes_recv`, `ts`). Imported from zeek logs
  (`zeek`) or SIEM CSV/W3C (`siem`). Scanned by hunts.

Hunts only run on `kind=events` datasets (`resolveEventsDataset` errors on dns).

## HTTP contract (server.ts, port default 8422, bind 127.0.0.1)

| Route | Behavior | Backing code |
| --- | --- | --- |
| `GET /` | app shell HTML | `asset('app.html')` |
| `GET /chart.umd.js` | vendored Chart.js | `asset('chart.umd.js')` |
| `GET /api/tenants` | tenant list with dataset totals | `listTenants` |
| `GET /api/datasets[?tenant=]` | dataset rows (label, kind, row_count, imported_at) | `listDatasets` |
| `GET /api/diff?tenant&from[&to]` | dns baseline diff; `to` omitted = latest same-kind | `diffPayload`, capped at `SECTION_CAP=5000` rows per section |
| `GET /api/hunt?tenant&hunt=<name>` | run one hunt on the tenant's events dataset | `huntPayload`, `HUNT_NAMES` whitelist |
| `GET /api/inventory?tenant[&label]` | host inventory from an events dataset | `hostInventory` |
| `GET /api/netmap?tenant[&label]` | network graph edges + zone flows | `netEdges`, `zoneFlows` |
| `POST /api/import-inventory` | xlsx asset sheet import | `readXlsx`, `importInventory` |
| `GET /api/assets?tenant` | declared assets (hosts, ranges) | inline SQL |
| `GET /api/profile?tenant` | tenant profile summary | `profileSummary` |
| `GET /api/host?tenant&ip` | per-host rollup with role heuristic | `tenantProfile().get` |
| `GET /api/events?tenant[&label&src&dst&limit<=200]` | raw events window, newest first | inline SQL, params bound |
| `POST /api/stage?name=<file>[&dir=]` | stream raw body to staging dir | `handleStage`, rejects names outside staging root, 413 over cap |
| `POST /api/import` | ingest staged or local file into the db | `handleImport`, kinds zeek/siem/dns-csv, `cleanup:true` deletes staged copy via `rmStagedUpload` |
| `POST /api/ml-train` | train the autoencoder on a dataset | `trainAutoencoder`, epochs 1..500 |

Hunt names (`HUNT_NAMES`): beaconing, fft-beacons, long-conns, volume,
dnstunnel, dns-clusters, lateral, policy, gaps, web, coverage, chokepoints,
inventory, drift, peers, epochs, ml-anomaly, ensemble.

## Cross-cutting behavior (verify these too)

- Local-only guard: requests whose `Host` header does not match the bound port
  get 403 (`forbidden - the dashboard is local-only`); port 80 also accepts the
  bare `127.0.0.1` / `localhost` forms.
- Cross-site POSTs (`sec-fetch-site: cross-site`) get 403 before any handler.
- Optional password auth (`--password` or `VENATIC_PASSWORD`): `x-venatic-token`
  header compared as sha256 digest via `timingSafeEqual` on `/api/*` routes.
- Errors: every thrown error in a handler becomes JSON `{ error }` with a
  status from `statusOf` - a handler crash is a contract break, never a
  hanging socket.
- `serve` opens the browser by default; `--no-open` suppresses (tests use it).
- Browser upload path: UI `#uploadForm` in `app.html` sniffs file kind
  (.csv -> dns-csv, .gz/#separator -> zeek, W3C `#Fields`/key=value -> siem),
  stages each file (`POST /api/stage`), then imports with `cleanup:true`;
  a folder becomes one dataset named after the folder.

## Fragile spots seen in review history

- Staged `dir` parameter must resolve inside the staging root (`inStageRoot`).
- Import cleanup (`rmStagedUpload`) deletes the whole `upload-XXXX` dir but
  must never follow a caller-named path outside the root.
- Stage writes: partial writes clean up their own staged copy on error;
  flush-time errors (ENOSPC) surface only at stream end.
