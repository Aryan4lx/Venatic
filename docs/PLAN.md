# venatic - shipped phase history

Status: historical record of shipped phases. The active prioritized roadmap and
audit live in `docs/ROADMAP.md`.

## Phase 1 - DNS baseline diffing (shipped)

- `venatic import <csv> -t <tenant>` - hostname baselines (auto-detects columns)
- `venatic diff` - NEW / REMOVED / CHANGED hostnames, `--json` / `--csv` exports
- Multi-tenant SQLite storage, streaming imports, atomic `--replace`

## Phase 2 - network hunts (shipped)

Normalized `events` schema (one wide table; every source feeds every hunt):

- [x] Zeek TSV parser: `conn`, `dns`, `http` (raw or .gz, file or directory)
- [x] `hunt beaconing` - regular-interval connections to one destination
      (interval CV, payload-size regularity, conn-count ramp -> score 0-100)
- [x] `hunt long-conns` - duration outliers (default >= 1h, tunable)
- [x] `hunt volume` - bytes per host vs median (`--by src|dst`)
- [x] `hunt dnstunnel` - unique subdomains, NXDOMAIN ratio, label length/entropy,
      TXT share per base domain -> score 0-100
- [x] SIEM wrapper-CSV parser (`import-siem`): `Raw Event Log` column carrying
      FortiOS KV lines (traffic, utm/dns) or IIS W3C lines; auto-detect per row,
      malformed-quote tolerant, timestamp built from date/time/timezone
- [x] `.arpa` reverse-lookup zones excluded from `hunt dnstunnel` (PTR floods
      the unique-name counter but can't carry tunnel data)
- [x] web anomalies hunt: 404 bursts, tooling user-agents, exploit patterns
      (traversal / cmd-injection / sqli / jndi) - see Phase 8
- [x] `venatic diff` for event datasets: first-seen destinations vs baseline
      (destination = `dst_host` when present, else `dst_ip`; CLI, CSV/JSON, API and UI)

Hunt conventions: every hunt is a pure function `(db, datasetId, opts) -> findings[]`
plus a renderer; `--json` on every hunt for SIEM piping; allow-listing per tenant
comes before Phase 3.

## Phase 3 - GUI (shipped)

- [x] `venatic serve` - plain node:http dashboard on 127.0.0.1 (no framework,
      no build chain; single-file vanilla JS frontend + Chart.js served
      locally so it works on air-gapped networks)
- [x] tenant switcher, dataset browser, DNS diff view, all four hunts with
      score bars and a top-talkers chart
- [x] JSON API (`/api/tenants`, `/api/datasets`, `/api/diff`, `/api/hunt`)
      usable without the UI
- [x] drill-down: click a candidate to see the raw events behind it (Phase 8:
      every web-anomaly row carries an events button; `GET /api/events` filters
      by src/dst for any hunt)
- [x] per-hunt severity thresholds / allow-list editing in the UI (Allow-list tab, `/api/thresholds`, CLI)

## Phase 4 - scale & workflow

- [x] allow-listing UI, per-hunt severity thresholds (shipped)
- [x] "hunting book": saved triage queue views and annotated findings (Hunting book tab, `/api/book`, tenant-scoped)
- [x] scheduled runs with per-schedule run history (Schedules tab, `/api/schedules`, `/api/schedule-runs`, CLI, dashboard timer)
- [x] intel feeds (known-bad domains/IPs/CIDRs) cross-check DNS baselines
      and event traffic (CLI + Intel tab)
- DuckDB escape hatch only if volumes demand it; SQLite aggregate-first until then

## Phase 5 - ML & ensemble hunts (shipped)

Techniques follow David Hoelzer's public threat-hunting material; synthesis
and sources in `docs/ML-RESEARCH.md`.

- [x] `hunt fft-beacons` - per-host/pair FFT over time-binned connection
      counts; dominant non-DC frequency = beacon period; catches jittered
      check-ins the interval-CV hunt misses (zero dependencies)
- [x] `hunt dns-clusters` - DBSCAN over engineered qname features (length,
      label entropy, digit ratio, bigram rarity) with PCA scatter in the
      dashboard; groups "the weird" instead of listing outliers
- [x] `ml-train` / `hunt ml-anomaly` - TensorFlow.js autoencoder on per-host
      behavioral profiles (10 dims); flags worst-reconstruction hosts with
      per-feature deviations; per-tenant model files; no native deps
- [x] `hunt ensemble` - merge every detector into one ranked triage queue;
      hosts flagged by multiple independent detectors rise to the top
- [x] dashboard: scatter for clusters, spectrum/feature bars for ML, merged
      ensemble queue first in "run all"
- [x] protocol classifier (Hoelzer's first-16-bytes model) - `import-prefixes` /
      `ml-train-proto` / `proto-scan` on labeled prefix samples; Zeek sensor
      script `scripts/classify-prefix.zeek` exports `classify_prefix` stream
      prefixes; confidence-ranked anomalies in CLI, API, and dashboard
- [x] log-line autoencoder (BPE + Conv1D on raw log lines) - `ml-train-lines` /
      `hunt ml-lines` scores retained `events.raw_line` lines (searchable + CSV
      export), shows top loss tokens, and enters the ensemble; needs 20+ raw lines
- [x] retention for unsupported raw SIEM rows - non-empty rows that fail to parse
      are kept as raw-only events with `raw_line` (and timestamp when available),
      searchable/exportable and fed to the log-line model; only empty raw cells
      are skipped and counted
- [x] analyst feedback loop: confirmed / false-positive dispositions re-score matching findings (Allow-list tab, note editor, `/api/feedback`, CLI)

## Phase 6 - network map (design settled 2026-12-03)

Who-talks-to-whom, what a network looks like, and what is moving sideways
inside it - built from any log source, over the existing `events` table.

Approaches considered: query-layer aggregations over `events` (chosen -
no state, works for every source); materialized host/edge cache tables
(deferred until a dataset is actually slow); export-only without UI
(under-delivers on the visual map).

Grilling decisions (2026-12-03): host identity = IP per dataset window
(DHCP caveat documented, no cross-dataset merging); roles = heuristic
3-tier server/client/unknown from observed behavior only; first-seen =
per-dataset (no cross-dataset baseline memory yet); zones only from
firewall interfaces, never CIDR-invented; dashboard graph = vanilla SVG
force-directed, no graph library; snapshot view, no animation.

- [x] capture FortiOS `srcintf`/`dstintf` as `src_zone`/`dst_zone`
      (schema migration per the `datasets.kind` pattern)
- [x] `th inventory` + `/api`: per-host table - role hints, peers, bytes,
      names where logs carry them, first/last seen
- [x] `th hunt lateral` + ensemble entry: client-to-client edges scored
      (SMB/RDP/WinRM port boost, cross-subnet boost, first-seen boost)
- [x] `th netmap` + JSON API: edge list and zone flows (LAN->WAN etc.);
      Zeek datasets show an honest empty state for zones
- [x] dashboard Network tab: force-directed SVG graph, inventory table,
      zone-flow bars - same JSON API as the CLI

Non-goals: live capture/streaming, OS fingerprinting, cross-dataset host
identity, animated network evolution.

## Phase 8 - web anomalies + drill-down (shipped 2026-12-04)

HTTP-layer hunting on the `events` http columns (uri/method/status/user_agent),
plus raw-row drill-down from the dashboard.

- [x] `th hunt web` + ensemble entry: 404 bursts (score scales past the 20
      threshold), tooling user-agents (curl/wget/python/... gated by real-UA
      presence, browser UA excluded, empty UA counts only when real ones
      contrast), exploit patterns in URIs (path traversal, sensitive files,
      cmd-injection param/value anchors, sqli probes, jndi) at score 90
- [x] `GET /api/events`: raw-row drill-down (src/dst filters, limit 1..200,
      newest first) behind the same auth gate
- [x] dashboard: Web anomalies section in run-all; per-finding events button
      opens a modal with the raw rows (time/src/dst/port/dur/bytes/http);
      Esc/backdrop/close dismiss; stale-fetch race guard
- [x] review pass: SHIP verdict, no P0/P1; P2 fixes (empty-UA gate, anchored
      exploit regex, CLI help, race guard, dst-only + auth tests)

Notes: exploit findings group by (src, dst, pattern tag) - one row per pattern
with the matching URIs as samples; detection is anchored to ?&= or %3b
boundaries so product words in ordinary paths (a /powershell-cheatsheet page)
do not fire.

## Recent shipped work (2026-12)

- `GET /api/events` filters (src/dst/port/proto/time/text) and CSV export
  (`/api/events-csv`, `th events --csv`); raw SIEM log lines retained and
  searchable/exported.
- Baseline diff full CSV export (`th diff --csv` and dashboard `/api/diff-csv`)
  with shared CSV formula-injection protection.
- Model status in dashboard and CLI; protocol-prefix and log-line models;
  readiness-driven run-all (`/api/hunts`) skips untrained/stale models with
  visible reasons.
- Optional LLM briefing panel, loopback-only by default with explicit
  `THREATHUNT_LLM_ALLOW_REMOTE=1` opt-in, documented in README.
- `npm run check` plus GitHub Actions CI workflow.
- See `docs/ROADMAP.md` for the prioritized next work.
