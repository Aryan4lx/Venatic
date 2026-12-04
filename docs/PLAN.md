# venatic - roadmap

Status: Phase 8 shipped (web anomalies + drill-down). Backlog: allow-lists, scheduled runs, feedback loop.

## Phase 1 - DNS baseline diffing (shipped)

- `venatic import <csv> -t <tenant>` - hostname baselines (auto-detects columns)
- `venatic diff` - NEW / REMOVED / CHANGED hostnames, `--json` / `--csv` exports
- Multi-tenant SQLite storage, streaming imports, atomic `--replace`

## Phase 2 - network hunts (in progress)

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
- [ ] `venatic diff` for event datasets: first-seen destinations vs baseline (extend
      hosts-diff to `SELECT DISTINCT dst_host` on events)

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
- [ ] per-hunt severity thresholds / allow-list editing in the UI

## Phase 4 - scale & workflow

- allow-listing UI, per-hunt severity thresholds
- scheduled runs + "hunting book" (saved queries, annotated findings)
- intel feeds (known-bad domains/IPs) cross-check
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
- [ ] protocol classifier (Hoelzer's first-16-bytes model) - blocked on
      payload capture: needs a Zeek sensor script exporting stream prefixes
- [ ] log-line autoencoder (BPE + Conv1D on raw log lines) - needs raw-line
      retention for SIEM imports
- [ ] analyst feedback loop: allow-list suppressions feeding back into scores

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
