# venatic

Local-first **network threat-hunting workbench** for SOC analysts. Import Zeek,
firewall/syslog, CSV and JSON network logs, search raw events, run 48 built-in
hunts, triage findings, and export evidence packs - all on your machine.
Import DNS query CSVs and diff each export against a stored baseline (NEW,
REMOVED and CHANGED hostnames), diff imported Zeek event windows for
first-seen destinations, and hunt network activity such as beaconing, DNS
tunneling/DGA, lateral SMB movement, deny spikes, auth failure bursts and
allowed-egress exfiltration.

Multi-tenant by design: every dataset is tagged with a tenant (customer) name
and tenants never mix. Storage is SQLite (built into Node, no external
database) and logs are streamed, so the same code paths handle 10 rows or 10
million.

Shipped phase history: [docs/PLAN.md](docs/PLAN.md). Next work and audit:
[docs/ROADMAP.md](docs/ROADMAP.md).

## Quick start

```sh
npm install -g ./venatic-0.2.0.tgz   # or: npm install && npm run build && npm link
venatic serve                        # http://127.0.0.1:8422 (foreground; Ctrl+C stops cleanly)
```

No logs handy? In the dashboard open **Data & models** and choose **Load demo
tenant** for an offline synthetic dataset (events plus DNS baselines). Or import
network logs directly:

```sh
venatic import-zeek C:\Proj\zeek\logs -t acme -l zeek-jan1
venatic import-syslog fw.log.gz -t acme -l fw-jan1
venatic hunt deny-spike -t acme -l fw-jan1
venatic evidence -t acme -l fw-jan1 --hunt deny-spike --subject 10.0.0.66 --detail "denied scan" --score 70 --format md
```

## Setup

Quickstart (install, upgrade, rollback, troubleshooting):
[docs/QUICKSTART.md](docs/QUICKSTART.md).

From source:

```sh
npm install
npm run build
npm link        # optional: installs `venatic` (alias `th`) globally
```

From a release tarball (no build step):

```sh
npm install -g ./venatic-0.2.0.tgz
```

Verify the tarball against `SHA256SUMS.txt` from the same release:

```sh
sha256sum -c SHA256SUMS.txt   # Linux / Git Bash; macOS: shasum -a 256 -c SHA256SUMS.txt
```

```powershell
Get-FileHash .\venatic-0.2.0.tgz -Algorithm SHA256   # compare with SHA256SUMS.txt
```

Requires Node >= 22.13 (node:sqlite is unflagged from 22.13.0). Data lives in
`~/.threathunt/threathunt.db` by default; override with `--db <path>` or the
`THREATHUNT_DB` env var. Run commands via `venatic ...` / `th ...` (after
npm link) or `npm run th -- ...` / `node dist/index.js ...`.

## Usage

```sh
# 1. import a baseline for a customer
th import week24.csv -t acme

# 2. daily/weekly: diff a fresh export against it (nothing is stored)
th diff --file week25.csv -t acme --against week24
th diff --file today.csv -t acme --latest     # baseline = most recent import

# 3. or diff two datasets you already imported
th import week25.csv -t acme
th diff -t acme --from week24 --to week25
th diff -t acme --from zeek-w1 --to zeek-w2   # event windows: first-seen destinations

# 4. exports for evidence / other tools
th diff --file week25.csv -t acme --against week24 --json
th diff --file week25.csv -t acme --against week24 --csv findings.csv

# 5. inventory
th list -t acme
th tenants
th delete-dataset -t acme -l week24   # remove a stored dataset and its rows
th cleanup --older-than 30 -t acme   # delete expired datasets (keeps newest per tenant/kind) and VACUUM
```

Terminal output truncates each section (default 50 rows, `--limit N` to
raise). `--json` / `--csv` always contain the complete diff. In the
dashboard's Baseline diff tab, `download CSV` streams the same complete
diff through `/api/diff-csv`.

## Events and evidence

Raw events keep their source columns and the original log line. Search them
with `venatic events` (exact src/dst/port/proto, inclusive local-time window,
and free-text across IPs, host, URI, user agent, DNS answers and raw log
lines; 3+ character terms use the FTS5 trigram index). The dashboard
**Investigate -> Events** view and `/api/events` additionally filter by verdict
(`action`), `app`, `rule`, `user` and `fileHash`, and page server-side. The
`--csv` CLI export, dashboard **download CSV** and `/api/events-csv` stream all
matching rows with the network columns.

Evidence packs capture a finding or the current triage queue with only the
selected raw rows, thresholds, suppressions, feedback and notes - never the
whole log:

```sh
venatic evidence -t acme --kind queue --format json --raw 3 --out queue-evidence.json
venatic evidence -t acme -l zeek-jan1 --hunt beaconing --subject 203.0.113.66 \
  --detail "beacon to 203.0.113.66:443" --score 70 --raw 5 --format ipynb --out pivot.ipynb
```

Formats: Markdown, HTML, JSON (with a run manifest) and a read-only Jupyter
pivot seed (`ipynb`).

## Supported sources and fields

| Source / command | Formats and vendors | Field coverage summary |
|---|---|---|
| Zeek (`import-zeek`, `import-pcap`) | TSV raw or `.gz`, file or recursive directory: `conn`, `dns`, `http`, `ssl`, `files`, `smb_files`, `kerberos`, `ntlm`, `notice`, `weird`; asset logs `known_hosts`, `known_services`, `software` update inventory | src/dst IP+port, bytes, duration, proto, zones, flow_uid/community_id/conn_state/history, DNS answers/TTLs/rejected, TLS version/cipher/SNI/JA3/JA3S/cert subject/issuer/validation, HTTP method/URI/status/referrer/UA, file hash/name/MIME and SMB action/path, auth_result/error_msg, threat fields |
| SIEM CSV (`import-siem`) | wrapper CSV whose `Raw Event Log` holds FortiOS KV (`traffic`, UTM `dns`/`virus`/`ips`/`app-ctrl`/`webfilter`) or IIS/W3C lines | verdict/action, rule/app/user/zones, bytes, ports, DNS/HTTP fields, raw line retained |
| Syslog (`import-syslog`) | RFC 3164/5424: FortiOS KV, IIS/W3C, pfSense `filterlog`, Cisco ASA 302013-302016, Palo Alto PAN-OS TRAFFIC/THREAT, Juniper SRX RT_FLOW, Check Point CEF/KV | action/verdict, rule/policy, app, user, zones, session/flow id, NAT, bytes/duration, threat/severity, raw fallback |
| JSON/NDJSON (`import-json`) | normalized event schema and aliases; Windows/Sysmon JSON, AWS CloudTrail, Microsoft 365/Azure (Entra sign-ins, O365 audit), GCP Cloud Audit, Cloudflare Logpush, AWS Security Hub findings | network, DNS and auth fields via aliases; unrecognized objects kept raw-only |
| Windows EVTX (`import-evtx`) | binary `.evtx` (Security, Sysmon and other channels) rebuilt as Windows event JSON | mapped through the JSON connector; network/DNS events map, logon/process/account events kept raw-only |

Events store verdict/action, rule id/name, app/app_category, user_name,
file_hash/file_name/mime_type, TLS fields, auth_result/error_msg,
flow/conn fields, byte/packet counts, zones/NAT, threat/severity and `raw_line`.
The FTS index covers IPs, hosts, URI, user agent, DNS answers, TLS/JA3/cert
fields, raw line, rule, threat, file name/hash and user; indexes cover verdict,
app, rule, user, file hash, destination, port, protocol and time. Schema v4 is
created or migrated automatically (with a pre-migration backup).

## Zeek logs & hunts

Import Zeek TSV logs (raw or .gz, a single file or a whole directory,
recursively). Supported log types: `conn`, `dns`, `http`, `ssl`, `files`,
`smb_files`, `kerberos`, `ntlm`, `notice`, `weird`; asset logs `known_hosts`,
`known_services` and `software` update the tenant inventory. Unsupported log
types are skipped with a note.

```sh
# import a directory of zeek logs as an events dataset
th import-zeek C:\zeek\logs -t acme -l zeek-jan1

# run hunts over the most recent events dataset (or pick one with -l <label>)
th hunt beaconing -t acme          # regular-interval check-ins to one host
th hunt fft-beacons -t acme        # spectral beacon detection (survives jitter)
th hunt long-conns -t acme         # connections open for hours (default >= 1h)
th hunt volume -t acme             # hosts moving the most bytes, vs median
th hunt dnstunnel -t acme          # tunneling / DGA per base domain
th hunt dns-clusters -t acme       # cluster the weird qnames for triage
th hunt tls-weak -t acme           # external TLS with legacy versions or self-signed certs
th hunt tls-nonstd-port -t acme    # TLS on ports not normally used for it (T1571)
th hunt http-nonstd-port -t acme   # external HTTP on ports not normally used for it (T1571)
th hunt http-encoded-uri -t acme   # base64-shaped payloads in URL paths and query strings (T1132.001)
th hunt ml-anomaly -t acme         # hosts that fit the population worst
th hunt ensemble -t acme           # all detectors merged into one queue

# every hunt supports --json and --limit, plus per-hunt tuning:
th hunt beaconing -t acme --min-conns 10 --max-cv 0.1 --min-interval 30s
th hunt long-conns -t acme --min-duration 2h
th hunt volume -t acme --by dst
th hunt dnstunnel -t acme --min-conns 50

# known-bad indicators (domain, IP, CIDR or SHA-256 hash) cross-checked against DNS baselines and events
th intel-add 203.0.113.66 -t acme --note "feed or ticket"
th intel-add 3f786850e387550fdab836ed7e6dc881de23001b7b1b8a3f7c6f5c4e3d2b1a0c -t acme --note "known file hash"
th intel-import feed.txt -t acme
th intel-list -t acme
th hunt intel -t acme -l zeek-test
th hunt file-intel -t acme -l zeek-test
th intel-remove --id 1 -t acme

# behavior indicators: a hunt with fixed parameters, description and references
th iob-add -t acme --name "beaconing 60s T1071" --hunt beaconing --params '{"min-conns":10}' --description "periodic C2 beaconing" --ref T1071
th iob-list -t acme
th iob-eval -t acme -l zeek-test
th iob-export -t acme iobs.stix.json
th iob-import -t acme iobs.stix.json
th iob-remove -t acme --id 1

# tenant suppression rules and per-hunt severity thresholds
th suppress -t acme --hunt beaconing --pattern 203.0.113.66 --note "known fixture"
th suppressions -t acme
th unsuppress -t acme --id 1
th threshold-set beaconing 60 -t acme
th thresholds -t acme
th threshold-remove beaconing -t acme

# analyst feedback: re-score matching findings (confirmed +10, false positive halves, needs-follow-up unchanged)
th feedback-set 203.0.113.66 -t acme --hunt beaconing --verdict confirmed --note "known C2"
th feedback -t acme
th feedback-remove --id 1 -t acme

# local disposition quality: confirm/false-positive rates, advisory tuning suggestions and weekly digest
th quality -t acme
th quality -t acme --days 30 --json

# cross-detector correlation: entities flagged by 2+ independent detectors in one dataset, with event activity timeline
th correlate -t acme -l zeek-test
th correlate -t acme --entity 10.0.0.5 --json

# ATT&CK coverage map: techniques covered, blind (logs absent) or untested, with evidence vs inference basis
th attack-coverage -t acme -l zeek-test
th attack-coverage -t acme --json

# scheduled hunts (same table the dashboard timer runs)
th schedule-add beaconing --every 60 -l zeek-test -t acme
th schedule-list -t acme
th schedule-run --id 1 -t acme
th schedule-runs --id 1 --limit 10 -t acme
th schedule-remove --id 1 -t acme

# operability: verified backup, restore with smoke checks, health report, staging cleanup
th backup ~/venatic-backup.db --db ~/.threathunt/threathunt.db
th restore ~/venatic-backup.db --db ~/.threathunt/threathunt.db --force
th doctor [--json]
th cleanup-stage --older-than 24 --dry-run

# raw event search (newest first; src/dst/port/proto are exact, text is substring;
# 3+ character text searches use the FTS5 trigram index; shorter terms use LIKE;
# SIEM events keep their original log line, searchable via -q and exported in --csv)
th events -t acme -l zeek-test --src 10.0.0.5 --proto tcp
th events -t acme -q 203.0.113.66
th events -t acme --port 443 --from 2026-10-31T10:00:00Z --to 2026-10-31T11:00:00Z
th events -t acme -q example.com --limit 20 --json
th events -t acme --proto tcp --csv events.csv # all matching rows; an explicit --limit caps the export

# evidence packs for a finding or the current triage queue (md, html, json, or ipynb)
# JSON includes a run manifest (dataset id, hunt versions, thresholds, suppressions, feedback, filters)
# ipynb is a ready-to-run, read-only Jupyter pivot seed pinned to the tenant/dataset and context
th evidence -t acme -l zeek-test --hunt beaconing --subject 203.0.113.66 --detail "beacon to 203.0.113.66:443" --score 70 --raw 5 --format md
th evidence -t acme --kind queue --format json --raw 3 --out queue-evidence.json
th evidence -t acme -l zeek-test --hunt beaconing --subject 203.0.113.66 --score 70 --raw 5 --format ipynb --out pivot.ipynb
```

Scores are 0-100 and are triage aids, not verdicts: beaconing blends interval
regularity (CV of gaps between connections), payload-size regularity, and
connection count; DNS tunneling blends unique-subdomain count, label entropy,
NXDOMAIN ratio, and TXT share (reverse-lookup `.arpa` zones are excluded).
Always verify a candidate before escalating.

## Hunts (48 built-in)

| Family | Hunts |
|---|---|
| Traffic (11) | `beaconing`, `fft-beacons`, `long-conns`, `volume`, `transfer`, `exfil`, `resp-outlier`, `pcr`, `ingress`, `tls-weak`, `tls-nonstd-port` |
| DNS (6) | `dnstunnel`, `dns-clusters`, `ddns-c2`, `dga`, `dns-lookalike`, `fast-flux` |
| Host (2) | `lateral`, `scan` |
| Web (4) | `web`, `rare-uri`, `http-nonstd-port`, `http-encoded-uri` |
| Auth (4) | `auth-brute`, `auth-spray`, `cloud-control`, `impossible-travel` |
| Policy (2) | `policy`, `misconfig` |
| Network (6) | `deny-spike`, `exfil-app`, `policy-anomaly`, `smb-lateral`, `network-auth`, `tls-anomaly` |
| Intel (2) | `intel`, `file-intel` |
| Coverage (7) | `gaps`, `coverage`, `chokepoints`, `inventory`, `drift`, `peers`, `epochs` |
| ML (3) | `ml-anomaly`, `ml-lines`, `iso-forest` |
| Triage (1) | `ensemble` |

Run any hunt with `venatic hunt <name> -t <tenant> [-l <dataset>]`; `--json`
and `--limit` work everywhere, and hunt-specific flags are shown in `venatic
hunt --help` (for example `--min-denies`/`--min-ports`, `--min-bytes`/`--ratio`,
`--min-targets` and `--min-fails`).

## Hunt catalog

Hunt ids, labels, families, dataset requirements, model requirements,
threshold/suppression/scheduler capabilities and UI render keys live in
`src/huntcatalog.ts`. CLI `th hunt <name>` choices, `/api/hunts` readiness,
`/api/hunt-catalog`, dashboard selectors and run-all section rendering all
read from that registry, so adding a hunt does not require editing duplicated
id lists in the CLI or app; an executor/renderer still has to exist before it
can run. Contract tests fail if the registry, CLI choices, server catalog or
UI render keys drift.

### Local hunt modules

Operators can add extra hunts without forking by pointing
`THREATHUNT_MODULE_DIR` at a directory of small JavaScript modules (opt-in;
unset means built-in catalog only). Modules get a read-only SQLite connection
and must return `{ subject, score, detail }` findings; their metadata is
validated and they must not reuse a built-in hunt id. Modules are trusted
local code running in-process - not a sandbox - and connectors are not part of
this surface. See [docs/EXTENSIONS.md](docs/EXTENSIONS.md) for the contract,
install layout and safety boundary.

## Machine learning hunts

Statistical hunts (`fft-beacons`, `dns-clusters`) are pure TypeScript. The
neural hunt (`ml-anomaly`) trains a small autoencoder on per-host behavioral
profiles (connection counts, distinct peers/ports, byte volumes, protocol
shares, night activity) and flags hosts the population model reconstructs
worst, showing the features that deviate most:

```sh
th ml-train -t acme -l zeek-jan1    # ~30+ hosts needed; seconds on CPU
th hunt ml-anomaly -t acme          # score hosts against the trained model
```

For SIEM log lines, a second per-tenant model learns the normal shape of each
event's retained original log line (`events.raw_line`, timestamps stripped)
with BPE tokenization and a Conv1D autoencoder, then ranks lines it reconstructs
worst and shows the tokens driving the score:

```sh
th ml-train-lines -t acme -l fw-jan1   # 20+ retained SIEM raw lines needed
th hunt ml-lines -t acme               # log lines that fit the model worst
```

For encrypted traffic, a protocol-prefix classifier models the first 16 payload
bytes as 128 binary features (Hoelzer's approach): each prefix is a labeled
class, and the neural net flags prefixes whose best-class confidence falls
below the threshold. Capture prefixes with the included Zeek script
(`scripts/classify-prefix.zeek`, which logs `classify_prefix` ahead of your
local Zeek config), import the resulting log, train, then scan:

```sh
th import-prefixes classify_prefix.log -t acme -l sensor1
th ml-train-proto -t acme -l sensor1     # 12+ labeled prefixes, at least 2 classes
th proto-scan -t acme -l sensor1 --min-confidence 0.95 --limit 25
```

Labeled CSV (`prefix,label`, hex prefixes) works too, and both Zeek logs and
CSV files may be gzip-compressed (`.log.gz` / `.csv.gz`). A prefix scan is
explainable: it reports the predicted class and confidence for the lowest-
confidence prefixes, and `--json` emits the same rows for scripting.

Models are per-tenant (`<db-dir>/models/<tenant>.json`,
`<tenant>-lines.json`, and `<tenant>-proto.json`) and are retrained by running
the matching `ml-train` command again. The dashboard's Model status table
shows each model as not trained, trained, or stale (its training dataset was
deleted or re-imported after training); `th models -t acme [--json]` and
`GET /api/models?tenant=X` return the same status as text or JSON. `ensemble` merges every detector's output into one
ranked triage queue - a host flagged by multiple independent detectors ranks
correspondingly higher. Techniques follow David Hoelzer's public threat-
hunting work (see `docs/ML-RESEARCH.md`).

## SIEM CSV exports (`import-siem`)

Many SIEMs export raw events as a wrapper CSV where one column (`Raw Event
Log`) contains the original log line. Venatic parses those rows directly:

- **FortiOS** KV lines: `type=traffic` (src/dst IP+port, proto, duration,
  bytes), `type=utm subtype=dns` (qname, qtype, rcode), and webfilter rows
  (`type=utm subtype=webfilter` or legacy `type=webfilter`: hostname, url,
  HTTP method, user agent, src/dst, zones). The KV tokenizer survives
  malformed quotes seen in real exports; timestamps use the export's
  `date`/`time`/`tz` fields.
- **IIS / W3C** lines (detected by the `IISWebLog` marker): method, URI,
  status, user agent, cs-host, bytes, time-taken.

```sh
th import-siem export.csv -t acme -l fortigate-week42
```

Rows that are empty or carry an unsupported log type are counted and
reported, never fatal. Empty `Raw Event Log` rows are skipped; unsupported
raw lines are retained as raw-only events (their timestamp is extracted when
the line carries one). Mapped and raw-only rows both keep the original log
line in `events.raw_line` - searchable through `th events -q` / the dashboard
text search, included in CSV exports, and used by the log-line model. Note: SIEM exports are often capped
(e.g. 10,000 rows) - check the export footer before drawing conclusions.

## JSON, syslog and EVTX connectors (`import-json`, `import-syslog`, `import-evtx`)

```sh
th import-json events.ndjson -t acme -l win-jan1
th import-syslog fw.log.gz -t acme -l fw-jan1
th import-evtx Security.evtx -t acme -l sec-jan1
```

- **JSON** (`.json`, `.jsonl`, `.ndjson`, optionally `.gz`): streams top-level
  arrays, `{records/events/value/data/items:[...]}` envelopes, or one JSON
  object per line. Records are mapped from a normalized event schema (with
  aliases) and common exports: Windows/Sysmon events (`Event.System` +
  `EventData`, including network EventID 3, DNS EventID 22 answers, and
  process lines retained raw-only), AWS CloudTrail, Microsoft 365/Azure
  (Entra ID sign-in logs and O365 Unified Audit Log `CreationDate` records),
  GCP Cloud Audit Logs (`protoPayload.requestMetadata.callerIp`, `entries`
  envelopes), Cloudflare Logpush requests, and AWS Security Hub `Findings`
  envelopes. Unrecognized objects are kept as raw-only events.
- **Syslog** (optionally `.gz`): RFC 3164 and RFC 5424 frames (structured
  data preserved), then inner parsers for FortiOS KV (traffic/UTM), IIS/W3C,
  pfSense `filterlog`, Cisco ASA 302013-302016 build/teardown rows (zones,
  duration, bytes), Palo Alto PAN-OS TRAFFIC/THREAT CSV, Juniper SRX RT_FLOW
  (structured or text sessions), and Check Point (CEF or key/value fields).
  Unrecognized syslog lines are retained raw-only with the frame timestamp.
- **EVTX** (`.evtx`, detected by extension or file magic): binary Windows
  Event Logs (Security, Sysmon and other channels). Each record is rebuilt as
  Windows event JSON (`Event.System` + `EventData`) and mapped through the JSON
  connector rules, so network/DNS events map to event columns while logon,
  process and account events are retained raw-only. Field values of `-` are
  treated as empty placeholders. Unreadable/truncated files fail with a clear
  parse error.
- All three connectors report row and skipped counts, stream large files, and
  keep the original line/JSON object in `events.raw_line` (searchable,
  exportable, usable by the log-line model). All are also auto-detected by the
  dashboard Import panel and `POST /api/import`.

## CSV format

Headered CSV with a hostname column and an optional query-count column.
Columns are auto-detected from common names:

- hostname: `hostname`, `host`, `domain`, `query`, `dns_query`, `dnsquery`, `name`, `fqdn`
- count: `count`, `counts`, `queries`, `query_count`, `querycount`, `hits`, `requests`, `request_count`, `total`, `total_queries`

Overrides for odd exports: `--host-col <name>`, `--count-col <name>`,
`--no-header` (treats column 1 as host, column 2 as count). Hostnames are
normalized before diffing (lowercase, trim, trailing dot stripped), so
`Example.COM.` and `example.com` are the same host. Duplicate rows within one
file have their counts summed. `--limit <n>` on `diff` controls terminal
truncation only.

## Diff output

- **NEW**: hostnames in the incoming set that were never in the baseline (the
  main hunting signal: C2, DGA, lookalike, exfil domains)
- **REMOVED**: baseline hostnames gone from the incoming set (torn-down infra,
  or a data collection problem)
- **CHANGED**: present in both but query count moved (beaconing spikes)

For event datasets the same diff groups rows by destination - `dst_host` when
the event carries one, otherwise `dst_ip` - and counts events per destination.
Mixed DNS/event pairs are rejected; `--file` still compares against a DNS
baseline, and `--latest` picks the newest DNS baseline.

CSV export columns: `type,hostname,count_baseline,count_incoming` for DNS; the
second column is `destination` for event datasets.

## Dashboard (`venatic serve`)

A local web UI over the same engine - nothing leaves your machine (binds to
127.0.0.1 only):

```sh
th serve          # opens http://127.0.0.1:8422 in your browser
th serve --port 9000 --no-open
```

- local hardening: Host allowlist, cross-origin write rejection (Origin and
  `Sec-Fetch-Site`), hashed-script CSP and security headers, 2 MB JSON body
  cap, 50 MB inventory file cap, strict staging names/caps, and an optional
  shared password (`th serve --password` or `VENATIC_PASSWORD`, sent by the UI
  as `x-venatic-token`); the threat model and residual risks are in
  `docs/SECURITY.md`

- the Overview tab is the landing view: a 3-step next-action guide (Import
data -> Run hunts -> Triage findings), recent all-hunts and schedule runs,
dataset/model/note health and quick links to the main work areas; it updates
after run-all, notes, imports and schedule runs, and empty hunt queues link
back to it
- navigation is grouped into four workspaces below the Overview landing view:
  Triage (Hunts & queue, Finding evidence), Investigate (Events, Network &
  hosts, Baseline diff, Hunting book), Environment (Learning, Coverage &
  inventory, Intel, Triage rules), and Operations (Data & models,
  Schedules, Diagnostics); every view keeps its `#tab=...` deep link and old links
  continue to work
- accessibility: skip link, focus-visible rings, explicit labels on selects
  and action columns, landmark-preserving view tabs, keyboard-scrollable
  table regions, chart role/fallback text, and a 390px mobile layout audit;
  the audit checklist and axe results live in `docs/ACCESSIBILITY.md`
- the context bar stays on every tab with tenant, active events dataset,
  model readiness, last hunt run and schedule status; changing tenant or
  dataset there updates the event dataset pickers across tabs (protocol-prefix
  and two-dataset diff pickers stay independent). Tenant, tab and active
  dataset are kept in the URL hash, and filters plus last-run summaries are
  kept in localStorage, so reload and browser back/forward restore the view
- pick a tenant on Data & models: one Import panel accepts a server path or
  browser files/folder, auto-detects the source kind from the contents,
  previews parsed row/skip counts and replacement status before importing, and
  offers a Try a sample dataset action and a Load demo tenant action (the
  offline demo tenant has synthetic beacon/long-connection events plus two DNS
  baselines for the full import -> run -> triage -> note -> schedule -> report
  loop); the Overview start guide also offers the demo loader when empty; the
  pane is split into anchored Import / Search / Models / Datasets sections
  (`#tab=data&sec=...`). Browse
  and remove stored datasets, train the host, log-line, and protocol-prefix
  models and see which models are trained or stale, scan prefix anomalies,
  and search raw event rows on the Investigate -> Events view
  (source/destination IP, destination port, protocol, an inclusive local-time
  window and free-text across IPs, host, URI, user agent, DNS answers and raw
  SIEM log lines; the table pages 200 matches at a time with total counts and
  download CSV exports all matches), run baseline diffs
  (DNS names or event destinations) with NEW/REMOVED/CHANGED sections and
  server-paged host tables (100 rows per page)
- run all hunts over any events dataset (hunts whose model is untrained or
  stale are skipped with a visible reason); beaconing and DNS-tunnel
  candidates get score bars, volume gets a chart of the top talkers, DNS
  clustering gets a PCA scatter, ensemble gets one merged queue; the Intel
  tab manages known-bad indicators (atomic IOCs) and scans DNS baselines or
  event traffic; tenant behavior indicators bind a hunt, fixed parameters, a
  pattern description and references to the tenant, evaluate with the same
  hunt engine, and tag matching findings in evidence packs; behavior indicators
  export and import as STIX 2.1 bundles with OCA behavior and detection objects
  (CLI `iob-add`, `iob-list`, `iob-eval`, `iob-remove`, `iob-export`,
  `iob-import`, Intel tab Export/Import STIX and JSON API);
  the Triage rules tab manages tenant suppressions, per-hunt severity
  thresholds and analyst feedback; precedence on every run is suppressions
  hide matching findings, feedback adjusts remaining scores, then thresholds
  hide rows below the floor using the adjusted score; each rule row shows how
  many findings it affected on the last Run all hunts on the active dataset;
  analyst feedback rules (confirmed, false positive, or needs follow-up)
  re-score matching findings without hiding them (needs follow-up leaves the
  score unchanged) and are managed from the same tab or the finding evidence
  view; the same tab shows a local disposition quality section (confirm and
  false-positive rates per hunt and subject/pattern, advisory suppression or
  threshold suggestions that are never auto-applied, and a trailing weekly
  digest with open follow-ups); destructive rule, saved-view, note and dataset actions require an
  inline confirmation; clicking investigate on a queue row opens Finding
  evidence with score explanation, matched fields, raw event rows, related
  host context,
  note editing and dispositions, and back to queue restores the filters and
  focuses the same investigate button; both the queue and Finding evidence
  view export Markdown/HTML/JSON/Notebook evidence packs (`export evidence`) with
  counts, thresholds, dispositions, notes and only the selected raw rows (up
  to 50 per finding, queue total 100 - never the whole log); Investigate ->
  Correlation merges findings across detectors by explicit IP/domain entity
  within the active dataset, showing each detector's independent vote and the
  entity's event activity timeline (no combined score, never merged across
  datasets); the Hunting book tab keeps tenant-scoped notes on findings,
  saved triage queue views for the next shift, and named hunt playbooks:
  ordered steps over existing hunts with optional saved views, threshold
  overrides and notes, resumable per events dataset, runnable step by step
  through Run all hunts, and exportable/importable as JSON carrying a
  `venatic.run.v1` manifest; each finding and playbook can also ask the
  configured LLM for one next-step suggestion (previewed with the same
  redaction options, labelled untrusted, never auto-run); the Schedules tab saves
  recurring hunt assignments and shows each run's last result plus recent run
  history; a DB-backed background worker runs imports, training, run-all hunts,
  and scheduled hunts with progress, cancel, retry, timeouts, restart recovery,
  and one-time catch-up for missed schedules, and the Schedules tab lists
  background jobs with their status, paged 30 at a time; Operations ->
  Diagnostics shows schema version, SQLite integrity, row counts, model
  inventory, disk usage, stale staged uploads and a local Activity journal of
  imports, hunts and scheduled runs (durations, row/skip counts, errors;
  nothing leaves the machine); backup, restore and `cleanup-stage` stay local
  CLI commands, and stop the server before restore
- every screen is backed by the same JSON API the CLI uses (`/api/tenants`,
  `/api/datasets`, `/api/diff?tenant=X&from=Y[&to=Z&limit=&offset=]`,
  `/api/hunt?tenant=X&hunt=Y[&label=Z&limit=&offset=]`,
  `/api/events?tenant=X&label=Y[&src=&dst=&port=&proto=&from=&to=&q=&limit=&offset=]`,
  `/api/events-csv?tenant=X&label=Y[&src=&dst=&port=&proto=&from=&to=&q=]`
  (`from`/`to` are inclusive ISO 8601 timestamps with timezone or date-only UTC),
  `/api/hunts?tenant=X&label=Y` (per-hunt dataset compatibility and model
  readiness), `/api/ml-proto-train`, `POST /api/ml-train`, `POST /api/ml-lines-train`,
  `/api/proto-scan?tenant=X&label=Y&threshold=Z&limit=N`, `/api/models?tenant=X`,
  `/api/quality?tenant=X[&days=N]`,
  `/api/correlation?tenant=X[&label=Y&minDetectors=N&entity=Z&limit=N]`,
  `/api/attack-coverage?tenant=X[&label=Y]`,
  `/api/diagnostics`, `/api/activity?tenant=X[&kind=import|hunt|schedule&limit=&offset=]`,
  `/api/schedules`, `POST /api/schedules/run`,
  `/api/schedule-runs?tenant=X&scheduleId=Y[&limit=&offset=]`,
  `/api/jobs?tenant=X[&limit=&offset=]`, `/api/job?tenant=X&id=N`,
  `POST /api/run-all`, `POST /api/jobs/cancel`, `POST /api/jobs/retry`,
  `/api/playbooks`, `POST /api/playbooks`, `POST /api/playbooks/progress`,
  `POST /api/playbooks/export`, `POST /api/playbooks/import`,
  `POST /api/playbooks/delete`, `/api/iobs`, `POST /api/iobs`,
  `POST /api/iobs/evaluate`, `POST /api/iobs/export`, `POST /api/iobs/import`,
  `POST /api/iobs/delete`,
  `POST /api/evidence`) - long imports, training, run-all hunts, and schedule
  runs return `202` with a job id; poll `/api/job` for progress, result, or error.
  Paged endpoints return `{ rows, total, limit, offset }` (`/api/events` returns
  `{ dataset, events, total, limit, offset }`, `/api/diff` includes `limit` and
  `offset`); ensemble findings carry `rows`, `total`, `limit` and `offset`.

Baseline diffs and raw-event search page server-side (100 and 200 rows per
page); both the UI tables and the API report total counts. Ensemble triage
findings page in the browser from up to 500 returned rows, and the Workbench
history tables page 10-30 rows at a time. `download CSV` on Baseline diff and
Events streams the complete result (to disk via the File System Access API when
available, otherwise as a browser download), and the CLI `--csv` export streams
the complete diff.

## Schedules and daemon

`venatic serve` is the foreground process that hosts the dashboard, the job
worker (imports, training, run-all hunts) and the schedule timer. Stop it with
Ctrl+C or SIGTERM; both trigger a graceful shutdown that closes the HTTP server
and database. There is no OS service installer and Venatic does not daemonize
itself. To run it at boot, use the templates in
[docs/SERVICE_TEMPLATES.md](docs/SERVICE_TEMPLATES.md) (Windows Task Scheduler,
systemd, launchd). Keep the process supervised and stop it before running
`venatic restore`.

Schedules are at-least-once: each timer tick enqueues every due schedule
(ordered by due time, capped at 50 per tick) with at most one active job per
schedule. Missed runs during downtime are caught up rather than silently
skipped.

## Security model

Venatic binds the dashboard to loopback (`127.0.0.1`) only and keeps findings
local. The local server has a Host allowlist, cross-origin write rejection
(`Origin` and `Sec-Fetch-Site`), a hashed-script CSP and security headers, a
2 MB JSON body cap, a 50 MB inventory file cap, strict staging name/cap
validation, and an optional shared password (`--password` or
`VENATIC_PASSWORD`, sent as `x-venatic-token`). The optional LLM briefing and
next-step suggestions require explicit configuration and refuse remote
endpoints unless `THREATHUNT_LLM_ALLOW_REMOTE=1` is set. Local hunt modules are
trusted in-process code, not a sandbox; see [docs/SECURITY.md](docs/SECURITY.md)
and [docs/EXTENSIONS.md](docs/EXTENSIONS.md).

## Upgrade, rollback and troubleshooting

- **Upgrade:** `openDb` detects an older schema and writes a verified
  pre-migration backup next to the database
  (`<db>.backup-v<N>-<timestamp>`, keeping the 3 newest) before migrating.
  Manual checkpoints: `venatic backup <file>`, then `venatic doctor` after the
  upgrade. Full steps: [docs/QUICKSTART.md](docs/QUICKSTART.md).
- **Rollback:** stop the server, restore the pre-upgrade backup with
  `venatic restore <file> --force`, install the previous tarball, and run
  `venatic doctor`. Restore refuses a database that has open handles (including
  a live dashboard server); close all connections first.
- **Troubleshooting:** `node --version` must be >= 22.13; if port 8422 is busy
  use `venatic serve --port 8423`; check the import report for skipped/raw-only
  rows; `venatic doctor` reports schema, SQLite integrity, models, disk and
  staging usage. See [docs/QUICKSTART.md](docs/QUICKSTART.md) for more.

### Optional LLM briefing

The dashboard Briefing button first shows a preview of the exact prompt that
would be sent to an OpenAI-compatible chat completions endpoint: only `hunt`,
`subject`, `score` and `detail` from the first 100 triage-queue rows, with
options to mask IPv4 addresses or omit detail text. Nothing is sent until you
click Send, and the result is labelled as an untrusted suggestion to verify
against raw events. It is disabled unless `THREATHUNT_LLM_URL` points at an OpenAI-compatible API:
either a base URI such as `http://127.0.0.1:<port>/v1` or a full
`/v1/chat/completions` endpoint. `THREATHUNT_LLM_MODEL` is optional; if unset,
Venatic discovers the first model id from the endpoint's `/models` route.
`THREATHUNT_LLM_API_KEY` is optional and sent as a Bearer token. The same
values can be passed to `venatic serve` as `--llm-url`, `--llm-model` and
`--llm-api-key`. By default the endpoint must be loopback (`localhost`,
`127.0.0.1`, or `::1`) so findings stay on the machine. To send findings JSON
to a remote endpoint, explicitly set `THREATHUNT_LLM_ALLOW_REMOTE=1`; only do
that when you intend findings to leave the machine. Requests time out after 120 seconds. The same boundary powers the
Suggest next step action on Finding evidence and on hunting-book playbooks,
which sends only the finding or the playbook steps (after allowlisting, IPv4
masking and optional detail/note omission), previews the exact prompt first,
and renders the reply as an untrusted suggestion that never runs anything.
`npm run eval:brief` grades a configured model against a synthetic
analyst-written reference (`docs/BRIEFING_EVAL.md`).

## Development

```sh
npm run check                       # tsc --noEmit, unit/HTTP tests, build + web asset copy
npm test                            # tests only
npm run bench:events                # default 1,000,000 rows; ~117s on the reference machine
npm run bench:events -- --rows 100000 --runs 10   # quick query-plan/search fixture
npm run eval:brief                  # requires a configured loopback LLM
```

`npm run check` is the single verification command. The GitHub Actions workflow
in `.github/workflows/ci.yml` runs the same command on pushes and pull requests
using only the synthetic fixtures committed in this repository. On the
reference machine (Node v26.12.1, 2026-12-22) the 1,000,000-row import improved
from 352.1s baseline to about 119s (116.5s and 118.9s across two runs) with the
bulk import path; current search/query-plan benchmarks live in
[docs/BENCHMARKS.md](docs/BENCHMARKS.md).

Release notes: GitHub Releases are auto-generated from commits - never edit
them by hand. [CHANGELOG.md](CHANGELOG.md) is curated from shipped commits only.
