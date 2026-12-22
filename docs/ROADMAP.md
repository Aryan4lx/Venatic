# venatic - next roadmap

Status: planning snapshot, 2026-12-17. P0 stabilization is complete except the
CI run on the remote, which needs a push. This document defines the goal,
current audit, and prioritized next work. `docs/PLAN.md` remains the shipped-phase
history.

## 1. Goal and boundaries

**Goal:** a local-first threat-hunting workbench that lets one SOC analyst turn
raw customer logs into trustworthy, evidence-backed triage decisions quickly,
repeat that work on a schedule, and never send data off the machine.

The tool is not a SIEM, an EDR, a real-time NDR, or an autonomous responder. It
wins when the analyst gets to the few findings worth opening faster, understands
why each finding fired, can prove it from raw events, and records what happened.

### Product principles

1. **Evidence over verdict.** A score is a lead. Every finding must expose the
   fields and events behind it.
2. **Local and honest.** No telemetry, no hidden network calls, honest caps,
   empty states, and model status. Opt-in LLM help is clearly labeled and local
   by default.
3. **One analyst, one flow.** Import -> hunt -> triage -> investigate -> record
   -> repeat. Every screen should visibly support that loop.
4. **Deterministic depth, not detector sprawl.** New hunts need an explanation,
   a fixture, and an evaluation result; detector count is not the goal.
5. **Operable on one machine.** SQLite + Node, no service dependencies, usable
   offline, recoverable, and fast enough on realistic log windows.

### Success signals (local only, no telemetry)

- Fresh database to first ranked queue in under 5 minutes with bundled sample
  data, and under 2 minutes for a 1M-row local dataset on a normal laptop.
- Every finding has a reachable evidence path and a one-action disposition.
- A triaged queue session can be saved, reopened, and exported as an evidence
  pack without copying data out of the tool by hand.
- Scheduled hunts run on time, survive restarts, and show run history and
  failures without blocking the dashboard.
- Automated checks pass on every change; no large uncommitted worktree.

## 2. Current state (evidence from the audit)

Shipped and useful: multi-tenant SQLite storage, Zeek/SIEM/IIS/PCAP/inventory
inputs, 30+ hunts, ensemble queue, thresholds/suppressions/feedback, intel,
hunting book, scheduler, network map, coverage, model status, raw-event search
and CSV exports, optional LLM briefing.

Audit snapshot:

- `npm test`: 304 passed, 0 failed. `npx tsc --noEmit`: clean.
- Working tree: 47 uncommitted entries (20 modified files, +4148/-451, plus 27
  untracked files). This is the largest immediate delivery risk.
- UI: 10 flat tabs, 178 KB initial HTML, 2878-line single-file `app.html`.
  Data & models has 7 forms and 9 sections; Allow-list has 3 forms. The shell
  has no URL routing/deep links and only persists tenant in `localStorage`.
- Run all hunts makes two intentional 400 requests for untrained ML hunts,
  which shows up as raw browser console errors instead of a clean "needs
  training" state.
- Hunt lists and index positions are duplicated in `app.html` (run-all,
  schedules, thresholds, suppression selectors) and server/CLI code. Adding a
  hunt is an edit in many places.
- Tests exist, but there is no combined `check` script, no CI config, and no
  committed browser test suite at the time of this audit.
- Briefing calls an arbitrary `THREATHUNT_LLM_URL`, but its UI help says
  "nothing leaves the machine except the findings JSON itself". That wording,
  the env vars, and the feature are not documented in README/PRODUCT, and the
  network boundary violates the strict local-only guardrail unless explicitly
  designed and disclosed.
- Storage/search is SQLite single-process. Events have useful indexes, but raw
  text search uses substring scans, and import/training/hunt work runs in the
  HTTP process with no job queue, progress, or cancellation.
- `docs/PLAN.md` still labels Phase 2 "in progress" and does not cover the
  latest export/briefing work.

## 3. Prioritized roadmap

Priority: P0 before next feature work; P1 core product value; P2 scale and
quality; P3 only after the core loop is strong. Effort: S = 1 session,
M = a few sessions, L = multi-session.

### P0 - Stabilize and make the product truthful

- [x] **P0.1 Commit the current worktree in coherent slices.** Group by feature
  (hunts/imports, triage rules, book/schedules, models, exports, briefing,
  docs) and commit each after a check. Acceptance: clean `git status` except
  intentional scratch; every commit passes tests/tsc.
- [x] **P0.2 Fix briefing boundary and copy.** Decide whether briefing is
  local-only (default allow only loopback URL, explicit flag for remote
  endpoints) and replace "nothing leaves the machine except findings JSON"
  with an accurate statement. Document `THREATHUNT_LLM_URL`/`MODEL` in README.
  Acceptance: privacy test rejects non-loopback endpoints unless explicitly
  opted in; UI help and README match behavior.
- [x] **P0.3 Make run-all readiness-driven.** Ask the server which hunts are
  ready (model trained, dataset kind compatible), render "training needed" /
  "skipped: needs model" without HTTP 400 noise, and show per-hunt progress.
  Acceptance: zero console/network 4xx during a normal run-all on the seeded
  fixture; skipped reasons visible.
- [x] **P0.4 Add one verification command and CI.** `npm run check` runs
  `tsc --noEmit`, tests, and build/web-assets verification. CI workflow on the
  public repo runs it on Node 22 with synthetic fixtures only; pushed and green
  on main. Acceptance: fresh checkout passes one command; CI green.
- [x] **P0.5 Repair plan/docs drift.** Keep `docs/PLAN.md` shipped history,
  link this roadmap from README, document recent exports/briefing, and keep
  public-safe design tokens in committed docs (no secrets or private paths).

### P1 - The analyst loop: goal-reaching ease of use

- [x] **P1.1 Global context bar.** Show tenant, active dataset, model
  readiness, and last hunt/schedule state persistently; persist active dataset
  and filters in URL hash/localStorage; make every tab use the same context.
  Acceptance: reload/back/forward restores tenant + dataset + tab; one click
  changes context everywhere.
- [x] **P1.2 Start / Overview workspace.** New landing view with a 3-step
  next-action guide (Import -> Run hunts -> Triage), recent runs, dataset
  health, unread/notes count, and quick links. Replace the empty "run all hunts
  to triage" dead end with a guided start.
- [x] **P1.3 Reduce navigation fragmentation.** Reorganize the 10 flat tabs
  into 4 workspaces: Triage (queue + detectors), Investigate (events, host,
  network, diff, book), Environment (learning, coverage, inventory, intel,
  rules), Operations (data & models, schedules, settings). Keep deep links to
  every existing view. Acceptance: no capability removed; every old view has an
  address; keyboard tab order stays coherent.
- [x] **P1.4 Investigation workspace.** Clicking a finding opens a single
  evidence view: score explanation, matched fields, raw events, related
  host/network context, note, and disposition (confirm / false positive /
  needs follow-up) in one place. Acceptance: one flow records a note and
  feedback and returns to queue without losing filters.
- [x] **P1.5 Evidence/report export.** Export a triage queue or finding as
  Markdown/HTML/JSON evidence pack with counts, thresholds, dispositions, notes,
  and selected raw rows; include explicitly chosen snippets, not entire logs.
  Keep raw exports streaming CSV for large data. Shipped via CLI `th evidence`,
  `POST /api/evidence`, and the dashboard queue/finding export controls.
- [x] **P1.6 Data onboarding simplification.** One import entry with source
  detection, preview, row/skip counts, replace confirmation, and a bundled
  "try a sample dataset" action. Split the overloaded Data & models pane into
  Import / Search / Models / Datasets sections with anchors. Shipped via the
  unified Data & models import panel, `POST /api/import-preview`,
  auto-detect `POST /api/import`, and `POST /api/import-sample`.
- [x] **P1.7 Clarify triage rules.** Rename/split Allow-list into clearly
  scoped Suppressions, Thresholds, and Feedback; explain precedence and show
  affected counts. Make destructive actions (delete view/rule/dataset) confirm
  and disable when nothing is selected.
- [x] **P1.8 Accessibility and mobile pass.** Automated axe plus manual keyboard
  flow and 390px viewport audit: accessible names, focus visibility/order,
  table semantics, mobile navigation for 10+ destinations, touch targets,
  sticky context, and chart/table fallback text. Acceptance: audit checklist
  attached to the change with no critical violations. Shipped with axe-core
  4.10.3 showing 0 violations at 1440x1000 and 390x844, skip link, labelled
  controls, landmark/tablist fixes, keyboard-scrollable table regions, touch
  targets, chart fallbacks, and the checklist in `docs/ACCESSIBILITY.md`.
- [x] **P1.9 Deterministic sample and first-run experience.** Ship synthetic
  sample data and a "load demo tenant" button; verify the whole import -> run
  all -> triage -> note -> schedule -> report loop offline. Shipped via
  `POST /api/demo-tenant`, the Load demo tenant buttons on Overview and Data &
  models, and `seedDemoTenant` with synthetic events plus two DNS baselines.

### P2 - Architecture for scale and longevity

- [x] **P2.1 Hunt catalog as single source of truth.** Add a typed hunt
  registry (id, label, family, purpose, dataset kinds, options/help, required
  model, supports thresholds/suppressions/schedules, renderer key, default
  severity). Generate/validate CLI whitelist, HTTP catalog endpoint, UI lists,
  and selectors from it. Remove hardcoded duplicated hunt arrays and index
  coupling in `app.html`. Acceptance: adding a test hunt appears in CLI/API/UI
  from one registry edit; contract test fails on drift.
- [x] **P2.2 Shared API and finding contracts.** Typed request/response shapes
  and a uniform `{ error, code, details? }` envelope; one Finding shape with
  evidence references and detector version. Share CSV column lists between
  server, CLI, and UI instead of duplicating them. Acceptance: typecheck plus
  contract tests for every route; no drift test failures. Shipped in
  `src/contracts.ts` with route drift/probe tests in `src/test/contracts.test.ts`.
- [x] **P2.3 Background jobs and persistent scheduler.** DB-backed job table
  plus a worker/child process for imports, training, run-all, and scheduled
  hunts; progress, cancel, retry, timeout, and restart recovery. Catch-up policy
  for missed schedules. Acceptance: a long training/import never blocks HTTP;
  server restart resumes or reports jobs honestly. Shipped in `src/jobs.ts`,
  `src/jobmanager.ts`, `src/jobops.ts`, `src/jobworker.ts`; the dashboard
  Schedules tab shows background job progress, cancel/retry, and run history.
- [x] **P2.4 Storage search and query plan.** Add schema version migrations,
  FTS5 (or equivalent SQLite search index) for raw event text, indexes for
  dst-only queries and common filters, and dataset retention/cleanup. Add
  100k/1M-row fixtures and measure query plans. Acceptance: raw search does
  not full-scan for normal words; benchmarks recorded. Shipped with
  `PRAGMA user_version` migrations (`SCHEMA_VERSION = 2`), FTS5 trigram index
  `events_fts` with sync triggers and migration rebuild, dst/src/port/proto
  indexes, `th cleanup` / `cleanupDatasets`, `scripts/bench-events.ts`, and
  recorded 100k/1M results in `docs/BENCHMARKS.md`.
- [x] **P2.5 Server-side pagination/streaming everywhere.** Raw events, diffs,
  findings, and history return bounded pages with total counts; UI uses paging
  or virtual lists; exports stream without loading everything into browser
  memory. Keep CLI `--json/--csv` full where documented. Shipped with paged
  `/api/events`, `/api/diff`, `/api/hunt` ensemble findings, `/api/jobs`, and
  `/api/schedule-runs`; UI paging for queue, events, diffs, job/schedule
  history, and streamed CSV downloads via File System Access with Blob fallback.
- [x] **P2.6 Operability: backup, restore, doctor.** CLI commands for DB
  backup/restore, integrity check, model inventory, disk usage, and staging
  cleanup; dashboard diagnostics panel. Acceptance: restore of a backup passes
  smoke checks; doctor reports schema version, DB path, model status, counts.
  Shipped with `venatic backup <file>`, `restore <file>`, `doctor`, and
  `cleanup-stage` in `src/index.ts` over `src/operability.ts` +
  `src/staging.ts`, `GET /api/diagnostics` (contract-listed), and the
  Operations -> Diagnostics panel; restore validates the file, swaps safely
  with `--force`, and opens the restored DB through `openDb` +
  `doctorReport` as its smoke check.
- [x] **P2.7 Frontend source split without a framework.** Split the 2878-line
  `app.html` source into view modules/partials compiled by the existing plain
  Node asset script into the same single served HTML (or a tiny static module
  loader) and add DOM smoke tests. No new runtime framework; preserve one-file
  air-gapped deployment and design tokens. Shipped as 14 HTML view partials
  and 19 ordered JS source files under `src/web/app/` assembled by
  `src/web/app-assembler.ts`; the server serves the assembled page in dev and
  `scripts/web-assets.mjs` writes the same single `dist/web/app.html` for
  deployment; `src/test/dom-smoke.test.ts` guards unique IDs, tab/pane wiring,
  script parsing, and the assembled route.
- [x] **P2.8 Local metrics and observability.** Record hunt/import durations,
  row counts, skipped rows, errors, and schedule outcomes locally; surface a
  Diagnostics/Activity view. Never send telemetry. Acceptance: every failure
  has a visible path and actionable message. Shipped with the local
  `activity_log` journal (`src/activity.ts`, capped at 1000 rows per tenant),
  instrumentation for CLI/web imports, `huntPayload`, schedules and external
  schedule failures, `GET /api/activity` (contract-listed, tenant/kind filters
  and paging), structured skipped row counts across CSV/SIEM/Zeek/prefix
  imports, and the Activity table under Operations -> Diagnostics.
- [x] **P2.9 Security hardening review.** Threat model localhost server:
  password/token flow, CSP/security headers, upload limits, path handling,
  CSRF, request size caps, dependency audit. Acceptance: written threat model
  and tests for auth/host/size boundaries. Done: `docs/SECURITY.md`, Host and
  Origin/Sec-Fetch-Site write guards, hashed-script CSP + security headers,
  2 MB JSON cap, bounded streaming request bodies, 50 MB inventory file cap,
  staging name/cap checks, `csv-parse` 7.0.3 (npm audit clean), and tests for
  header/CSP, origin/port, body-size, inventory-size and control-character
  boundaries.

### P3 - Detection quality and R&D bets

- [x] **P3.1 Evaluation harness for every hunt.** Synthetic labeled fixtures
  (benign + adversarial) per hunt, golden outputs, precision/recall or
  true-positive/false-positive budget, and regression checks when thresholds
  change. New hunts cannot merge without a fixture and an explanation. Done:
  `src/test/evals/fixtures.ts` has one labeled fixture for every catalog hunt,
  `src/test/evals/golden.json` pins output, and `src/test/evals.test.ts`
  enforces catalog coverage, marker recall, benign-marker absence, FP budgets
  and golden regressions.
- [x] **P3.2 Feedback-driven quality dashboard.** Use local feedback and
  dispositions to show confirm/FP rates per hunt, subject, and pattern; suggest
  threshold/suppression tuning (never auto-apply). Weekly local digest. Shipped
  with `src/quality.ts` (`qualityReport`), `GET /api/quality`, CLI `th quality
  [-t tenant] [--days N] [--json]`, and the Disposition quality section in
  Triage rules (rates by hunt and subject/pattern, advisory suppression and
  threshold suggestions, trailing digest with open follow-ups).
- [x] **P3.3 Cross-detector correlation and timeline.** Merge findings by
  subject/entity/time into an incident timeline; identity is explicit and
  dataset-scoped; show independent detector votes rather than one giant score.
  Shipped with `src/correlation.ts` (`correlateFindings`, `extractEntities`),
  `GET /api/correlation`, CLI `th correlate`, and Investigate -> Correlation
  (per-entity detector votes plus event activity timeline; tenant-scoped hunts
  excluded, no combined score).
- [x] **P3.4 Attack coverage map.** Map hunts to MITRE ATT&CK techniques and
  required data sources; show what is covered, untested, or blind due to absent
  logs. Keep Coverage honest about inference vs evidence.
  Shipped with `src/attack.ts` (`attackCoverage`, `attackCoverageDrift`),
  `GET /api/attack-coverage`, CLI `th attack-coverage`, and the ATT&CK coverage
  map in Coverage & inventory (covered/blind/untested per technique, evidence
  vs inference basis, supporting hunts listed separately).
- [x] **P3.5 Source connector roadmap (shipped; further connectors on demand).** Prioritize analyst
  demand: Windows Security EVTX/Sysmon, generic JSON/syslog, Microsoft
  365/Azure/AWS exports, more firewall formats. Each connector has parser
  fixtures, row-count/skip reporting, and raw-line retention where possible.
  Shipped slice: generic JSON/NDJSON connector (`src/jsonlogs.ts`: normalized
  schema + aliases, Sysmon/Windows event, CloudTrail, M365/Azure records,
  raw-only retention) and syslog connector (`src/syslog.ts`: RFC 3164/5424
  with structured data, FortiOS KV, IIS, pfSense filterlog, Cisco ASA
  build/teardown, Palo Alto PAN-OS traffic/threat CSV, Juniper SRX RT_FLOW,
  Check Point CEF/key-value), wired into CLI `import-json` / `import-syslog`,
  auto-detection, job dispatch, and the dashboard Import panel with fixtures
  in `src/test/jsonlogs.test.ts` and `src/test/syslog.test.ts`. Binary Windows
  EVTX connector shipped (`src/evtx.ts` via `@ts-evtx/core`: Security/Sysmon
  channels mapped through the JSON event rules, raw-only retention, `-`
  placeholder handling), CLI `import-evtx`, extension/magic detection and
  dashboard upload, sanitized fixture `fixtures/evtx/security-sample.evtx` with
  `src/test/evtx.test.ts`. Cloud export shapes covered in
  `src/jsonlogs.ts`: GCP Cloud Audit Logs (`callerIp`, zone-less UTC
  timestamps, `entries` arrays), Entra ID sign-in logs (`createdDateTime`,
  `ipAddress`), O365 Unified Audit Log (`CreationDate`, `Records` arrays),
  Cloudflare Logpush request fields (`ClientIP`, `ClientRequest*`, `Edge*`),
  and AWS Security Hub `Findings` envelopes, with tests in
  `src/test/jsonlogs.test.ts`. Remaining: connector work only on analyst
  demand (no further shapes queued).
- [x] **P3.6 Detection expansion with evidence budget.** DNS (homoglyph,
  resolver abuse), TLS/HTTP, identity/auth (password spray, impossible travel),
  exfil, lateral movement, and cloud control-plane hunts. Add only with
  labeled fixtures and clear false-positive controls.
  Shipped slice: `dns-lookalike` (homoglyph, Punycode, typosquat, combosquat
  against brand list; real brands and unrelated names stay quiet),
  `auth-spray` (one source failing many identity accounts across Entra, O365
  UAL and CloudTrail ConsoleLogin), `cloud-control` (root activity, audit
  tamper, credential/permission changes, public exposure; failed calls
  ignored), and `impossible-travel` (same account succeeding from different
  countries faster than travel allows, haversine speed from Entra geo
  coordinates; failed and same-country sign-ins stay quiet). Each has a
  labeled eval fixture and golden output. DNS resolver bypass is already
  covered by the `misconfig` hunt (`dns-bypass`). TLS connector and hunts
  shipped: Zeek `ssl.log` (TLS version, cipher, SNI, JA3, certificate
  subject/issuer) plus JSON TLS aliases and the `tls-weak` (external legacy
  protocol or self-signed certificate) and `tls-nonstd-port` (TLS on
  non-standard external ports, T1571) hunts, each with a labeled eval fixture
  and golden output. HTTP hunts shipped: `http-nonstd-port` (external HTTP on
  non-standard ports, T1571) and `http-encoded-uri` (base64-shaped payloads in
  URL paths and query strings, T1132.001/T1027), each with a labeled eval
  fixture and golden output. P3.6 detection expansion complete.
- [x] **P3.7 Reproducible investigation exports.** Save/export a run manifest
  (dataset IDs, hunt versions, thresholds, filters, feedback) and optionally
  render a shareable Markdown/HTML report for a ticket. Keep notebook starter
  compatible. Shipped with `venatic.evidence.v2` packs carrying a
  `venatic.run.v1` manifest (dataset id/kind, hunt versions, thresholds,
  suppressions, feedback, run and view filters), queue view filters applied
  server-side and sent from the dashboard, and Run manifest sections in the
  Markdown and HTML reports.
- [x] **P3.8 Local LLM briefing, done honestly.** Optional loopback-only model
  endpoint, explicit preview of what will be sent, redaction choices, visible
  "untrusted suggestion" framing, and no default external network calls.
  Evaluate briefing quality against analyst-written summaries. Shipped with a
  preview route that returns the exact prompt without calling the model,
  server-side row allowlisting plus IPv4 masking/detail omission, untrusted
  framing in both prompt and UI, and `npm run eval:brief` grading against a
  synthetic analyst reference; the baseline model run is pending until the
  local model server is up (`docs/BRIEFING_EVAL.md`).
- [x] **P3.9 Extensibility contract.** If user-defined hunts/connectors are
  needed, define a documented local module interface and safety boundaries,
  with a registry and tests. Do not build a plugin marketplace. Shipped the
  v1 local hunt module contract in `docs/EXTENSIONS.md`: opt-in
  `THREATHUNT_MODULE_DIR` loader (`src/extensions.ts`) that validates module
  files, metadata and collisions with built-ins, passes a read-only SQLite
  handle plus dataset context, validates/normalizes findings, and wires local
  hunts into the catalog, readiness, run-all, schedules, CLI and API with a
  generic dashboard renderer. Connectors remain built-in for now; modules are
  trusted local code with no sandbox, documented explicitly. Tests in
  `src/test/extensions.test.ts`.

### Later / explicit non-goals

- Real-time streaming capture and active blocking/response.
- Full SIEM log management, long-term archival, or distributed correlation.
- Cloud sync, shared team accounts, and hosted telemetry.
- Auto-closing findings or autonomous containment based on a score.
- Cross-dataset host identity without an explicit asset identity design.

## 4. Recommended execution order

1. **Stabilize first:** P0.1 -> P0.2 -> P0.3 -> P0.4 -> P0.5.
2. **Make the loop obvious:** P2.1/P2.2 foundations, then P1.1, P1.2, P1.4,
   P1.5, P1.7, P1.8 in small vertical slices.
3. **Remove scale traps:** P2.3, P2.4, P2.5, P2.6, then P2.7/P2.8/P2.9.
4. **Raise detection quality:** P3.1 first, then P3.2/P3.3/P3.4 and new hunts
   only with evaluation evidence.

## 5. Open decisions for the owner

- Is the LLM briefing allowed to call a remote model at all, or loopback only?
- Is single-analyst local still the hard scope, or should MSSP client reports
  and per-client packs become first-class?
- Which data sources are the next 3 must-support inputs (EVTX/Sysmon vs cloud
  vs more firewall)?
- Is a "case" a lightweight note/finding workspace or a real incident entity?
- What is the largest real dataset the tool must stay comfortable on (100k,
  1M, 10M events)?

## 6. External input queue

Source: "Apply Team Threat Hunting with AI and Automation" (BSides CHS 2024,
Kenneth Peeples, Red Hat) - a Kestrel / Kestrel-as-a-Service talk. Ideas that
map onto venatic's local-first single-analyst scope:

- **Hunt playbooks (shipped, extends P3.7).** Kestrel's huntflows are
  reusable, composable, resumable steps where each step's entity seeds the
  next. Shipped as named tenant-scoped playbooks on the Hunting book tab:
  ordered steps over existing hunts with optional saved view, threshold
  override and note; progress resumes per events dataset and can be reset;
  a step run reuses Run all hunts then applies the step's view, threshold and
  hunt focus; export/import JSON (`venatic.playbook.v1`) carries the P3.7
  `venatic.run.v1` manifest. No new hunting DSL.
- **Indicators of Behavior (shipped, extends intel).** IOB (OCA `oca-iob`,
  STIX 2.1 extension) describes repeatable behavioral sequences tied to
  detection analytics, complementing atomic IOCs. venatic intel is
  domain/IP/CIDR scanning only; shipped behavior indicators are tenant-scoped
  records (hunt + validated parameters + pattern description + references),
  evaluated with the same hunt engine, tagging matching findings and evidence
  packs (JSON/Markdown/HTML manifest). Managed from the JSON API (`/api/iobs`,
  `POST /api/iobs/evaluate`), the CLI (`iob-add`, `iob-list`, `iob-eval`,
  `iob-remove`), and the dashboard Intel tab (add/edit/remove, enable toggle,
  evaluate against an events dataset with per-indicator counts and matches).
  STIX 2.1 IOB export/import ships via OCA `x-oca-behavior` and
  `x-oca-detection` objects plus `detects` relationships, with the hunt
  payload carried in `analytic.rule` (base64 JSON); exposed as CLI
  `iob-export`/`iob-import`, `POST /api/iobs/export`, `POST /api/iobs/import`,
  and Export/Import STIX buttons on the Intel tab.
- **Notebook as pivot surface (shipped, extends P3.7).** venatic ships
  read-only `notebooks/hunt-starter.ipynb` and the JupyterLab venv. Evidence
  export now includes `format: ipynb` (CLI `th evidence --format ipynb`,
  `POST /api/evidence`, and the queue/finding export selectors): the notebook
  pins tenant + dataset, embeds the context findings and selected raw rows as
  a snapshot, adds a live pivot query over the read-only DB, and appends the
  starter exploration cells. A pattern that proves itself is promoted to a TS
  hunt with fixtures in `src/hunts.ts`.
- **LLM next-step suggestion (shipped, extends P3.8).** The talk calls an
  OpenAI-compatible endpoint from a hunt step and continues the flow from the
  response. venatic now offers a "suggest next step" action on Finding evidence
  and on hunting-book playbooks. It reuses the briefing env-var boundary
  (`THREATHUNT_LLM_URL`/`MODEL`, loopback-only unless
  `THREATHUNT_LLM_ALLOW_REMOTE=1`) and `mode: finding|playbook` on
  `/api/brief/preview` + `/api/brief`: the exact prompt is previewed with the
  same IPv4 masking and detail/note omission, row/step fields are allowlisted,
  and the reply is rendered as an untrusted suggestion that never auto-runs.

Explicitly not adopted from the talk: Kestrel's DSL and autocomplete (venatic
uses a fixed, tested hunt catalog), Kestrel-as-a-Service / JupyterHub /
Keycloak / Kubernetes multi-user deployment (single-analyst local, no accounts),
and STIX-shifter live data-source pulls (file-import model; live streaming is a
stated non-goal).
