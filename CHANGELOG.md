# Changelog

All notable changes to Venatic are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-22

### Added

- Network event schema v4 with verdict/action, rule id/name, app/app_category, user_name, flow/connection fields, NAT, file hash/name/MIME, TLS JA3S/validation/SNI match, HTTP referrer/status message, DNS TTLs/rejected, and auth_result/error_msg columns, pre-migration backups with rotation, FTS index rebuild and filter indexes.
- Verdict, app, rule, user and file-hash filters, columns and CSV export across the events query layer, dashboard Events view and `/api/events`.
- Zeek `files`, `smb_files`, `kerberos`, `ntlm`, `notice` and `weird` logs, plus flow_uid/conn_state/history, JA3S, certificate validation, DNS TTLs and HTTP referrer fields.
- FortiGate SIEM verdict fields and UTM `virus`, `ips` and `app-ctrl` parsing.
- Syslog parsing for Palo Alto PAN-OS, Check Point, Juniper SRX and Cisco ASA deny/teardown fields.
- Seven network hunts: `deny-spike`, `exfil-app`, `policy-anomaly`, `smb-lateral`, `network-auth`, `file-intel` and `tls-anomaly` (48 built-in hunts total), each with renderer, CLI, API, eval fixture and tests.
- SHA-256 intel indicators and file-hash scanning (`intel-add`, `intel-import`, `hunt file-intel`).
- LLM briefing accepts a base OpenAI-compatible API URI or full `/chat/completions` endpoint via `THREATHUNT_LLM_URL` or `serve --llm-url`; `THREATHUNT_LLM_MODEL` is optional and auto-discovered from `/models` when unset, with optional Bearer auth via `THREATHUNT_LLM_API_KEY` or `serve --llm-api-key`.
- Automatic pre-migration backup with 3-file rotation and restore refusal for databases with open handles (including a live dashboard server).
- Graceful SIGINT/SIGTERM shutdown for `venatic serve`, plus service templates in `docs/SERVICE_TEMPLATES.md`.
- Release workflow (`.github/workflows/release.yml`): pushing a `v*` tag verifies the tag matches `package.json`, runs `npm run check`, builds the `npm pack` tarball, writes `SHA256SUMS.txt` with `sha256sum`, and creates a GitHub Release with auto-generated notes.
- CI now runs the check job on `ubuntu-latest` and `windows-latest` across Node 22.x, 24.x and 26.x, plus a `supply-chain` job (`npm audit --omit=dev` and a CycloneDX SBOM).
- Install quickstart in `docs/QUICKSTART.md` covering tarball install and checksum verification.
- CLI test covering version, help and engine floor (`src/test/cli.test.ts`).

### Changed

- Package identity and version updated to `0.2.0`; description, keywords and published `files` list (`dist`, `notebooks`) declared; `prepack` build hook added.
- Minimum Node.js version raised to `>=22.13` (unflagged `node:sqlite`).
- `docs/SECURITY.md` documents supported versions (latest 0.2.x), GitHub Security Advisories as the private reporting channel, and response expectations.
- README rewritten around the network threat-hunting workbench, supported sources/fields, 48-hunt catalog, events/evidence, service templates, upgrade/rollback and security model.
- Bulk event imports suspend FTS triggers and rebuild the search index once, use positional insert values, a 50k-row batch window and temporary `synchronous=NORMAL`; 1M-row benchmark improved from 352.1s to about 119s (116.5s and 118.9s across two runs) on the reference machine.
- Scheduler catches up every due schedule in one tick (ordered by due time, capped at 50, one active job per schedule).
- LLM briefing grading extracted to `src/llm-eval.ts` with unit tests (`src/test/llm-eval.test.ts`).

### Fixed

- pfSense filterlog no longer maps packet length to `bytes_sent`; verdict/action fields map correctly.
- Schedules missed during downtime are all caught up instead of only one due schedule being enqueued.
