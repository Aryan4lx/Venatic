# Changelog

All notable changes to Venatic are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-22

### Added

- Release workflow (`.github/workflows/release.yml`): pushing a `v*` tag verifies the tag matches `package.json`, runs `npm run check`, builds the `npm pack` tarball, writes `SHA256SUMS.txt` with `sha256sum`, and creates a GitHub Release with auto-generated notes.
- CI now runs the check job on `ubuntu-latest` and `windows-latest` across Node 22.x, 24.x and 26.x, plus a `supply-chain` job (`npm audit --omit=dev` and a CycloneDX SBOM).
- Install quickstart in `docs/QUICKSTART.md` covering tarball install and checksum verification.
- CLI test covering version, help and engine floor (`src/test/cli.test.ts`).

### Changed

- Package identity and version updated to `0.2.0`; description, keywords and published `files` list (`dist`, `notebooks`) declared; `prepack` build hook added.
- Minimum Node.js version raised to `>=22.13` (unflagged `node:sqlite`).
- `docs/SECURITY.md` documents supported versions (latest 0.2.x), GitHub Security Advisories as the private reporting channel, and response expectations.
- README updated for the release install flow.
