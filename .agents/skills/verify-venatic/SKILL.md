# Verify venatic - end-to-end feature verification

Drive the real dashboard (real HTTP server, real SQLite db, no mocks) and check
that the core features produce their expected results. Use this whenever you
changed anything in `src/web/`, `src/store.ts`, any hunt module, or before
declaring any dashboard feature done.

## Prerequisites

- Repo root: `E:\Projects\ThreatHunt` (run everything from there)
- Node >= 22.5; dependencies installed (`npm install` once)
- No password auth in the test environment (do not set `VENATIC_PASSWORD`)

## Procedure

Follow `HOW-TO-TEST.md` step by step, in order. Every step has an exact
expected result. A step that fails is a finding - do not adapt the expectation
to fit the output; the expectation is the spec.

Architecture and route map: see `FLOW.md`.

## Cleanup

Kill the server process and delete the temp db directory. Never write to
`~/.threathunt/threathunt.db` - the user's real data.

## When the check fails

1. Re-read `HOW-TO-TEST.md` - run the exact commands, not paraphrases.
2. If the failure reproduces, find the root cause in `src/web/server.ts` or
   the named hunt module before touching the skill files.
3. Only update `HOW-TO-TEST.md`/`FLOW.md` when the app's behavior legitimately
   changed, and say what changed in the commit message.
