# Local extensions (v1)

venatic supports operator-installed **local hunt modules**: small JavaScript
files that run an extra detection over an events dataset. The feature is
opt-in and deliberately minimal - no marketplace, no remote install step, and
no connector plugin surface yet (data-source connectors remain built-in; ask
for a connector instead of dropping one in a module directory).

## Install

Point the server/CLI process at a directory and restart it:

```sh
THREATHUNT_MODULE_DIR=/path/to/hunts th hunt my-hunt -t acme --json
THREATHUNT_MODULE_DIR=/path/to/hunts venatic serve
```

When the variable is unset or empty nothing is loaded and the catalog is
exactly the built-in one. When set:

- Files are loaded from that directory only: `*.mjs`, `*.cjs`, `*.js`,
  sorted by name.
- Symlinks are rejected; each file must be a regular file under the directory,
  at most 256 KiB, with at most 32 modules loaded.
- `.mjs` / ESM modules need Node >= 22.12 (the loader uses synchronous
  `require(esm)`); `.cjs` works on the package's older Node 22 floor.
- A broken module does not block the others. Load and validation errors are
  reported through `GET /api/hunts` as `extensionErrors` (present only when
  non-empty) and exposed to code via `localHuntErrors()`.

## Module contract (`apiVersion: 1`)

Default export for ESM, `module.exports` for CJS:

```js
// THREATHUNT_MODULE_DIR/odd-hours.mjs
export default {
  apiVersion: 1,
  id: 'odd-hours',              // lowercase slug, unique, not a built-in hunt id
  label: 'Odd-hours external transfers',
  family: 'traffic',            // traffic | dns | web | auth | host | policy | coverage | ml | intel | triage
  purpose: 'Flags large uploads to external hosts outside business hours.',
  defaultSeverity: 'medium',    // high | medium | low | info
  optionsHelp: 'optional help text shown in the catalog',
  run(ctx) {
    const rows = ctx.db.prepare(
      'SELECT src_ip, dst_ip, bytes_recv FROM events WHERE dataset_id = ? LIMIT ?'
    ).all(ctx.dataset.id, ctx.limit);
    return rows.map((r) => ({
      subject: String(r.src_ip),
      score: 60,                // finite number, 0..100
      detail: `sent ${r.bytes_recv} bytes to ${r.dst_ip}`,
    }));
  },
};
```

`run(ctx)` may be sync or async and receives:

| field | meaning |
| --- | --- |
| `ctx.db` | read-only `node:sqlite` `DatabaseSync` connection to the store; writes fail with a SQLite readonly error |
| `ctx.dbPath` | store path (for opening extra read-only handles if needed) |
| `ctx.tenant` | tenant being hunted |
| `ctx.dataset` | `{ id, label, row_count, imported_at }` of the resolved events dataset |
| `ctx.limit` | requested finding cap, default 25, clamped to 1..1000 |

Rules enforced by the host:

- `run` must return an array of `{ subject, score, detail }`. `subject` is a
  non-empty string (max 512 chars), `score` is a finite number between 0 and
  100, `detail` is a string (max 2000 chars). Invalid output fails the hunt
  and is never passed through. Extra properties are dropped; the host sets
  `hunt` to the module id.
- Only the first `limit` findings are kept (the array length itself is not
  rejected; cap your own work using `ctx.limit`).
- Exceptions from `run` fail that hunt run only.

Registered modules appear in `GET /api/hunt-catalog`, `GET /api/hunts`,
`GET /api/run-all` readiness, CLI `th hunt --help` choices, schedules and
suppressions. Their derived catalog entry is fixed:

- dataset `events` (events datasets only, not DNS baselines)
- renderer `custom`
- suppressions, feedback and schedules supported
- per-hunt severity thresholds are not configurable for local modules in v1
- version `1`

Local findings are returned by `GET /api/hunt?hunt=<id>`, printed by
`th hunt <id>`, and rendered in their own run-all section in the dashboard.
They are not merged into the cross-detector `ensemble` queue - that queue
remains the built-in detector ensemble.

## Safety boundary

A module is **trusted local code**. It is loaded in-process with the same OS
privileges as venatic, so it can read/write files, open sockets and see
everything the server process can see. The read-only SQLite handle protects the
venatic store from accidental writes inside `ctx.db`; it is not a sandbox.
There is no timeout, memory cap, or permission system for module code. Only
install modules you have reviewed, and run untrusted code outside this
mechanism.

Do not put secrets in a module directory. Load paths are not exposed over HTTP
beyond the errors listed above.

## Not covered in v1

- Connector/parser modules.
- Per-module options beyond `limit` (unknown `th hunt` flags are not passed
  through).
- Threshold configuration, ensemble participation, custom UI renderers.
- Hot reload: changing files requires a process restart.

## Tests

`src/test/extensions.test.ts` covers loading, catalog derivation, API payload
execution, read-only enforcement, output validation, metadata collisions,
size/error isolation and the unset-directory default.
