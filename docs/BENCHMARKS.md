# Event search benchmarks

Measured with the bundled fixture script on 2026-12-18 (query columns); the
1M-row ingest/database-size row was refreshed on 2026-12-22 (another 1M run
took 116.5 s):

```sh
node --import tsx scripts/bench-events.ts --rows 100000 --runs 10
node --import tsx scripts/bench-events.ts --rows 1000000 --runs 5
```

Environment: Node v26.12.1, SQLite 3.54.0 (`node:sqlite`), local Windows
machine. The script creates a temporary database, inserts a deterministic
synthetic events dataset through `EventWriter` (including FTS triggers), runs
`EXPLAIN QUERY PLAN` for each probe, then times `queryEvents` with `limit: 50`.
The temporary database is removed afterwards. Use `npm run bench:events -- --rows N --runs R`
to reproduce.

## Results

| Rows | Ingest | DB file | Search `beacon-42` | Search `198.51.100` | Rare word `id=99999` | `dst=198.51.100.7` | `port=443` | `proto=tcp` |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 100,000 | 11.8 s | 77,434,880 B | 6.07 ms | 4.47 ms | 0.28 ms | 0.05 ms | 0.14 ms | 0.13 ms |
| 1,000,000 | 118.9 s (2026-12-22) | 913,080,320 B | 55.08 ms | 42.78 ms | 0.61 ms | 0.13 ms | 0.12 ms | 0.15 ms |

Timings are medians of `queryEvents` calls; the 2026-12-22 after-change probe
run (1 run) gave search 199.15 ms, searchRare 2.60 ms, dst 0.35 ms, port
17.43 ms, proto 35.28 ms, LIKE 9.08 ms and rare LIKE 959.02 ms, with new
filters action 0.25 ms, app 0.27 ms, rule 779.61 ms, user 456.92 ms,
fileHash 558.36 ms. Common-word searches materialize
all matches and sort the newest 50 (`USE TEMP B-TREE FOR ORDER BY`); rare
searches stop at the matching rows. The pre-FTS LIKE query on the same fixture
took 46.32 ms at 100k and 471.4 ms at 1M for the rare word (it walks the
newest-first dataset index until the term is found), while its common-word
timing (1.67 ms / 1.8 ms) is artificially low because `LIMIT 50` stops after
the first 50 matches near the newest rows. The FTS plan never scans `events`
linearly.

## Query plans

Raw text search (terms of 3+ characters):

```
SCAN events_fts VIRTUAL TABLE INDEX 0:M7
SEARCH events USING INTEGER PRIMARY KEY (rowid=?)
USE TEMP B-TREE FOR ORDER BY
```

Destination-only, port, and protocol filters:

```
SEARCH events USING INDEX idx_events_dst_ts (dataset_id=? AND dst_ip=?)
SEARCH events USING INDEX idx_events_port_ts (dataset_id=? AND dst_port=?)
SEARCH events USING INDEX idx_events_proto_lower_ts (dataset_id=? AND <expr>=?)
```

`src/test/storage.test.ts` asserts these plans and additionally checks that no
`SCAN events` step appears.

## Design notes

- Schema migrations are tracked with `PRAGMA user_version` (`SCHEMA_VERSION = 4`
  in `src/store.ts`). Migration 2 creates the indexes and the external-content
  FTS5 table `events_fts` (`tokenize='trigram'`) over the searchable text
  columns, installs insert/update/delete triggers, and rebuilds existing rows;
  migrations 3 and 4 add the TLS/DNS and network event columns and rebuild the
  FTS schema and indexes.
- Bulk imports (`EventWriter.suspendSearchIndex` / `resumeSearchIndex`) drop
  the FTS triggers during inserts, restore them, and rebuild the FTS index
  once; `ingestEvents` wraps reads and flushes this way and restores the prior
  `synchronous` pragma afterwards. Small writes keep the triggers live.
- Queries shorter than 3 characters cannot use trigram tokens and fall back to
  the escaped `LIKE` search across the same columns. Longer queries are quoted
  as FTS5 phrases, so user punctuation cannot break the MATCH expression.
- `th cleanup --older-than <days> [--tenant T] [--keep-latest N] [--dry-run] [--json]`
  deletes expired datasets (default: keep the newest N per tenant/kind) and
  runs `VACUUM` after a real deletion. Event deletion triggers keep the FTS
  index in sync.
