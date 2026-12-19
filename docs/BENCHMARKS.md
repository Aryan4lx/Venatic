# Event search benchmarks

Measured with the bundled fixture script on 2026-12-18:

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
| 1,000,000 | 214.7 s | 771,416,064 B | 55.08 ms | 42.78 ms | 0.61 ms | 0.13 ms | 0.12 ms | 0.15 ms |

Timings are medians of `queryEvents` calls. Common-word searches materialize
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

- Schema migrations are tracked with `PRAGMA user_version` (`SCHEMA_VERSION = 2`
  in `src/store.ts`). Migration 2 creates the indexes and the external-content
  FTS5 table `events_fts` (`tokenize='trigram'`) over `src_ip`, `dst_ip`,
  `dst_host`, `uri`, `user_agent`, `dns_answers`, and `raw_line`, installs
  insert/update/delete triggers, and rebuilds existing rows.
- Queries shorter than 3 characters cannot use trigram tokens and fall back to
  the escaped `LIKE` search across the same columns. Longer queries are quoted
  as FTS5 phrases, so user punctuation cannot break the MATCH expression.
- `th cleanup --older-than <days> [--tenant T] [--keep-latest N] [--dry-run] [--json]`
  deletes expired datasets (default: keep the newest N per tenant/kind) and
  runs `VACUUM` after a real deletion. Event deletion triggers keep the FTS
  index in sync.
