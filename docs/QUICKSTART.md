# Quickstart

Five-minute install, upgrade, rollback, and troubleshooting for analysts.

## Install

Requirements: Node >= 22.13 (built-in `node:sqlite` is unflagged from 22.13.0).
Check with `node --version`.

Install a release tarball from the GitHub Releases page:

```sh
npm install -g ./venatic-0.2.0.tgz
venatic --version   # 0.2.0
venatic doctor
```

Or run from source:

```sh
npm install
npm run build
npm link
```

Try it in a fresh terminal:

```sh
venatic import week24.csv -t acme
venatic diff --file week25.csv -t acme --against week24
venatic serve
```

The dashboard opens on `http://127.0.0.1:8422`; the database lives at
`~/.threathunt/threathunt.db` unless `--db` or `THREATHUNT_DB` is set.

## Upgrade

Back up first: schema migrations run automatically on first start and cannot be
undone by downgrading the package alone.

```sh
venatic backup venatic-pre-upgrade.db
npm install -g ./venatic-0.3.0.tgz
venatic doctor
```

## Rollback

Stop the dashboard server, restore the pre-upgrade backup, and install the
previous tarball:

```sh
venatic restore venatic-pre-upgrade.db --force
npm install -g ./venatic-0.2.0.tgz
venatic doctor
```

## Troubleshooting

- `node:sqlite` module errors or startup failure: run `node --version`; upgrade
  to Node 22.13 or newer.
- `venatic doctor` fails an integrity or schema check: restore the last known
  good backup with `venatic restore <file> --force` while the server is stopped.
- Port 8422 is in use: `venatic serve --port 8423` or stop the other process.
- Forgot the dashboard password: pass `--password` or set `VENATIC_PASSWORD`
  when starting `venatic serve`.
- Import looks incomplete: check the import report in the dashboard or CLI for
  skipped and raw-only row counts.
