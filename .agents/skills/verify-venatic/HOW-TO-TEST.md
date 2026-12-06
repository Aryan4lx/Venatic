# How to test venatic end-to-end

Every step lists the command and the exact expected result. Windows PowerShell.
Work inside one temp dir; everything is cleaned up at the end.

## 1. Seed a fixture database with known signals

```powershell
cd E:\Projects\ThreatHunt
npx tsx .agents/skills/verify-venatic/seed.ts
```

Expected: prints one line `seeded <dir>` where `<dir>` is a fresh temp path
containing `verify.db`. The db holds:

- tenant `acme`: dns datasets `week1` (alpha.com=10, beta.com=5) and `week2`
  (alpha.com=30, new-c2.evil.net=99)
- tenant `acme`: events dataset `zeek-test` with a 45-connection beacon from
  10.0.0.5 to 203.0.113.66 at 60s intervals, and one 2-hour connection
  10.0.0.9 -> 10.0.0.2:22
- tenant `ml-gui`: 30 one-event hosts (ml-anomaly needs >= 30)

## 2. Start the server against the seeded db

```powershell
$dir = '<dir>'
Start-Process node -ArgumentList '--import','tsx','src/index.ts','serve','--db',"$dir\verify.db",'--port','8431','--no-open' -PassThru | ForEach-Object { $_.Id | Set-Content "$dir\server.pid" }
Start-Sleep 3
```

Expected: process starts and stays alive. Confirm:

```powershell
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8431/ | Select-Object -ExpandProperty StatusCode
```

Expected: `200` and the body contains `venatic` (the app shell).

Note: some agent harnesses kill child processes when a shell call ends. If the
server is gone between steps, start it again - the db is on disk, so state
persists. Run the checks in this file against whichever instance is listening.

## 3. Dataset and tenant listing

```powershell
(Invoke-RestMethod http://127.0.0.1:8431/api/tenants) -join ', '
Invoke-RestMethod http://127.0.0.1:8431/api/datasets | ConvertTo-Json -Depth 4
```

Expected: tenants include `acme` and `ml-gui`. Datasets list `week1`, `week2`
(kind `dns`, row_count 2 each) and `zeek-test` (kind `events`).

## 4. DNS baseline diff - exact counts

```powershell
Invoke-RestMethod 'http://127.0.0.1:8431/api/diff?tenant=acme&from=week1&to=week2' | ConvertTo-Json -Depth 5
```

Expected exactly:

- `counts.added = 1`, `removed = 1`, `changed = 1`
- `added[0].hostname = "new-c2.evil.net"` with count 99
- `removed[0].hostname = "beta.com"`
- `changed[0]` is `alpha.com` 10 -> 30, delta 20

## 5. Hunt: beaconing

```powershell
Invoke-RestMethod 'http://127.0.0.1:8431/api/hunt?tenant=acme&hunt=beaconing' | ConvertTo-Json -Depth 5
```

Expected: a finding for src `10.0.0.5` -> dst `203.0.113.66`, port 443, with a
high beacon score (45 connections at ~60s intervals; the seeded jitter of 500ms
alternating keeps the coefficient of variation low).

## 6. Hunt: long connections

```powershell
Invoke-RestMethod 'http://127.0.0.1:8431/api/hunt?tenant=acme&hunt=long-conns&min-duration=3600000' | ConvertTo-Json -Depth 5
```

Expected: exactly the 2-hour connection `10.0.0.9 -> 10.0.0.2` port 22.

## 7. Error contract

Each must return its status with an `error` message, not a crash:

| Request | Expected |
| --- | --- |
| `/api/hunt?tenant=acme&hunt=nonsense` | 400, `unknown hunt` |
| `/api/diff?from=week1` (no tenant) | 400, `tenant is required` |
| `/api/hunt?tenant=ghost` | 400, `unknown hunt ''` - the hunt-name whitelist is checked before the tenant |
| `/api/host?tenant=acme&ip=9.9.9.9` | 404, `unknown host` |
| `GET /api/tenants` with header `Host: evil.example` | 403, `forbidden` |

```powershell
curl.exe -s -o - -w '%{http_code}' 'http://127.0.0.1:8431/api/hunt?tenant=acme&hunt=nonsense'
curl.exe -s -o - -w '%{http_code}' -H 'Host: evil.example' http://127.0.0.1:8431/api/tenants
```

## 8. Staged upload round trip

```powershell
$body = 'hostname,count`na.com.,7'.Replace('`n',[char]10)
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8431/api/stage?name=mini.csv' -Body $body -ContentType 'text/csv'
```

Expected: `ok: true` plus a `dir` path under the staging area containing
`mini.csv`. Then import it:

```powershell
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8431/api/import' -Body (@{ kind='dns-csv'; tenant='mini'; path=('<dir-from-stage>\mini.csv'); cleanup=$true } | ConvertTo-Json) -ContentType 'application/json'
Invoke-RestMethod 'http://127.0.0.1:8431/api/datasets?tenant=mini'
```

Expected: import returns `ok: true` with rows 1; afterwards the staged file is
gone (cleanup) and the `mini` tenant lists one dns dataset.

## 9. Teardown

```powershell
Stop-Process -Id (Get-Content <dir>\server.pid) -Force
Remove-Item -Recurse -Force <dir>
```

Expected: server gone, temp dir gone, `~/.threathunt/threathunt.db` untouched.

## Pass criteria

All steps match their expected results. Report any deviation verbatim with the
step number - that is a bug or a stale expectation, and either way it blocks.
