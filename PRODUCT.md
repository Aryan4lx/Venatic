# PRODUCT.md - venatic

## What it is
A local-first threat-hunting workbench for SOC analysts. Ingests host log sources
(Zeek, FortiGate/SIEM key=value, IIS W3C, DNS baseline CSVs, asset inventory XLSX)
into a local SQLite database, runs a fixed suite of detection hunts over them, and
ranks findings in a triage queue. Everything runs on one machine: `venatic serve`
hosts the dashboard on localhost; no data leaves the machine.

## Who uses it
A single SOC analyst / threat hunter (one operator, no shared state, no accounts
beyond a local access token). Works in a dark room on a desktop screen; occasionally
checks results from a small window or narrow viewport.

## The job
- Import logs (typed path or browser upload), scope everything to a tenant.
- Run hunts (volume, beaconing, new hosts, drift, peers, epochs, inventory,
  coverage, chokepoints, DNS, ML anomalies) and triage what comes back.
- Learn what normal looks like for the environment (netbase folds, peer groups,
  weekly epochs) and surface deviations from it.
- Declare an asset inventory and audit observed traffic against it.

## Mode
Operate. Scanability, consistency, and keyboard-reachable controls outrank
expression. Dense tables, honest empty states, severity-first reading order.

## Success criteria
- A first-time analyst understands each table's threat meaning without docs
  (inline teaching copy) and can act on the triage queue (filter, sort,
  group, export) without leaving the page.
- Every control is reachable and operable by keyboard and touch.
- The interface reads as a deliberate professional tool, not a template.

## Constraints
- Local-only: no network calls from the app, no telemetry.
- Dark theme is the only theme (SOC operations context).
- No new runtime dependencies; dashboard is one static HTML file + vendored Chart.js.
- Privacy rule: the repo is public - never commit real customer data, hostnames,
  IPs, or identifiers; fixtures must stay synthetic.
