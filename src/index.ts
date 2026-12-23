#!/usr/bin/env node
import { Command, Argument } from 'commander';
import { basename } from 'node:path';
import { createWriteStream, readFileSync, writeFileSync } from 'node:fs';
import { resolveDbPath } from './config.js';
import { recordActivity, runActivity } from './activity.js';
import { csvRow } from './csvout.js';
import { diffCsvColumns, diffCsvRow, toFinding } from './contracts.js';
import { readHosts, type CsvParseOptions } from './csv.js';
import {
  openDb,
  getDataset,
  latestDataset,
  createDataset,
  deleteDataset,
  cleanupDatasets,
  listDatasets,
  listTenants,
  refreshRowCount,
  HostWriter,
  diffCounts,
  diffKindOf,
  iterAdded,
  iterRemoved,
  iterChanged,
  type Dataset,
  type DiffCounts,
  type DiffKind,
} from './store.js';
import { renderDiffTerminal } from './report.js';
import { generateEvidence } from './evidence.js';
import { listModels, formatModelStatus } from './models.js';
import { backupDatabase, restoreDatabase, doctorReport } from './operability.js';
import { cleanupStage, STAGE_ROOT } from './staging.js';
import { installShutdownHandlers, startServe } from './web/server.js';
import {
  huntBeaconing,
  renderBeaconing,
  huntLongConns,
  renderLongConns,
  huntVolume,
  renderVolume,
  huntDnsTunnel,
  renderDnsTunnel,
  huntFftBeacons,
  renderFftBeacons,
  huntDnsClusters,
  renderDnsClusters,
  huntLateral,
  renderLateral,
  huntPortScan,
  huntTransfer,
  huntExfil,
  renderPortScan,
  renderTransfer,
  renderExfil,
  huntWeb,
  renderWeb,
  huntDdnsC2,
  renderDdnsC2,
  huntResponseOutlier,
  renderResponseOutlier,
  huntPcr,
  renderPcr,
  huntIngress,
  renderIngress,
  huntRareUri,
  renderRareUri,
  huntDga,
  renderDga,
  huntAuthBrute,
  renderAuthBrute,
  huntDnsLookalike,
  renderDnsLookalike,
  huntAuthSpray,
  renderAuthSpray,
  huntCloudControl,
  renderCloudControl,
  huntImpossibleTravel,
  renderImpossibleTravel,
  huntTlsWeak,
  renderTlsWeak,
  huntTlsNonStdPort,
  renderTlsNonStdPort,
  huntHttpNonStdPort,
  renderHttpNonStdPort,
  huntHttpEncodedUri,
  renderHttpEncodedUri,
  huntFastFlux,
  renderFastFlux,
  huntIsoForest,
  renderIsoForest,
  renderDenySpike,
  renderExfilApp,
  renderPolicyAnomaly,
  renderSmbLateral,
  renderNetworkAuth,
  renderFileIntel,
  renderTlsAnomaly,
  huntHeader,
  c,
  formatBytes,
} from './hunts.js';
import { huntMisconfig, renderMisconfig } from './misconfig.js';
import { ingestCsvDataset, ingestEvtxDataset, ingestJsonDataset, ingestSiemDataset, ingestSyslogDataset, ingestZeekDataset, requireTenant } from './ingest.js';
import { ingestPcapDataset } from './pcap.js';
import { trainAutoencoder, scoreHosts, renderMl } from './nn.js';
import { trainLineAutoencoder, scoreLogLines, renderLogLines } from './loglines.js';
import { ingestPrefixDataset, resolvePrefixDataset, trainProtoClassifier, scanProtoAnomalies, renderProtoScan } from './prefixes.js';
import { hostInventory, netEdges, zoneFlows } from './netmap.js';
import { tenantProfile } from './profile.js';
import { huntPolicy } from './policy.js';
import { huntDenySpike, huntExfilApp, huntFileIntel, huntNetworkAuth, huntPolicyAnomaly, huntSmbLateral, huntTlsAnomaly } from './nethunts.js';
import { huntGaps } from './gaps.js';
import { tenantRanges } from './ranges.js';
import { tenantChokepoints } from './chokepoints.js';
import { tenantInventory, importInventory } from './inventory.js';
import { tenantDrift } from './drift.js';
import { tenantPeers } from './peers.js';
import { tenantEpochs } from './epochs.js';
import { readXlsx } from './xlsx.js';
import { runEnsemble, type EnsembleRow } from './ensemble.js';
import { listSuppressions, addSuppression, removeSuppression, filterSuppressed, filterEnsembleRows, filterDnsClusterResult, filterReportFindings } from './suppressions.js';
import { listThresholds, setThreshold, removeThreshold, filterByThreshold, filterEnsembleByThresholds } from './thresholds.js';
import { applyFeedbackDnsClusterResult, applyFeedbackEnsembleRows, applyFeedbackRows, listFeedback, setFeedback, removeFeedback } from './feedback.js';
import { qualityReport } from './quality.js';
import { correlateFindings } from './correlation.js';
import { attackCoverage } from './attack.js';
import { listIntel, addIntel, removeIntel, importIntel, scanIntel, renderIntel } from './intel.js';
import { evaluateIobs, listIobs, removeIob, saveIob, exportIobsStix, importIobsStix } from './iobs.js';
import { listSchedules, saveSchedule, removeSchedule, runSchedule, runDueSchedules, findSchedule, listScheduleRuns, type Schedule } from './schedules.js';
import { queryEvents, iterateEvents, eventCsvRow, EVENT_CSV_COLUMNS, type EventRow } from './events.js';
import { getHunt } from './huntcatalog.js';
import { allHuntIds, getLocalHunt, runLocalHunt } from './extensions.js';

interface CommonOpts {
  db?: string;
  tenant?: string;
  header?: boolean;
  hostCol?: string;
  countCol?: string;
}

interface ImportOpts extends CommonOpts {
  label?: string;
  replace?: boolean;
  zeek?: string;
}

interface DiffOpts extends CommonOpts {
  file?: string;
  against?: string;
  latest?: boolean;
  from?: string;
  to?: string;
  json?: boolean;
  csv?: string;
  limit?: string;
}

function csvOpts(o: CommonOpts): CsvParseOptions {
  // commander turns --no-header into opts.header === false
  return { noHeader: o.header === false, hostCol: o.hostCol, countCol: o.countCol };
}

function need<T>(v: T | undefined, msg: string): T {
  if (v === undefined) throw new Error(msg);
  return v;
}

async function importCsv(file: string, o: ImportOpts): Promise<void> {
  const tenant = requireTenant(o.tenant);
  const db = openDb(resolveDbPath(o.db));
  try {
    const r = await runActivity(
      db,
      { tenant, kind: 'import', name: 'dns-csv' },
      () => ingestCsvDataset(db, { target: file, tenant, label: o.label, replace: o.replace, hostCol: o.hostCol, countCol: o.countCol, noHeader: o.header === false }),
      (res) => ({ dataset: res.label, rows: res.rows, skipped: res.skipped, message: res.summary.join(' | ') }),
    );
    for (const line of r.summary) console.log(line);
  } finally {
    db.close();
  }
}

async function cmdDiff(o: DiffOpts): Promise<void> {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const db = openDb(resolveDbPath(o.db));
  let temp: Dataset | undefined;
  try {
    let baseline: Dataset;
    let incoming: Dataset;
    let kind: DiffKind;

    if (o.file) {
      if (!!o.against === !!o.latest) {
        throw new Error('with --file, pass exactly one of --against <label> or --latest');
      }
      baseline = o.against
        ? need(getDataset(db, tenant, o.against), `no dataset '${o.against}' for tenant '${tenant}' (see: th list -t ${tenant})`)
        : need(latestDataset(db, tenant, 'dns'), `tenant '${tenant}' has no DNS baseline datasets yet - import a baseline with 'th import' first`);
      if (diffKindOf(baseline) !== 'dns') throw new Error(`with --file, baseline '${baseline.label}' must be a DNS baseline (kind=dns)`);
      kind = 'dns';
      incoming = createDataset(db, tenant, `__diff_tmp_${process.pid}_${Date.now()}`);
      temp = incoming;
      const writer = new HostWriter(db, incoming.id);
      await readHosts(o.file, csvOpts(o), (row) => writer.add(row.hostname, row.count));
      writer.flush();
      incoming.row_count = refreshRowCount(db, incoming.id);
      incoming.label = basename(o.file); // display only, temp dataset is dropped below
    } else if (o.from && o.to) {
      baseline = need(getDataset(db, tenant, o.from), `no dataset '${o.from}' for tenant '${tenant}' (see: th list -t ${tenant})`);
      incoming = need(getDataset(db, tenant, o.to), `no dataset '${o.to}' for tenant '${tenant}' (see: th list -t ${tenant})`);
      kind = diffKindOf(baseline);
      const incomingKind = diffKindOf(incoming);
      if (kind !== incomingKind) {
        throw new Error(`cannot diff '${baseline.label}' (${baseline.kind}) against '${incoming.label}' (${incoming.kind}) - pick two datasets of the same kind`);
      }
    } else {
      throw new Error('diff needs --file <csv> (plus --against <label> or --latest), or --from <label> --to <label>');
    }

    if (baseline.id === incoming.id) throw new Error('baseline and incoming are the same dataset');
    const counts = diffCounts(db, baseline.id, incoming.id, kind);

    if (o.csv) await writeCsvExport(o.csv, db, baseline.id, incoming.id, kind);
    if (o.json) printJson(db, tenant, baseline, incoming, counts, kind);
    else if (!o.csv) renderDiffTerminal(db, baseline, incoming, counts, o.limit ? parseInt(o.limit, 10) : 50);
    if (o.csv) console.log(`diff written to ${o.csv}`);
  } finally {
    if (temp) deleteDataset(db, temp.id);
    db.close();
  }
}

function printJson(db: import('node:sqlite').DatabaseSync, tenant: string, baseline: Dataset, incoming: Dataset, counts: DiffCounts, kind: DiffKind): void {
  const sizeKey = kind === 'events' ? 'events' : 'hostnames';
  console.log(
    JSON.stringify(
      {
        tenant,
        kind,
        baseline: { label: baseline.label, imported_at: baseline.imported_at, [sizeKey]: baseline.row_count },
        incoming: { label: incoming.label, [sizeKey]: incoming.row_count },
        summary: counts,
        added: [...iterAdded(db, baseline.id, incoming.id, kind)],
        removed: [...iterRemoved(db, baseline.id, incoming.id, kind)],
        changed: [...iterChanged(db, baseline.id, incoming.id, kind)],
      },
      null,
      2,
    ),
  );
}

async function writeCsvExport(path: string, db: import('node:sqlite').DatabaseSync, baselineId: number, incomingId: number, kind: DiffKind): Promise<void> {
  const out = createWriteStream(path);
  let n = 1; // header row
  // Writeable backpressure guard
  const writeAsync = async (line: string): Promise<void> => {
    if (!out.write(`${line}\n`)) await new Promise<void>((res) => out.once('drain', res));
    n++;
  };

  await writeAsync(csvRow(diffCsvColumns(kind)));
  for (const r of iterAdded(db, baselineId, incomingId, kind)) await writeAsync(csvRow(diffCsvRow('new', r)));
  for (const r of iterRemoved(db, baselineId, incomingId, kind)) await writeAsync(csvRow(diffCsvRow('removed', r)));
  for (const r of iterChanged(db, baselineId, incomingId, kind)) await writeAsync(csvRow(diffCsvRow('changed', r)));
  await new Promise<void>((res) => out.end(res));
  console.log(`wrote ${n} rows (header + ${n - 1} diff entries) to ${path}`);
}

function parseDuration(s: string): number {
  const m = /^(\d+(?:\.\d+)?)(ms|s|m|h|d)?$/.exec(s.trim());
  if (!m) throw new Error(`invalid duration '${s}' (examples: 90m, 2h, 600s)`);
  const mult = { ms: 1, s: 1000, m: 60000, h: 3600000, d: 86400000 }[m[2] ?? 'ms']!;
  return Math.round(parseFloat(m[1]) * mult);
}

async function importZeek(target: string, o: ImportOpts): Promise<void> {
  const tenant = requireTenant(o.tenant);
  const db = openDb(resolveDbPath(o.db));
  try {
    const r = await runActivity(
      db,
      { tenant, kind: 'import', name: 'zeek' },
      () => ingestZeekDataset(db, { target, tenant, label: o.label, replace: o.replace }),
      (res) => ({ dataset: res.label, rows: res.rows, skipped: res.skipped, message: res.summary.join(' | ') }),
    );
    for (const line of r.summary) console.log(line);
  } finally {
    db.close();
  }
}

async function importPcap(file: string, o: ImportOpts): Promise<void> {
  const tenant = requireTenant(o.tenant);
  const db = openDb(resolveDbPath(o.db));
  try {
    console.log(`running zeek over ${file}...`);
    const r = await runActivity(
      db,
      { tenant, kind: 'import', name: 'pcap' },
      () => ingestPcapDataset(db, { target: file, tenant, label: o.label, replace: o.replace, zeek: o.zeek }),
      (res) => ({ dataset: res.label, rows: res.rows, skipped: res.skipped, message: res.summary.join(' | ') }),
    );
    for (const line of r.summary) console.log(line);
  } finally {
    db.close();
  }
}

async function importSiem(file: string, o: ImportOpts): Promise<void> {
  const tenant = requireTenant(o.tenant);
  const db = openDb(resolveDbPath(o.db));
  try {
    const r = await runActivity(
      db,
      { tenant, kind: 'import', name: 'siem' },
      () => ingestSiemDataset(db, { target: file, tenant, label: o.label, replace: o.replace }),
      (res) => ({ dataset: res.label, rows: res.rows, skipped: res.skipped, message: res.summary.join(' | ') }),
    );
    for (const line of r.summary) console.log(line);
  } finally {
    db.close();
  }
}

async function importJson(file: string, o: ImportOpts): Promise<void> {
  const tenant = requireTenant(o.tenant);
  const db = openDb(resolveDbPath(o.db));
  try {
    const r = await runActivity(
      db,
      { tenant, kind: 'import', name: 'json' },
      () => ingestJsonDataset(db, { target: file, tenant, label: o.label, replace: o.replace }),
      (res) => ({ dataset: res.label, rows: res.rows, skipped: res.skipped, message: res.summary.join(' | ') }),
    );
    for (const line of r.summary) console.log(line);
  } finally {
    db.close();
  }
}

async function importEvtx(file: string, o: ImportOpts): Promise<void> {
  const tenant = requireTenant(o.tenant);
  const db = openDb(resolveDbPath(o.db));
  try {
    const r = await runActivity(
      db,
      { tenant, kind: 'import', name: 'evtx' },
      () => ingestEvtxDataset(db, { target: file, tenant, label: o.label, replace: o.replace }),
      (res) => ({ dataset: res.label, rows: res.rows, skipped: res.skipped, message: res.summary.join(' | ') }),
    );
    for (const line of r.summary) console.log(line);
  } finally {
    db.close();
  }
}

async function importSyslog(file: string, o: ImportOpts): Promise<void> {
  const tenant = requireTenant(o.tenant);
  const db = openDb(resolveDbPath(o.db));
  try {
    const r = await runActivity(
      db,
      { tenant, kind: 'import', name: 'syslog' },
      () => ingestSyslogDataset(db, { target: file, tenant, label: o.label, replace: o.replace }),
      (res) => ({ dataset: res.label, rows: res.rows, skipped: res.skipped, message: res.summary.join(' | ') }),
    );
    for (const line of r.summary) console.log(line);
  } finally {
    db.close();
  }
}

interface HuntOpts {
  tenant?: string;
  label?: string;
  json?: boolean;
  limit?: string;
  db?: string;
  minConns?: string;
  httpGet200?: boolean;
  maxCv?: string;
  minInterval?: string;
  minDuration?: string;
  minDenies?: string;
  minPorts?: string;
  minBytes?: string;
  ratio?: string;
  minTargets?: string;
  minFails?: string;
  by?: string;
  from?: string;
  to?: string;
}

interface InventoryOpts {
  tenant?: string;
  label?: string;
  json?: boolean;
  limit?: string;
  db?: string;
}

interface EventsOpts extends InventoryOpts {
  src?: string;
  dst?: string;
  port?: string;
  proto?: string;
  query?: string;
  from?: string;
  to?: string;
  csv?: string;
}

/** Resolve -t/-l to an events dataset, or throw with the house error text. */
function parseLimit(raw: string | undefined, fallback: number): number {
  if (raw === undefined) return fallback;
  const n = Number.parseInt(raw, 10);
  if (!Number.isInteger(n) || n <= 0) throw new Error('--limit must be a positive integer');
  return n;
}

function needEventsDataset(db: ReturnType<typeof openDb>, tenant: string, label?: string): Dataset {
  const ds = label
    ? need(getDataset(db, tenant, label), `no dataset '${label}' for tenant '${tenant}' (see: th list -t ${tenant})`)
    : need(latestDataset(db, tenant, 'events'), `tenant '${tenant}' has no event datasets - import logs with 'th import-zeek' or 'th import-siem' first`);
  if (ds.kind !== 'events') throw new Error(`dataset '${ds.label}' is a DNS baseline (kind=dns) - this command runs on event data`);
  return ds;
}

function fmtSeen(ms: number | null): string {
  return ms === null ? '-' : new Date(ms).toISOString().replace('T', ' ').slice(0, 16);
}

function cmdInventory(o: InventoryOpts): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const ds = needEventsDataset(db, tenant, o.label);
    const rows = hostInventory(db, ds.id);
    if (o.json) {
      console.log(JSON.stringify({ dataset: ds.label, rows }, null, 2));
      return;
    }
    huntHeader(db, tenant, ds.id, `host inventory: ${rows.length} hosts`);
    if (!rows.length) {
      console.log('no host activity in this dataset');
      return;
    }
    const limit = parseLimit(o.limit, 50);
    console.log(`${'IP'.padEnd(17)} ${'ROLE'.padEnd(8)} ${'PEERS'.padStart(5)} ${'CONNS'.padStart(6)} ${'BYTES'.padStart(10)}  ${'FIRST SEEN'.padEnd(16)} NAMES`);
    for (const r of rows.slice(0, limit)) {
      const roleRaw = r.role.padEnd(8);
      let role = roleRaw;
      if (r.role === 'server') role = c('cyan', roleRaw);
      else if (r.role === 'unknown') role = c('gray', roleRaw);
      const names = r.names.slice(0, 3).join(', ') + (r.names.length > 3 ? ` (+${r.names.length - 3})` : '');
      console.log(`${r.ip.padEnd(17)} ${role} ${String(r.peers).padStart(5)} ${String(r.conns).padStart(6)} ${formatBytes(r.bytes).padStart(10)}  ${fmtSeen(r.firstSeenMs).padEnd(16)} ${c('gray', names)}`);
    }
    if (rows.length > limit) console.log(c('gray', `... ${rows.length - limit} more hosts (use --limit)`));
  } finally {
    db.close();
  }
}

function cmdProfile(o: InventoryOpts): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const rows = [...tenantProfile(db, tenant).values()].sort((a, b) => b.bytes - a.bytes || a.ip.localeCompare(b.ip));
    if (o.json) {
      console.log(JSON.stringify({ tenant, rows: rows.map((r) => ({ ...r, peerIps: [...r.peerIps], ports: [...r.ports] })) }, null, 2));
      return;
    }
    if (!rows.length) {
      console.log(`tenant '${tenant}' has no event datasets or no traffic - import logs first`);
      return;
    }
    console.log(`tenant profile: ${rows.length} hosts learned across all events datasets`);
    console.log('');
    const limit = parseLimit(o.limit, 50);
    console.log(`${'IP'.padEnd(17)} ${'PEERS'.padStart(5)} ${'EXT'.padStart(4)} ${'PORTS'.padStart(5)} ${'CONNS'.padStart(6)} ${'BYTES'.padStart(10)}  ${'DATASETS'.padStart(8)}  ${'FIRST SEEN'.padEnd(16)}`);
    for (const r of rows.slice(0, limit)) {
      console.log(`${r.ip.padEnd(17)} ${String(r.peers).padStart(5)} ${String(r.extPeerCount).padStart(4)} ${String(r.ports.size).padStart(5)} ${String(r.conns).padStart(6)} ${formatBytes(r.bytes).padStart(10)}  ${String(r.datasetsSeen).padStart(8)}  ${fmtSeen(r.firstSeenMs).padEnd(16)}`);
    }
    if (rows.length > limit) console.log(c('gray', `... ${rows.length - limit} more hosts (use --limit)`));
    console.log('');
    console.log(c('gray', "the profile is what the policy hunt (th hunt policy) compares new behavior against"));
  } finally {
    db.close();
  }
}

function eventDetail(e: EventRow): string {
  const parts: string[] = [];
  if (e.dst_host) parts.push(e.dst_host);
  if (e.qtype) parts.push(`${e.qtype}${e.rcode ? ` ${e.rcode}` : ''}${e.dns_answers ? ` -> ${e.dns_answers}` : ''}`);
  if (e.uri) parts.push(`${e.method ? `${e.method} ` : ''}${e.uri}${e.status === null ? '' : ` -> ${e.status}`}`);
  if (e.user_agent) parts.push(`UA ${e.user_agent}`);
  return parts.join(' | ');
}

async function cmdEvents(o: EventsOpts, limitExplicit = false): Promise<void> {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const limit = parseLimit(o.limit, 50);
    const filters = { label: o.label, src: o.src, dst: o.dst, port: o.port, proto: o.proto, q: o.query, from: o.from, to: o.to };
    if (o.json) {
      const r = queryEvents(db, tenant, { ...filters, limit });
      console.log(JSON.stringify(r, null, 2));
      return;
    }
    if (o.csv) {
      const out = createWriteStream(o.csv);
      let count = 0;
      const writeAsync = async (line: string): Promise<void> => {
        if (!out.write(`${line}\r\n`)) await new Promise<void>((res) => out.once('drain', res));
      };
      try {
        await writeAsync(EVENT_CSV_COLUMNS.join(','));
        const rows = limitExplicit ? queryEvents(db, tenant, { ...filters, limit }).events : iterateEvents(db, tenant, filters).rows;
        for (const e of rows) {
          await writeAsync(eventCsvRow(e));
          count++;
        }
        await new Promise<void>((res, rej) => {
          out.once('error', rej);
          out.end(res);
        });
      } catch (err) {
        out.destroy();
        throw err;
      }
      console.log(`wrote ${count} rows (header + ${count} events) to ${o.csv}`);
      return;
    }
    const r = queryEvents(db, tenant, { ...filters, limit });
    if (!r.events.length) {
      console.log(`no matching events in dataset '${r.dataset.label}'`);
      return;
    }
    console.log(c('gray', `dataset '${r.dataset.label}': showing ${r.events.length} newest matching of ${r.dataset.row_count.toLocaleString()} rows`));
    console.log(`${'TIME'.padEnd(19)} ${'SRC'.padEnd(15)} ${'DST'.padEnd(23)} ${'PROTO'.padEnd(6)} ${'SENT'.padStart(8)} ${'RECV'.padStart(8)} DETAIL`);
    for (const e of r.events) {
      const time = e.ts == null ? '-' : new Date(e.ts).toISOString().replace('T', ' ').slice(0, 19);
      const dst = `${e.dst_ip ?? '-'}${e.dst_port === null ? '' : `:${e.dst_port}`}`;
      const sent = e.bytes_sent == null ? '-' : formatBytes(e.bytes_sent);
      const recv = e.bytes_recv == null ? '-' : formatBytes(e.bytes_recv);
      console.log(`${time.padEnd(19)} ${(e.src_ip ?? '-').padEnd(15)} ${dst.padEnd(23)} ${(e.proto ?? '-').padEnd(6)} ${sent.padStart(8)} ${recv.padStart(8)} ${c('gray', eventDetail(e))}`);
    }
    if (r.events.length >= limit) console.log(c('gray', `(limit ${limit}; use --limit or --json for more, max 200)`));
  } finally {
    db.close();
  }
}

function cmdNetmap(o: InventoryOpts): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const ds = needEventsDataset(db, tenant, o.label);
    const limit = parseLimit(o.limit, 200);
    const edges = netEdges(db, ds.id, { limit });
    const zones = zoneFlows(db, ds.id);
    if (o.json) {
      console.log(JSON.stringify({ dataset: ds.label, edges, zoneFlows: zones }, null, 2));
      return;
    }
    huntHeader(db, tenant, ds.id, `network map: ${edges.length} edges`);
    if (!edges.length) {
      console.log('no host-to-host traffic in this dataset');
      return;
    }
    console.log(`${'SOURCE'.padEnd(17)} ${'DESTINATION'.padEnd(17)} ${'PORTS'.padEnd(22)} ${'CONNS'.padStart(6)} ${'BYTES'.padStart(10)}`);
    for (const e of edges.slice(0, limit)) {
      const ports = e.ports.slice(0, 4).join(',') + (e.ports.length > 4 ? ` +${e.ports.length - 4}` : '');
      console.log(`${e.src_ip.padEnd(17)} ${e.dst_ip.padEnd(17)} ${ports.padEnd(22)} ${String(e.conns).padStart(6)} ${formatBytes(e.bytes).padStart(10)}`);
    }
    console.log('');
    if (zones.length) {
      console.log('zone flows:');
      for (const z of zones) {
        console.log(`  ${z.src_zone.padEnd(14)} -> ${z.dst_zone.padEnd(14)} ${String(z.flows).padStart(4)} flows  ${String(z.conns).padStart(6)} conns  ${formatBytes(z.bytes).padStart(10)}`);
      }
    } else {
      console.log(c('gray', 'zone flows: none in this dataset - source has no interface data'));
    }
  } finally {
    db.close();
  }
}

function scoreColor(score: number): string {
  const text = String(score).padStart(3);
  if (score >= 70) return c('red', text);
  if (score >= 40) return c('yellow', text);
  return c('gray', text);
}

async function cmdHunt(name: string, o: HuntOpts): Promise<void> {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const dbPath = resolveDbPath(o.db);
  const db = openDb(dbPath);
  const startedAtMs = Date.now();
  try {
    await (async () => {
    // tenant-level hunts learn across all datasets: -l/--limit must not steer (or crash) their lookup, and are not per-dataset knobs
    const localMod = getLocalHunt(name);
    const def = localMod?.def ?? getHunt(name);
    const isTenant = def?.tenantOnly ?? false;
    if (isTenant) {
      const skip = [o.label ? '-l' : '', o.limit ? '--limit' : ''].filter(Boolean).join(' and ');
      if (skip) console.log(c('gray', `note: ${skip} ignored for '${name}' - tenant hunts learn across all datasets and cap findings internally`));
    }
    const label = isTenant ? undefined : o.label;
    let ds: Dataset;
    if (label) {
      ds = need(getDataset(db, tenant, label), `no dataset '${label}' for tenant '${tenant}' (see: th list -t ${tenant})`);
    } else if (def?.dataset === 'any') {
      ds = need(
        latestDataset(db, tenant, 'events') ?? latestDataset(db, tenant, 'zeek-assets') ?? latestDataset(db, tenant),
        `tenant '${tenant}' has no datasets - import Zeek logs with 'th import-zeek' first`,
      );
    } else if (def?.dataset === 'events-or-dns') {
      ds = need(latestDataset(db, tenant, 'events') ?? latestDataset(db, tenant), `tenant '${tenant}' has no datasets - import traffic first`);
    } else {
      ds = need(latestDataset(db, tenant, 'events'), `tenant '${tenant}' has no event datasets - import Zeek logs with 'th import-zeek' first`);
    }
    if (name === 'intel' && ds.kind !== 'events' && ds.kind !== 'dns') {
      throw new Error(`dataset '${ds.label}' is kind=${ds.kind} - intel cross-check supports dns and events datasets`);
    }
    if (ds.kind !== 'events' && name !== 'inventory' && name !== 'intel') throw new Error(`dataset '${ds.label}' is a DNS baseline (kind=dns) - hunts run on event data imported with 'th import-zeek'`);
    const limit = parseLimit(o.limit, 25);
    const opts = { limit, json: o.json === true };
    const rules = listSuppressions(db, tenant);
    const feedback = listFeedback(db, tenant);
    const thresholds = listThresholds(db, tenant);
    const noteHidden = (hunt: string, suppressed: number, belowThreshold: number, minScore?: number): void => {
      if (suppressed) console.error(c('gray', `note: ${suppressed} finding(s) suppressed by tenant suppression rules (${hunt})`));
      if (belowThreshold) console.error(c('gray', `note: ${belowThreshold} finding(s) below severity threshold${minScore === undefined ? 's' : ` ${minScore}`} (${hunt})`));
    };
    const withHidden = <T extends object>(r: T, suppressed: number, belowThreshold: number): T & { suppressed?: number; belowThreshold?: number } => ({
      ...r,
      ...(suppressed ? { suppressed } : {}),
      ...(belowThreshold ? { belowThreshold } : {}),
    });
    const keep = <T>(hunt: string, rows: T[]): T[] => {
      const r = filterSuppressed(rules, hunt, rows);
      const scored = applyFeedbackRows(feedback, hunt, r.kept);
      const t = filterByThreshold(thresholds, hunt, scored);
      noteHidden(hunt, r.suppressed, t.belowThreshold, t.minScore);
      return t.kept;
    };
    const keepReport = <T extends { findings: unknown[] }>(hunt: string, report: T): { report: T; suppressed: number; belowThreshold: number } => {
      const fr = filterReportFindings(rules, hunt, report);
      const scored = applyFeedbackRows(feedback, hunt, fr.report.findings);
      const tr = filterByThreshold(thresholds, hunt, scored);
      noteHidden(hunt, fr.suppressed, tr.belowThreshold, tr.minScore);
      return { report: { ...fr.report, findings: tr.kept } as T, suppressed: fr.suppressed, belowThreshold: tr.belowThreshold };
    };
    const headerSize = name === 'intel' && ds.kind === 'dns' ? 'hostnames' : 'events';
    huntHeader(db, tenant, ds.id, `hunt: ${name}`, headerSize);
    switch (name) {
      case 'intel': {
        const scan = scanIntel(db, tenant, ds.id, { limit });
        renderIntel({ ...scan, hits: keep('intel', scan.hits) }, opts);
        break;
      }
      case 'beaconing': {
        const findings = huntBeaconing(db, ds.id, {
          minConns: o.minConns ? parseInt(o.minConns, 10) : undefined,
          maxCv: o.maxCv ? parseFloat(o.maxCv) : undefined,
          minIntervalMs: o.minInterval ? parseDuration(o.minInterval) : undefined,
          limit,
        });
        renderBeaconing(keep('beaconing', findings), opts);
        break;
      }
      case 'fft-beacons':
        renderFftBeacons(keep('fft-beacons', huntFftBeacons(db, ds.id, { minConns: o.minConns ? parseInt(o.minConns, 10) : undefined, httpGet200: o.httpGet200, limit })), opts);
        break;
      case 'dns-clusters': {
        const r = filterDnsClusterResult(rules, huntDnsClusters(db, ds.id, { limit }));
        if (r.suppressed) console.error(c('gray', `note: ${r.suppressed} finding(s) suppressed by tenant suppression rules (dns-clusters)`));
        renderDnsClusters(applyFeedbackDnsClusterResult(feedback, r.result), opts);
        break;
      }
      case 'long-conns': {
        const findings = huntLongConns(db, ds.id, {
          minDurationMs: o.minDuration ? parseDuration(o.minDuration) : undefined,
          limit,
        });
        renderLongConns(keep('long-conns', findings), opts);
        break;
      }
      case 'volume': {
        const by = o.by ?? 'src';
        if (by !== 'src' && by !== 'dst') throw new Error("--by must be 'src' or 'dst'");
        renderVolume(keep('volume', huntVolume(db, ds.id, { by, limit })), opts);
        break;
      }
      case 'dnstunnel':
        renderDnsTunnel(keep('dnstunnel', huntDnsTunnel(db, ds.id, { minConns: o.minConns ? parseInt(o.minConns, 10) : undefined, limit })), opts);
        break;
      case 'ml-anomaly':
        renderMl(keep('ml-anomaly', await scoreHosts(db, ds.id, dbPath, tenant, limit)), opts);
        break;
      case 'ml-lines':
        renderLogLines(keep('ml-lines', await scoreLogLines(db, ds.id, dbPath, tenant, limit)), opts);
        break;
      case 'iso-forest':
        renderIsoForest(keep('iso-forest', huntIsoForest(db, ds.id, { limit })), opts);
        break;
      case 'lateral':
        renderLateral(keep('lateral', huntLateral(db, ds.id, { minConns: o.minConns ? parseInt(o.minConns, 10) : undefined, limit })), opts);
        break;
      case 'scan':
        renderPortScan(keep('scan', huntPortScan(db, ds.id, { minPairs: o.minConns ? parseInt(o.minConns, 10) : undefined, limit })), opts);
        break;
      case 'transfer':
        renderTransfer(keep('transfer', huntTransfer(db, ds.id, { limit })), opts);
        break;
      case 'exfil':
        renderExfil(keep('exfil', huntExfil(db, ds.id, { limit })), opts);
        break;
      case 'web':
        renderWeb(keep('web', huntWeb(db, ds.id, { min404: o.minConns ? parseInt(o.minConns, 10) : undefined, limit })), opts);
        break;
      case 'ddns-c2':
        renderDdnsC2(keep('ddns-c2', huntDdnsC2(db, ds.id, { limit })), opts);
        break;
      case 'resp-outlier':
        renderResponseOutlier(keep('resp-outlier', huntResponseOutlier(db, ds.id, { limit })), opts);
        break;
      case 'pcr':
        renderPcr(keep('pcr', huntPcr(db, ds.id, { limit })), opts);
        break;
      case 'ingress':
        renderIngress(keep('ingress', huntIngress(db, ds.id, { limit })), opts);
        break;
      case 'rare-uri':
        renderRareUri(keep('rare-uri', huntRareUri(db, ds.id, { limit })), opts);
        break;
      case 'dga':
        renderDga(keep('dga', huntDga(db, ds.id, { limit })), opts);
        break;
      case 'auth-brute':
        renderAuthBrute(keep('auth-brute', huntAuthBrute(db, ds.id, { limit })), opts);
        break;
      case 'dns-lookalike':
        renderDnsLookalike(keep('dns-lookalike', huntDnsLookalike(db, ds.id, { limit })), opts);
        break;
      case 'auth-spray':
        renderAuthSpray(keep('auth-spray', huntAuthSpray(db, ds.id, { limit })), opts);
        break;
      case 'cloud-control':
        renderCloudControl(keep('cloud-control', huntCloudControl(db, ds.id, { limit })), opts);
        break;
      case 'impossible-travel':
        renderImpossibleTravel(keep('impossible-travel', huntImpossibleTravel(db, ds.id, { limit })), opts);
        break;
      case 'tls-weak':
        renderTlsWeak(keep('tls-weak', huntTlsWeak(db, ds.id, { limit })), opts);
        break;
      case 'tls-nonstd-port':
        renderTlsNonStdPort(keep('tls-nonstd-port', huntTlsNonStdPort(db, ds.id, { limit })), opts);
        break;
      case 'http-nonstd-port':
        renderHttpNonStdPort(keep('http-nonstd-port', huntHttpNonStdPort(db, ds.id, { limit, minConns: o.minConns ? parseInt(o.minConns, 10) : undefined })), opts);
        break;
      case 'http-encoded-uri':
        renderHttpEncodedUri(keep('http-encoded-uri', huntHttpEncodedUri(db, ds.id, { limit, minRequests: o.minConns ? parseInt(o.minConns, 10) : undefined })), opts);
        break;
      case 'fast-flux':
        renderFastFlux(keep('fast-flux', huntFastFlux(db, ds.id, { limit })), opts);
        break;
      case 'misconfig':
        renderMisconfig(keep('misconfig', huntMisconfig(db, ds.id, { limit })), opts);
        break;
      case 'deny-spike':
        renderDenySpike(keep('deny-spike', huntDenySpike(db, ds.id, {
          minDenies: o.minDenies ? parseInt(o.minDenies, 10) : undefined,
          minPorts: o.minPorts ? parseInt(o.minPorts, 10) : undefined,
          limit,
        })), opts);
        break;
      case 'exfil-app':
        renderExfilApp(keep('exfil-app', huntExfilApp(db, ds.id, {
          minBytes: o.minBytes ? parseInt(o.minBytes, 10) : undefined,
          ratio: o.ratio ? parseFloat(o.ratio) : undefined,
          limit,
        })), opts);
        break;
      case 'policy-anomaly':
        renderPolicyAnomaly(keep('policy-anomaly', huntPolicyAnomaly(db, ds.id, { limit })), opts);
        break;
      case 'smb-lateral':
        renderSmbLateral(keep('smb-lateral', huntSmbLateral(db, ds.id, {
          minTargets: o.minTargets ? parseInt(o.minTargets, 10) : undefined,
          limit,
        })), opts);
        break;
      case 'network-auth':
        renderNetworkAuth(keep('network-auth', huntNetworkAuth(db, ds.id, {
          minFails: o.minFails ? parseInt(o.minFails, 10) : undefined,
          minTargets: o.minTargets ? parseInt(o.minTargets, 10) : undefined,
          limit,
        })), opts);
        break;
      case 'file-intel':
        renderFileIntel(keep('file-intel', huntFileIntel(db, tenant, ds.id, { limit })), opts);
        break;
      case 'tls-anomaly':
        renderTlsAnomaly(keep('tls-anomaly', huntTlsAnomaly(db, ds.id, { limit })), opts);
        break;
      case 'policy': {
        const findings = keep('policy', huntPolicy(db, tenant, ds.id, { limit }));
        if (o.json) return void console.log(JSON.stringify({ dataset: ds.label, findings }, null, 2));
        console.log(`policy violations vs tenant history (${findings.length}):
`);
        for (const p of findings) {
          const sev = scoreColor(p.score);
          const subj = p.dst_ip === null ? p.src_ip : `${p.src_ip} -> ${p.dst_ip}${p.dst_port ? `:${p.dst_port}` : ''}`;
          console.log(`${sev}  ${p.kind.padEnd(16)} ${subj}`);
          console.log(`    ${c('gray', p.detail)}`);
        }
        if (!findings.length) console.log('no policy violations - the window matches what this tenant usually does');
        break;
      }
      case 'gaps': {
        const r = huntGaps(db, tenant, { fromLabel: o.from, toLabel: o.to, limit });
        if (!r) {
          console.log(`visibility gaps: tenant '${tenant}' needs at least two events datasets - import another window first`);
          break;
        }
        const gaps = keep('gaps', r.gaps);
        if (o.json) return void console.log(JSON.stringify({ from: r.from.label, to: r.to.label, gaps }, null, 2));
        console.log(`visibility gaps: ${r.from.label} vs ${r.to.label} (${gaps.length}):
`);
        for (const g of gaps) {
          const sev = g.direction === 'vanished' ? c('yellow', 'vanished') : c('gray', 'new     ');
          const seen = g.firstSeenMs === null ? '-' : new Date(g.lastSeenMs ?? 0).toISOString().replace('T', ' ').slice(0, 16);
          console.log(`  ${sev}  ${g.ip.padEnd(16)} ${String(g.conns).padStart(5)} conns  last seen ${seen}`);
          console.log(`    ${c('gray', g.detail)}`);
        }
        if (!gaps.length) console.log('no visibility gaps - the same hosts are active in both windows');
        break;
      }
      case 'coverage': {
        const rr = keepReport('coverage', tenantRanges(db, tenant));
        const r = rr.report;
        if (o.json) return void console.log(JSON.stringify(withHidden(r, rr.suppressed, rr.belowThreshold), null, 2));
        if (r.note) {
          console.log(c('gray', `coverage: ${r.note}`));
          break;
        }
        console.log(`range coverage matrix (${r.matrix.length} ranges; capability columns: ${r.capabilities.join(', ') || 'none observed'}):\n`);
        for (const row of r.matrix) {
          console.log(`  ${row.range.padEnd(20)} ${row.capabilities.join('+').padEnd(18)} ${String(row.hosts).padStart(4)} hosts  seen in [${row.datasets.join(', ')}]`);
        }
        if (r.findings.length) console.log('');
        for (const f of r.findings) {
          const sev = scoreColor(f.score);
          console.log(`${sev}  ${f.kind.padEnd(16)} ${f.range}`);
          console.log(`    ${c('gray', f.detail)}`);
        }
        if (!r.findings.length) console.log('no coverage blind spots found - every active range has matching DNS visibility');
        break;
      }
      case 'chokepoints': {
        const rr = keepReport('chokepoints', tenantChokepoints(db, tenant));
        const r = rr.report;
        if (o.json) return void console.log(JSON.stringify(withHidden(r, rr.suppressed, rr.belowThreshold), null, 2));
        if (r.note) {
          console.log(c('gray', `chokepoints: ${r.note}`));
          break;
        }
        console.log(`egress chokepoints (${r.ranges.length} ranges):\n`);
        for (const h of r.hops) {
          console.log(`  ${c('yellow', h.kind.padEnd(6))} ${h.ip.padEnd(16)} ${h.clients} clients -> ${h.extTargets} external targets`);
        }
        for (const ip of r.resolverHops) console.log(`  ${c('gray', 'dns   ')} ${ip.padEnd(16)} excluded - resolver, not a chokepoint`);
        for (const e of r.ranges) {
          if (e.noEgressSeen) {
            console.log(`  ${c('gray', e.range.padEnd(20))} no external egress observed`);
          } else {
            const via = e.viaHop ? ` via ${e.viaHop} (${Math.round((e.funnelRatio ?? 0) * 100)}%)` : ' (spread across direct connections)';
            console.log(`  ${e.range.padEnd(20)} ${String(e.extHosts).padStart(3)} ext targets, ${e.direct} direct${via}`);
          }
        }
        if (r.findings.length) console.log('');
        for (const f of r.findings) {
          const sev = c(f.score >= 70 ? 'red' : 'yellow', String(f.score).padStart(3));
          console.log(`${sev}  ${f.kind.padEnd(12)} ${f.range ?? f.ip ?? ''}`);
          console.log(`    ${c('gray', f.detail)}`);
        }
        if (!r.hops.length && !r.findings.length) console.log('no egress chokepoints found - ranges reach the internet directly');
        break;
      }
      case 'inventory': {
        const rr = keepReport('inventory', tenantInventory(db, tenant));
        const report = rr.report;
        const r = { ...report, summary: { ...report.summary, undeclared: report.findings.filter((f) => f.kind === 'undeclared-ip').length } };
        if (o.json) return void console.log(JSON.stringify(withHidden(r, rr.suppressed, rr.belowThreshold), null, 2));
        if (r.note) {
          console.log(c('gray', `inventory: ${r.note}`));
          break;
        }
        const s = r.summary;
        console.log(`inventory reconciliation: ${s.hosts} hosts, ${s.ranges} ranges declared (${s.nameOnly} name-only); ${s.observedIps} internal IPs observed, ${s.undeclared} undeclared:\n`);
        for (const f of r.findings) {
          const sev = scoreColor(f.score);
          console.log(`${sev}  ${f.kind.padEnd(20)} ${f.subject}`);
          console.log(`    ${c('gray', f.detail)}`);
        }
        if (!r.findings.length) console.log(`reconciliation clean - declared assets match observed traffic (import sheets with: th inventory-import <file.xlsx> -t ${tenant})`);
        break;
      }
      case 'drift': {
        const rr = keepReport('drift', tenantDrift(db, tenant));
        const r = rr.report;
        if (o.json) return void console.log(JSON.stringify(withHidden(r, rr.suppressed, rr.belowThreshold), null, 2));
        if (r.note) {
          console.log(c('gray', `drift: ${r.note}`));
          break;
        }
        const s = r.summary;
        console.log(`network drift: subject '${s.subject}' vs ${s.hosts} learned hosts / ${s.pairs} pairs / ${s.names} names (folded: ${s.folded.join(', ')}):\n`);
        for (const f of r.findings) {
          const sev = scoreColor(f.score);
          console.log(`${sev}  ${f.kind.padEnd(14)} ${f.subject}`);
          console.log(`    ${c('gray', f.detail)}`);
        }
        if (!r.findings.length) console.log('no drift - the newest window matches the learned baseline');
        break;
      }
      case 'peers': {
        const rr = keepReport('peers', tenantPeers(db, tenant));
        const r = rr.report;
        if (o.json) return void console.log(JSON.stringify(withHidden(r, rr.suppressed, rr.belowThreshold), null, 2));
        if (r.note) {
          console.log(c('gray', `peers: ${r.note}`));
          break;
        }
        const s = r.summary;
        console.log(`peer groups: ${s.hostsScored} learned hosts scored across ${s.groups} role/site groups (${s.declared} declared hosts):
`);
        for (const f of r.findings) {
          const sev = scoreColor(f.score);
          console.log(`${sev}  ${f.kind.padEnd(14)} ${f.subject}`);
          console.log(`    ${c('gray', f.detail)}`);
        }
        if (!r.findings.length) console.log('no peer outliers - every declared host behaves like its role/site group');
        break;
      }
      case 'epochs': {
        const rr = keepReport('epochs', tenantEpochs(db, tenant));
        const r = rr.report;
        if (o.json) return void console.log(JSON.stringify(withHidden(r, rr.suppressed, rr.belowThreshold), null, 2));
        if (r.note) {
          console.log(c('gray', `epochs: ${r.note}`));
          break;
        }
        const s = r.summary;
        console.log(`epochs: ${s.weeks.length} weeks learned [${s.weeks.join(', ')}]; ${s.active} active / ${s.new} new / ${s.gone} gone of ${s.hosts} hosts:
`);
        for (const f of r.findings) {
          const sev = scoreColor(f.score);
          console.log(`${sev}  ${f.kind.padEnd(14)} ${f.subject}`);
          console.log(`    ${c('gray', f.detail)}`);
        }
        if (!r.findings.length) console.log('no epoch changes - host lifecycle stable and weekly volume comparable');
        break;
      }
      case 'ensemble': {
        const { rows: allRows, notes } = await runEnsemble(db, ds.id, dbPath, tenant, limit);
        const er = filterEnsembleRows(rules, allRows);
        const tr = filterEnsembleByThresholds(thresholds, applyFeedbackEnsembleRows(feedback, er.kept));
        const rows = tr.kept.map((r) => toFinding(r, ds));
        noteHidden('ensemble', er.suppressed, tr.belowThreshold);
        if (o.json) return void console.log(JSON.stringify(withHidden({ dataset: ds.label, rows, notes }, er.suppressed, tr.belowThreshold), null, 2));
        for (const n of notes) console.log(c('gray', `note: ${n}`));
        console.log(`combined triage queue (all detectors, ranked):\n`);
        for (const r of rows as EnsembleRow[]) {
          const sev = scoreColor(r.score);
          console.log(`${sev}  ${r.hunt.padEnd(13)} ${r.subject}`);
          console.log(`    ${c('gray', r.detail)}`);
        }
        if (!rows.length) console.log('no findings from any detector');
        break;
      }
      default: {
        if (!localMod) throw new Error(`unknown hunt '${name}'`);
        const rows = keep(name, await runLocalHunt(localMod, {
          dbPath,
          tenant,
          dataset: { id: ds.id, label: ds.label, row_count: ds.row_count, imported_at: ds.imported_at },
          limit,
        }));
        if (o.json) return void console.log(JSON.stringify({ dataset: ds.label, findings: rows }, null, 2));
        if (!rows.length) {
          console.log(`no findings from local hunt '${name}'`);
          break;
        }
        for (const f of rows) {
          console.log(`${scoreColor(f.score)}  ${f.subject}`);
          console.log(`    ${c('gray', f.detail)}`);
        }
        break;
      }
    }
    })();
    recordActivity(db, { tenant, kind: 'hunt', name, dataset: o.label ?? null, status: 'ok', startedAtMs, message: 'completed' });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    recordActivity(db, { tenant, kind: 'hunt', name, dataset: o.label ?? null, status: 'error', startedAtMs, error: message, message });
    throw err;
  } finally {
    db.close();
  }
}

async function cmdMlTrain(o: { tenant?: string; label?: string; epochs?: string; db?: string }): Promise<void> {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const dbPath = resolveDbPath(o.db);
  const db = openDb(dbPath);
  try {
    const ds = o.label
      ? need(getDataset(db, tenant, o.label), `no dataset '${o.label}' for tenant '${tenant}' (see: th list -t ${tenant})`)
      : need(latestDataset(db, tenant, 'events'), `tenant '${tenant}' has no event datasets - import Zeek logs with 'th import-zeek' first`);
    const epochs = o.epochs ? parseInt(o.epochs, 10) : 60;
    huntHeader(db, tenant, ds.id, `ml: training autoencoder on per-host behavioral profiles`);
    const res = await trainAutoencoder(db, ds.id, dbPath, tenant, ds.label, epochs);
    console.log(`trained on ${res.hosts} hosts, ${res.epochs} epochs, final loss ${res.finalLoss.toFixed(4)}`);
    console.log(`model saved: ${res.modelPath}`);
    console.log(`score hosts with: th hunt ml-anomaly -t ${tenant}`);
  } finally {
    db.close();
  }
}

async function cmdMlTrainLines(o: { tenant?: string; label?: string; epochs?: string; db?: string }): Promise<void> {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const dbPath = resolveDbPath(o.db);
  const db = openDb(dbPath);
  try {
    const ds = o.label
      ? need(getDataset(db, tenant, o.label), `no dataset '${o.label}' for tenant '${tenant}' (see: th list -t ${tenant})`)
      : need(latestDataset(db, tenant, 'events'), `tenant '${tenant}' has no event datasets - import SIEM logs with 'th import-siem' first`);
    const epochs = o.epochs ? parseInt(o.epochs, 10) : 20;
    huntHeader(db, tenant, ds.id, 'ml: training BPE + Conv1D log-line autoencoder on retained SIEM raw lines');
    const res = await trainLineAutoencoder(db, ds.id, dbPath, tenant, ds.label, epochs);
    console.log(`trained on ${res.lines} raw log lines, vocab ${res.vocab}, ${res.epochs} epochs, final loss ${res.finalLoss.toFixed(4)}`);
    console.log(`model saved: ${res.modelPath}`);
    console.log(`score lines with: th hunt ml-lines -t ${tenant}`);
  } finally {
    db.close();
  }
}

function cmdList(o: { tenant?: string; db?: string }): void {
  const db = openDb(resolveDbPath(o.db));
  try {
    const datasets = listDatasets(db, o.tenant);
    if (datasets.length === 0) {
      console.log(o.tenant ? `no datasets for tenant '${o.tenant}'` : 'no datasets yet - import one with: th import <file.csv> -t <tenant>');
      return;
    }
    let currentTenant = '';
    for (const d of datasets) {
      if (d.tenant !== currentTenant) {
        currentTenant = d.tenant;
        console.log(`${d.tenant}:`);
      }
      console.log(`  ${d.label.padEnd(30)} ${d.row_count.toLocaleString().padStart(9)} ${d.kind === 'events' ? 'events    ' : 'hostnames '} imported ${d.imported_at}`);
    }
  } finally {
    db.close();
  }
}

function cmdDeleteDataset(o: { tenant?: string; label?: string; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const label = need(o.label, '--label <name> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const ds = need(getDataset(db, tenant, label), `no dataset '${label}' for tenant '${tenant}' (see: th list -t ${tenant})`);
    deleteDataset(db, ds.id);
    console.log(`deleted dataset '${ds.label}' for tenant '${tenant}' (${ds.row_count.toLocaleString()} rows, kind ${ds.kind})`);
  } finally {
    db.close();
  }
}

function cmdCleanup(o: { tenant?: string; olderThan?: string; keepLatest?: string; dryRun?: boolean; json?: boolean; db?: string }): void {
  const olderThanDays = Number(o.olderThan);
  if (!Number.isFinite(olderThanDays) || olderThanDays < 0) throw new Error('invalid --older-than - expected a non-negative number of days');
  const keepLatest = o.keepLatest === undefined ? 1 : Number(o.keepLatest);
  if (!Number.isInteger(keepLatest) || keepLatest < 0) throw new Error('invalid --keep-latest - expected a non-negative integer');
  const db = openDb(resolveDbPath(o.db));
  try {
    const result = cleanupDatasets(db, { tenant: o.tenant, olderThanDays, keepLatest, dryRun: o.dryRun });
    if (o.json) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }
    const verb = o.dryRun ? 'would delete' : 'deleted';
    if (!result.deleted.length) {
      console.log(`no datasets older than ${result.cutoff} (keeping newest ${keepLatest} per tenant/kind)`);
      return;
    }
    console.log(`${verb} ${result.deleted.length} dataset(s) older than ${result.cutoff} (keeping newest ${keepLatest} per tenant/kind):`);
    for (const d of result.deleted) console.log(`  ${d.tenant}/${d.label} (${d.kind}, ${d.row_count.toLocaleString()} rows, imported ${d.imported_at})`);
    if (!o.dryRun) db.exec('VACUUM');
  } finally {
    db.close();
  }
}

function cmdTenants(o: { db?: string }): void {
  const db = openDb(resolveDbPath(o.db));
  try {
    const tenants = listTenants(db);
    if (tenants.length === 0) {
      console.log('no tenants yet - import one with: th import <file.csv> -t <tenant>');
      return;
    }
    for (const t of tenants) console.log(`${t.tenant.padEnd(30)} ${t.datasets} datasets, ${t.hosts.toLocaleString()} hostnames total`);
  } finally {
    db.close();
  }
}

function cmdSuppressions(o: { tenant?: string; db?: string; json?: boolean }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const rules = listSuppressions(db, tenant);
    if (o.json) {
      console.log(JSON.stringify(rules, null, 2));
      return;
    }
    if (!rules.length) {
      console.log(`no suppression rules for '${tenant}' - add one with: th suppress -t ${tenant} --pattern <glob>`);
      return;
    }
    console.log(`suppression rules for '${tenant}' (${rules.length}):\n`);
    for (const r of rules) {
      console.log(`  #${r.id}  ${r.hunt.padEnd(14)} ${r.pattern}${r.note ? `  - ${r.note}` : ''}  (${r.createdAt})`);
    }
  } finally {
    db.close();
  }
}

function cmdSuppress(o: { tenant?: string; hunt?: string; pattern?: string; note?: string; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const pattern = need(o.pattern, '--pattern <glob> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const rule = addSuppression(db, tenant, { hunt: o.hunt, pattern, note: o.note });
    console.log(`suppression #${rule.id} added for '${tenant}': hunt ${rule.hunt}, pattern '${rule.pattern}'`);
  } finally {
    db.close();
  }
}

function cmdIntelList(o: { tenant?: string; db?: string; json?: boolean }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const indicators = listIntel(db, tenant);
    if (o.json) {
      console.log(JSON.stringify(indicators, null, 2));
      return;
    }
    if (!indicators.length) {
      console.log(`no intel indicators for '${tenant}' - add one with: th intel-add -t ${tenant} <domain|ip|cidr|sha256>`);
      return;
    }
    console.log(`intel indicators for '${tenant}' (${indicators.length}):\n`);
    for (const ind of indicators) {
      console.log(`  #${ind.id}  ${ind.kind.padEnd(6)} ${ind.value}${ind.note ? `  - ${ind.note}` : ''}  (${ind.createdAt})`);
    }
  } finally {
    db.close();
  }
}

function cmdIntelAdd(value: string, o: { tenant?: string; kind?: string; note?: string; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const ind = addIntel(db, tenant, { value, kind: o.kind, note: o.note });
    console.log(`intel indicator #${ind.id} added for '${tenant}': ${ind.kind} ${ind.value}`);
  } finally {
    db.close();
  }
}

function cmdIntelRemove(o: { tenant?: string; id?: string; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const id = Number(o.id);
  if (!Number.isInteger(id) || id <= 0) throw new Error('invalid --id - expected a positive integer');
  const db = openDb(resolveDbPath(o.db));
  try {
    if (!removeIntel(db, tenant, id)) throw new Error(`no intel indicator #${id} for tenant '${tenant}'`);
    console.log(`intel indicator #${id} removed for '${tenant}'`);
  } finally {
    db.close();
  }
}

function cmdIntelImport(file: string, o: { tenant?: string; note?: string; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const lines = readFileSync(file, 'utf8').split(/\r?\n/);
    const res = importIntel(db, tenant, lines, o.note);
    console.log(`intel import for '${tenant}': ${res.added} added, ${res.skipped} duplicate(s) skipped, ${res.invalid.length} invalid`);
    for (const bad of res.invalid) console.log(c('gray', `  invalid ${bad}`));
  } finally {
    db.close();
  }
}

function cmdIobExport(file: string, o: { tenant?: string; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const bundle = exportIobsStix(db, tenant);
    const text = JSON.stringify(bundle, null, 2) + '\n';
    if (file === '-') process.stdout.write(text);
    else {
      writeFileSync(file, text, 'utf8');
      console.log(`exported ${bundle.objects.length} STIX object(s) for '${tenant}' to ${file}`);
    }
  } finally {
    db.close();
  }
}

function cmdIobImport(file: string, o: { tenant?: string; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const raw = file === '-' ? readFileSync(0, 'utf8') : readFileSync(file, 'utf8');
    let doc: unknown;
    try {
      doc = JSON.parse(raw);
    } catch {
      throw new Error(`STIX file '${file}' is not valid JSON`);
    }
    const res = importIobsStix(db, tenant, doc);
    console.log(`STIX IOB import for '${tenant}': ${res.added} added, ${res.updated} updated, ${res.skipped} skipped`);
    for (const err of res.errors) console.log(c('red', `  ${err}`));
  } finally {
    db.close();
  }
}

function cmdIobAdd(o: { tenant?: string; id?: string; name?: string; hunt?: string; params?: string; minScore?: string; description?: string; refs?: string[]; disabled?: boolean; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  let params: unknown = undefined;
  if (o.params !== undefined) {
    try {
      params = JSON.parse(o.params);
    } catch {
      throw new Error('--params must be valid JSON');
    }
  }
  const db = openDb(resolveDbPath(o.db));
  try {
    const iob = saveIob(db, tenant, {
      id: o.id,
      name: o.name,
      hunt: o.hunt,
      params,
      minScore: o.minScore,
      description: o.description,
      references: o.refs ?? [],
      enabled: o.disabled ? false : true,
    });
    console.log(`behavior indicator #${iob.id} saved for '${iob.tenant}': ${iob.name} (${iob.hunt}${iob.enabled ? '' : ', disabled'})`);
  } finally {
    db.close();
  }
}

function cmdIobList(o: { tenant?: string; db?: string; json?: boolean }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const iobs = listIobs(db, tenant);
    if (o.json) {
      console.log(JSON.stringify(iobs, null, 2));
      return;
    }
    if (!iobs.length) {
      console.log(`no behavior indicators for '${tenant}' - add one with: th iob-add -t ${tenant} --name <name> --hunt <hunt> --description <text>`);
      return;
    }
    console.log(`behavior indicators for '${tenant}' (${iobs.length}):\n`);
    for (const i of iobs) {
      const extra = [i.minScore !== null ? `min score ${i.minScore}` : '', i.enabled ? '' : 'disabled'].filter(Boolean).join(', ');
      console.log(`  #${i.id}  ${i.name}  [${i.hunt}]${extra ? `  (${extra})` : ''}`);
      console.log(`      ${i.description}`);
      if (i.references.length) console.log(c('gray', `      refs: ${i.references.join(', ')}`));
    }
  } finally {
    db.close();
  }
}

function cmdIobRemove(o: { tenant?: string; id?: string; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const id = Number(o.id);
  if (!Number.isInteger(id) || id <= 0) throw new Error('invalid --id - expected a positive integer');
  const db = openDb(resolveDbPath(o.db));
  try {
    if (!removeIob(db, tenant, id)) throw new Error(`no behavior indicator #${id} for tenant '${tenant}'`);
    console.log(`behavior indicator #${id} removed for '${tenant}'`);
  } finally {
    db.close();
  }
}

async function cmdIobEval(o: { tenant?: string; label?: string; id?: string; db?: string; json?: boolean }): Promise<void> {
  const tenant = need(o.tenant, '--tenant <name> is required');
  let id: number | undefined;
  if (o.id !== undefined) {
    id = Number(o.id);
    if (!Number.isInteger(id) || id <= 0) throw new Error('invalid --id - expected a positive integer');
  }
  const dbPath = resolveDbPath(o.db);
  const db = openDb(dbPath);
  try {
    const report = await evaluateIobs(db, dbPath, tenant, { label: o.label ?? null, ...(id !== undefined ? { id } : {}) });
    if (o.json) {
      console.log(JSON.stringify(report, null, 2));
      return;
    }
    console.log('');
    console.log(`tenant:   ${report.tenant}`);
    console.log(`dataset:  ${report.dataset.label}  (imported ${report.dataset.imported_at}, ${report.dataset.row_count} events)`);
    console.log('');
    for (const r of report.results) {
      if (r.error) console.log(`${c('red', 'error')}  #${r.iob.id} ${r.iob.name}: ${r.error}`);
      else console.log(`#${r.iob.id} ${r.iob.name} (${r.iob.hunt}): ${r.counts.findings} finding${r.counts.findings === 1 ? '' : 's'}${r.counts.belowMinScore ? `, ${r.counts.belowMinScore} below min score` : ''}`);
    }
    console.log('');
    console.log(`matching findings (${report.findings.length}):`);
    for (const f of report.findings) {
      console.log(`  score ${String(f.score).padStart(3)}  ${f.hunt}  ${f.subject}  [${f.iobs.map((x) => x.name).join(', ')}]`);
    }
  } finally {
    db.close();
  }
}

function cmdUnsuppress(o: { tenant?: string; id?: string; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const id = Number(o.id);
  if (!Number.isInteger(id) || id <= 0) throw new Error("invalid --id - expected a positive integer");
  const db = openDb(resolveDbPath(o.db));
  try {
    if (!removeSuppression(db, tenant, id)) throw new Error(`no suppression #${id} for tenant '${tenant}'`);
    console.log(`suppression #${id} removed for '${tenant}'`);
  } finally {
    db.close();
  }
}

function cmdThresholds(o: { tenant?: string; db?: string; json?: boolean }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const thresholds = listThresholds(db, tenant);
    if (o.json) {
      console.log(JSON.stringify(thresholds, null, 2));
      return;
    }
    if (!thresholds.length) {
      console.log(`no severity thresholds for '${tenant}' - set one with: th threshold-set -t ${tenant} <hunt> <minScore>`);
      return;
    }
    console.log(`severity thresholds for '${tenant}' (${thresholds.length}):\n`);
    for (const t of thresholds) console.log(`  ${t.hunt.padEnd(14)} min score ${String(t.minScore).padStart(3)}  (updated ${t.updatedAt})`);
  } finally {
    db.close();
  }
}
function cmdThresholdSet(o: { tenant?: string; hunt?: string; minScore?: string; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const hunt = need(o.hunt, 'hunt is required');
  const minScore = Number(o.minScore);
  const db = openDb(resolveDbPath(o.db));
  try {
    const t = setThreshold(db, tenant, hunt, minScore);
    console.log(`severity threshold set for '${tenant}': hunt ${t.hunt}, min score ${t.minScore}`);
  } finally {
    db.close();
  }
}
function cmdThresholdRemove(o: { tenant?: string; hunt?: string; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const hunt = need(o.hunt, 'hunt is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    if (!removeThreshold(db, tenant, hunt)) throw new Error(`no severity threshold for hunt '${hunt}' in tenant '${tenant}'`);
    console.log(`severity threshold removed for '${tenant}': hunt ${hunt}`);
  } finally {
    db.close();
  }
}
function cmdFeedback(o: { tenant?: string; db?: string; json?: boolean }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const rules = listFeedback(db, tenant);
    if (o.json) {
      console.log(JSON.stringify(rules, null, 2));
      return;
    }
    if (!rules.length) {
      console.log(`no feedback rules for '${tenant}' - add one with: th feedback-set -t ${tenant} --verdict confirmed --pattern <glob>`);
      return;
    }
    console.log(`feedback rules for '${tenant}' (${rules.length}):\n`);
    for (const r of rules) {
      console.log(`  #${r.id}  ${r.hunt.padEnd(14)} ${r.verdict.padEnd(14)} ${r.pattern}${r.note ? `  - ${r.note}` : ''}  (updated ${r.updatedAt})`);
    }
  } finally {
    db.close();
  }
}

function cmdFeedbackSet(o: { tenant?: string; hunt?: string; pattern?: string; verdict?: string; note?: string; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const pattern = need(o.pattern, '--pattern <glob> is required');
  const verdict = need(o.verdict, '--verdict is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const rule = setFeedback(db, tenant, { hunt: o.hunt, pattern, verdict, note: o.note });
    console.log(`feedback #${rule.id} set for '${tenant}': ${rule.hunt} '${rule.pattern}' -> ${rule.verdict}`);
  } finally {
    db.close();
  }
}

function cmdFeedbackRemove(o: { tenant?: string; id?: string; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const id = Number(o.id);
  if (!Number.isInteger(id) || id <= 0) throw new Error('invalid --id - expected a positive integer');
  const db = openDb(resolveDbPath(o.db));
  try {
    if (!removeFeedback(db, tenant, id)) throw new Error(`no feedback #${id} for tenant '${tenant}'`);
    console.log(`feedback #${id} removed for '${tenant}'`);
  } finally {
    db.close();
  }
}

function cmdQuality(o: { tenant?: string; days?: string; db?: string; json?: boolean }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const days = o.days === undefined ? undefined : Number(o.days);
  const db = openDb(resolveDbPath(o.db));
  try {
    const report = qualityReport(db, tenant, { days });
    if (o.json) {
      console.log(JSON.stringify(report, null, 2));
      return;
    }
    console.log(`disposition quality for '${tenant}' (${report.totals.total} total):\n`);
    if (!report.byHunt.length) console.log('  no feedback rules yet');
    for (const h of report.byHunt) {
      const fp = h.falsePositiveRate === null ? '-' : `${h.falsePositiveRate}%`;
      const cf = h.confirmRate === null ? '-' : `${h.confirmRate}%`;
      console.log(`  ${h.hunt.padEnd(14)} confirmed=${h.confirmed} false-positive=${h.falsePositive} follow-up=${h.needsFollowUp} fp-rate=${fp} confirm-rate=${cf}`);
    }
    if (report.suggestions.length) {
      console.log('\nsuggestions (not applied):');
      for (const s of report.suggestions) console.log(`  [${s.kind}] ${s.reason}`);
    }
    const d = report.digest;
    console.log(`\nlast ${d.days} days: ${d.counts.total} dispositions (${d.counts.confirmed} confirmed, ${d.counts.falsePositive} false positive, ${d.counts.needsFollowUp} needs follow-up)`);
    for (const f of d.needsFollowUp) console.log(`  follow-up: ${f.hunt} ${f.pattern}${f.note ? ` - ${f.note}` : ''}`);
  } finally {
    db.close();
  }
}

async function cmdCorrelate(o: { tenant?: string; label?: string; minDetectors?: string; entity?: string; limit?: string; json?: boolean; db?: string }): Promise<void> {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const minDetectors = o.minDetectors === undefined ? undefined : Number(o.minDetectors);
  const limit = o.limit === undefined ? undefined : Number(o.limit);
  const dbPath = resolveDbPath(o.db);
  const db = openDb(dbPath);
  try {
    const report = await correlateFindings(db, dbPath, tenant, { dataset: o.label, minDetectors, entity: o.entity, limit });
    if (o.json) {
      console.log(JSON.stringify(report, null, 2));
      return;
    }
    console.log(`correlation for '${tenant}' on dataset '${report.dataset.label}' (${report.entities.length} of ${report.totalEntities} entities, min ${report.minDetectors} detectors):\n`);
    if (!report.entities.length) console.log('  no entity was flagged by enough independent detectors');
    for (const e of report.entities) {
      const seen = e.firstSeen && e.lastSeen ? `${e.firstSeen} .. ${e.lastSeen}` : 'no timed events';
      console.log(`  ${e.entity.kind}:${e.entity.value}  [${e.detectors.join(', ')}]  events=${e.eventCount}  ${seen}`);
      for (const v of e.votes) console.log(`    ${v.hunt.padEnd(14)} ${String(v.score).padStart(3)}  ${v.subject}  - ${v.detail}`);
    }
    for (const n of report.notes) console.log(`\nnote: ${n}`);
  } finally {
    db.close();
  }
}

function cmdAttackCoverage(o: { tenant?: string; label?: string; json?: boolean; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const dbPath = resolveDbPath(o.db);
  const db = openDb(dbPath);
  try {
    const report = attackCoverage(db, dbPath, tenant, { dataset: o.label });
    if (o.json) {
      console.log(JSON.stringify(report, null, 2));
      return;
    }
    console.log(`ATT&CK coverage for '${tenant}' on ${report.dataset ? `dataset '${report.dataset.label}'` : 'no events dataset'} (${report.summary.covered} covered, ${report.summary.blind} blind, ${report.summary.untested} untested of ${report.summary.total}):\n`);
    for (const src of report.sources) console.log(`  ${src.available ? 'yes' : 'no '}  ${src.id.padEnd(22)} ${src.detail}`);
    console.log('');
    for (const t of report.techniques) {
      const basis = t.basis ? ` [${t.basis}]` : '';
      const hunts = t.hunts.length ? t.hunts.map((h) => `${h.id}${h.runnable ? '' : `(not runnable: ${h.reason})`}`).join(', ') : 'no detector';
      console.log(`  ${t.status.padEnd(8)} ${t.id.padEnd(10)} ${t.name}${basis} - ${hunts || t.reason}`);
    }
    if (report.supportingHunts.length) {
      console.log('\nsupporting hunts (not counted as technique coverage):');
      console.log(`  ${report.supportingHunts.map((h) => `${h.id}${h.ready ? '' : ' (not ready)'}`).join(', ')}`);
    }
  } finally {
    db.close();
  }
}

function scheduleLine(s: Schedule): string {
  const last = s.lastRunAt ? `${s.lastRunAt} ${s.lastStatus ?? ''}: ${s.lastMessage ?? ''}` : 'never run';
  return `  #${s.id}  ${s.hunt.padEnd(14)} ${(s.label || '(latest)').padEnd(16)} every ${String(s.everyMinutes).padStart(4)}m  ${s.enabled ? 'enabled' : 'disabled'}  ${last}`;
}

function cmdModels(o: { tenant?: string; db?: string; json?: boolean }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const dbPath = resolveDbPath(o.db);
  const db = openDb(dbPath);
  try {
    const models = listModels(db, dbPath, tenant);
    if (o.json) {
      console.log(JSON.stringify(models, null, 2));
      return;
    }
    console.log(`models for '${tenant}':\n`);
    for (const m of models) console.log(formatModelStatus(m));
  } finally {
    db.close();
  }
}

function cmdScheduleList(o: { tenant?: string; db?: string; json?: boolean }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const db = openDb(resolveDbPath(o.db));
  try {
    const schedules = listSchedules(db, tenant);
    if (o.json) {
      console.log(JSON.stringify(schedules, null, 2));
      return;
    }
    if (!schedules.length) {
      console.log(`no hunt schedules for '${tenant}' - add one with: th schedule-add -t ${tenant} <hunt> --every <minutes>`);
      return;
    }
    console.log(`hunt schedules for '${tenant}' (${schedules.length}):\n`);
    for (const s of schedules) console.log(scheduleLine(s));
  } finally {
    db.close();
  }
}

function cmdScheduleAdd(hunt: string, o: { tenant?: string; every?: string; label?: string; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const every = Number(need(o.every, '--every <minutes> is required'));
  const db = openDb(resolveDbPath(o.db));
  try {
    const s = saveSchedule(db, tenant, { hunt, label: o.label, everyMinutes: every });
    console.log(`schedule #${s.id} saved for '${tenant}': hunt ${s.hunt}, label ${s.label || '(latest)'}, every ${s.everyMinutes}m`);
  } finally {
    db.close();
  }
}

function cmdScheduleRemove(o: { tenant?: string; id?: string; db?: string }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const id = Number(o.id);
  if (!Number.isInteger(id) || id <= 0) throw new Error('invalid --id - expected a positive integer');
  const db = openDb(resolveDbPath(o.db));
  try {
    if (!removeSchedule(db, tenant, id)) throw new Error(`no schedule #${id} for tenant '${tenant}'`);
    console.log(`schedule #${id} removed for '${tenant}'`);
  } finally {
    db.close();
  }
}

async function cmdScheduleRun(o: { tenant?: string; id?: string; db?: string }): Promise<void> {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const dbPath = resolveDbPath(o.db);
  const db = openDb(dbPath);
  try {
    if (o.id !== undefined) {
      const id = Number(o.id);
      if (!Number.isInteger(id) || id <= 0) throw new Error('invalid --id - expected a positive integer');
      if (!findSchedule(db, tenant, id)) throw new Error(`no schedule #${id} for tenant '${tenant}'`);
      const run = await runSchedule(db, dbPath, id);
      console.log(`#${run.schedule.id} ${run.schedule.hunt} ${run.ok ? 'ok' : 'error'}: ${run.schedule.lastMessage ?? run.error ?? ''}`);
      if (!run.ok) process.exitCode = 1;
      return;
    }
    const runs = await runDueSchedules(db, dbPath, { tenant });
    if (!runs.length) {
      console.log(`no schedules due for '${tenant}'`);
      return;
    }
    for (const run of runs) {
      console.log(`#${run.schedule.id} ${run.schedule.hunt} ${run.ok ? 'ok' : 'error'}: ${run.schedule.lastMessage ?? run.error ?? ''}`);
      if (!run.ok) process.exitCode = 1;
    }
  } finally {
    db.close();
  }
}

function cmdScheduleRuns(o: { tenant?: string; id?: string; limit?: string; db?: string; json?: boolean }): void {
  const tenant = need(o.tenant, '--tenant <name> is required');
  let scheduleId: number | undefined;
  if (o.id !== undefined) {
    scheduleId = Number(o.id);
    if (!Number.isInteger(scheduleId) || scheduleId <= 0) throw new Error('invalid --id - expected a positive integer');
  }
  let limit = 20;
  if (o.limit !== undefined) {
    limit = Number(o.limit);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new Error('invalid --limit - expected a whole number between 1 and 100');
  }
  const db = openDb(resolveDbPath(o.db));
  try {
    const runs = listScheduleRuns(db, tenant, scheduleId, limit);
    if (o.json) {
      console.log(JSON.stringify(runs, null, 2));
      return;
    }
    if (!runs.length) {
      console.log(`no schedule run history for '${tenant}'`);
      return;
    }
    console.log(`schedule run history for '${tenant}' (${runs.length}):\n`);
    for (const r of runs) console.log(`  #${r.scheduleId} ${r.runAt} ${r.status}: ${r.message}${r.dataset ? ` [${r.dataset}]` : ''}`);
  } finally {
    db.close();
  }
}

async function cmdEvidence(o: { tenant?: string; label?: string; kind?: string; format?: string; hunt?: string; subject?: string; detail?: string; score?: string; raw?: string; out?: string; db?: string }): Promise<void> {
  const tenant = need(o.tenant, '--tenant <name> is required');
  if (o.kind !== undefined && o.kind !== 'finding' && o.kind !== 'queue') throw new Error("invalid --kind - expected 'finding' or 'queue'");
  let kind: 'finding' | 'queue';
  if (o.kind === 'finding' || (o.kind === undefined && o.hunt)) kind = 'finding';
  else kind = 'queue';
  let finding: unknown;
  if (kind === 'finding') {
    finding = {
      hunt: need(o.hunt, '--hunt <name> is required for finding evidence'),
      subject: need(o.subject, '--subject <text> is required for finding evidence'),
      detail: o.detail ?? '',
      score: o.score === undefined ? 0 : Number(o.score),
    };
  }
  const dbPath = resolveDbPath(o.db);
  const db = openDb(dbPath);
  try {
    const result = await generateEvidence(db, dbPath, {
      tenant,
      label: o.label,
      kind,
      format: o.format,
      finding,
      rawLimit: o.raw === undefined ? undefined : Number(o.raw),
    });
    if (o.out) {
      writeFileSync(o.out, result.body, 'utf8');
      console.log(`wrote ${result.filename} to ${o.out}`);
      return;
    }
    process.stdout.write(result.body);
  } finally {
    db.close();
  }
}

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(1)} GB`;
}

function cmdBackup(file: string, o: { force?: boolean; json?: boolean; db?: string }): void {
  const dbPath = resolveDbPath(o.db);
  const db = openDb(dbPath);
  try {
    const result = backupDatabase(db, dbPath, file, { force: o.force });
    if (o.json) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }
    console.log(`backed up ${dbPath} to ${result.backupPath} (${fmtBytes(result.bytes)}, schema v${result.schemaVersion})`);
  } finally {
    db.close();
  }
}

function cmdRestore(file: string, o: { force?: boolean; json?: boolean; db?: string }): void {
  const dbPath = resolveDbPath(o.db);
  const result = restoreDatabase(file, dbPath, { force: o.force });
  const db = openDb(dbPath);
  try {
    const report = doctorReport(db, dbPath);
    if (!report.integrityOk) throw new Error(`restored database failed integrity check: ${report.integrity}`);
    if (o.json) {
      console.log(JSON.stringify({ ...result, doctor: report }, null, 2));
      return;
    }
    console.log(`restored ${result.restoredFrom} to ${result.targetPath} (${fmtBytes(result.bytes)}, schema v${report.schemaVersion})`);
    console.log(`smoke check: integrity ${report.integrity}; ${report.counts.datasets} datasets, ${report.counts.events} events`);
  } finally {
    db.close();
  }
}

function cmdDoctor(o: { json?: boolean; db?: string }): void {
  const dbPath = resolveDbPath(o.db);
  const db = openDb(dbPath);
  try {
    const report = doctorReport(db, dbPath);
    if (o.json) {
      console.log(JSON.stringify(report, null, 2));
      return;
    }
    console.log(`db:        ${report.dbPath}`);
    console.log(`schema:    v${report.schemaVersion} (expected v${report.expectedSchemaVersion})`);
    console.log(`integrity: ${report.integrity}`);
    console.log(`data:      ${report.counts.tenants} tenants, ${report.counts.datasets} datasets (dns ${report.counts.dnsDatasets}, events ${report.counts.eventsDatasets}, prefixes ${report.counts.prefixesDatasets}), ${report.counts.events} events, ${report.counts.hosts} hosts, ${report.counts.assets} assets, ${report.counts.schedules} schedules, ${report.counts.jobs} jobs`);
    console.log(`disk:      db ${fmtBytes(report.disk.databaseBytes)} (wal ${fmtBytes(report.disk.walBytes)}, shm ${fmtBytes(report.disk.shmBytes)}), models ${fmtBytes(report.disk.modelsBytes)}, staging ${fmtBytes(report.disk.stagingBytes)}`);
    console.log(`staging:   ${report.staging.root} - ${report.staging.uploads} uploads (${fmtBytes(report.staging.bytes)}), ${report.staging.staleUploads} stale (${fmtBytes(report.staging.staleBytes)})`);
    if (!report.models.length) {
      console.log('models:    no tenants/datasets yet');
    } else {
      console.log('models:');
      for (const m of report.models) console.log(`  ${m.tenant.padEnd(20)} ${formatModelStatus(m)}`);
    }
  } finally {
    db.close();
  }
}

function cmdCleanupStage(o: { olderThan?: string; dryRun?: boolean; json?: boolean }): void {
  const hours = o.olderThan === undefined ? 24 : Number(o.olderThan);
  if (!Number.isFinite(hours) || hours < 0) throw new Error('invalid --older-than - expected a non-negative number of hours');
  const result = cleanupStage(STAGE_ROOT, hours * 3600 * 1000, { dryRun: o.dryRun });
  if (o.json) {
    console.log(JSON.stringify({ root: STAGE_ROOT, olderThanHours: hours, dryRun: Boolean(o.dryRun), ...result }, null, 2));
    return;
  }
  if (!result.removed.length) {
    console.log(`no staged uploads older than ${hours}h in ${STAGE_ROOT}`);
    return;
  }
  const verb = o.dryRun ? 'would remove' : 'removed';
  console.log(`${verb} ${result.removed.length} staged upload(s) (${fmtBytes(result.freedBytes)}) from ${STAGE_ROOT}:`);
  for (const path of result.removed) console.log(`  ${path}`);
}

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version?: string };
const program = new Command();
program
  .name('venatic')
  .description('local-first threat hunting workbench for SOC analysts')
  .version(pkg.version ?? '0.0.0');

program
  .command('import')
  .description('import a DNS hostname CSV as a dataset for a tenant')
  .argument('<file>', 'CSV file to import')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'dataset label (default: file name without extension)')
  .option('--replace', 'overwrite an existing dataset with the same label', false)
  .option('--host-col <name>', 'CSV column with the hostname (default: auto-detect)')
  .option('--count-col <name>', 'CSV column with the query count (default: auto-detect)')
  .option('--no-header', 'CSV has no header row (column 1 = host, column 2 = count)')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((file: string, o: ImportOpts) => importCsv(file, o));

program
  .command('diff')
  .description('diff a new CSV or dataset against a baseline; shows NEW / REMOVED / CHANGED hostnames')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--file <csv>', 'new CSV to compare (results are not stored)')
  .option('--against <label>', 'stored dataset to use as baseline (with --file)')
  .option('--latest', 'use the most recently imported dataset as baseline (with --file)')
  .option('--from <label>', 'baseline dataset for a stored-vs-stored diff')
  .option('--to <label>', 'newer dataset for a stored-vs-stored diff')
  .option('--host-col <name>', 'CSV column with the hostname (default: auto-detect)')
  .option('--count-col <name>', 'CSV column with the query count (default: auto-detect)')
  .option('--no-header', 'CSV has no header row (column 1 = host, column 2 = count)')
  .option('--json', 'print the full diff as JSON to stdout', false)
  .option('--csv <path>', 'write the full diff to a CSV file (type,hostname,count_baseline,count_incoming)')
  .option('--limit <n>', 'rows shown per section in terminal output', '50')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: DiffOpts) => cmdDiff(o));

program
  .command('import-zeek')
  .description('import Zeek TSV logs (conn/dns/http/ssl/files/smb_files/kerberos/ntlm/notice/weird plus known_hosts/known_services/software assets; raw or .gz; file or directory) as an events dataset')
  .argument('<target>', 'Zeek .log/.log.gz file or a directory containing them')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'dataset label (default: file/dir name without extension)')
  .option('--replace', 'overwrite an existing dataset with the same label', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((target: string, o: ImportOpts) => importZeek(target, o));

program
  .command('import-pcap')
  .description('import a packet capture (.pcap/.pcapng) by running Zeek over it first (needs zeek on PATH, $ZEEK, or --zeek)')
  .argument('<file>', 'pcap or pcapng file')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'dataset label (default: file name without extension)')
  .option('--replace', 'overwrite an existing dataset with the same label', false)
  .option('--zeek <cmd>', 'zeek command to run (default: $ZEEK or zeek on PATH; on Windows point this at a runnable zeek wrapper)')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((file: string, o: ImportOpts) => importPcap(file, o));

program
  .command('hunt')
  .description(`run a detection hunt over an events dataset (${allHuntIds().join(', ')})`)
  .addArgument(new Argument('<name>', 'which hunt to run').choices([...allHuntIds()]))
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'events dataset label (default: most recent events dataset)')
  .option('--from <label>', 'gaps hunt: older dataset label (default: second-newest events dataset)')
  .option('--to <label>', 'gaps hunt: newer dataset label (default: newest events dataset)')
  .option('--json', 'print findings as JSON to stdout', false)
  .option('--limit <n>', 'max findings to show', '25')
  .option('--min-conns <n>', 'min connections per pair/domain (beaconing, dnstunnel) / min 404s (web)')
  .option('--http-get-200', 'fft-beacons: only count HTTP GET requests that returned 200', false)
  .option('--max-cv <x>', 'beaconing: max interval coefficient of variation (default 0.2; lower = stricter)')
  .option('--min-interval <dur>', 'beaconing: ignore pairs with mean interval below this (e.g. 500ms, 5s; default 1s)')
  .option('--min-duration <dur>', 'long-conns: minimum duration (e.g. 90m, 2h; default 1h)')
  .option('--min-denies <n>', 'deny-spike: min denied flows per source (default 20)')
  .option('--min-ports <n>', 'deny-spike: min distinct denied ports per source (default 8)')
  .option('--min-bytes <n>', 'exfil-app: min upload bytes per flow (default 10000000)')
  .option('--ratio <x>', 'exfil-app: min sent/recv ratio (default 3)')
  .option('--min-targets <n>', 'smb-lateral: min distinct internal targets (default 3)')
  .option('--min-fails <n>', 'network-auth: min failed Kerberos/NTLM rows per source/user (default 10)')
  .option('--by <side>', 'volume: rank by src or dst hosts (default src)')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((name: string, o: HuntOpts) => cmdHunt(name, o));

program
  .command('inventory')
  .description('per-host activity rollup with heuristic roles (server/client/unknown) over an events dataset')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'events dataset label (default: most recent events dataset)')
  .option('--json', 'print rows as JSON to stdout', false)
  .option('--limit <n>', 'hosts shown in terminal output', '50')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: InventoryOpts) => cmdInventory(o));

program
  .command('profile')
  .description('per-tenant learned behavior profile across all events datasets (what the policy hunt compares against)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--json', 'print rows as JSON to stdout', false)
  .option('--limit <n>', 'hosts to show (default 50)')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: InventoryOpts) => cmdProfile(o));

program
  .command('events')
  .description('search raw events from an events dataset (newest first)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'events dataset label (default: most recent events dataset)')
  .option('--src <ip>', 'exact source IP filter')
  .option('--dst <ip>', 'exact destination IP filter')
  .option('--port <n>', 'exact destination port filter (1-65535)')
  .option('--proto <name>', 'protocol filter (e.g. tcp, udp)')
  .option('--from <iso>', 'earliest event time, inclusive (ISO 8601 with timezone, e.g. 2026-10-31T10:00:00Z)')
  .option('--to <iso>', 'latest event time, inclusive (ISO 8601 with timezone)')
  .option('-q, --query <text>', 'case-insensitive substring across IPs, host, URI, user agent and DNS answers')
  .option('--limit <n>', 'max rows (1-200, default 50)', '50')
  .option('--csv <path>', 'write all matching rows to a CSV file (with an explicit --limit, only that many)')
  .option('--json', 'print rows as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: EventsOpts, cmd: Command) => cmdEvents(o, cmd.getOptionValueSource('limit') === 'cli'));

program
  .command('netmap')
  .description('host-to-host edge list (bytes-ranked) plus zone flows when the source carries firewall interfaces')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'events dataset label (default: most recent events dataset)')
  .option('--json', 'print edges and zone flows as JSON to stdout', false)
  .option('--limit <n>', 'max edges returned (applies in SQL)', '200')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: InventoryOpts) => cmdNetmap(o));

program
  .command('import-siem')
  .description('import a SIEM CSV export whose "Raw Event Log" column carries FortiOS KV (traffic; UTM dns/virus/ips/app-ctrl/webfilter) or IIS W3C lines')
  .argument('<file>', 'SIEM CSV export with a Raw Event Log column')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'dataset label (default: file name without extension)')
  .option('--replace', 'overwrite an existing dataset with the same label', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((file: string, o: ImportOpts) => importSiem(file, o));

program
  .command('import-json')
  .description('import JSON/NDJSON event exports (Windows Event/Sysmon, CloudTrail, Azure/M365, GCP Cloud Audit, Cloudflare Logpush, AWS Security Hub, normalized records)')
  .argument('<file>', 'JSON array, envelope object, or NDJSON file (.gz supported)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'dataset label (default: file name without extension)')
  .option('--replace', 'overwrite an existing dataset with the same label', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((file: string, o: ImportOpts) => importJson(file, o));

program
  .command('import-syslog')
  .description('import syslog files (RFC 3164/5424) with FortiOS, IIS, pfSense filterlog, Cisco ASA, Palo Alto PAN-OS, Juniper SRX and Check Point parsing')
  .argument('<file>', 'syslog text file (.gz supported)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'dataset label (default: file name without extension)')
  .option('--replace', 'overwrite an existing dataset with the same label', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((file: string, o: ImportOpts) => importSyslog(file, o));

program
  .command('import-evtx')
  .description('import a binary Windows Event Log (.evtx) - Security, Sysmon and other channels')
  .argument('<file>', 'Windows .evtx file')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'dataset label (default: file name without extension)')
  .option('--replace', 'overwrite an existing dataset with the same label', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((file: string, o: ImportOpts) => importEvtx(file, o));

program
  .command('ml-train')
  .description('train the per-host autoencoder on an events dataset (tensorflow.js, unsupervised)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'events dataset label (default: most recent events dataset)')
  .option('--epochs <n>', 'training epochs', '60')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; label?: string; epochs?: string; db?: string }) => cmdMlTrain(o));

program
  .command('ml-train-lines')
  .description('train the BPE + Conv1D log-line autoencoder on retained SIEM raw log lines (tensorflow.js, unsupervised)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'events dataset label (default: most recent events dataset)')
  .option('--epochs <n>', 'training epochs', '20')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; label?: string; epochs?: string; db?: string }) => cmdMlTrainLines(o));

program
  .command('import-prefixes')
  .description('import first-16-byte protocol prefixes from a Zeek classify_prefix.log or a CSV with prefix,label columns')
  .argument('<file>', 'classify_prefix.log or CSV (hex prefix column, optional label)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'dataset label (default: file name without extension)')
  .option('--replace', 'overwrite an existing dataset with the same label', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action(async (file: string, o: { tenant?: string; label?: string; replace?: boolean; db?: string }) => {
    const tenant = requireTenant(o.tenant);
    const db = openDb(resolveDbPath(o.db));
    try {
      const r = await runActivity(
        db,
        { tenant, kind: 'import', name: 'prefixes' },
        () => ingestPrefixDataset(db, { target: file, tenant, label: o.label, replace: o.replace }),
        (res) => ({ dataset: res.label, rows: res.rows, skipped: res.skipped, message: res.summary.join(' | ') }),
      );
      console.log(`imported ${r.rows} prefix samples as '${r.label}'`);
      for (const line of r.summary) console.log(c('gray', line));
    } finally {
      db.close();
    }
  });

program
  .command('ml-train-proto')
  .description('train the protocol classifier on a labeled prefix dataset (tensorflow.js dense network)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'prefix dataset label (default: most recent prefix dataset)')
  .option('--epochs <n>', 'training epochs', '20')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action(async (o: { tenant?: string; label?: string; epochs?: string; db?: string }) => {
    const tenant = requireTenant(o.tenant);
    const epochs = o.epochs === undefined ? 20 : Number(o.epochs);
    const db = openDb(resolveDbPath(o.db));
    try {
      const ds = resolvePrefixDataset(db, tenant, o.label);
      const r = await trainProtoClassifier(db, ds.id, resolveDbPath(o.db), tenant, ds.label, epochs);
      console.log(`trained protocol classifier on ${r.samples} prefix samples (${r.classes.length} classes: ${r.classes.join(', ')}; ${r.epochs} epochs, final loss ${r.finalLoss.toFixed(4)})`);
      console.log(c('gray', `model: ${r.modelPath}`));
    } finally {
      db.close();
    }
  });

program
  .command('proto-scan')
  .description('list protocol prefix scans whose predicted protocol confidence is below the threshold')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'prefix dataset label (default: most recent prefix dataset)')
  .option('--min-confidence <x>', 'flag predictions below this confidence (0-1, default 0.95)', '0.95')
  .option('--limit <n>', 'max findings to show', '25')
  .option('--json', 'print findings as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action(async (o: { tenant?: string; label?: string; minConfidence?: string; limit?: string; json?: boolean; db?: string }) => {
    const tenant = requireTenant(o.tenant);
    const threshold = Number(o.minConfidence ?? '0.95');
    const limit = Number(o.limit ?? '25');
    const db = openDb(resolveDbPath(o.db));
    try {
      const ds = resolvePrefixDataset(db, tenant, o.label);
      const findings = await scanProtoAnomalies(db, ds.id, resolveDbPath(o.db), tenant, threshold, limit);
      if (!o.json) console.log(c('gray', `prefix dataset '${ds.label}' - ${findings.length} low-confidence scan(s)`));
      renderProtoScan(findings, { json: o.json });
    } finally {
      db.close();
    }
  });

program
  .command('inventory-import')
  .description('import an enterprise asset sheet (.xlsx: name/ip/cidr/site/role/owner columns) for reconciliation against observed traffic')
  .argument('<file>', 'asset workbook (.xlsx, first visible sheet is read)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--replace', 'delete this tenant\'s previously declared assets first', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((file: string, o: { tenant?: string; replace?: boolean; db?: string }) => {
    const tenant = requireTenant(o.tenant);
    const db = openDb(resolveDbPath(o.db));
    try {
      const rows = readXlsx(readFileSync(file));
      const res = importInventory(db, tenant, rows, { replace: o.replace === true });
      console.log(`inventory imported for '${tenant}': ${res.added} added, ${res.updated} updated, ${res.skipped} rows skipped`);
      if (res.note) console.log(c('gray', `note: ${res.note}`));
      console.log(`reconcile with: th hunt inventory -t ${tenant}`);
    } finally {
      db.close();
    }
  });

program
  .command('intel-add')
  .description('add a known-bad domain, IP, CIDR or SHA-256 hash for a tenant (auto-detects kind)')
  .argument('<value>', 'domain, IP, CIDR or SHA-256 hash (domains match exact and subdomains)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--kind <kind>', 'force kind: domain, ip, cidr or sha256 (default: auto-detect)')
  .option('--note <text>', 'note stored with the indicator')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((value: string, o: { tenant?: string; kind?: string; note?: string; db?: string }) => cmdIntelAdd(value, o));

program
  .command('intel-list')
  .description('list known-bad intel indicators for a tenant')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--json', 'print indicators as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; db?: string; json?: boolean }) => cmdIntelList(o));

program
  .command('intel-remove')
  .description('remove a known-bad intel indicator by id (see: th intel-list -t <tenant>)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .requiredOption('--id <n>', 'intel indicator id')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; id?: string; db?: string }) => cmdIntelRemove(o));

program
  .command('intel-import')
  .description('bulk-import intel indicators from a text file (one domain, IP, CIDR or SHA-256 hash per line; # comments ignored)')
  .argument('<file>', 'text file with one indicator per line')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--note <text>', 'note stored with each imported indicator')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((file: string, o: { tenant?: string; note?: string; db?: string }) => cmdIntelImport(file, o));

program
  .command('iob-add')
  .description('create or update a behavior indicator: a hunt with fixed parameters, description and references')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .requiredOption('--name <text>', 'indicator name (unique per tenant)')
  .requiredOption('--hunt <name>', 'hunt the indicator evaluates')
  .requiredOption('--description <text>', 'what behavior the indicator describes')
  .option('--params <json>', 'hunt parameters as JSON (e.g. \'{"min-conns":10}\')')
  .option('--min-score <n>', 'drop findings scoring below this value (0-100)')
  .option('--ref <text>', 'reference or ATT&CK mapping (repeatable)', (v: string, prev: string[]) => [...prev, v], [] as string[])
  .option('--disabled', 'store the indicator disabled (skipped during evaluation)', false)
  .option('--id <n>', 'update an existing indicator by id')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; id?: string; name?: string; hunt?: string; params?: string; minScore?: string; description?: string; refs?: string[]; disabled?: boolean; db?: string }) => cmdIobAdd(o));

program
  .command('iob-list')
  .description('list behavior indicators for a tenant')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--json', 'print indicators as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; db?: string; json?: boolean }) => cmdIobList(o));

program
  .command('iob-remove')
  .description('remove a behavior indicator by id')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .requiredOption('--id <n>', 'indicator id')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; id?: string; db?: string }) => cmdIobRemove(o));

program
  .command('iob-eval')
  .description('evaluate enabled behavior indicators on an events dataset and list matching findings')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'events dataset label (default: most recent events dataset)')
  .option('--id <n>', 'evaluate one indicator by id (including a disabled one)')
  .option('--json', 'print the full evaluation report as JSON', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; label?: string; id?: string; db?: string; json?: boolean }) => cmdIobEval(o));

program
  .command('iob-export')
  .description('export behavior indicators as a STIX 2.1 bundle (OCA behavior/detection objects)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .argument('<file>', 'output file (use - for stdout)')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((file: string, o: { tenant?: string; db?: string }) => cmdIobExport(file, o));

program
  .command('iob-import')
  .description('import behavior indicators from a STIX 2.1 bundle exported by iob-export')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .argument('<file>', 'STIX bundle file (use - for stdin)')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((file: string, o: { tenant?: string; db?: string }) => cmdIobImport(file, o));

program
  .command('suppress')
  .description('add a suppression rule that hides matching findings from hunts and the ensemble queue')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--hunt <name>', 'hunt name to suppress, or * for all hunts', '*')
  .requiredOption('--pattern <glob>', 'glob matched against finding fields (e.g. 10.0.0.5 or *.corp.example)')
  .option('--note <text>', 'why this is suppressed')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; hunt?: string; pattern?: string; note?: string; db?: string }) => cmdSuppress(o));

program
  .command('unsuppress')
  .description('remove a suppression rule by id (see: th suppressions -t <tenant>)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .requiredOption('--id <n>', 'suppression rule id')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; id?: string; db?: string }) => cmdUnsuppress(o));

program
  .command('suppressions')
  .description('list suppression rules for a tenant')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--json', 'print rules as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; db?: string; json?: boolean }) => cmdSuppressions(o));

program
  .command('threshold-set')
  .description('set a per-hunt minimum score threshold (0-100) that hides lower-scoring findings at output time')
  .argument('<hunt>', 'scored hunt name (e.g. beaconing, ensemble)')
  .argument('<minScore>', 'minimum score 0-100')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((hunt: string, minScore: string, o: { tenant?: string; db?: string }) => cmdThresholdSet({ ...o, hunt, minScore }));

program
  .command('threshold-remove')
  .description('remove a per-hunt severity threshold')
  .argument('<hunt>', 'hunt name')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((hunt: string, o: { tenant?: string; db?: string }) => cmdThresholdRemove({ ...o, hunt }));

program
  .command('thresholds')
  .description('list per-hunt severity thresholds for a tenant')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--json', 'print thresholds as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; db?: string; json?: boolean }) => cmdThresholds(o));

program
  .command('feedback-set')
  .description('save or update an analyst disposition that adjusts finding scores (confirmed +10, false-positive halves, needs-follow-up unchanged)')
  .argument('<pattern>', 'glob matched against finding fields')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .requiredOption('--verdict <verdict>', 'confirmed, false-positive or needs-follow-up')
  .option('--hunt <name>', 'hunt name to apply to, or * for all hunts', '*')
  .option('--note <text>', 'why this disposition was set')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((pattern: string, o: { tenant?: string; hunt?: string; verdict?: string; note?: string; db?: string }) => cmdFeedbackSet({ ...o, pattern }));

program
  .command('feedback')
  .description('list analyst feedback rules for a tenant')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--json', 'print feedback rules as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; db?: string; json?: boolean }) => cmdFeedback(o));

program
  .command('feedback-remove')
  .description('remove an analyst feedback rule by id')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .requiredOption('--id <n>', 'feedback rule id')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; id?: string; db?: string }) => cmdFeedbackRemove(o));

program
  .command('quality')
  .description('show disposition quality rates, tuning suggestions (never applied) and the trailing weekly digest')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--days <n>', 'digest window in days', '7')
  .option('--json', 'print the report as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; days?: string; db?: string; json?: boolean }) => cmdQuality(o));

program
  .command('correlate')
  .description('merge findings across detectors by explicit entity within one dataset, with event activity timeline')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'events dataset label (default: most recent events dataset)')
  .option('--min-detectors <n>', 'minimum independent detectors per entity', '2')
  .option('--entity <ip|domain>', 'return one entity even if fewer detectors flagged it')
  .option('--limit <n>', 'maximum entities to return', '20')
  .option('--json', 'print the report as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; label?: string; minDetectors?: string; entity?: string; limit?: string; json?: boolean; db?: string }) => cmdCorrelate(o));

program
  .command('attack-coverage')
  .description('map hunts to MITRE ATT&CK techniques and data sources; show covered, blind and untested areas')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'events dataset label (default: most recent events dataset)')
  .option('--json', 'print the report as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; label?: string; json?: boolean; db?: string }) => cmdAttackCoverage(o));

program
  .command('models')
  .description('show saved model status (trained, stale, not trained) for a tenant')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--json', 'print model status as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; db?: string; json?: boolean }) => cmdModels(o));

program
  .command('schedule-list')
  .description('list scheduled hunt runs for a tenant')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--json', 'print schedules as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; db?: string; json?: boolean }) => cmdScheduleList(o));

program
  .command('schedule-add')
  .description('create or update a scheduled hunt run (the dashboard timer runs due schedules)')
  .argument('<hunt>', 'hunt name (e.g. beaconing, ensemble, misconfig)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .requiredOption('--every <minutes>', 'run interval in minutes (1-10080)')
  .option('-l, --label <name>', 'events dataset label (default: most recent events dataset)')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((hunt: string, o: { tenant?: string; every?: string; label?: string; db?: string }) => cmdScheduleAdd(hunt, o));

program
  .command('schedule-remove')
  .description('remove a scheduled hunt run by id')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .requiredOption('--id <n>', 'schedule id')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; id?: string; db?: string }) => cmdScheduleRemove(o));

program
  .command('schedule-run')
  .description('run one schedule now (--id) or every due schedule for a tenant')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--id <n>', 'schedule id to run immediately (omit to run due schedules)')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; id?: string; db?: string }) => cmdScheduleRun(o));

program
  .command('schedule-runs')
  .description('show recent run history for scheduled hunts')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('--id <n>', 'filter to one schedule id')
  .option('--limit <n>', 'maximum number of runs (1-100, default 20)')
  .option('--json', 'print run history as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; id?: string; limit?: string; db?: string; json?: boolean }) => cmdScheduleRuns(o));

program
  .command('list')
  .description('list imported datasets, optionally for one tenant')
  .option('-t, --tenant <name>', 'filter by tenant')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; db?: string }) => cmdList(o));

program
  .command('delete-dataset')
  .description('delete an imported dataset and its rows (events, hosts, Zeek assets)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .requiredOption('-l, --label <name>', 'dataset label (see: th list -t <tenant>)')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; label?: string; db?: string }) => cmdDeleteDataset(o));

program
  .command('cleanup')
  .description('delete expired datasets (keeps newest N per tenant/kind) and reclaim disk')
  .option('-t, --tenant <name>', 'filter by tenant')
  .requiredOption('--older-than <days>', 'delete datasets imported at least this many days ago')
  .option('--keep-latest <n>', 'keep newest N datasets per tenant/kind (default 1)', '1')
  .option('--dry-run', 'show what would be deleted without deleting', false)
  .option('--json', 'print result as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; olderThan?: string; keepLatest?: string; dryRun?: boolean; json?: boolean; db?: string }) => cmdCleanup(o));

program
  .command('tenants')
  .description('list tenants and their dataset totals')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { db?: string }) => cmdTenants(o));

program
  .command('evidence')
  .description('export a triage queue or finding evidence pack without entire logs')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'events dataset label (default: most recent events dataset)')
  .option('--kind <kind>', 'queue or finding (default: finding when --hunt is given, else queue)')
  .option('--format <fmt>', 'md, html, json or ipynb (pivot seed notebook)', 'md')
  .option('--hunt <name>', 'detector name for a finding pack')
  .option('--subject <text>', 'finding subject for a finding pack')
  .option('--detail <text>', 'finding detail for a finding pack')
  .option('--score <n>', 'finding score for a finding pack', '0')
  .option('--raw <n>', 'selected raw rows to include per finding')
  .option('--out <file>', 'write the pack to a file instead of stdout')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; label?: string; kind?: string; format?: string; hunt?: string; subject?: string; detail?: string; score?: string; raw?: string; out?: string; db?: string }) => cmdEvidence(o));

program
  .command('backup')
  .description('write a consistent, verified backup of the database (VACUUM INTO)')
  .argument('<file>', 'backup file to write')
  .option('--force', 'overwrite an existing backup file', false)
  .option('--json', 'print backup details as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((file: string, o: { force?: boolean; json?: boolean; db?: string }) => cmdBackup(file, o));

program
  .command('restore')
  .description('restore a backup over the database path (stop the dashboard server first)')
  .argument('<file>', 'backup file to restore')
  .option('--force', 'overwrite the existing database', false)
  .option('--json', 'print restore details as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((file: string, o: { force?: boolean; json?: boolean; db?: string }) => cmdRestore(file, o));

program
  .command('doctor')
  .description('check database integrity, schema, model inventory, disk and staging usage')
  .option('--json', 'print full diagnostics as JSON to stdout', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { json?: boolean; db?: string }) => cmdDoctor(o));

program
  .command('cleanup-stage')
  .description('remove abandoned staged uploads from the temp staging directory')
  .option('--older-than <hours>', 'only remove uploads older than this many hours (default 24)', '24')
  .option('--dry-run', 'show what would be removed without deleting', false)
  .option('--json', 'print cleanup result as JSON to stdout', false)
  .action((o: { olderThan?: string; dryRun?: boolean; json?: boolean }) => cmdCleanupStage(o));

program
  .command('serve')
  .description('start the local web dashboard (http://127.0.0.1:<port>)')
  .option('-p, --port <n>', 'port to listen on', '8422')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .option('--no-open', "don't open the browser automatically")
  .option('--password <pw>', 'require this password for dashboard API calls (env VENATIC_PASSWORD also works)', process.env.VENATIC_PASSWORD)
  .option('--llm-url <url>', 'OpenAI-compatible LLM base API URI or /chat/completions endpoint (env THREATHUNT_LLM_URL)')
  .option('--llm-model <model>', 'LLM model id; discovered from /models when omitted (env THREATHUNT_LLM_MODEL)')
  .option('--llm-api-key <key>', 'Bearer token for the LLM endpoint (prefer env THREATHUNT_LLM_API_KEY)')
  .action(async (o: { port: string; db?: string; password?: string; llmUrl?: string; llmModel?: string; llmApiKey?: string }) => {
    const port = Number(o.port);
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error(`invalid port '${o.port}'`);
    if (o.llmUrl) process.env.THREATHUNT_LLM_URL = o.llmUrl;
    if (o.llmModel) process.env.THREATHUNT_LLM_MODEL = o.llmModel;
    if (o.llmApiKey) process.env.THREATHUNT_LLM_API_KEY = o.llmApiKey;
    const { url, close } = await startServe({ db: o.db, port, password: o.password });
    console.log(`venatic dashboard running at ${url} (Ctrl+C to stop)`);
    installShutdownHandlers(close);
  });

program.parseAsync().catch((err: unknown) => {
  console.error(String(err instanceof Error ? err.message : err));
  process.exitCode = 1;
});
