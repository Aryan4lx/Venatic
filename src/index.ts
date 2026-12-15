#!/usr/bin/env node
import { Command, Argument } from 'commander';
import { basename } from 'node:path';
import { createWriteStream, readFileSync } from 'node:fs';
import { resolveDbPath } from './config.js';
import { readHosts, type CsvParseOptions } from './csv.js';
import {
  openDb,
  getDataset,
  latestDataset,
  createDataset,
  deleteDataset,
  listDatasets,
  listTenants,
  refreshRowCount,
  HostWriter,
  diffCounts,
  iterAdded,
  iterRemoved,
  iterChanged,
  type Dataset,
  type DiffCounts,
} from './store.js';
import { renderDiffTerminal } from './report.js';
import { startServe } from './web/server.js';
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
  huntFastFlux,
  renderFastFlux,
  huntIsoForest,
  renderIsoForest,
  huntHeader,
  c,
  formatBytes,
} from './hunts.js';
import { ingestCsvDataset, ingestSiemDataset, ingestZeekDataset, requireTenant } from './ingest.js';
import { ingestPcapDataset } from './pcap.js';
import { trainAutoencoder, scoreHosts, renderMl } from './nn.js';
import { hostInventory, netEdges, zoneFlows } from './netmap.js';
import { tenantProfile } from './profile.js';
import { huntPolicy } from './policy.js';
import { huntGaps } from './gaps.js';
import { tenantRanges } from './ranges.js';
import { tenantChokepoints } from './chokepoints.js';
import { tenantInventory, importInventory } from './inventory.js';
import { tenantDrift } from './drift.js';
import { tenantPeers } from './peers.js';
import { tenantEpochs } from './epochs.js';
import { readXlsx } from './xlsx.js';
import { runEnsemble, type EnsembleRow } from './ensemble.js';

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
    const r = await ingestCsvDataset(db, { target: file, tenant, label: o.label, replace: o.replace, hostCol: o.hostCol, countCol: o.countCol, noHeader: o.header === false });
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

    if (o.file) {
      if (!!o.against === !!o.latest) {
        throw new Error('with --file, pass exactly one of --against <label> or --latest');
      }
      baseline = o.against
        ? need(getDataset(db, tenant, o.against), `no dataset '${o.against}' for tenant '${tenant}' (see: th list -t ${tenant})`)
        : need(latestDataset(db, tenant), `tenant '${tenant}' has no datasets yet - import a baseline with 'th import' first`);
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
    } else {
      throw new Error('diff needs --file <csv> (plus --against <label> or --latest), or --from <label> --to <label>');
    }

    if (baseline.id === incoming.id) throw new Error('baseline and incoming are the same dataset');
    const counts = diffCounts(db, baseline.id, incoming.id);

    if (o.csv) await writeCsvExport(o.csv, db, baseline.id, incoming.id);
    if (o.json) printJson(db, tenant, baseline, incoming, counts);
    else if (!o.csv) renderDiffTerminal(db, baseline, incoming, counts, o.limit ? parseInt(o.limit, 10) : 50);
    if (o.csv) console.log(`diff written to ${o.csv}`);
  } finally {
    if (temp) deleteDataset(db, temp.id);
    db.close();
  }
}

function printJson(db: import('node:sqlite').DatabaseSync, tenant: string, baseline: Dataset, incoming: Dataset, counts: DiffCounts): void {
  console.log(
    JSON.stringify(
      {
        tenant,
        baseline: { label: baseline.label, imported_at: baseline.imported_at, hostnames: baseline.row_count },
        incoming: { label: incoming.label, hostnames: incoming.row_count },
        summary: counts,
        added: [...iterAdded(db, baseline.id, incoming.id)],
        removed: [...iterRemoved(db, baseline.id, incoming.id)],
        changed: [...iterChanged(db, baseline.id, incoming.id)],
      },
      null,
      2,
    ),
  );
}

function csvCell(v: unknown): string {
  const s = v === null || v === undefined ? '' : String(v);
  return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

async function writeCsvExport(path: string, db: import('node:sqlite').DatabaseSync, baselineId: number, incomingId: number): Promise<void> {
  const out = createWriteStream(path);
  let n = 1; // header row
  // Writeable backpressure guard
  const writeAsync = async (line: string): Promise<void> => {
    if (!out.write(line + '\n')) await new Promise<void>((res) => out.once('drain', res));
    n++;
  };

  await writeAsync('type,hostname,count_baseline,count_incoming');
  for (const r of iterAdded(db, baselineId, incomingId)) await writeAsync(`new,${csvCell(r.hostname)},,${r.count ?? ''}`);
  for (const r of iterRemoved(db, baselineId, incomingId)) await writeAsync(`removed,${csvCell(r.hostname)},${r.count ?? ''},`);
  for (const r of iterChanged(db, baselineId, incomingId)) await writeAsync(`changed,${csvCell(r.hostname)},${r.oldCount},${r.newCount}`);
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
    const r = await ingestZeekDataset(db, { target, tenant, label: o.label, replace: o.replace });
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
    const r = await ingestPcapDataset(db, { target: file, tenant, label: o.label, replace: o.replace, zeek: o.zeek });
    for (const line of r.summary) console.log(line);
  } finally {
    db.close();
  }
}

async function importSiem(file: string, o: ImportOpts): Promise<void> {
  const tenant = requireTenant(o.tenant);
  const db = openDb(resolveDbPath(o.db));
  try {
    const r = await ingestSiemDataset(db, { target: file, tenant, label: o.label, replace: o.replace });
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
  maxCv?: string;
  minInterval?: string;
  minDuration?: string;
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
      const role = r.role === 'server' ? c('cyan', roleRaw) : r.role === 'unknown' ? c('gray', roleRaw) : roleRaw;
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
    if (!zones.length) {
      console.log(c('gray', 'zone flows: none in this dataset - source has no interface data'));
    } else {
      console.log('zone flows:');
      for (const z of zones) {
        console.log(`  ${z.src_zone.padEnd(14)} -> ${z.dst_zone.padEnd(14)} ${String(z.flows).padStart(4)} flows  ${String(z.conns).padStart(6)} conns  ${formatBytes(z.bytes).padStart(10)}`);
      }
    }
  } finally {
    db.close();
  }
}

async function cmdHunt(name: string, o: HuntOpts): Promise<void> {
  const tenant = need(o.tenant, '--tenant <name> is required');
  const dbPath = resolveDbPath(o.db);
  const db = openDb(dbPath);
  try {
    // tenant-level hunts learn across all datasets: -l/--limit must not steer (or crash) their lookup, and are not per-dataset knobs
    const TENANT_ONLY = new Set(['gaps', 'coverage', 'chokepoints', 'inventory', 'drift', 'peers', 'epochs']);
    const isTenant = TENANT_ONLY.has(name);
    if (isTenant) {
      const skip = [o.label ? '-l' : '', o.limit ? '--limit' : ''].filter(Boolean).join(' and ');
      if (skip) console.log(c('gray', `note: ${skip} ignored for '${name}' - tenant hunts learn across all datasets and cap findings internally`));
    }
    const label = isTenant ? undefined : o.label;
    const ds = label
      ? need(getDataset(db, tenant, label), `no dataset '${label}' for tenant '${tenant}' (see: th list -t ${tenant})`)
      : need(latestDataset(db, tenant, 'events'), `tenant '${tenant}' has no event datasets - import Zeek logs with 'th import-zeek' first`);
    if (ds.kind !== 'events') throw new Error(`dataset '${ds.label}' is a DNS baseline (kind=dns) - hunts run on event data imported with 'th import-zeek'`);
    const limit = parseLimit(o.limit, 25);
    const opts = { limit, json: o.json === true };
    huntHeader(db, tenant, ds.id, `hunt: ${name}`);
    switch (name) {
      case 'beaconing': {
        const findings = huntBeaconing(db, ds.id, {
          minConns: o.minConns ? parseInt(o.minConns, 10) : undefined,
          maxCv: o.maxCv ? parseFloat(o.maxCv) : undefined,
          minIntervalMs: o.minInterval ? parseDuration(o.minInterval) : undefined,
          limit,
        });
        renderBeaconing(findings, opts);
        break;
      }
      case 'fft-beacons':
        renderFftBeacons(huntFftBeacons(db, ds.id, { minConns: o.minConns ? parseInt(o.minConns, 10) : undefined, limit }), opts);
        break;
      case 'dns-clusters':
        renderDnsClusters(huntDnsClusters(db, ds.id, { limit }), opts);
        break;
      case 'long-conns': {
        const findings = huntLongConns(db, ds.id, {
          minDurationMs: o.minDuration ? parseDuration(o.minDuration) : undefined,
          limit,
        });
        renderLongConns(findings, opts);
        break;
      }
      case 'volume': {
        const by = o.by ?? 'src';
        if (by !== 'src' && by !== 'dst') throw new Error("--by must be 'src' or 'dst'");
        renderVolume(huntVolume(db, ds.id, { by, limit }), opts);
        break;
      }
      case 'dnstunnel':
        renderDnsTunnel(huntDnsTunnel(db, ds.id, { minConns: o.minConns ? parseInt(o.minConns, 10) : undefined, limit }), opts);
        break;
      case 'ml-anomaly':
        renderMl(await scoreHosts(db, ds.id, dbPath, tenant, limit), opts);
        break;
      case 'iso-forest':
        renderIsoForest(huntIsoForest(db, ds.id, { limit }), opts);
        break;
      case 'lateral':
        renderLateral(huntLateral(db, ds.id, { minConns: o.minConns ? parseInt(o.minConns, 10) : undefined, limit }), opts);
        break;
      case 'scan':
        renderPortScan(huntPortScan(db, ds.id, { minPairs: o.minConns ? parseInt(o.minConns, 10) : undefined, limit }), opts);
        break;
      case 'transfer':
        renderTransfer(huntTransfer(db, ds.id, { limit }), opts);
        break;
      case 'exfil':
        renderExfil(huntExfil(db, ds.id, { limit }), opts);
        break;
      case 'web':
        renderWeb(huntWeb(db, ds.id, { min404: o.minConns ? parseInt(o.minConns, 10) : undefined, limit }), opts);
        break;
      case 'ddns-c2':
        renderDdnsC2(huntDdnsC2(db, ds.id, { limit }), opts);
        break;
      case 'resp-outlier':
        renderResponseOutlier(huntResponseOutlier(db, ds.id, { limit }), opts);
        break;
      case 'pcr':
        renderPcr(huntPcr(db, ds.id, { limit }), opts);
        break;
      case 'ingress':
        renderIngress(huntIngress(db, ds.id, { limit }), opts);
        break;
      case 'rare-uri':
        renderRareUri(huntRareUri(db, ds.id, { limit }), opts);
        break;
      case 'dga':
        renderDga(huntDga(db, ds.id, { limit }), opts);
        break;
      case 'auth-brute':
        renderAuthBrute(huntAuthBrute(db, ds.id, { limit }), opts);
        break;
      case 'fast-flux':
        renderFastFlux(huntFastFlux(db, ds.id, { limit }), opts);
        break;
      case 'policy': {
        const findings = huntPolicy(db, tenant, ds.id, { limit });
        if (o.json) return void console.log(JSON.stringify({ dataset: ds.label, findings }, null, 2));
        console.log(`policy violations vs tenant history (${findings.length}):
`);
        for (const p of findings) {
          const sev = p.score >= 70 ? c('red', String(p.score).padStart(3)) : p.score >= 40 ? c('yellow', String(p.score).padStart(3)) : c('gray', String(p.score).padStart(3));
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
        if (o.json) return void console.log(JSON.stringify({ from: r.from.label, to: r.to.label, gaps: r.gaps }, null, 2));
        console.log(`visibility gaps: ${r.from.label} vs ${r.to.label} (${r.gaps.length}):
`);
        for (const g of r.gaps) {
          const sev = g.direction === 'vanished' ? c('yellow', 'vanished') : c('gray', 'new     ');
          const seen = g.firstSeenMs !== null ? new Date(g.lastSeenMs ?? 0).toISOString().replace('T', ' ').slice(0, 16) : '-';
          console.log(`  ${sev}  ${g.ip.padEnd(16)} ${String(g.conns).padStart(5)} conns  last seen ${seen}`);
          console.log(`    ${c('gray', g.detail)}`);
        }
        if (!r.gaps.length) console.log('no visibility gaps - the same hosts are active in both windows');
        break;
      }
      case 'coverage': {
        const r = tenantRanges(db, tenant);
        if (o.json) return void console.log(JSON.stringify(r, null, 2));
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
          const sev = c(f.score >= 70 ? 'red' : f.score >= 40 ? 'yellow' : 'gray', String(f.score).padStart(3));
          console.log(`${sev}  ${f.kind.padEnd(16)} ${f.range}`);
          console.log(`    ${c('gray', f.detail)}`);
        }
        if (!r.findings.length) console.log('no coverage blind spots found - every active range has matching DNS visibility');
        break;
      }
      case 'chokepoints': {
        const r = tenantChokepoints(db, tenant);
        if (o.json) return void console.log(JSON.stringify(r, null, 2));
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
        const r = tenantInventory(db, tenant);
        if (o.json) return void console.log(JSON.stringify(r, null, 2));
        if (r.note) {
          console.log(c('gray', `inventory: ${r.note}`));
          break;
        }
        const s = r.summary;
        console.log(`inventory reconciliation: ${s.hosts} hosts, ${s.ranges} ranges declared (${s.nameOnly} name-only); ${s.observedIps} internal IPs observed, ${s.undeclared} undeclared:\n`);
        for (const f of r.findings) {
          const sev = c(f.score >= 70 ? 'red' : f.score >= 40 ? 'yellow' : 'gray', String(f.score).padStart(3));
          console.log(`${sev}  ${f.kind.padEnd(20)} ${f.subject}`);
          console.log(`    ${c('gray', f.detail)}`);
        }
        if (!r.findings.length) console.log('reconciliation clean - declared assets match observed traffic (import sheets with: th inventory-import <file.xlsx> -t ' + tenant + ')');
        break;
      }
      case 'drift': {
        const r = tenantDrift(db, tenant);
        if (o.json) return void console.log(JSON.stringify(r, null, 2));
        if (r.note) {
          console.log(c('gray', `drift: ${r.note}`));
          break;
        }
        const s = r.summary;
        console.log(`network drift: subject '${s.subject}' vs ${s.hosts} learned hosts / ${s.pairs} pairs / ${s.names} names (folded: ${s.folded.join(', ')}):\n`);
        for (const f of r.findings) {
          const sev = c(f.score >= 70 ? 'red' : f.score >= 40 ? 'yellow' : 'gray', String(f.score).padStart(3));
          console.log(`${sev}  ${f.kind.padEnd(14)} ${f.subject}`);
          console.log(`    ${c('gray', f.detail)}`);
        }
        if (!r.findings.length) console.log('no drift - the newest window matches the learned baseline');
        break;
      }
      case 'peers': {
        const r = tenantPeers(db, tenant);
        if (o.json) return void console.log(JSON.stringify(r, null, 2));
        if (r.note) {
          console.log(c('gray', `peers: ${r.note}`));
          break;
        }
        const s = r.summary;
        console.log(`peer groups: ${s.hostsScored} learned hosts scored across ${s.groups} role/site groups (${s.declared} declared hosts):
`);
        for (const f of r.findings) {
          const sev = c(f.score >= 70 ? 'red' : f.score >= 40 ? 'yellow' : 'gray', String(f.score).padStart(3));
          console.log(`${sev}  ${f.kind.padEnd(14)} ${f.subject}`);
          console.log(`    ${c('gray', f.detail)}`);
        }
        if (!r.findings.length) console.log('no peer outliers - every declared host behaves like its role/site group');
        break;
      }
      case 'epochs': {
        const r = tenantEpochs(db, tenant);
        if (o.json) return void console.log(JSON.stringify(r, null, 2));
        if (r.note) {
          console.log(c('gray', `epochs: ${r.note}`));
          break;
        }
        const s = r.summary;
        console.log(`epochs: ${s.weeks.length} weeks learned [${s.weeks.join(', ')}]; ${s.active} active / ${s.new} new / ${s.gone} gone of ${s.hosts} hosts:
`);
        for (const f of r.findings) {
          const sev = c(f.score >= 70 ? 'red' : f.score >= 40 ? 'yellow' : 'gray', String(f.score).padStart(3));
          console.log(`${sev}  ${f.kind.padEnd(14)} ${f.subject}`);
          console.log(`    ${c('gray', f.detail)}`);
        }
        if (!r.findings.length) console.log('no epoch changes - host lifecycle stable and weekly volume comparable');
        break;
      }
      case 'ensemble': {
        const { rows, notes } = await runEnsemble(db, ds.id, dbPath, tenant, limit);
        if (o.json) return void console.log(JSON.stringify({ dataset: ds.label, rows, notes }, null, 2));
        for (const n of notes) console.log(c('gray', `note: ${n}`));
        console.log(`combined triage queue (all detectors, ranked):\n`);
        for (const r of rows as EnsembleRow[]) {
          const sev = r.score >= 70 ? c('red', String(r.score).padStart(3)) : r.score >= 40 ? c('yellow', String(r.score).padStart(3)) : c('gray', String(r.score).padStart(3));
          console.log(`${sev}  ${r.hunt.padEnd(13)} ${r.subject}`);
          console.log(`    ${c('gray', r.detail)}`);
        }
        if (!rows.length) console.log('no findings from any detector');
        break;
      }
      default:
        throw new Error(`unknown hunt '${name}'`);
    }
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

const program = new Command();
program.name('venatic').description('venatic - threat hunting for SOC teams; DNS hostname baseline diffing').version('0.1.0');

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
  .description('import Zeek TSV logs (conn/dns/http, raw or .gz; file or directory) as an events dataset')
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
  .description('run a detection hunt over an events dataset (beaconing, fft-beacons, long-conns, volume, dnstunnel, dns-clusters, ml-anomaly, iso-forest, lateral, scan, transfer, exfil, policy, gaps, web, ddns-c2, resp-outlier, pcr, ingress, rare-uri, dga, auth-brute, fast-flux, ensemble, drift, peers, epochs)')
  .addArgument(new Argument('<name>', 'which hunt to run').choices(['beaconing', 'fft-beacons', 'long-conns', 'volume', 'dnstunnel', 'dns-clusters', 'ml-anomaly', 'iso-forest', 'lateral', 'scan', 'transfer', 'exfil', 'policy', 'gaps', 'web', 'ddns-c2', 'resp-outlier', 'pcr', 'ingress', 'rare-uri', 'dga', 'auth-brute', 'fast-flux', 'coverage', 'chokepoints', 'inventory', 'drift', 'peers', 'epochs', 'ensemble']))
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'events dataset label (default: most recent events dataset)')
  .option('--from <label>', 'gaps hunt: older dataset label (default: second-newest events dataset)')
  .option('--to <label>', 'gaps hunt: newer dataset label (default: newest events dataset)')
  .option('--json', 'print findings as JSON to stdout', false)
  .option('--limit <n>', 'max findings to show', '25')
  .option('--min-conns <n>', 'min connections per pair/domain (beaconing, dnstunnel) / min 404s (web)')
  .option('--max-cv <x>', 'beaconing: max interval coefficient of variation (default 0.2; lower = stricter)')
  .option('--min-interval <dur>', 'beaconing: ignore pairs with mean interval below this (e.g. 500ms, 5s; default 1s)')
  .option('--min-duration <dur>', 'long-conns: minimum duration (e.g. 90m, 2h; default 1h)')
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
  .description('import a SIEM CSV export whose "Raw Event Log" column carries FortiOS (traffic, utm/dns) or IIS W3C lines')
  .argument('<file>', 'SIEM CSV export with a Raw Event Log column')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'dataset label (default: file name without extension)')
  .option('--replace', 'overwrite an existing dataset with the same label', false)
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((file: string, o: ImportOpts) => importSiem(file, o));

program
  .command('ml-train')
  .description('train the per-host autoencoder on an events dataset (tensorflow.js, unsupervised)')
  .requiredOption('-t, --tenant <name>', 'tenant (customer) name')
  .option('-l, --label <name>', 'events dataset label (default: most recent events dataset)')
  .option('--epochs <n>', 'training epochs', '60')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; label?: string; epochs?: string; db?: string }) => cmdMlTrain(o));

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
  .command('list')
  .description('list imported datasets, optionally for one tenant')
  .option('-t, --tenant <name>', 'filter by tenant')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { tenant?: string; db?: string }) => cmdList(o));

program
  .command('tenants')
  .description('list tenants and their dataset totals')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .action((o: { db?: string }) => cmdTenants(o));

program
  .command('serve')
  .description('start the local web dashboard (http://127.0.0.1:<port>)')
  .option('-p, --port <n>', 'port to listen on', '8422')
  .option('--db <path>', 'database file (default: ~/.threathunt/threathunt.db)')
  .option('--no-open', "don't open the browser automatically")
  .option('--password <pw>', 'require this password for dashboard API calls (env VENATIC_PASSWORD also works)', process.env.VENATIC_PASSWORD)
  .action(async (o: { port: string; db?: string; password?: string }) => {
    const port = Number(o.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`invalid port '${o.port}'`);
    const { url } = await startServe({ db: o.db, port, password: o.password });
    console.log(`venatic dashboard running at ${url} (Ctrl+C to stop)`);
  });

program.parseAsync().catch((err: unknown) => {
  console.error(String(err instanceof Error ? err.message : err));
  process.exitCode = 1;
});
