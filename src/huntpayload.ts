// Shared hunt execution: used by the web API and scheduled runs so both apply
// the same dataset resolution, suppression rules and severity thresholds.
import type { DatabaseSync } from 'node:sqlite';
import { getDataset, latestDataset, type Dataset } from './store.js';
import { huntBeaconing, huntFftBeacons, huntLongConns, huntVolume, huntDnsTunnel, huntDnsClusters, huntLateral, huntPortScan, huntTransfer, huntExfil, huntWeb, huntDdnsC2, huntResponseOutlier, huntPcr, huntIngress, huntRareUri, huntDga, huntAuthBrute, huntDnsLookalike, huntAuthSpray, huntCloudControl, huntImpossibleTravel, huntTlsWeak, huntTlsNonStdPort, huntHttpNonStdPort, huntHttpEncodedUri, huntFastFlux, huntIsoForest } from './hunts.js';
import { huntPolicy } from './policy.js';
import { huntDenySpike, huntExfilApp, huntFileIntel, huntNetworkAuth, huntPolicyAnomaly, huntSmbLateral, huntTlsAnomaly } from './nethunts.js';
import { huntMisconfig } from './misconfig.js';
import { huntGaps } from './gaps.js';
import { scoreHosts } from './nn.js';
import { scoreLogLines } from './loglines.js';
import { runEnsemble } from './ensemble.js';
import { tenantRanges } from './ranges.js';
import { tenantChokepoints } from './chokepoints.js';
import { tenantInventory } from './inventory.js';
import { tenantDrift } from './drift.js';
import { tenantPeers } from './peers.js';
import { tenantEpochs } from './epochs.js';
import { scanIntel } from './intel.js';
import { filterSuppressed, filterEnsembleRows, filterDnsClusterResult, filterReportFindings } from './suppressions.js';
import { listSuppressions } from './suppressions.js';
import { listFeedback, applyFeedbackRows, applyFeedbackEnsembleRows, applyFeedbackDnsClusterResult, feedbackImpacts } from './feedback.js';
import { listThresholds, filterByThreshold, filterEnsembleByThresholds } from './thresholds.js';
import { listModels } from './models.js';
import { HUNT_NAMES, getHunt } from './huntcatalog.js';
import { allHuntCatalog, allHuntIds, getLocalHunt, runLocalHunt } from './extensions.js';
import { toFinding } from './contracts.js';
import { runActivity } from './activity.js';

export { HUNT_NAMES };

export interface HuntReadiness {
  id: string;
  ready: boolean;
  reason?: string;
}

/** Per-hunt readiness for a tenant and optional dataset label: dataset compatibility plus trained model state. */
export function huntReadiness(db: DatabaseSync, dbPath: string, tenant: string, label: string | null): HuntReadiness[] {
  const models = new Map(listModels(db, dbPath, tenant).map((m) => [m.kind, m]));
  return allHuntCatalog().map((def): HuntReadiness => {
    const id = def.id;
    try {
      if (def.dataset === 'events-or-dns') resolveIntelDataset(db, tenant, label);
      else if (def.dataset === 'any' && label === null) inventoryDataset(db, tenant);
      else resolveEventsDataset(db, tenant, label);
    } catch (err) {
      return { id, ready: false, reason: err instanceof Error ? err.message : String(err) };
    }
    if (def.requiredModel) {
      const m = models.get(def.requiredModel);
      if (!m || !m.exists) return { id, ready: false, reason: 'model not trained - train it on the Data & models tab' };
      if (!m.valid) return { id, ready: false, reason: `model unreadable - retrain${m.error ? ` (${m.error})` : ''}` };
      if (m.stale) return { id, ready: false, reason: `model stale - retrain${m.staleReason ? ` (${m.staleReason})` : ''}` };
    }
    return { id, ready: true };
  });
}

export function resolveEventsDataset(db: DatabaseSync, tenant: string, label: string | null): Dataset {
  const ds = label ? getDataset(db, tenant, label) : latestDataset(db, tenant, 'events');
  if (!ds) throw new Error(label ? `no dataset '${label}' for tenant '${tenant}'` : `no events dataset for tenant '${tenant}'`);
  if (ds.kind !== 'events') throw new Error(`dataset '${ds.label}' is a DNS baseline (kind=dns) - this endpoint runs on event data`);
  return ds;
}

function inventoryDataset(db: DatabaseSync, tenant: string): Dataset {
  const ds = latestDataset(db, tenant, 'events') ?? latestDataset(db, tenant, 'zeek-assets') ?? latestDataset(db, tenant);
  if (!ds) throw new Error(`tenant '${tenant}' has no datasets - import traffic or Zeek inventory first`);
  return ds;
}

function resolveIntelDataset(db: DatabaseSync, tenant: string, label: string | null): Dataset {
  const ds = label ? getDataset(db, tenant, label) : latestDataset(db, tenant, 'events') ?? latestDataset(db, tenant);
  if (!ds) throw new Error(label ? `no dataset '${label}' for tenant '${tenant}'` : `no datasets for tenant '${tenant}'`);
  if (ds.kind !== 'events' && ds.kind !== 'dns') {
    throw new Error(`dataset '${ds.label}' is kind=${ds.kind} - intel cross-check supports dns and events datasets`);
  }
  return ds;
}

function huntActivityOutcome(payload: unknown): { dataset: string | null; rows: number | null; skipped: number; message: string } {
  const p = (payload && typeof payload === 'object' ? payload : {}) as {
    dataset?: { label?: unknown };
    findings?: unknown;
    suppressed?: unknown;
    belowThreshold?: unknown;
  };
  let rows: number | null = null;
  if (Array.isArray(p.findings)) rows = p.findings.length;
  else if (p.findings && typeof p.findings === 'object') {
    const f = p.findings as { total?: unknown; rows?: unknown; clusters?: unknown };
    if (typeof f.total === 'number') rows = f.total;
    else if (Array.isArray(f.rows)) rows = f.rows.length;
    else if (Array.isArray(f.clusters)) rows = f.clusters.length;
  }
  const suppressed = typeof p.suppressed === 'number' ? p.suppressed : 0;
  const below = typeof p.belowThreshold === 'number' ? p.belowThreshold : 0;
  const skipped = suppressed + below;
  const dataset = typeof p.dataset?.label === 'string' ? p.dataset.label : null;
  return {
    dataset,
    rows,
    skipped,
    message: `${rows ?? 0} finding${rows === 1 ? '' : 's'}${skipped ? `, ${skipped} hidden` : ''}`,
  };
}

export async function huntPayload(db: DatabaseSync, dbPath: string, tenant: string, q: URLSearchParams): Promise<unknown> {
  return runActivity(
    db,
    { tenant, kind: 'hunt', name: q.get('hunt') || 'unknown' },
    () => executeHunt(db, dbPath, tenant, q),
    huntActivityOutcome,
  );
}

/** Run one hunt without recording an activity row (used by IOB evaluation and evidence packs). */
export async function executeHunt(db: DatabaseSync, dbPath: string, tenant: string, q: URLSearchParams): Promise<unknown> {
  const name = q.get('hunt') ?? '';
  const def = getHunt(name) ?? getLocalHunt(name)?.def;
  if (!def) {
    throw new Error(`unknown hunt '${name}' (one of: ${allHuntIds().join(', ')})`);
  }
  const label = q.get('label');
  let ds: Dataset;
  if (def.dataset === 'events-or-dns') ds = resolveIntelDataset(db, tenant, label);
  else if (def.dataset === 'any' && label === null) ds = inventoryDataset(db, tenant);
  else ds = resolveEventsDataset(db, tenant, label);
  const metaOf = (d: Pick<Dataset, 'label' | 'imported_at' | 'row_count'>) => ({ label: d.label, imported_at: d.imported_at, row_count: d.row_count });
  const meta = metaOf(ds);
  const rules = listSuppressions(db, tenant);
  const feedback = listFeedback(db, tenant);
  const thresholds = listThresholds(db, tenant);
  let suppressed = 0;
  let belowThreshold = 0;
  const impact = {
    suppressions: {} as Record<string, number>,
    thresholds: {} as Record<string, number>,
    feedback: {} as Record<string, number>,
  };
  const addImpact = (target: Record<string, number>, counts: Record<string, number> | undefined): void => {
    for (const [key, value] of Object.entries(counts ?? {})) target[key] = (target[key] ?? 0) + value;
  };
  const impactOut = () => ({ ruleImpact: { suppressions: impact.suppressions, thresholds: impact.thresholds, feedback: impact.feedback } });
  const applyRows = <T>(hunt: string, rows: T[]): T[] => {
    const r = filterSuppressed(rules, hunt, rows);
    suppressed += r.suppressed;
    addImpact(impact.suppressions, r.byRule);
    addImpact(impact.feedback, feedbackImpacts(feedback, hunt, r.kept));
    const f = applyFeedbackRows(feedback, hunt, r.kept);
    const t = filterByThreshold(thresholds, hunt, f);
    belowThreshold += t.belowThreshold;
    if (t.belowThreshold) impact.thresholds[hunt] = (impact.thresholds[hunt] ?? 0) + t.belowThreshold;
    return t.kept;
  };
  const applyReport = <T extends { findings: unknown[] }>(hunt: string, report: T): T => {
    const fr = filterReportFindings(rules, hunt, report);
    suppressed += fr.suppressed;
    addImpact(impact.suppressions, fr.byRule);
    const rows = fr.report.findings;
    addImpact(impact.feedback, feedbackImpacts(feedback, hunt, rows));
    const f = applyFeedbackRows(feedback, hunt, rows);
    const tr = filterByThreshold(thresholds, hunt, f);
    belowThreshold += tr.belowThreshold;
    if (tr.belowThreshold) impact.thresholds[hunt] = (impact.thresholds[hunt] ?? 0) + tr.belowThreshold;
    const changed = f.some((x: unknown, i: number) => x !== rows[i]);
    return (tr.belowThreshold || changed ? { ...fr.report, findings: tr.kept } : fr.report) as T;
  };
  const hidden = () => ({ ...(suppressed ? { suppressed } : {}), ...(belowThreshold ? { belowThreshold } : {}) });
  const num = (k: string): number | undefined => {
    const v = q.get(k);
    if (v === null || v === '') return undefined;
    const n = Number(v);
    if (!Number.isFinite(n) || n < 0) throw new Error(`invalid ${k}: '${v}'`);
    return n;
  };
  let findings: unknown;
  switch (name) {
    case 'beaconing':
      findings = applyRows('beaconing', huntBeaconing(db, ds.id, { minConns: num('min-conns'), maxCv: num('max-cv'), minIntervalMs: num('min-interval'), limit: num('limit') }));
      break;
    case 'fft-beacons':
      findings = applyRows(
        'fft-beacons',
        huntFftBeacons(db, ds.id, { minConns: num('min-conns'), limit: num('limit'), httpGet200: q.get('http-get-200') === 'true' || q.get('http-get-200') === '1' }),
      );
      break;
    case 'long-conns':
      findings = applyRows('long-conns', huntLongConns(db, ds.id, { minDurationMs: num('min-duration'), limit: num('limit') }));
      break;
    case 'volume':
      findings = applyRows('volume', huntVolume(db, ds.id, { by: q.get('by') === 'dst' ? 'dst' : 'src', limit: num('limit') })).map((x) => ({
        ...x,
        // JSON has no Infinity; null = "any traffic at all" (median was 0)
        medianRatio: Number.isFinite(x.medianRatio) ? x.medianRatio : null,
      }));
      break;
    case 'dns-clusters': {
      const r = filterDnsClusterResult(rules, huntDnsClusters(db, ds.id, { limit: num('limit') }));
      suppressed += r.suppressed;
      addImpact(impact.suppressions, r.byRule);
      addImpact(impact.feedback, feedbackImpacts(feedback, 'dns-clusters', r.result.clusters));
      addImpact(impact.feedback, feedbackImpacts(feedback, 'dns-clusters', r.result.outliers));
      findings = applyFeedbackDnsClusterResult(feedback, r.result);
      break;
    }
    case 'lateral':
      findings = applyRows('lateral', huntLateral(db, ds.id, { minConns: num('min-conns'), limit: num('limit') }));
      break;
    case 'scan':
      findings = applyRows('scan', huntPortScan(db, ds.id, { minPairs: num('min-pairs'), limit: num('limit') }));
      break;
    case 'transfer':
      findings = applyRows('transfer', huntTransfer(db, ds.id, { limit: num('limit') }));
      break;
    case 'exfil':
      findings = applyRows('exfil', huntExfil(db, ds.id, { limit: num('limit') }));
      break;
    case 'web':
      findings = applyRows('web', huntWeb(db, ds.id, { min404: num('min-404'), limit: num('limit') }));
      break;
    case 'ddns-c2':
      findings = applyRows('ddns-c2', huntDdnsC2(db, ds.id, { limit: num('limit') }));
      break;
    case 'resp-outlier':
      findings = applyRows('resp-outlier', huntResponseOutlier(db, ds.id, { limit: num('limit') }));
      break;
    case 'pcr':
      findings = applyRows('pcr', huntPcr(db, ds.id, { limit: num('limit') }));
      break;
    case 'ingress':
      findings = applyRows('ingress', huntIngress(db, ds.id, { limit: num('limit') }));
      break;
    case 'rare-uri':
      findings = applyRows('rare-uri', huntRareUri(db, ds.id, { limit: num('limit') }));
      break;
    case 'dga':
      findings = applyRows('dga', huntDga(db, ds.id, { limit: num('limit') }));
      break;
    case 'auth-brute':
      findings = applyRows('auth-brute', huntAuthBrute(db, ds.id, { limit: num('limit') }));
      break;
    case 'dns-lookalike':
      findings = applyRows('dns-lookalike', huntDnsLookalike(db, ds.id, { limit: num('limit') }));
      break;
    case 'auth-spray':
      findings = applyRows('auth-spray', huntAuthSpray(db, ds.id, { limit: num('limit') }));
      break;
    case 'cloud-control':
      findings = applyRows('cloud-control', huntCloudControl(db, ds.id, { limit: num('limit') }));
      break;
    case 'impossible-travel':
      findings = applyRows('impossible-travel', huntImpossibleTravel(db, ds.id, { limit: num('limit') }));
      break;
    case 'tls-weak':
      findings = applyRows('tls-weak', huntTlsWeak(db, ds.id, { limit: num('limit') }));
      break;
    case 'tls-nonstd-port':
      findings = applyRows('tls-nonstd-port', huntTlsNonStdPort(db, ds.id, { limit: num('limit'), minSessions: num('min-sessions') }));
      break;
    case 'http-nonstd-port':
      findings = applyRows('http-nonstd-port', huntHttpNonStdPort(db, ds.id, { limit: num('limit'), minConns: num('min-conns') }));
      break;
    case 'http-encoded-uri':
      findings = applyRows('http-encoded-uri', huntHttpEncodedUri(db, ds.id, { limit: num('limit'), minRequests: num('min-conns') }));
      break;
    case 'fast-flux':
      findings = applyRows('fast-flux', huntFastFlux(db, ds.id, { limit: num('limit') }));
      break;
    case 'misconfig':
      findings = applyRows('misconfig', huntMisconfig(db, ds.id, { limit: num('limit') }));
      break;
    case 'policy':
      findings = applyRows('policy', huntPolicy(db, tenant, ds.id, { limit: num('limit') }));
      break;
    case 'deny-spike':
      findings = applyRows('deny-spike', huntDenySpike(db, ds.id, { minDenies: num('min-denies'), minPorts: num('min-ports'), limit: num('limit') }));
      break;
    case 'exfil-app':
      findings = applyRows('exfil-app', huntExfilApp(db, ds.id, { minBytes: num('min-bytes'), ratio: num('ratio'), limit: num('limit') }));
      break;
    case 'policy-anomaly':
      findings = applyRows('policy-anomaly', huntPolicyAnomaly(db, ds.id, { limit: num('limit') }));
      break;
    case 'smb-lateral':
      findings = applyRows('smb-lateral', huntSmbLateral(db, ds.id, { minTargets: num('min-targets'), limit: num('limit') }));
      break;
    case 'network-auth':
      findings = applyRows('network-auth', huntNetworkAuth(db, ds.id, { minFails: num('min-fails'), minTargets: num('min-targets'), limit: num('limit') }));
      break;
    // tenant-scoped coverage hunts: full result spread alongside the dataset meta
    case 'coverage':
      return { dataset: meta, ...applyReport('coverage', tenantRanges(db, tenant)), ...hidden(), ...impactOut() };
    case 'chokepoints':
      return { dataset: meta, ...applyReport('chokepoints', tenantChokepoints(db, tenant)), ...hidden(), ...impactOut() };
    case 'inventory': {
      const report = applyReport('inventory', tenantInventory(db, tenant));
      const updated = { ...report, summary: { ...report.summary, undeclared: report.findings.filter((f) => f.kind === 'undeclared-ip').length } };
      return { dataset: meta, ...updated, ...hidden(), ...impactOut() };
    }
    case 'drift':
      return { dataset: meta, ...applyReport('drift', tenantDrift(db, tenant)), ...hidden(), ...impactOut() };
    case 'peers':
      return { dataset: meta, ...applyReport('peers', tenantPeers(db, tenant)), ...hidden(), ...impactOut() };
    case 'epochs':
      return { dataset: meta, ...applyReport('epochs', tenantEpochs(db, tenant)), ...hidden(), ...impactOut() };
    case 'gaps': {
      const g = huntGaps(db, tenant, { fromLabel: q.get('from') ?? undefined, toLabel: q.get('to') ?? undefined, limit: num('limit') });
      if (!g) {
        return { dataset: meta, note: `visibility gaps need at least two events datasets - tenant '${tenant}' has fewer`, findings: [] };
      }
      const toDs = getDataset(db, tenant, g.to.label);
      if (!toDs) throw new Error(`no dataset '${g.to.label}' for tenant '${tenant}'`);
      const fr = filterSuppressed(rules, 'gaps', g.gaps);
      suppressed += fr.suppressed;
      addImpact(impact.suppressions, fr.byRule);
      addImpact(impact.feedback, feedbackImpacts(feedback, 'gaps', fr.kept));
      const kept = applyFeedbackRows(feedback, 'gaps', fr.kept);
      return { dataset: metaOf(toDs), from: g.from.label, to: g.to.label, findings: kept, ...hidden(), ...impactOut() };
    }
    case 'dnstunnel':
      findings = applyRows('dnstunnel', huntDnsTunnel(db, ds.id, { minConns: num('min-conns'), limit: num('limit') }));
      break;
    case 'ml-anomaly':
      findings = applyRows('ml-anomaly', await scoreHosts(db, ds.id, dbPath, tenant, num('limit') ?? 25));
      break;
    case 'ml-lines':
      findings = applyRows('ml-lines', await scoreLogLines(db, ds.id, dbPath, tenant, num('limit') ?? 25));
      break;
    case 'iso-forest':
      findings = applyRows('iso-forest', huntIsoForest(db, ds.id, { limit: num('limit') }));
      break;
    case 'intel': {
      const scan = scanIntel(db, tenant, ds.id, { limit: num('limit') });
      const kept = applyRows('intel', scan.hits);
      return { dataset: meta, indicatorCount: scan.indicatorCount, findings: kept, ...hidden(), ...impactOut() };
    }
    case 'file-intel':
      findings = applyRows('file-intel', huntFileIntel(db, tenant, ds.id, { limit: num('limit') }));
      break;
    case 'tls-anomaly':
      findings = applyRows('tls-anomaly', huntTlsAnomaly(db, ds.id, { limit: num('limit') }));
      break;
    case 'ensemble': {
      const res = await runEnsemble(db, ds.id, dbPath, tenant, num('limit') ?? 50, num('offset') ?? 0);
      const er = filterEnsembleRows(rules, res.rows);
      suppressed += er.suppressed;
      addImpact(impact.suppressions, er.byRule);
      addImpact(impact.feedback, feedbackImpacts(feedback, '', er.kept, true));
      const fb = applyFeedbackEnsembleRows(feedback, er.kept);
      const tr = filterEnsembleByThresholds(thresholds, fb);
      belowThreshold += tr.belowThreshold;
      addImpact(impact.thresholds, tr.byThreshold);
      findings = { ...res, rows: tr.kept.map((r) => toFinding(r, ds)) };
      break;
    }
    default: {
      const local = getLocalHunt(name);
      if (!local) throw new Error(`hunt '${name}' is declared in the catalog but has no executor yet`);
      const rows = await runLocalHunt(local, {
        dbPath,
        tenant,
        dataset: { id: ds.id, label: ds.label, row_count: ds.row_count, imported_at: ds.imported_at },
        limit: num('limit') ?? 25,
      });
      findings = applyRows(name, rows);
    }
  }
  return { dataset: meta, findings, ...hidden(), ...impactOut() };
}
