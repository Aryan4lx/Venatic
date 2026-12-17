// Shared hunt execution: used by the web API and scheduled runs so both apply
// the same dataset resolution, suppression rules and severity thresholds.
import type { DatabaseSync } from 'node:sqlite';
import { getDataset, latestDataset, type Dataset } from './store.js';
import { huntBeaconing, huntFftBeacons, huntLongConns, huntVolume, huntDnsTunnel, huntDnsClusters, huntLateral, huntPortScan, huntTransfer, huntExfil, huntWeb, huntDdnsC2, huntResponseOutlier, huntPcr, huntIngress, huntRareUri, huntDga, huntAuthBrute, huntFastFlux, huntIsoForest } from './hunts.js';
import { huntPolicy } from './policy.js';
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

export const HUNT_NAMES = ['beaconing', 'fft-beacons', 'long-conns', 'volume', 'dnstunnel', 'dns-clusters', 'lateral', 'scan', 'transfer', 'exfil', 'policy', 'gaps', 'web', 'ddns-c2', 'resp-outlier', 'pcr', 'ingress', 'rare-uri', 'dga', 'auth-brute', 'fast-flux', 'misconfig', 'intel', 'coverage', 'chokepoints', 'inventory', 'drift', 'peers', 'epochs', 'ml-anomaly', 'ml-lines', 'iso-forest', 'ensemble'] as const;

export interface HuntReadiness {
  id: string;
  ready: boolean;
  reason?: string;
}

/** Per-hunt readiness for a tenant and optional dataset label: dataset compatibility plus trained model state. */
export function huntReadiness(db: DatabaseSync, dbPath: string, tenant: string, label: string | null): HuntReadiness[] {
  const models = new Map(listModels(db, dbPath, tenant).map((m) => [m.kind, m]));
  return HUNT_NAMES.map((id): HuntReadiness => {
    try {
      if (id === 'intel') resolveIntelDataset(db, tenant, label);
      else if (id === 'inventory' && label === null) inventoryDataset(db, tenant);
      else resolveEventsDataset(db, tenant, label);
    } catch (err) {
      return { id, ready: false, reason: err instanceof Error ? err.message : String(err) };
    }
    let modelKind: 'host' | 'logline' | null = null;
    if (id === 'ml-anomaly') modelKind = 'host';
    else if (id === 'ml-lines') modelKind = 'logline';
    if (modelKind) {
      const m = models.get(modelKind);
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

export async function huntPayload(db: DatabaseSync, dbPath: string, tenant: string, q: URLSearchParams): Promise<unknown> {
  const name = q.get('hunt') ?? '';
  if (!(HUNT_NAMES as readonly string[]).includes(name)) {
    throw new Error(`unknown hunt '${name}' (one of: ${HUNT_NAMES.join(', ')})`);
  }
  const label = q.get('label');
  let ds: Dataset;
  if (name === 'intel') ds = resolveIntelDataset(db, tenant, label);
  else if (name === 'inventory' && label === null) ds = inventoryDataset(db, tenant);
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
      findings = applyRows('fft-beacons', huntFftBeacons(db, ds.id, { minConns: num('min-conns'), limit: num('limit') }));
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
    case 'fast-flux':
      findings = applyRows('fast-flux', huntFastFlux(db, ds.id, { limit: num('limit') }));
      break;
    case 'misconfig':
      findings = applyRows('misconfig', huntMisconfig(db, ds.id, { limit: num('limit') }));
      break;
    case 'policy':
      findings = applyRows('policy', huntPolicy(db, tenant, ds.id, { limit: num('limit') }));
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
    default: { // 'ensemble' - name was validated above
      const res = await runEnsemble(db, ds.id, dbPath, tenant, num('limit') ?? 50);
      const er = filterEnsembleRows(rules, res.rows);
      suppressed += er.suppressed;
      addImpact(impact.suppressions, er.byRule);
      addImpact(impact.feedback, feedbackImpacts(feedback, '', er.kept, true));
      const fb = applyFeedbackEnsembleRows(feedback, er.kept);
      const tr = filterEnsembleByThresholds(thresholds, fb);
      belowThreshold += tr.belowThreshold;
      addImpact(impact.thresholds, tr.byThreshold);
      findings = { ...res, rows: tr.kept };
    }
  }
  return { dataset: meta, findings, ...hidden(), ...impactOut() };
}
