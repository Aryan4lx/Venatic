// ATT&CK coverage map: which techniques venatic hunts, which data sources they need, and where visibility is blind.
import type { DatabaseSync } from 'node:sqlite';
import { latestDataset, type Dataset } from './store.js';
import { resolveEventsDataset, huntReadiness } from './huntpayload.js';
import { HUNT_CATALOG, getHunt } from './huntcatalog.js';
import { listModels } from './models.js';
import { listIntel } from './intel.js';

export type DataSourceId =
  | 'network-events' | 'dns-events' | 'http-events' | 'tls-events' | 'identity-events' | 'cloud-events' | 'dns-baseline'
  | 'asset-inventory' | 'intel-feeds' | 'trained-models' | 'multi-window-history' | 'host-telemetry';

export interface DataSourceStatus {
  id: DataSourceId;
  label: string;
  available: boolean;
  detail: string;
}

export type HuntBasis = 'evidence' | 'inference';

interface HuntAttackMapping {
  basis: HuntBasis;
  sources: DataSourceId[];
}

export interface TechniqueDef {
  id: string;
  name: string;
  tactics: string[];
  hunts: string[];
  sources: DataSourceId[];
}

export interface TechniqueHunt {
  id: string;
  label: string;
  basis: HuntBasis;
  runnable: boolean;
  reason?: string;
}

export interface TechniqueCoverage {
  id: string;
  name: string;
  tactics: string[];
  status: 'covered' | 'blind' | 'untested';
  basis: HuntBasis | 'mixed' | null;
  hunts: TechniqueHunt[];
  missingSources: DataSourceId[];
  reason: string;
}

export interface SupportingHunt {
  id: string;
  label: string;
  purpose: string;
  ready: boolean;
  reason?: string;
}

export interface AttackCoverageReport {
  tenant: string;
  dataset: { label: string; kind: string } | null;
  sources: DataSourceStatus[];
  techniques: TechniqueCoverage[];
  supportingHunts: SupportingHunt[];
  summary: { covered: number; blind: number; untested: number; total: number; evidence: number; inferenceOnly: number };
}

const SOURCES: { id: DataSourceId; label: string }[] = [
  { id: 'network-events', label: 'Network flow events (Zeek conn / SIEM traffic)' },
  { id: 'dns-events', label: 'DNS query events (Zeek dns / SIEM DNS)' },
  { id: 'http-events', label: 'HTTP request events (method/uri/status)' },
  { id: 'tls-events', label: 'TLS session events (version/cipher/SNI/certificate)' },
  { id: 'identity-events', label: 'Identity sign-in events (Entra / O365 UAL / ConsoleLogin)' },
  { id: 'cloud-events', label: 'Cloud control-plane audit events (CloudTrail / GCP / O365 UAL)' },
  { id: 'dns-baseline', label: 'DNS host baselines' },
  { id: 'asset-inventory', label: 'Declared asset inventory' },
  { id: 'intel-feeds', label: 'Tenant intel indicators' },
  { id: 'trained-models', label: 'Trained host/log-line models' },
  { id: 'multi-window-history', label: 'Two or more events datasets' },
  { id: 'host-telemetry', label: 'Host/EDR telemetry (Sysmon/EVTX)' },
];

// Detectors tied to a technique. Anything not listed here is reported as a supporting hunt, never counted as coverage.
export const HUNT_ATTACK_MAP: Record<string, HuntAttackMapping> = {
  beaconing: { basis: 'inference', sources: ['network-events'] },
  'fft-beacons': { basis: 'inference', sources: ['network-events'] },
  'long-conns': { basis: 'evidence', sources: ['network-events'] },
  dnstunnel: { basis: 'inference', sources: ['dns-events'] },
  'dns-clusters': { basis: 'inference', sources: ['dns-events'] },
  lateral: { basis: 'inference', sources: ['network-events'] },
  'smb-lateral': { basis: 'evidence', sources: ['network-events'] },
  'network-auth': { basis: 'evidence', sources: ['network-events'] },
  scan: { basis: 'evidence', sources: ['network-events'] },
  transfer: { basis: 'evidence', sources: ['network-events'] },
  exfil: { basis: 'evidence', sources: ['network-events'] },
  web: { basis: 'evidence', sources: ['http-events'] },
  'ddns-c2': { basis: 'evidence', sources: ['dns-events'] },
  'rare-uri': { basis: 'inference', sources: ['http-events'] },
  dga: { basis: 'inference', sources: ['dns-events'] },
  'auth-brute': { basis: 'evidence', sources: ['http-events'] },
  'dns-lookalike': { basis: 'evidence', sources: ['dns-events'] },
  'auth-spray': { basis: 'evidence', sources: ['identity-events'] },
  'cloud-control': { basis: 'evidence', sources: ['cloud-events'] },
  'impossible-travel': { basis: 'evidence', sources: ['identity-events'] },
  'tls-weak': { basis: 'evidence', sources: ['tls-events'] },
  'tls-anomaly': { basis: 'evidence', sources: ['tls-events'] },
  'tls-nonstd-port': { basis: 'evidence', sources: ['tls-events'] },
  'http-nonstd-port': { basis: 'evidence', sources: ['http-events'] },
  'http-encoded-uri': { basis: 'evidence', sources: ['http-events'] },
  'fast-flux': { basis: 'inference', sources: ['dns-events'] },
  misconfig: { basis: 'evidence', sources: ['network-events', 'http-events'] },
  'deny-spike': { basis: 'evidence', sources: ['network-events'] },
  'exfil-app': { basis: 'evidence', sources: ['network-events'] },
  'policy-anomaly': { basis: 'evidence', sources: ['network-events'] },
  'file-intel': { basis: 'evidence', sources: ['network-events'] },
  ingress: { basis: 'evidence', sources: ['network-events'] },
};

export const TECHNIQUES: readonly TechniqueDef[] = [
  { id: 'T1071', name: 'Application Layer Protocol', tactics: ['command-and-control'], hunts: ['beaconing', 'fft-beacons', 'long-conns'], sources: ['network-events'] },
  { id: 'T1071.001', name: 'Web Protocols', tactics: ['command-and-control'], hunts: ['web', 'rare-uri'], sources: ['http-events'] },
  { id: 'T1071.004', name: 'DNS', tactics: ['command-and-control'], hunts: ['dnstunnel'], sources: ['dns-events'] },
  { id: 'T1046', name: 'Network Service Scanning', tactics: ['discovery'], hunts: ['scan', 'deny-spike'], sources: ['network-events'] },
  { id: 'T1110', name: 'Brute Force', tactics: ['credential-access'], hunts: ['auth-brute', 'auth-spray'], sources: ['http-events', 'identity-events'] },
  { id: 'T1110.001', name: 'Brute Force: Password Guessing', tactics: ['credential-access'], hunts: ['network-auth'], sources: ['network-events'] },
  { id: 'T1583.001', name: 'Acquire Infrastructure: Domains', tactics: ['resource-development'], hunts: ['dns-lookalike'], sources: ['dns-events'] },
  { id: 'T1078', name: 'Valid Accounts', tactics: ['initial-access', 'persistence', 'privilege-escalation', 'defense-evasion'], hunts: ['impossible-travel'], sources: ['identity-events'] },
  { id: 'T1078.004', name: 'Valid Accounts: Cloud Accounts', tactics: ['initial-access', 'persistence', 'privilege-escalation'], hunts: ['cloud-control'], sources: ['cloud-events'] },
  { id: 'T1098', name: 'Account Manipulation', tactics: ['persistence', 'privilege-escalation'], hunts: ['cloud-control'], sources: ['cloud-events'] },
  { id: 'T1562.008', name: 'Impair Defenses: Disable or Modify Cloud Logs', tactics: ['defense-evasion'], hunts: ['cloud-control'], sources: ['cloud-events'] },
  { id: 'T1041', name: 'Exfiltration Over C2 Channel', tactics: ['exfiltration'], hunts: ['exfil', 'exfil-app', 'transfer'], sources: ['network-events'] },
  { id: 'T1048', name: 'Exfiltration Over Alternative Protocol', tactics: ['exfiltration'], hunts: ['dnstunnel'], sources: ['dns-events'] },
  { id: 'T1105', name: 'Ingress Tool Transfer', tactics: ['command-and-control'], hunts: ['transfer', 'web'], sources: ['network-events', 'http-events'] },
  { id: 'T1204.002', name: 'User Execution: Malicious File', tactics: ['execution'], hunts: ['file-intel'], sources: ['network-events'] },
  { id: 'T1021', name: 'Remote Services', tactics: ['lateral-movement'], hunts: ['lateral', 'smb-lateral'], sources: ['network-events'] },
  { id: 'T1133', name: 'External Remote Services', tactics: ['initial-access', 'persistence'], hunts: ['ingress'], sources: ['network-events'] },
  { id: 'T1190', name: 'Exploit Public-Facing Application', tactics: ['initial-access'], hunts: ['web', 'misconfig'], sources: ['http-events', 'network-events'] },
  { id: 'T1568', name: 'Dynamic Resolution', tactics: ['command-and-control'], hunts: ['ddns-c2', 'fast-flux'], sources: ['dns-events'] },
  { id: 'T1571', name: 'Non-Standard Port', tactics: ['command-and-control', 'defense-evasion'], hunts: ['tls-nonstd-port', 'http-nonstd-port'], sources: ['tls-events', 'http-events'] },
  { id: 'T1573', name: 'Encrypted Channel', tactics: ['command-and-control'], hunts: ['tls-anomaly'], sources: ['tls-events'] },
  { id: 'T1132.001', name: 'Data Encoding: Standard Encoding', tactics: ['command-and-control'], hunts: ['http-encoded-uri'], sources: ['http-events'] },
  { id: 'T1027', name: 'Obfuscated Files or Information', tactics: ['defense-evasion'], hunts: ['http-encoded-uri'], sources: ['http-events'] },
  { id: 'T1568.002', name: 'Domain Generation Algorithms', tactics: ['command-and-control'], hunts: ['dga', 'dns-clusters'], sources: ['dns-events'] },
  { id: 'T1059', name: 'Command and Scripting Interpreter', tactics: ['execution'], hunts: [], sources: ['host-telemetry'] },
  { id: 'T1003', name: 'OS Credential Dumping', tactics: ['credential-access'], hunts: [], sources: ['host-telemetry'] },
  { id: 'T1055', name: 'Process Injection', tactics: ['defense-evasion'], hunts: [], sources: ['host-telemetry'] },
  { id: 'T1547', name: 'Boot or Logon Autostart Execution', tactics: ['persistence'], hunts: [], sources: ['host-telemetry'] },
  { id: 'T1486', name: 'Data Encrypted for Impact', tactics: ['impact'], hunts: [], sources: ['host-telemetry'] },
  { id: 'T1498', name: 'Network Denial of Service', tactics: ['impact'], hunts: [], sources: ['network-events'] },
];

// Hunts that support triage/visibility but do not claim a specific ATT&CK technique.
export const SUPPORTING_HUNTS: readonly string[] = [
  'volume', 'policy', 'gaps', 'resp-outlier', 'pcr', 'intel', 'coverage',
  'chokepoints', 'inventory', 'drift', 'peers', 'epochs', 'ml-anomaly', 'ml-lines', 'iso-forest', 'ensemble', 'tls-weak',
];

export interface AttackCoverageOptions {
  dataset?: string | null;
}

/** Build the ATT&CK coverage map for one tenant and optional events dataset label. */
export function attackCoverage(db: DatabaseSync, dbPath: string, tenant: string, opts: AttackCoverageOptions = {}): AttackCoverageReport {
  const t = tenant.trim();
  if (!t) throw new Error('tenant is required');

  let eventsDs: Dataset | null = null;
  if (opts.dataset) eventsDs = resolveEventsDataset(db, t, opts.dataset);
  else eventsDs = latestDataset(db, t, 'events') ?? null;

  const count = (sql: string, ...params: (string | number)[]): number => Number((db.prepare(sql).get(...params) as { n: number } | undefined)?.n ?? 0);

  const sources: DataSourceStatus[] = [];
  let eventTotal = 0, dnsRows = 0, httpRows = 0, tlsRows = 0, identityRows = 0, cloudRows = 0;
  if (eventsDs) {
    const row = db
      .prepare("SELECT COUNT(*) AS n, SUM(CASE WHEN dst_host IS NOT NULL THEN 1 ELSE 0 END) AS dns, SUM(CASE WHEN uri IS NOT NULL THEN 1 ELSE 0 END) AS http, SUM(CASE WHEN lower(proto) = 'tls' OR tls_version IS NOT NULL OR tls_cipher IS NOT NULL OR tls_ja3 IS NOT NULL OR tls_cert_subject IS NOT NULL THEN 1 ELSE 0 END) AS tls FROM events WHERE dataset_id = ?")
      .get(eventsDs.id) as { n: number; dns: number | null; http: number | null; tls: number | null } | undefined;
    eventTotal = Number(row?.n ?? 0);
    dnsRows = Number(row?.dns ?? 0);
    httpRows = Number(row?.http ?? 0);
    tlsRows = Number(row?.tls ?? 0);
    identityRows = count(
      "SELECT COUNT(*) AS n FROM events WHERE dataset_id = ? AND raw_line IS NOT NULL AND (raw_line LIKE '%userPrincipalName%' OR raw_line LIKE '%\"Operation\"%' OR raw_line LIKE '%ConsoleLogin%')",
      eventsDs.id,
    );
    cloudRows = count(
      "SELECT COUNT(*) AS n FROM events WHERE dataset_id = ? AND raw_line IS NOT NULL AND (raw_line LIKE '%eventName%' OR raw_line LIKE '%protoPayload%' OR raw_line LIKE '%\"Operation\"%' OR raw_line LIKE '%operationName%')",
      eventsDs.id,
    );
  }

  let dnsDatasets = 0, eventDatasets = 0, assets = 0, intel = 0, models = 0;
  dnsDatasets = count("SELECT COUNT(*) AS n FROM datasets WHERE tenant = ? AND kind = 'dns'", t);
  eventDatasets = count("SELECT COUNT(*) AS n FROM datasets WHERE tenant = ? AND kind = 'events'", t);
  assets = count('SELECT COUNT(*) AS n FROM assets WHERE tenant = ?', t);
  try { intel = listIntel(db, t).length; } catch { intel = 0; }
  try { models = listModels(db, dbPath, t).filter((m) => (m.kind === 'host' || m.kind === 'logline') && m.exists && m.valid && !m.stale).length; } catch { models = 0; }

  const status = new Map<DataSourceId, DataSourceStatus>();
  const dsLabel = eventsDs ? eventsDs.label : '';
  for (const def of SOURCES) {
    let available = false;
    let detail = '';
    switch (def.id) {
      case 'network-events':
        available = eventTotal > 0;
        if (available) detail = `${eventTotal.toLocaleString()} events in ${dsLabel}`;
        else detail = eventsDs ? `no events in ${dsLabel}` : 'no events dataset imported';
        break;
      case 'dns-events':
        available = dnsRows > 0;
        if (available) detail = `${dnsRows.toLocaleString()} DNS rows in ${dsLabel}`;
        else detail = eventsDs ? `no DNS fields (dst_host) in ${dsLabel}` : 'no events dataset imported';
        break;
      case 'http-events':
        available = httpRows > 0;
        if (available) detail = `${httpRows.toLocaleString()} HTTP rows in ${dsLabel}`;
        else detail = eventsDs ? `no HTTP fields (uri) in ${dsLabel}` : 'no events dataset imported';
        break;
      case 'tls-events':
        available = tlsRows > 0;
        if (available) detail = `${tlsRows.toLocaleString()} TLS rows in ${dsLabel}`;
        else detail = eventsDs ? `no TLS fields (tls_version/cipher/SNI/certificate) in ${dsLabel}` : 'no events dataset imported';
        break;
      case 'identity-events':
        available = identityRows > 0;
        if (available) detail = `${identityRows.toLocaleString()} identity sign-in rows in ${dsLabel}`;
        else detail = eventsDs ? `no identity sign-in records in ${dsLabel}` : 'no events dataset imported';
        break;
      case 'cloud-events':
        available = cloudRows > 0;
        if (available) detail = `${cloudRows.toLocaleString()} cloud audit rows in ${dsLabel}`;
        else detail = eventsDs ? `no cloud control-plane records in ${dsLabel}` : 'no events dataset imported';
        break;
      case 'dns-baseline':
        available = dnsDatasets > 0;
        detail = `${dnsDatasets} DNS baseline dataset${dnsDatasets === 1 ? '' : 's'}`;
        break;
      case 'asset-inventory':
        available = assets > 0;
        detail = `${assets} declared asset row${assets === 1 ? '' : 's'}`;
        break;
      case 'intel-feeds':
        available = intel > 0;
        detail = `${intel} intel indicator${intel === 1 ? '' : 's'}`;
        break;
      case 'trained-models':
        available = models > 0;
        detail = models > 0 ? `${models} trained, current model${models === 1 ? '' : 's'}` : 'no trained host/log-line model';
        break;
      case 'multi-window-history':
        available = eventDatasets > 1;
        detail = `${eventDatasets} events dataset${eventDatasets === 1 ? '' : 's'}`;
        break;
      case 'host-telemetry':
        available = false;
        detail = 'not ingested - venatic has no host/EDR telemetry connector yet';
        break;
    }
    status.set(def.id, { id: def.id, label: def.label, available, detail });
  }
  for (const def of SOURCES) {
    const s = status.get(def.id);
    if (s) sources.push(s);
  }

  const readiness = new Map(huntReadiness(db, dbPath, t, opts.dataset ?? null).map((r) => [r.id, r]));
  const sourceAvailable = (id: DataSourceId): boolean => status.get(id)?.available === true;

  const techniques: TechniqueCoverage[] = TECHNIQUES.map((def) => {
    const hunts: TechniqueHunt[] = def.hunts.map((id) => {
      const meta = getHunt(id);
      const mapping = HUNT_ATTACK_MAP[id];
      const missing = mapping.sources.filter((s) => !sourceAvailable(s));
      const ready = readiness.get(id);
      const reason = missing.length
        ? `missing data source: ${missing.join(', ')}`
        : !ready?.ready ? (ready?.reason ?? 'detector not ready') : undefined;
      return { id, label: meta?.label ?? id, basis: mapping.basis, runnable: !reason, reason };
    });
    const missingSources = def.sources.filter((s) => !sourceAvailable(s));
    const runnable = hunts.filter((h) => h.runnable);
    let statusValue: TechniqueCoverage['status'];
    let reason = '';
    if (runnable.length) {
      statusValue = 'covered';
    } else if (missingSources.length) {
      statusValue = 'blind';
      reason = `absent logs: ${missingSources.join(', ')}`;
    } else {
      statusValue = 'untested';
      reason = hunts[0]?.reason ?? 'no detector mapped to this technique';
    }
    const hasEvidence = runnable.some((h) => h.basis === 'evidence');
    const hasInference = runnable.some((h) => h.basis === 'inference');
    let basis: TechniqueCoverage['basis'] = null;
    if (hasEvidence && hasInference) basis = 'mixed';
    else if (hasEvidence) basis = 'evidence';
    else if (hasInference) basis = 'inference';
    return { id: def.id, name: def.name, tactics: [...def.tactics], status: statusValue, basis, hunts, missingSources, reason };
  });

  const supportingHunts: SupportingHunt[] = SUPPORTING_HUNTS.map((id) => {
    const meta = getHunt(id);
    const ready = readiness.get(id);
    return {
      id,
      label: meta?.label ?? id,
      purpose: meta?.purpose ?? '',
      ready: ready?.ready === true,
      reason: ready && !ready.ready ? ready.reason : undefined,
    };
  });

  const summary = {
    covered: techniques.filter((x) => x.status === 'covered').length,
    blind: techniques.filter((x) => x.status === 'blind').length,
    untested: techniques.filter((x) => x.status === 'untested').length,
    total: techniques.length,
    evidence: techniques.filter((x) => x.basis === 'evidence' || x.basis === 'mixed').length,
    inferenceOnly: techniques.filter((x) => x.basis === 'inference').length,
  };

  return {
    tenant: t,
    dataset: eventsDs ? { label: eventsDs.label, kind: eventsDs.kind } : null,
    sources,
    techniques,
    supportingHunts,
    summary,
  };
}

/** Every catalog hunt is either mapped to a technique or listed as supporting (guards catalog drift). */
export function attackCoverageDrift(): string[] {
  const known = new Set(HUNT_CATALOG.map((h) => h.id));
  const problems: string[] = [];
  for (const id of Object.keys(HUNT_ATTACK_MAP)) if (!known.has(id)) problems.push(`mapped hunt not in catalog: ${id}`);
  for (const def of TECHNIQUES) for (const id of def.hunts) if (!known.has(id)) problems.push(`technique ${def.id} references unknown hunt: ${id}`);
  for (const id of SUPPORTING_HUNTS) if (!known.has(id)) problems.push(`supporting hunt not in catalog: ${id}`);
  const accounted = new Set([...Object.keys(HUNT_ATTACK_MAP), ...SUPPORTING_HUNTS]);
  for (const h of HUNT_CATALOG) if (!accounted.has(h.id)) problems.push(`catalog hunt not accounted for in ATT&CK map: ${h.id}`);
  for (const def of TECHNIQUES) for (const id of def.hunts) if (!HUNT_ATTACK_MAP[id]) problems.push(`technique ${def.id} references hunt without basis/sources: ${id}`);
  return problems;
}
