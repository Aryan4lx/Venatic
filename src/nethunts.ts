import { isIP } from 'node:net';
import type { DatabaseSync } from 'node:sqlite';
import type { Row } from './store.js';
import { isPrivateV4 } from './ranges.js';
import { formatBytes } from './hunts.js';
import { scanIntel } from './intel.js';

export interface DenySpikeFinding {
  hunt: 'deny-spike';
  subject: string;
  src_ip: string;
  denies: number;
  distinctDsts: number;
  distinctPorts: number;
  samplePorts: number[];
  firstTs: number;
  lastTs: number;
  score: number;
  detail: string;
}

export function huntDenySpike(
  db: DatabaseSync,
  datasetId: number,
  opts: { minDenies?: number; minPorts?: number; limit?: number } = {},
): DenySpikeFinding[] {
  const minDenies = Math.max(1, opts.minDenies ?? 20);
  const minPorts = Math.max(1, opts.minPorts ?? 8);
  const limit = Math.max(1, opts.limit ?? 25);
  const groups = db
    .prepare(
      `SELECT src_ip, COUNT(*) AS denies, COUNT(DISTINCT dst_ip) AS distinctDsts,
              COUNT(DISTINCT dst_port) AS distinctPorts, MIN(ts) AS firstTs, MAX(ts) AS lastTs
       FROM events
       WHERE dataset_id = ? AND ts IS NOT NULL AND src_ip IS NOT NULL
         AND LOWER(action) IN ('deny', 'drop', 'reject')
       GROUP BY src_ip
       HAVING COUNT(*) >= ? AND COUNT(DISTINCT dst_port) >= ?`,
    )
    .all(datasetId, minDenies, minPorts) as Row[];
  const portsStmt = db.prepare(
    `SELECT DISTINCT dst_port FROM events
     WHERE dataset_id = ? AND src_ip = ? AND ts IS NOT NULL
       AND LOWER(action) IN ('deny', 'drop', 'reject') AND dst_port IS NOT NULL
     ORDER BY dst_port LIMIT 5`,
  );
  const findings: DenySpikeFinding[] = [];
  for (const g of groups) {
    const src = String(g.src_ip);
    const denies = Number(g.denies);
    const distinctDsts = Number(g.distinctDsts);
    const distinctPorts = Number(g.distinctPorts);
    const samplePorts = (portsStmt.all(datasetId, src) as Row[]).map((r) => Number(r.dst_port));
    const score = Math.min(100, Math.round(50 + 20 * Math.log10(denies / 20 + 1) + 2 * Math.min(distinctPorts, 15)));
    findings.push({
      hunt: 'deny-spike',
      subject: src,
      src_ip: src,
      denies,
      distinctDsts,
      distinctPorts,
      samplePorts,
      firstTs: Number(g.firstTs),
      lastTs: Number(g.lastTs),
      score,
      detail: `${denies} denies to ${distinctDsts} dst(s) across ${distinctPorts} port(s) (${samplePorts.join(', ')})`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.denies - a.denies || a.src_ip.localeCompare(b.src_ip));
  return findings.slice(0, limit);
}

export function isExternalIp(ip: string): boolean {
  if (!isIP(ip)) return false;
  if (ip.includes(':')) {
    const l = ip.toLowerCase();
    if (l === '::' || l === '::1') return false;
    if (l.startsWith('fe80:') || l.startsWith('fc') || l.startsWith('fd') || l.startsWith('ff') || l.startsWith('::ffff:127.') || l.startsWith('::ffff:169.254.') || l.startsWith('::ffff:10.') || l.startsWith('::ffff:192.168.')) return false;
    return true;
  }
  if (isPrivateV4(ip)) return false;
  const [a, b] = ip.split('.').map(Number);
  return a !== 0 && a !== 127 && !(a === 169 && b === 254);
}

export interface ExfilAppFinding {
  hunt: 'exfil-app';
  subject: string;
  src_ip: string;
  dst_ip: string;
  dst_host: string | null;
  app: string | null;
  sentBytes: number;
  recvBytes: number;
  ratio: number;
  flows: number;
  maxDurationMs: number | null;
  score: number;
  detail: string;
}

export function huntExfilApp(
  db: DatabaseSync,
  datasetId: number,
  opts: { minBytes?: number; ratio?: number; limit?: number } = {},
): ExfilAppFinding[] {
  const minBytes = Math.max(1, opts.minBytes ?? 10_000_000);
  const ratioMin = Math.max(1, opts.ratio ?? 3);
  const limit = Math.max(1, opts.limit ?? 25);
  const rows = db
    .prepare(
      `SELECT src_ip, dst_ip, dst_host, SUM(bytes_sent) AS sentBytes, SUM(COALESCE(bytes_recv, 0)) AS recvBytes,
              COUNT(*) AS flows, MAX(duration_ms) AS maxDurationMs, MAX(app) AS app
       FROM events
       WHERE dataset_id = ? AND LOWER(action) = 'allow'
         AND src_ip IS NOT NULL AND dst_ip IS NOT NULL AND bytes_sent IS NOT NULL
         AND bytes_sent >= ?
         AND (bytes_recv IS NULL OR bytes_sent >= ? * MAX(bytes_recv, 1))
         AND (LOWER(COALESCE(app, '')) IN ('ssl', 'https', 'web-browsing', 'http', 'dns')
              OR LOWER(COALESCE(app_category, '')) LIKE '%web%')
       GROUP BY src_ip, dst_ip, dst_host`,
    )
    .all(datasetId, minBytes, ratioMin) as Row[];
  const findings: ExfilAppFinding[] = [];
  for (const r of rows) {
    const src = String(r.src_ip);
    const dst = String(r.dst_ip);
    if (!isExternalIp(dst)) continue;
    const sent = Number(r.sentBytes);
    const recv = Number(r.recvBytes);
    const ratio = recv > 0 ? sent / recv : Number.POSITIVE_INFINITY;
    const maxDurationMs = r.maxDurationMs === null ? null : Number(r.maxDurationMs);
    const host = r.dst_host === null ? null : String(r.dst_host);
    const app = r.app === null ? null : String(r.app);
    const ratioTerm = Number.isFinite(ratio) ? 10 * Math.log10(ratio) : 60;
    const score = Math.min(100, Math.round(40 + 20 * Math.log10(sent / minBytes + 1) + ratioTerm));
    findings.push({
      hunt: 'exfil-app',
      subject: `${src} -> ${host ?? dst}`,
      src_ip: src,
      dst_ip: dst,
      dst_host: host,
      app,
      sentBytes: sent,
      recvBytes: recv,
      ratio: Number.isFinite(ratio) ? Math.round(ratio * 10) / 10 : Number.POSITIVE_INFINITY,
      flows: Number(r.flows),
      maxDurationMs,
      score,
      detail: `${app ?? 'unknown app'} sent ${formatBytes(sent)} vs ${formatBytes(recv)} back (${Number.isFinite(ratio) ? `${ratio.toFixed(1)}:1` : 'one-way'}) across ${Number(r.flows)} flow(s) via allowed egress (T1041)`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.sentBytes - a.sentBytes || a.subject.localeCompare(b.subject));
  return findings.slice(0, limit);
}

export interface SmbLateralFinding {
  hunt: 'smb-lateral';
  subject: string;
  src_ip: string;
  distinctDsts: number;
  targets: string[];
  adminShareHits: number;
  fileActions: string[];
  score: number;
  detail: string;
}

function isInternalV4(ip: string | null): ip is string {
  return !!ip && isIP(ip) === 4 && isPrivateV4(ip);
}

const ADMIN_SHARE_RE = /^(?:\\\\[^\\]+\\+)?(ADMIN\$|C\$|IPC\$)(\\|$)/i;

export function huntSmbLateral(
  db: DatabaseSync,
  datasetId: number,
  opts: { minTargets?: number; limit?: number } = {},
): SmbLateralFinding[] {
  const minTargets = Math.max(2, opts.minTargets ?? 3);
  const limit = Math.max(1, opts.limit ?? 25);
  const rows = db
    .prepare(
      `SELECT src_ip, dst_ip, file_name, action FROM events
       WHERE dataset_id = ? AND (dst_port = 445 OR LOWER(app) = 'smb')
         AND src_ip IS NOT NULL AND dst_ip IS NOT NULL AND src_ip != dst_ip`,
    )
    .all(datasetId) as Row[];
  const groups = new Map<string, { targets: Set<string>; adminShareHits: number; fileActions: Set<string> }>();
  for (const r of rows) {
    const src = String(r.src_ip);
    const dst = String(r.dst_ip);
    if (!isInternalV4(src) || !isInternalV4(dst)) continue;
    let g = groups.get(src);
    if (!g) {
      g = { targets: new Set<string>(), adminShareHits: 0, fileActions: new Set<string>() };
      groups.set(src, g);
    }
    g.targets.add(dst);
    const fileName = r.file_name === null ? null : String(r.file_name);
    if (fileName !== null && ADMIN_SHARE_RE.test(fileName)) g.adminShareHits += 1;
    if (fileName !== null && r.action !== null) g.fileActions.add(String(r.action));
  }
  const findings: SmbLateralFinding[] = [];
  for (const [src, g] of groups) {
    const distinctDsts = g.targets.size;
    if (!(distinctDsts >= minTargets || g.adminShareHits >= 1)) continue;
    const score = g.adminShareHits >= 1 ? (distinctDsts >= 2 ? 75 : 65) : 55;
    const targets = [...g.targets].sort().slice(0, 10);
    const fileActions = [...g.fileActions].sort();
    findings.push({
      hunt: 'smb-lateral',
      subject: src,
      src_ip: src,
      distinctDsts,
      targets,
      adminShareHits: g.adminShareHits,
      fileActions,
      score,
      detail: `${distinctDsts} internal SMB target(s), ${g.adminShareHits} admin-share hit(s)${fileActions.length ? ` (${fileActions.join(', ')})` : ''}`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.adminShareHits - a.adminShareHits || b.distinctDsts - a.distinctDsts || a.src_ip.localeCompare(b.src_ip));
  return findings.slice(0, limit);
}

export interface NetworkAuthFinding {
  hunt: 'network-auth';
  subject: string;
  src_ip: string | null;
  user_name: string | null;
  fails: number;
  distinctDsts: number;
  apps: string[];
  errorMsg: string | null;
  firstTs: number;
  lastTs: number;
  score: number;
  detail: string;
}

export function huntNetworkAuth(
  db: DatabaseSync,
  datasetId: number,
  opts: { minFails?: number; minTargets?: number; limit?: number } = {},
): NetworkAuthFinding[] {
  const minFails = Math.max(1, opts.minFails ?? 10);
  const limit = Math.max(1, opts.limit ?? 25);
  const groups = db
    .prepare(
      `SELECT src_ip, user_name, COUNT(*) AS fails, COUNT(DISTINCT dst_ip) AS distinctDsts,
              MIN(ts) AS firstTs, MAX(ts) AS lastTs
       FROM events
       WHERE dataset_id = ? AND LOWER(auth_result) = 'fail' AND LOWER(app) IN ('kerberos', 'ntlm')
         AND (src_ip IS NOT NULL OR user_name IS NOT NULL)
       GROUP BY src_ip, user_name
       HAVING COUNT(*) >= ?`,
    )
    .all(datasetId, minFails) as Row[];
  const appsStmt = db.prepare(
    `SELECT DISTINCT LOWER(app) AS app FROM events
     WHERE dataset_id = ? AND LOWER(auth_result) = 'fail' AND LOWER(app) IN ('kerberos', 'ntlm')
       AND src_ip IS ? AND user_name IS ?
     ORDER BY app`,
  );
  const errorStmt = db.prepare(
    `SELECT error_msg, COUNT(*) AS n FROM events
     WHERE dataset_id = ? AND LOWER(auth_result) = 'fail' AND LOWER(app) IN ('kerberos', 'ntlm')
       AND src_ip IS ? AND user_name IS ? AND error_msg IS NOT NULL
     GROUP BY error_msg ORDER BY n DESC, error_msg ASC LIMIT 1`,
  );
  const findings: NetworkAuthFinding[] = [];
  for (const g of groups) {
    const srcIp = g.src_ip === null ? null : String(g.src_ip);
    const userName = g.user_name === null ? null : String(g.user_name);
    const fails = Number(g.fails);
    const distinctDsts = Number(g.distinctDsts);
    const apps = (appsStmt.all(datasetId, srcIp, userName) as Row[]).map((r) => String(r.app));
    const errRow = errorStmt.get(datasetId, srcIp, userName) as Row | undefined;
    const errorMsg = errRow?.error_msg == null ? null : String(errRow.error_msg);
    const score = Math.min(100, Math.round(45 + 15 * Math.log10(fails / minFails + 1) + 3 * Math.min(distinctDsts, 10)));
    const subject = `${srcIp ?? '-'} ${userName ?? '-'}`;
    findings.push({
      hunt: 'network-auth',
      subject,
      src_ip: srcIp,
      user_name: userName,
      fails,
      distinctDsts,
      apps,
      errorMsg,
      firstTs: Number(g.firstTs),
      lastTs: Number(g.lastTs),
      score,
      detail: `${fails} failed ${apps.join('/')} auth from ${srcIp ?? '-'} for ${userName ?? '-'} (${distinctDsts} dst(s))${errorMsg ? ` [${errorMsg}]` : ''}`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.fails - a.fails || a.subject.localeCompare(b.subject));
  return findings.slice(0, limit);
}

export interface PolicyAnomalyFinding {
  hunt: 'policy-anomaly';
  subject: string;
  rule_id: string | null;
  rule_name: string | null;
  src_zone: string | null;
  dst_zone: string | null;
  hits: number;
  bytes: number;
  distinctSrcs: number;
  isNew: boolean;
  isDefault: boolean;
  score: number;
  detail: string;
}

export function huntPolicyAnomaly(
  db: DatabaseSync,
  datasetId: number,
  opts: { limit?: number } = {},
): PolicyAnomalyFinding[] {
  const limit = Math.max(1, opts.limit ?? 25);
  const dsRow = db.prepare('SELECT tenant FROM datasets WHERE id = ?').get(datasetId) as Row | undefined;
  if (!dsRow) throw new Error(`no dataset with id ${datasetId}`);
  const tenant = String(dsRow.tenant);
  const dsCount = Number((db.prepare("SELECT COUNT(*) AS n FROM datasets WHERE tenant = ? AND kind = 'events'").get(tenant) as Row).n);
  const knownRows = db
    .prepare(
      `SELECT DISTINCT rule_id, rule_name FROM events
       WHERE dataset_id IN (SELECT id FROM datasets WHERE tenant = ? AND kind = 'events' AND id != ?)
         AND (rule_id IS NOT NULL OR rule_name IS NOT NULL)`,
    )
    .all(tenant, datasetId) as Row[];
  const knownIds = new Set<string>();
  const knownNames = new Set<string>();
  for (const r of knownRows) {
    if (r.rule_id !== null) knownIds.add(String(r.rule_id));
    if (r.rule_name !== null) knownNames.add(String(r.rule_name));
  }
  const rows = db
    .prepare(
      `SELECT rule_id, rule_name, src_zone, dst_zone, COUNT(*) AS hits,
              SUM(COALESCE(bytes_sent, 0) + COALESCE(bytes_recv, 0)) AS bytes,
              COUNT(DISTINCT src_ip) AS distinctSrcs
       FROM events
       WHERE dataset_id = ? AND (rule_id IS NOT NULL OR rule_name IS NOT NULL)
       GROUP BY rule_id, rule_name, src_zone, dst_zone`,
    )
    .all(datasetId) as Row[];
  const findings: PolicyAnomalyFinding[] = [];
  for (const r of rows) {
    const ruleId = r.rule_id === null ? null : String(r.rule_id);
    const ruleName = r.rule_name === null ? null : String(r.rule_name);
    const isNew = dsCount > 1 && !((ruleId !== null && knownIds.has(ruleId)) || (ruleName !== null && knownNames.has(ruleName)));
    const isDefault = (ruleId !== null && (ruleId === '0' || ruleId === '-1')) || (ruleName !== null && /default|implicit|deny-all/i.test(ruleName));
    if (!isDefault && !isNew) continue;
    const srcZone = r.src_zone === null ? null : String(r.src_zone);
    const dstZone = r.dst_zone === null ? null : String(r.dst_zone);
    const hits = Number(r.hits);
    const bytes = Number(r.bytes);
    const distinctSrcs = Number(r.distinctSrcs);
    const base = isDefault && isNew ? 85 : isDefault ? 70 : 55;
    const score = Math.min(100, base + Math.min(15, Math.round(10 * Math.log10(hits + 1))));
    const subject = ruleName ?? ruleId ?? '(unknown rule)';
    findings.push({
      hunt: 'policy-anomaly',
      subject,
      rule_id: ruleId,
      rule_name: ruleName,
      src_zone: srcZone,
      dst_zone: dstZone,
      hits,
      bytes,
      distinctSrcs,
      isNew,
      isDefault,
      score,
      detail: `${hits} hits, ${formatBytes(bytes)}, ${distinctSrcs} src(s), zone ${srcZone ?? '-'} -> ${dstZone ?? '-'}${isNew ? ' [new]' : ''}${isDefault ? ' [default]' : ''}`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.hits - a.hits || a.subject.localeCompare(b.subject));
  return findings.slice(0, limit);
}

export interface FileIntelFinding {
  hunt: 'file-intel';
  subject: string;
  file_hash: string;
  file_name: string | null;
  src_ip: string | null;
  flows: number;
  dsts: string[];
  firstTs: number | null;
  lastTs: number | null;
  note: string;
  score: number;
  detail: string;
}

export function huntFileIntel(
  db: DatabaseSync,
  tenant: string,
  datasetId: number,
  opts: { limit?: number } = {},
): FileIntelFinding[] {
  const limit = Math.max(1, opts.limit ?? 25);
  const scan = scanIntel(db, tenant, datasetId);
  const hashes = new Map<string, string>();
  for (const h of scan.hits) {
    if (h.kind === 'sha256' && h.via === 'file-hash') hashes.set(h.matched.toLowerCase(), h.note);
  }
  if (!hashes.size) return [];
  interface Agg {
    fileHash: string;
    fileName: string | null;
    srcIp: string | null;
    flows: number;
    dsts: Set<string>;
    firstTs: number | null;
    lastTs: number | null;
  }
  const groups = new Map<string, Agg>();
  const stmt = db.prepare('SELECT src_ip, file_name, dst_ip, ts FROM events WHERE dataset_id = ? AND LOWER(file_hash) = ?');
  for (const hash of hashes.keys()) {
    const rows = stmt.all(datasetId, hash) as Row[];
    for (const r of rows) {
      const srcIp = r.src_ip === null || r.src_ip === undefined ? null : String(r.src_ip).trim() || null;
      const fileName = r.file_name === null || r.file_name === undefined ? null : String(r.file_name).trim() || null;
      const key = `${hash}\u0000${srcIp ?? ''}\u0000${fileName ?? ''}`;
      let agg = groups.get(key);
      if (!agg) {
        agg = { fileHash: hash, fileName, srcIp, flows: 0, dsts: new Set(), firstTs: null, lastTs: null };
        groups.set(key, agg);
      }
      agg.flows++;
      const dst = r.dst_ip === null || r.dst_ip === undefined ? '' : String(r.dst_ip).trim();
      if (dst) agg.dsts.add(dst);
      const ts = r.ts === null || r.ts === undefined ? null : Number(r.ts);
      if (ts !== null && Number.isFinite(ts)) {
        agg.firstTs = agg.firstTs === null ? ts : Math.min(agg.firstTs, ts);
        agg.lastTs = agg.lastTs === null ? ts : Math.max(agg.lastTs, ts);
      }
    }
  }
  const findings: FileIntelFinding[] = [];
  for (const g of groups.values()) {
    const dsts = [...g.dsts].sort((a, b) => a.localeCompare(b));
    const hasName = g.fileName !== null;
    const score = hasName ? 90 : 85;
    const subject = hasName ? `${g.fileName} (${g.fileHash.slice(0, 12)}...)` : g.fileHash;
    const label = g.fileName ?? '(unnamed file)';
    const detail = `known-bad SHA-256 ${g.fileHash} observed as ${label} from ${g.srcIp ?? 'unknown source'} in ${g.flows} flow(s) to ${dsts.length} dst(s)`;
    findings.push({
      hunt: 'file-intel',
      subject,
      file_hash: g.fileHash,
      file_name: g.fileName,
      src_ip: g.srcIp,
      flows: g.flows,
      dsts,
      firstTs: g.firstTs,
      lastTs: g.lastTs,
      note: hashes.get(g.fileHash) ?? '',
      score,
      detail,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.flows - a.flows || a.subject.localeCompare(b.subject) || (a.src_ip ?? '').localeCompare(b.src_ip ?? ''));
  return findings.slice(0, limit);
}

export interface TlsAnomalyFinding {
  hunt: 'tls-anomaly';
  subject: string;
  src_ip: string;
  dst_ip: string;
  dst_host: string | null;
  flags: Array<'invalid-cert' | 'sni-mismatch'>;
  flows: number;
  validations: string[];
  versions: string[];
  issuers: string[];
  subjects: string[];
  ja3: string[];
  ja3s: string[];
  score: number;
  detail: string;
}

const WEAK_TLS_FOR_ANOMALY = new Set(['sslv3', 'ssl3', 'tlsv10', 'tls10', 'tls1', 'tlsv1', 'tls1.0', 'tlsv11', 'tls11', 'tls1.1']);

function isWeakTlsForAnomaly(version: string): boolean {
  return WEAK_TLS_FOR_ANOMALY.has(version.toLowerCase().replace(/[\s_-]+/g, ''));
}

function sortedUniqueStrings(values: Set<string>): string[] {
  return [...values].sort((a, b) => a.localeCompare(b));
}

export function huntTlsAnomaly(
  db: DatabaseSync,
  datasetId: number,
  opts: { limit?: number } = {},
): TlsAnomalyFinding[] {
  const limit = Math.max(1, opts.limit ?? 25);
  const rows = db
    .prepare(
      `SELECT src_ip, dst_ip, dst_host, tls_validation, tls_sni_match,
              tls_cert_issuer, tls_cert_subject, tls_ja3, tls_ja3s, tls_version
       FROM events
       WHERE dataset_id = ? AND dst_ip IS NOT NULL
         AND (tls_validation IS NOT NULL OR tls_sni_match IS NOT NULL)`,
    )
    .all(datasetId) as Row[];
  interface Agg {
    srcIp: string;
    dstIp: string;
    dstHost: string | null;
    flags: Set<'invalid-cert' | 'sni-mismatch'>;
    flows: number;
    validations: Set<string>;
    versions: Set<string>;
    issuers: Set<string>;
    subjects: Set<string>;
    ja3: Set<string>;
    ja3s: Set<string>;
  }
  const groups = new Map<string, Agg>();
  for (const r of rows) {
    const srcIp = r.src_ip === null || r.src_ip === undefined ? '' : String(r.src_ip).trim();
    const dstIp = r.dst_ip === null || r.dst_ip === undefined ? '' : String(r.dst_ip).trim();
    if (!srcIp || !dstIp || !isExternalIp(dstIp)) continue;
    const validation = r.tls_validation === null || r.tls_validation === undefined ? '' : String(r.tls_validation).trim();
    const invalidCert = validation !== '' && !['ok', 'success'].includes(validation.toLowerCase());
    const sniMatch = r.tls_sni_match === null || r.tls_sni_match === undefined ? null : Number(r.tls_sni_match);
    const sniMismatch = sniMatch === 0;
    if (!invalidCert && !sniMismatch) continue;
    const dstHost = r.dst_host === null || r.dst_host === undefined ? '' : String(r.dst_host).trim();
    const key = `${srcIp}\u0000${dstIp}\u0000${dstHost}`;
    let agg = groups.get(key);
    if (!agg) {
      agg = {
        srcIp, dstIp, dstHost: dstHost || null,
        flags: new Set(), flows: 0,
        validations: new Set(), versions: new Set(), issuers: new Set(), subjects: new Set(), ja3: new Set(), ja3s: new Set(),
      };
      groups.set(key, agg);
    }
    agg.flows++;
    if (invalidCert) agg.flags.add('invalid-cert');
    if (sniMismatch) agg.flags.add('sni-mismatch');
    const add = (set: Set<string>, value: unknown) => {
      const s = value === null || value === undefined ? '' : String(value).trim();
      if (s) set.add(s);
    };
    add(agg.validations, validation);
    add(agg.versions, r.tls_version);
    add(agg.issuers, r.tls_cert_issuer);
    add(agg.subjects, r.tls_cert_subject);
    add(agg.ja3, r.tls_ja3);
    add(agg.ja3s, r.tls_ja3s);
  }
  const findings: TlsAnomalyFinding[] = [];
  for (const g of groups.values()) {
    const versions = sortedUniqueStrings(g.versions);
    const validations = sortedUniqueStrings(g.validations);
    const flags: Array<'invalid-cert' | 'sni-mismatch'> = [];
    if (g.flags.has('invalid-cert')) flags.push('invalid-cert');
    if (g.flags.has('sni-mismatch')) flags.push('sni-mismatch');
    let score = flags.length === 2 ? 85 : flags[0] === 'invalid-cert' ? 70 : 60;
    if (versions.some(isWeakTlsForAnomaly)) score = Math.min(100, score + 5);
    const subject = `${g.srcIp} -> ${g.dstHost ?? g.dstIp}`;
    const detail = `${flags.join(' + ')} on ${subject} (validation ${validations.join(', ') || 'none'}; ${versions.join(', ') || 'unknown version'}) in ${g.flows} flow(s)`;
    findings.push({
      hunt: 'tls-anomaly',
      subject,
      src_ip: g.srcIp,
      dst_ip: g.dstIp,
      dst_host: g.dstHost,
      flags,
      flows: g.flows,
      validations,
      versions,
      issuers: sortedUniqueStrings(g.issuers),
      subjects: sortedUniqueStrings(g.subjects),
      ja3: sortedUniqueStrings(g.ja3),
      ja3s: sortedUniqueStrings(g.ja3s),
      score,
      detail,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.flows - a.flows || a.subject.localeCompare(b.subject));
  return findings.slice(0, limit);
}
