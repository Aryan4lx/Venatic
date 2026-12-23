// Ensemble hunt: run every detector, merge into one ranked triage queue.
// This is the "use all the tools, look at the combined result" view.
import type { DatabaseSync } from 'node:sqlite';
import { huntBeaconing, huntLongConns, huntVolume, huntDnsTunnel, huntFftBeacons, huntDnsClusters, huntLateral, huntPortScan, huntTransfer, huntExfil, huntWeb, huntDdnsC2, huntResponseOutlier, huntPcr, huntIngress, huntRareUri, huntDga, huntAuthBrute, huntDnsLookalike, huntAuthSpray, huntCloudControl, huntImpossibleTravel, huntTlsWeak, huntTlsNonStdPort, huntHttpNonStdPort, huntHttpEncodedUri, huntFastFlux, huntIsoForest } from './hunts.js';
import { huntPolicy } from './policy.js';
import { huntMisconfig } from './misconfig.js';
import { tenantRanges } from './ranges.js';
import { tenantChokepoints } from './chokepoints.js';
import { tenantInventory } from './inventory.js';
import { tenantDrift } from './drift.js';
import { tenantPeers } from './peers.js';
import { tenantEpochs } from './epochs.js';
import { listIntel, scanIntel } from './intel.js';
import { scoreHosts } from './nn.js';
import { scoreLogLines } from './loglines.js';

export interface EnsembleRow {
  hunt: string;
  subject: string;
  score: number; // 0-100, detector-native where available, explained otherwise
  detail: string;
}

function longConnScore(hours: number): number {
  if (hours >= 24) return 90;
  if (hours >= 12) return 70;
  if (hours >= 6) return 50;
  if (hours >= 2) return 30;
  return 20;
}

function volumeScore(ratio: number): number {
  if (ratio >= 100) return 90;
  if (ratio >= 30) return 70;
  if (ratio >= 10) return 50;
  if (ratio >= 3) return 30;
  return 15;
}

const pair = (a: string, b: string, port: number | null): string => `${a} -> ${b}${port ? `:${port}` : ''}`;

export async function runEnsemble(db: DatabaseSync, datasetId: number, dbPath: string, tenant: string, limit = 50, offset = 0): Promise<{ rows: EnsembleRow[]; total: number; limit: number; offset: number; notes: string[] }> {
  if (!Number.isInteger(limit) || limit < 1 || limit > 500) throw new Error('limit must be an integer between 1 and 500');
  if (!Number.isInteger(offset) || offset < 0) throw new Error('offset must be an integer >= 0');
  const rows: EnsembleRow[] = [];
  const notes: string[] = [];
  for (const b of huntBeaconing(db, datasetId, { limit: 25 })) {
    rows.push({ hunt: 'beaconing', subject: pair(b.src_ip, b.dst_ip, b.dst_port), score: b.score, detail: `${b.conns} conns every ~${Math.round(b.meanIntervalMs / 1000)}s, cv ${b.cv.toFixed(3)}` });
  }
  for (const f of huntFftBeacons(db, datasetId, { limit: 25 })) {
    rows.push({ hunt: 'fft-beacons', subject: pair(f.src_ip, f.dst_host ?? f.dst_ip, f.dst_port), score: f.score, detail: `${f.conns} conns, period ${Math.round(f.periodMs / 1000)}s, ${f.peakRatio}x noise floor` });
  }
  for (const l of huntLongConns(db, datasetId, { limit: 15 })) {
    const h = l.durationMs / 3600000;
    rows.push({ hunt: 'long-conns', subject: pair(l.src_ip, l.dst_ip, l.dst_port), score: longConnScore(h), detail: `open ${h.toFixed(1)}h` });
  }
  for (const v of huntVolume(db, datasetId, { limit: 15 })) {
    rows.push({ hunt: 'volume', subject: v.ip, score: volumeScore(v.medianRatio), detail: `top talker (${v.medianRatio === Infinity ? 'all traffic' : `${v.medianRatio.toFixed(0)}x median`})` });
  }
  for (const d of huntDnsTunnel(db, datasetId, { limit: 15 })) {
    rows.push({ hunt: 'dnstunnel', subject: d.base, score: d.score, detail: `${d.uniqueQnames} unique names, entropy ${d.avgEntropy.toFixed(2)}` });
  }
  for (const f of huntLateral(db, datasetId, { limit: 15 })) {
    rows.push({ hunt: 'lateral', subject: pair(f.src_ip, f.dst_ip, f.dst_port), score: f.score, detail: `${f.conns} conns${f.crossSubnet ? ', cross-subnet' : ''} between non-server hosts` });
  }
  for (const p of huntPolicy(db, tenant, datasetId, { limit: 15 })) {
    rows.push({ hunt: 'policy', subject: p.dst_ip === null ? p.src_ip : pair(p.src_ip, p.dst_ip, p.dst_port), score: p.score, detail: `${p.kind}: ${p.detail}` });
  }
  for (const w of huntWeb(db, datasetId, { limit: 15 })) {
    rows.push({ hunt: 'web', subject: w.dst_ip === null ? w.src_ip : pair(w.src_ip, w.dst_ip, null), score: w.score, detail: `${w.kind}: ${w.detail}` });
  }
  for (const s of huntPortScan(db, datasetId, { limit: 15 })) {
    rows.push({ hunt: 'scan', subject: s.src_ip, score: s.score, detail: s.detail });
  }
  for (const t of huntTransfer(db, datasetId, { limit: 15 })) {
    rows.push({ hunt: 'transfer', subject: t.src_ip, score: t.score, detail: t.detail });
  }
  for (const x of huntExfil(db, datasetId, { limit: 15 })) {
    rows.push({ hunt: 'exfil', subject: pair(x.src_ip, x.dst_ip, null), score: x.score, detail: x.detail });
  }
  for (const d of huntDdnsC2(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'ddns-c2', subject: d.domain, score: d.score, detail: d.detail });
  }
  for (const r of huntResponseOutlier(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'resp-outlier', subject: r.form === 'large' ? `${r.host} ${r.uri}` : r.host, score: r.score, detail: r.detail });
  }
  for (const p of huntPcr(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'pcr', subject: p.host, score: p.score, detail: p.detail });
  }
  for (const p of huntIngress(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'ingress', subject: p.src_ip, score: p.score, detail: p.detail });
  }
  for (const p of huntRareUri(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'rare-uri', subject: p.uri, score: p.score, detail: p.detail });
  }
  for (const p of huntDga(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'dga', subject: p.src_ip, score: p.score, detail: p.detail });
  }
  for (const p of huntAuthBrute(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'auth-brute', subject: `${p.src} -> ${p.host}`, score: p.score, detail: p.detail });
  }
  for (const p of huntDnsLookalike(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'dns-lookalike', subject: p.domain, score: p.score, detail: p.detail });
  }
  for (const p of huntAuthSpray(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'auth-spray', subject: p.src_ip, score: p.score, detail: p.detail });
  }
  for (const p of huntCloudControl(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'cloud-control', subject: `${p.actor} ${p.action}`, score: p.score, detail: p.detail });
  }
  for (const p of huntImpossibleTravel(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'impossible-travel', subject: p.user, score: p.score, detail: p.detail });
  }
  for (const p of huntFastFlux(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'fast-flux', subject: p.qname, score: p.score, detail: p.detail });
  }
  for (const p of huntTlsWeak(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'tls-weak', subject: `${p.dst_ip}${p.dst_port !== null ? `:${p.dst_port}` : ''}`, score: p.score, detail: p.detail });
  }
  for (const p of huntTlsNonStdPort(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'tls-nonstd-port', subject: `${p.dst_ip}:${p.dst_port}`, score: p.score, detail: p.detail });
  }
  for (const p of huntHttpNonStdPort(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'http-nonstd-port', subject: `${p.dst_ip}:${p.dst_port}`, score: p.score, detail: p.detail });
  }
  for (const p of huntHttpEncodedUri(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'http-encoded-uri', subject: pair(p.src_ip, p.dst_ip, null), score: p.score, detail: p.detail });
  }
  for (const f of tenantRanges(db, tenant).findings.slice(0, 15)) {
    rows.push({ hunt: 'coverage', subject: f.range, score: f.score, detail: `${f.kind}: ${f.detail}` });
  }
  for (const f of tenantChokepoints(db, tenant).findings.slice(0, 15)) {
    rows.push({ hunt: 'chokepoints', subject: f.range ?? f.ip ?? 'network', score: f.score, detail: `${f.kind}: ${f.detail}` });
  }
  for (const f of tenantInventory(db, tenant).findings.slice(0, 15)) {
    rows.push({ hunt: 'inventory', subject: f.subject, score: f.score, detail: `${f.kind}: ${f.detail}` });
  }
  for (const f of tenantDrift(db, tenant).findings.slice(0, 15)) {
    rows.push({ hunt: 'drift', subject: f.subject, score: f.score, detail: `${f.kind}: ${f.detail}` });
  }
  for (const f of tenantPeers(db, tenant).findings.slice(0, 15)) {
    rows.push({ hunt: 'peers', subject: f.subject, score: f.score, detail: `${f.kind}: ${f.detail}` });
  }
  for (const f of tenantEpochs(db, tenant).findings.slice(0, 15)) {
    rows.push({ hunt: 'epochs', subject: f.subject, score: f.score, detail: `${f.kind}: ${f.detail}` });
  }
  for (const c of huntDnsClusters(db, datasetId, { limit: 5 }).clusters) {
    if (c.weirdness < 1.0) continue;
    rows.push({ hunt: 'dns-cluster', subject: c.samples[0] ?? `cluster ${c.cluster}`, score: Math.min(90, Math.round(c.weirdness * 30)), detail: `${c.size} odd names clustered together (e.g. ${c.samples.slice(0, 2).join(', ')})` });
  }
  for (const m of huntMisconfig(db, datasetId, { limit: 15 })) {
    const subject = m.kind === 'zone-crossing' ? (m.zones ?? 'zone crossing') : pair(m.src_ip, m.dst_ip ?? '?', m.dst_port);
    rows.push({ hunt: 'misconfig', subject, score: m.score, detail: `${m.kind}: ${m.detail}` });
  }
  for (const f of huntIsoForest(db, datasetId, { limit: 10 })) {
    rows.push({ hunt: 'iso-forest', subject: f.ip, score: f.score, detail: `isolation forest outlier: ${f.topDeviations.map((d) => `${d.feature} z=${d.z}`).join(', ')}` });
  }
  const intelIndicators = listIntel(db, tenant);
  if (intelIndicators.length) {
    const scan = scanIntel(db, tenant, datasetId, { indicators: intelIndicators, limit: 15 });
    for (const h of scan.hits) {
      const via = h.via.replace('_', ' ');
      rows.push({
        hunt: 'intel',
        subject: h.matched,
        score: 100,
        detail: `known-bad ${h.kind} ${h.indicator} (${via}, ${h.count} row${h.count === 1 ? '' : 's'})${h.note ? ` - ${h.note}` : ''}`,
      });
    }
  }
  try {
    const ml = await scoreHosts(db, datasetId, dbPath, tenant, 10);
    const max = ml[0]?.score ?? 0;
    if (max > 0) {
      for (const m of ml) {
        rows.push({ hunt: 'ml-anomaly', subject: m.ip, score: Math.round((m.score / max) * 100), detail: `population outlier: ${m.topDeviations.map((d) => `${d.feature}=${d.z}`).join(', ')}` });
      }
    }
  } catch (e) {
    notes.push(`ml-anomaly skipped (${e instanceof Error ? e.message : String(e)})`);
  }
  try {
    const lines = await scoreLogLines(db, datasetId, dbPath, tenant, 10);
    const max = lines[0]?.score ?? 0;
    if (max > 0) {
      for (const m of lines) {
        const subject = m.line.length > 160 ? `${m.line.slice(0, 157)}...` : m.line;
        rows.push({ hunt: 'ml-lines', subject, score: Math.round((m.score / max) * 100), detail: `log-line outlier: loss ${m.score.toFixed(3)} tokens: ${m.topTokens.map((t) => t.token).join(' ')}` });
      }
    }
  } catch (e) {
    notes.push(`ml-lines skipped (${e instanceof Error ? e.message : String(e)})`);
  }
  rows.sort((a, b) => b.score - a.score);
  return { rows: rows.slice(offset, offset + limit), total: rows.length, limit, offset, notes };
}
