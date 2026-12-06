import type { DatabaseSync } from 'node:sqlite';
import { foldDatasets } from './learn.js';
import { isPrivateV4 } from './ranges.js';

// Peer groups: declared hosts grouped by role x site, scored against their group's
// learned medians. Catches a compromised box whose own history looks consistent
// (self-baseline poisoning) but which behaves unlike its declared peers.

export interface PeersResult {
  note?: string;
  summary: { groups: number; hostsScored: number; declared: number };
  findings: { kind: 'peer-outlier'; subject: string; score: number; detail: string }[];
}

const SCORE = 60;
const MIN_GROUP = 3;
const RATIO = 5;
const MIN_CONNS = 20;
const MAX_FINDINGS = 50;

const median = (xs: number[]): number => {
  const s = [...xs].sort((a, b) => a - b);
  if (!s.length) return 0; // empty sample = no signal, gates stay off
  const mid = s.length >> 1;
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
};

export function tenantPeers(db: DatabaseSync, tenant: string): PeersResult {
  const newest = db.prepare(`SELECT label FROM datasets WHERE tenant = ? AND kind = 'events' ORDER BY id DESC LIMIT 1`).get(tenant) as { label: string } | undefined;
  if (!newest) {
    return { note: 'no events datasets for tenant - import network traffic first', summary: { groups: 0, hostsScored: 0, declared: 0 }, findings: [] };
  }
  foldDatasets(db, tenant);

  const declared = db
    .prepare(`SELECT ip, name, role, site FROM assets WHERE tenant = ? AND kind = 'host' AND ip IS NOT NULL AND role IS NOT NULL AND site IS NOT NULL`)
    .all(tenant) as { ip: string; name: string | null; role: string; site: string }[];
  const groups = new Map<string, { ips: string[]; names: Map<string, string> }>();
  for (const a of declared) {
    if (!isPrivateV4(a.ip)) continue;
    const key = `${a.role.trim().toLowerCase()} @ ${a.site.trim().toLowerCase()}`;
    const g = groups.get(key);
    if (g) {
      g.ips.push(a.ip);
      g.names.set(a.ip, a.name ?? a.ip);
    } else {
      groups.set(key, { ips: [a.ip], names: new Map([[a.ip, a.name ?? a.ip]]) });
    }
  }

  const learned = new Map<string, { conns: number; bytesSum: number }>();
  for (const r of db.prepare(`SELECT key, stats FROM netbase WHERE tenant = ? AND kind = 'host'`).all(tenant) as { key: string; stats: string }[]) {
    try {
      const s = JSON.parse(r.stats) as { conns?: unknown; bytesSum?: unknown };
      learned.set(r.key, { conns: Number(s.conns ?? 0), bytesSum: Number(s.bytesSum ?? 0) });
    } catch {
      // corrupted learned stats: host stays unlearned
    }
  }
  if (learned.size === 0) {
    return {
      note: `no learned baseline yet - import at least two events datasets so hosts have history ('${newest.label}' is folded but alone)`,
      summary: { groups: 0, hostsScored: 0, declared: declared.length },
      findings: [],
    };
  }

  const findings: PeersResult['findings'] = [];
  let hostsScored = 0;
  let groupsScored = 0;
  for (const [key, g] of groups) {
    const members: { ip: string; s: { conns: number; bytesSum: number } }[] = [];
    for (const ip of g.ips) {
      const s = learned.get(ip);
      if (s) members.push({ ip, s });
    }
    if (members.length < MIN_GROUP) continue;
    groupsScored += 1;
    // byte-less learned hosts (conns but no byte columns) carry no volume signal
    // and would drag the median toward zero - keep them out of the byte sample
    const medConns = median(members.map((m) => m.s.conns));
    const medBpc = median(members.map((m) => m.s.bytesSum / Math.max(1, m.s.conns)).filter((v) => v > 0));
    for (const { ip, s } of members) {
      if (s.conns < MIN_CONNS) continue;
      hostsScored += 1;
      const reasons: string[] = [];
      if (medConns > 0 && s.conns >= RATIO * medConns) reasons.push(`${s.conns} conns vs peer median ${Math.round(medConns)}`);
      const bpc = s.bytesSum / s.conns;
      if (medBpc > 0 && bpc >= RATIO * medBpc) reasons.push(`bytes/conn ${Math.round(bpc)} vs peer median ${Math.round(medBpc)}`);
      if (reasons.length === 0) continue;
      findings.push({
        kind: 'peer-outlier',
        subject: ip,
        score: SCORE,
        detail: `unlike its '${key}' peer group: ${reasons.join('; ')}; declared as ${g.names.get(ip) ?? ip}`,
      });
    }
  }

  if (groupsScored === 0) {
    return {
      note: `no peer groups yet - declare at least ${MIN_GROUP} hosts with role and site (inventory-import) so learned hosts can be compared to their group; '${newest.label}' folded`,
      summary: { groups: 0, hostsScored: 0, declared: declared.length },
      findings: [],
    };
  }

  findings.sort((a, b) => b.score - a.score || a.subject.localeCompare(b.subject));
  return {
    summary: { groups: groupsScored, hostsScored, declared: declared.length },
    findings: findings.slice(0, MAX_FINDINGS),
  };
}
