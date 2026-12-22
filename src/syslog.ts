// Syslog connector (RFC 3164 / RFC 5424): extracts the syslog frame, then maps
// FortiOS KV, IIS W3C, pfSense filterlog and Cisco ASA connection lines into
// normalized events. Unknown lines are retained as raw-only events.
import { createReadStream } from 'node:fs';
import { createGunzip } from 'node:zlib';
import { createInterface } from 'node:readline';
import { parseFortiKv, parseIisRaw } from './siem.js';
import { normalizeAction } from './normalize.js';
import type { EventRow } from './store.js';

export interface SyslogReadResult {
  rows: number; // mapped + raw-only retained lines
  fortinet: number;
  iis: number;
  pfsense: number;
  cisco: number;
  paloalto: number;
  juniper: number;
  checkpoint: number;
  rawOnly: number;
  skipped: number; // empty lines
}

const MONTHS = {
  Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11,
} satisfies Record<string, number>;

interface Frame {
  ts: number | null;
  message: string;
  tag: string;
}

function parse5424(rest: string): Frame | null {
  const sp = rest.indexOf(' ');
  if (sp === -1) return null;
  const ver = rest.slice(0, sp);
  if (!/^\d{1,2}$/.test(ver)) return null;
  let s = rest.slice(sp + 1);
  const fields: string[] = [];
  for (let i = 0; i < 5; i++) {
    const idx = s.indexOf(' ');
    if (idx === -1) return null;
    fields.push(s.slice(0, idx));
    s = s.slice(idx + 1);
  }
  // fields: timestamp hostname app-name procid msgid; s starts at structured-data
  const rawTs = fields[0];
  const ms = rawTs === '-' ? NaN : Date.parse(rawTs);
  const ts = Number.isFinite(ms) ? ms : null;
  let sd = '';
  if (s.startsWith('-')) {
    s = s.slice(1);
    if (s.startsWith(' ')) s = s.slice(1);
  } else {
    const sdStart = s;
    while (s.startsWith('[')) {
      let depth = 0;
      let inQuote = false;
      let esc = false;
      let i = 0;
      for (; i < s.length; i++) {
        const ch = s[i];
        if (esc) {
          esc = false;
          continue;
        }
        if (ch === '\\') {
          esc = true;
          continue;
        }
        if (ch === '"') {
          inQuote = !inQuote;
          continue;
        }
        if (inQuote) continue;
        if (ch === '[') depth++;
        else if (ch === ']') {
          depth--;
          if (depth === 0) {
            i++;
            break;
          }
        }
      }
      s = s.slice(i);
      if (s.startsWith(' ')) s = s.slice(1);
    }
    sd = sdStart.slice(0, sdStart.length - s.length).trim();
  }
  return { ts, message: sd ? `${sd} ${s}` : s, tag: `${fields[2]} ${fields[4]}`.trim() };
}

function frameSyslog(line: string, year: number): Frame {
  if (/^<\d{1,3}>\d{1,2} /.test(line)) {
    const f = parse5424(line.replace(/^<\d{1,3}>/, ''));
    if (f) return f;
  }
  const m = /^(?:<\d{1,3}>)?([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+\S+\s+(.*)$/.exec(line);
  if (m) {
    const mon = (MONTHS as Record<string, number>)[m[1]];
    if (mon !== undefined) {
      // RFC 3164 carries no year or zone: UTC, current year.
      // shortcut: year rollover within the last few days of December is approximated, upgrade if it matters.
      const ts = Date.UTC(year, mon, Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]));
      return { ts, message: m[6], tag: '' };
    }
  }
  return { ts: null, message: line.replace(/^<\d{1,3}>/, ''), tag: '' };
}

const numOrNull = (s: string | undefined): number | null => {
  if (s === undefined || s === '') return null;
  const n = Number(s);
  return Number.isFinite(n) ? n : null;
};

/** pfSense filterlog CSV (IPv4/IPv6): proto/length/src/dst/ports at fixed positions. */
export function parseFilterlog(msg: string, ts: number | null): EventRow | null {
  const m = /filterlog(?:\S*)?:\s*(.*)$/i.exec(msg);
  if (!m) return null;
  const f = m[1].split(',');
  if (f.length < 22) return null;
  const ipVer = f[8];
  if (ipVer !== '4' && ipVer !== '6') return null;
  const src = f[18] || null;
  const dst = f[19] || null;
  if (!src || !dst) return null;
  const protoId = numOrNull(f[15]);
  const protoName = (f[16] || '').toLowerCase();
  const proto = protoId !== null
    ? ({ 1: 'icmp', 6: 'tcp', 17: 'udp' } as Record<number, string>)[protoId] ?? `proto-${protoId}`
    : protoName || null;
  const nonEmpty = (v: string | undefined): string | undefined => (v && v.trim() && v.trim() !== '-' ? v.trim() : undefined);
  const row: EventRow = {
    ts,
    src_ip: src,
    src_port: numOrNull(f[20]),
    dst_ip: dst,
    dst_port: numOrNull(f[21]),
    proto,
    bytes_sent: null,
    bytes_recv: null,
  };
  const action = normalizeAction(f[6]);
  if (action) row.action = action;
  const ruleId = nonEmpty(f[3]);
  if (ruleId) row.rule_id = ruleId;
  const srcZone = nonEmpty(f[4]);
  if (srcZone) row.src_zone = srcZone;
  return row;
}

interface CiscoAclTuple {
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  src_zone?: string;
  dst_zone?: string;
}

function parseCiscoAclTuple(msg: string): CiscoAclTuple | null {
  let m = /\bsrc\s+([^:\s]+):([^/\s]+)\/(\d+)\s+dst\s+([^:\s]+):([^/\s]+)\/(\d+)/i.exec(msg);
  if (m) {
    return { src_zone: m[1], src_ip: m[2], src_port: Number(m[3]), dst_zone: m[4], dst_ip: m[5], dst_port: Number(m[6]) };
  }
  m = /([A-Za-z0-9_.-]+)\/([0-9a-fA-F:.]+)\((\d+)\)\s*->\s*([A-Za-z0-9_.-]+)\/([0-9a-fA-F:.]+)\((\d+)\)/.exec(msg);
  if (m) {
    return { src_zone: m[1], src_ip: m[2], src_port: Number(m[3]), dst_zone: m[4], dst_ip: m[5], dst_port: Number(m[6]) };
  }
  m = /\bfrom\s+([^/\s]+)\/(\d+)\s+to\s+([^/\s]+)\/(\d+)/i.exec(msg);
  if (m) return { src_ip: m[1], src_port: Number(m[2]), dst_ip: m[3], dst_port: Number(m[4]) };
  return null;
}

function ciscoAction(word: string | undefined): string | null {
  if (!word) return null;
  const w = word.toLowerCase();
  if (w.startsWith('den')) return 'deny';
  if (w.startsWith('allow') || w.startsWith('perm')) return 'allow';
  return normalizeAction(w);
}

function parseCiscoAcl(msg: string, ts: number | null, code: string): EventRow | null {
  let actionWord: string | undefined;
  let ruleId: string | undefined;
  if (code === '106100') {
    const acl = /\baccess-list\s+(?:"([^"]+)"|'([^']+)'|(\S+))\s+(denied?|permit(?:ted)?|allowed?|deny|allow)\b/i.exec(msg);
    if (!acl) return null;
    ruleId = acl[1] ?? acl[2] ?? acl[3];
    actionWord = acl[4];
  } else {
    actionWord = /\b(denied?|permit(?:ted)?|allowed?|deny|allow)\b/i.exec(msg)?.[1];
    if (!actionWord) return null;
    if (code === '106023') {
      const ag = /\baccess-group\s+(?:"([^"]+)"|'([^']+)'|([^\s\[\]]+))/i.exec(msg);
      ruleId = ag?.[1] ?? ag?.[2] ?? ag?.[3];
    }
  }
  const row: EventRow = { ts, action: ciscoAction(actionWord) };
  if (ruleId) row.rule_id = ruleId;
  const user = /\buser\s+(?:'([^']+)'|"([^"]+)"|([^\s,;]+))/i.exec(msg);
  const userName = user?.[1] ?? user?.[2] ?? user?.[3];
  if (userName) row.user_name = userName;
  const tuple = parseCiscoAclTuple(msg);
  if (tuple) {
    row.src_ip = tuple.src_ip;
    row.src_port = tuple.src_port;
    row.dst_ip = tuple.dst_ip;
    row.dst_port = tuple.dst_port;
    if (tuple.src_zone) row.src_zone = tuple.src_zone;
    if (tuple.dst_zone) row.dst_zone = tuple.dst_zone;
  }
  if (!row.src_zone) {
    const iface = /\bon\s+interface\s+([A-Za-z0-9_.-]+)/i.exec(msg);
    if (iface) row.src_zone = iface[1];
  }
  const proto = /\b(TCP|UDP|ICMP6?|ESP|GRE|SCTP)\b/i.exec(msg);
  if (proto) row.proto = proto[1].toLowerCase();
  return row;
}

/** Cisco ASA connection build/teardown (302xxx) and ACL deny/permit lines (106xxx). */
export function parseCiscoAsa(msg: string, ts: number | null): EventRow | null {
  const code = /%ASA-\d-(302013|302014|302015|302016|106001|106006|106007|106023|106100):/.exec(msg);
  if (!code) return null;
  if (!code[1].startsWith('302')) return parseCiscoAcl(msg, ts, code[1]);
  const conn = /\bfor\s+([^:\s]+):([^\s/]+)\/(\d+)(?:\s+\([^)]*\))?\s+to\s+([^:\s]+):([^\s/]+)\/(\d+)/i.exec(msg);
  if (!conn) return null;
  const [, srcZone, srcIp, srcPort, dstZone, dstIp, dstPort] = conn;
  const protoWord = /\b(TCP|UDP|ICMP)\b/i.exec(msg)?.[1]?.toLowerCase() ?? null;
  const dur = /duration\s+(\d+):(\d{2}):(\d{2})/.exec(msg);
  const bytes = /\bbytes\s+(\d+)(?:[\s,]+(\d+))?/.exec(msg);
  const teardown = code[1] === '302014' || code[1] === '302016';
  const row: EventRow = {
    ts,
    action: null,
    src_ip: srcIp,
    src_port: Number(srcPort),
    dst_ip: dstIp,
    dst_port: Number(dstPort),
    proto: protoWord ?? (code[1] === '302015' || code[1] === '302016' ? 'udp' : 'tcp'),
    src_zone: srcZone,
    dst_zone: dstZone,
  };
  if (dur) row.duration_ms = Number(dur[1]) * 3600000 + Number(dur[2]) * 60000 + Number(dur[3]) * 1000;
  if (bytes) {
    row.bytes_sent = Number(bytes[1]);
    if (teardown && bytes[2] !== undefined) row.bytes_recv = Number(bytes[2]);
  }
  return row;
}

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const isIp = (s: string | null | undefined): s is string => !!s && (IPV4.test(s) || (s.includes(':') && /^[0-9a-fA-F:]+$/.test(s)));

function normProto(s: string | undefined): string | null {
  if (!s) return null;
  const v = s.trim().toLowerCase().split('/')[0];
  if (v === '6') return 'tcp';
  if (v === '17') return 'udp';
  if (v === '1') return 'icmp';
  return /^[a-z0-9_-]+$/.test(v) ? v : null;
}

const SERVICE_PORTS: Record<string, number> = {
  https: 443, http: 80, ssh: 22, dns: 53, smb: 445, rdp: 3389, ntp: 123,
};

function panTime(s: string | undefined): number | null {
  const m = /^(\d{4})\/(\d{2})\/(\d{2}) (\d{2}):(\d{2}):(\d{2})/.exec(s ?? '');
  return m ? Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])) : null;
}

// PAN-OS 11 traffic/threat CSV field indices (0-based). A THREAT row replaces the
// traffic byte/category positions after action with threat-specific fields.
const PAN_TRAFFIC_IDX = {
  type: 3, // log type (TRAFFIC | THREAT)
  time: 5, // time generated
  src: 6, // source address
  dst: 7, // destination address
  natSrc: 8, // NAT source IP
  natDst: 9, // NAT destination IP
  rule: 10, // security rule name
  srcUser: 11, // source user
  dstUser: 12, // destination user
  app: 13, // application
  srcZone: 15, // source zone
  dstZone: 16, // destination zone
  sessionId: 20, // session ID
  srcPort: 22, // source port
  dstPort: 23, // destination port
  proto: 24, // IP protocol
  action: 25, // action
  bytesSent: 27, // bytes sent
  bytesRecv: 28, // bytes received
  category: 32, // traffic URL/category
  threatUrl: 26, // THREAT URL/filename
  threatContentType: 27, // THREAT threat/content type
  threatCategory: 28, // THREAT category
  threatSeverity: 29, // THREAT severity
  threatId: 31, // THREAT threat ID
} as const;

function nonEmpty(v: string | undefined): string | undefined {
  const t = v?.trim();
  return t ? t : undefined;
}

function nonUnspecifiedIp(v: string | undefined): string | undefined {
  const t = nonEmpty(v);
  return t && t !== '0.0.0.0' && t !== '::' ? t : undefined;
}

/** Palo Alto PAN-OS traffic/threat CSV syslog (fixed fields, see PAN_TRAFFIC_IDX). */
export function parsePaloAlto(msg: string, ts: number | null): EventRow | null {
  if (!/^\d+,\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2},/.test(msg)) return null;
  const f = msg.split(',');
  if (f.length < 30) return null;
  const type = f[PAN_TRAFFIC_IDX.type]?.trim().toUpperCase();
  if (type !== 'TRAFFIC' && type !== 'THREAT') return null;
  const src = f[PAN_TRAFFIC_IDX.src]?.trim();
  const dst = f[PAN_TRAFFIC_IDX.dst]?.trim();
  if (!isIp(src) || !isIp(dst)) return null;
  const row: EventRow = {
    ts: panTime(f[PAN_TRAFFIC_IDX.time]) ?? ts,
    src_ip: src,
    src_port: numOrNull(f[PAN_TRAFFIC_IDX.srcPort]?.trim()),
    dst_ip: dst,
    dst_port: numOrNull(f[PAN_TRAFFIC_IDX.dstPort]?.trim()),
    proto: normProto(f[PAN_TRAFFIC_IDX.proto]),
    bytes_sent: numOrNull(f[PAN_TRAFFIC_IDX.bytesSent]?.trim()),
    bytes_recv: numOrNull(f[PAN_TRAFFIC_IDX.bytesRecv]?.trim()),
  };
  const action = normalizeAction(f[PAN_TRAFFIC_IDX.action]);
  if (action) row.action = action;
  const rule = nonEmpty(f[PAN_TRAFFIC_IDX.rule]);
  if (rule) row.rule_name = rule;
  const app = nonEmpty(f[PAN_TRAFFIC_IDX.app]);
  if (app) row.app = app;
  const user = nonEmpty(f[PAN_TRAFFIC_IDX.srcUser]) ?? nonEmpty(f[PAN_TRAFFIC_IDX.dstUser]);
  if (user) row.user_name = user;
  const session = nonEmpty(f[PAN_TRAFFIC_IDX.sessionId]);
  if (session) row.session_id = session;
  const natSrc = nonUnspecifiedIp(f[PAN_TRAFFIC_IDX.natSrc]);
  if (natSrc) row.nat_src_ip = natSrc;
  const natDst = nonUnspecifiedIp(f[PAN_TRAFFIC_IDX.natDst]);
  if (natDst) row.nat_dst_ip = natDst;
  const srcZone = nonEmpty(f[PAN_TRAFFIC_IDX.srcZone]);
  if (srcZone) row.src_zone = srcZone;
  const dstZone = nonEmpty(f[PAN_TRAFFIC_IDX.dstZone]);
  if (dstZone) row.dst_zone = dstZone;
  if (type === 'THREAT') {
    const threatName = nonEmpty(f[PAN_TRAFFIC_IDX.threatId]) ?? nonEmpty(f[PAN_TRAFFIC_IDX.threatContentType]);
    if (threatName) row.threat_name = threatName;
    row.threat_type = 'pan-threat';
    const severity = nonEmpty(f[PAN_TRAFFIC_IDX.threatSeverity]);
    if (severity) row.severity = severity;
    const threatCategory = nonEmpty(f[PAN_TRAFFIC_IDX.threatCategory]);
    if (threatCategory) row.app_category = threatCategory;
  } else {
    const category = nonEmpty(f[PAN_TRAFFIC_IDX.category]);
    if (category) row.app_category = category;
  }
  return row;
}

function attr(msg: string, key: string): string | undefined {
  const re = new RegExp(`(?:^|[\\s;,\\[])${key}\\s*[:=]\\s*(?:"([^"]*)"|'([^']*)'|([^"\\s;,\\]]+))`, 'i');
  const m = re.exec(msg);
  return m ? (m[1] ?? m[2] ?? m[3]) : undefined;
}

/** Juniper SRX RT_FLOW syslog, both structured-data (@junos) and text session lines. */
export function parseJuniperSrx(msg: string, ts: number | null): EventRow | null {
  if (!/RT_FLOW/.test(msg)) return null;
  let src = attr(msg, 'source-address');
  let dst = attr(msg, 'destination-address');
  let srcPort = attr(msg, 'source-port');
  let dstPort = attr(msg, 'destination-port');
  if (!src || !dst) {
    const pair = /(\d{1,3}(?:\.\d{1,3}){3})\/(\d+)\s*->\s*(\d{1,3}(?:\.\d{1,3}){3})\/(\d+)/.exec(msg);
    if (pair) [, src, srcPort, dst, dstPort] = pair;
  }
  if (!isIp(src) || !isIp(dst)) return null;
  const row: EventRow = {
    ts,
    src_ip: src,
    src_port: numOrNull(srcPort),
    dst_ip: dst,
    dst_port: numOrNull(dstPort),
    proto: normProto(attr(msg, 'protocol-id') ?? attr(msg, 'protocol')),
    bytes_sent: numOrNull(attr(msg, 'bytes-from-client')),
    bytes_recv: numOrNull(attr(msg, 'bytes-from-server')),
  };
  const sz = attr(msg, 'source-zone-name');
  const dz = attr(msg, 'destination-zone-name');
  if (sz) row.src_zone = sz;
  if (dz) row.dst_zone = dz;
  if (/RT_FLOW_SESSION_(?:CREATE|CLOSE)\b/.test(msg)) row.action = 'allow';
  else if (/RT_FLOW_SESSION_DENY\b/.test(msg)) row.action = 'deny';
  const policy = nonEmpty(attr(msg, 'policy-name'));
  if (policy) row.rule_name = policy;
  const app = nonEmpty(attr(msg, 'application'));
  if (app) row.app = app;
  const user = nonEmpty(attr(msg, 'username'));
  if (user) row.user_name = user;
  const session = nonEmpty(attr(msg, 'session-id'));
  if (session) row.session_id = session;
  const natSrcIp = nonUnspecifiedIp(attr(msg, 'source-nat-address'));
  if (natSrcIp) row.nat_src_ip = natSrcIp;
  const natSrcPort = numOrNull(attr(msg, 'source-nat-port'));
  if (natSrcPort !== null && natSrcPort > 0) row.nat_src_port = natSrcPort;
  const natDstIp = nonUnspecifiedIp(attr(msg, 'destination-nat-address'));
  if (natDstIp) row.nat_dst_ip = natDstIp;
  const natDstPort = numOrNull(attr(msg, 'destination-nat-port'));
  if (natDstPort !== null && natDstPort > 0) row.nat_dst_port = natDstPort;
  return row;
}

/** Check Point syslog (CEF extension or key=value / key:"value" fields). */
export function parseCheckpoint(msg: string, ts: number | null): EventRow | null {
  if (!/CEF:|Check\s*Point|CheckPoint|VPN-1|FireWall-1/i.test(msg)) return null;
  let body = msg;
  const cef = /CEF:\d+\|([^|]*)\|([^|]*)\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|(.*)$/.exec(msg);
  if (cef) body = cef[3];
  const src = attr(body, 'src') ?? attr(body, 'source');
  const dst = attr(body, 'dst') ?? attr(body, 'destination');
  if (!isIp(src) || !isIp(dst)) return null;
  const service = attr(body, 'service')?.toLowerCase();
  const row: EventRow = {
    ts,
    src_ip: src,
    src_port: numOrNull(attr(body, 'spt') ?? attr(body, 'src_port') ?? attr(body, 's_port')),
    dst_ip: dst,
    dst_port: numOrNull(attr(body, 'dpt') ?? attr(body, 'dst_port') ?? attr(body, 'd_port')) ?? (service ? SERVICE_PORTS[service] : undefined),
    proto: normProto(attr(body, 'proto') ?? attr(body, 'protocol')),
  };
  const action = normalizeAction(attr(body, 'action'));
  if (action) row.action = action;
  const rule = attr(body, 'rule');
  const numericRule = [rule, attr(body, 'rule_id')].find((v) => v !== undefined && /^\d+$/.test(v));
  if (numericRule) row.rule_id = numericRule;
  const ruleName = attr(body, 'rule_name') ?? (rule && !/^\d+$/.test(rule) ? rule : undefined);
  if (ruleName) row.rule_name = ruleName;
  const user = attr(body, 'suser') ?? attr(body, 'user') ?? attr(body, 'src_user');
  if (user) row.user_name = user;
  const srcZone = attr(body, 'inzone');
  if (srcZone) row.src_zone = srcZone;
  const dstZone = attr(body, 'outzone');
  if (dstZone) row.dst_zone = dstZone;
  const app = attr(body, 'application') ?? attr(body, 'app') ?? attr(body, 'product');
  if (app) row.app = app;
  const appCategory = attr(body, 'app_category');
  if (appCategory) row.app_category = appCategory;
  const threat = attr(body, 'threat_name') ?? attr(body, 'attack');
  if (threat) row.threat_name = threat;
  const severity = attr(body, 'severity');
  if (severity) row.severity = severity;
  const session = attr(body, 'session_id') ?? attr(body, 'session_uid') ?? attr(body, 'conn_id');
  if (session) row.session_id = session;
  return row;
}

export type SyslogKind = 'fortinet' | 'iis' | 'pfsense' | 'cisco' | 'paloalto' | 'juniper' | 'checkpoint' | 'raw';
export interface SyslogParsed {
  event: EventRow;
  kind: SyslogKind;
}

export function parseSyslogLine(line: string, nowYear: number = new Date().getUTCFullYear()): SyslogParsed | null {
  const raw = line.replace(/\r$/, '');
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const frame = frameSyslog(trimmed, nowYear);
  const msg = frame.message;
  const probe = frame.tag ? `${frame.tag} ${msg}` : msg;
  let row: EventRow | null = null;
  let kind: SyslogKind = 'raw';
  if (msg.includes('IISWebLog')) {
    row = parseIisRaw(raw);
    if (row) kind = 'iis';
  }
  if (!row && /filterlog(?:\S*)?:\s*\d+,/.test(msg)) {
    row = parseFilterlog(msg, frame.ts);
    if (row) kind = 'pfsense';
  }
  if (!row && /%ASA-\d-(302013|302014|302015|302016|106001|106006|106007|106023|106100):/.test(msg)) {
    row = parseCiscoAsa(msg, frame.ts);
    if (row) kind = 'cisco';
  }
  if (!row && /^\d+,\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2},/.test(msg)) {
    row = parsePaloAlto(msg, frame.ts);
    if (row) kind = 'paloalto';
  }
  if (!row && /RT_FLOW/.test(probe)) {
    row = parseJuniperSrx(probe, frame.ts);
    if (row) kind = 'juniper';
  }
  if (!row && /CEF:|Check\s*Point|CheckPoint|VPN-1|FireWall-1/i.test(probe)) {
    row = parseCheckpoint(probe, frame.ts);
    if (row) kind = 'checkpoint';
  }
  if (!row && /\btype=/.test(msg)) {
    row = parseFortiKv(msg) ?? parseFortiKv(raw);
    if (row) kind = 'fortinet';
  }
  if (!row) return { event: { ts: frame.ts, raw_line: raw }, kind: 'raw' };
  row.raw_line = raw;
  if ((row.ts === undefined || row.ts === null) && frame.ts !== null) row.ts = frame.ts;
  return { event: row, kind };
}

export async function readSyslog(
  file: string,
  onEvent: (e: EventRow) => void,
  nowYear?: number,
): Promise<SyslogReadResult> {
  const stream = createReadStream(file);
  const input = file.toLowerCase().endsWith('.gz') ? stream.pipe(createGunzip()) : stream;
  input.setEncoding('utf8');
  const rl = createInterface({ input, crlfDelay: Infinity });
  const res: SyslogReadResult = { rows: 0, fortinet: 0, iis: 0, pfsense: 0, cisco: 0, paloalto: 0, juniper: 0, checkpoint: 0, rawOnly: 0, skipped: 0 };
  let streamError: Error | undefined;
  stream.on('error', (err) => {
    streamError = err;
    input.destroy(err);
  });
  try {
    for await (const line of rl) {
      if (line.trim() === '') {
        res.skipped++;
        continue;
      }
      const p = parseSyslogLine(line, nowYear);
      if (!p) {
        res.skipped++;
        continue;
      }
      onEvent(p.event);
      res.rows++;
      if (p.kind === 'raw') res.rawOnly++;
      else res[p.kind]++;
    }
  } catch (err) {
    const reason = (streamError ?? (err instanceof Error ? err : new Error(String(err)))).message;
    throw new Error(`failed to parse ${file}: ${reason}`);
  } finally {
    rl.close();
    input.destroy();
    if (input !== stream) stream.destroy();
  }
  return res;
}
