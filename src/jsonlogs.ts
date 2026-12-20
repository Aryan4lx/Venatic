// Generic JSON/NDJSON event connector: Windows Event / Sysmon JSON exports,
// cloud exports (CloudTrail, Azure/M365) and already-normalized JSON records.
// Every record keeps its compact JSON in raw_line; records that carry no
// network/HTTP/DNS fields are retained as raw-only events.
import { createReadStream } from 'node:fs';
import { createGunzip } from 'node:zlib';
import type { EventRow } from './store.js';

export interface JsonReadResult {
  rows: number; // mapped + raw-only retained records
  mapped: number;
  rawOnly: number;
  skipped: number; // malformed JSON or non-object/empty records
}

async function* textChunks(file: string): AsyncGenerator<string> {
  const raw = createReadStream(file);
  const input = file.toLowerCase().endsWith('.gz') ? raw.pipe(createGunzip()) : raw;
  input.setEncoding('utf8');
  try {
    for await (const chunk of input) yield typeof chunk === 'string' ? chunk : chunk.toString('utf8');
  } finally {
    input.destroy();
    if (input !== raw) raw.destroy();
  }
}

/**
 * Yield each top-level JSON value as source text: works for a JSON array,
 * an envelope object, and NDJSON/newline-delimited records in one pass.
 */
async function* topLevelValues(file: string): AsyncGenerator<string> {
  let mode: 'unknown' | 'array' | 'values' = 'unknown';
  let started = false;
  let depth = 0;
  let inStr = false;
  let esc = false;
  let cur = '';
  for await (const chunk of textChunks(file)) {
    for (let i = 0; i < chunk.length; i++) {
      const ch = chunk[i];
      if (mode === 'unknown') {
        if (ch.trim() === '') continue;
        mode = ch === '[' ? 'array' : 'values';
        if (mode === 'array') continue;
      }
      if (!started) {
        if (mode === 'array') {
          if (ch === ']') return;
          if (ch === ',' || ch.trim() === '') continue;
        } else if (ch.trim() === '' || ch === ',') continue;
        if (ch !== '{' && ch !== '[') continue; // exports are objects; ignore stray scalars
        started = true;
        depth = 0;
        inStr = false;
        esc = false;
        cur = '';
      }
      cur += ch;
      if (inStr) {
        if (esc) esc = false;
        else if (ch === '\\') esc = true;
        else if (ch === '"') inStr = false;
        continue;
      }
      if (ch === '"') {
        inStr = true;
        continue;
      }
      if (ch === '{' || ch === '[') {
        depth++;
        continue;
      }
      if (ch === '}' || ch === ']') {
        depth--;
        if (depth === 0) {
          started = false;
          const value = cur;
          cur = '';
          yield value;
        }
      }
    }
  }
  if (started && cur.trim() !== '') yield cur;
}

type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };
type JsonObject = { [key: string]: JsonValue };

const ENVELOPE_KEYS = ['records', 'events', 'value', 'data', 'items', 'entries', 'findings'];

function expandEnvelope(obj: JsonObject): JsonValue[] | null {
  for (const k of Object.keys(obj)) {
    if (ENVELOPE_KEYS.includes(k.toLowerCase()) && Array.isArray(obj[k])) return obj[k] as JsonValue[];
  }
  return null;
}

function normKey(k: string): string {
  return k.toLowerCase().replace(/[^a-z0-9]/g, '');
}

function numTs(n: number): number | null {
  if (!Number.isFinite(n)) return null;
  if (n > 1e15) return Math.round(n / 1e6); // nanoseconds
  if (n > 1e11) return Math.round(n); // milliseconds
  if (n > 1e8) return Math.round(n * 1000); // seconds
  return null;
}

function parseTs(v: JsonValue | undefined): number | null {
  if (v === undefined || v === null || v === '') return null;
  if (typeof v === 'number') return numTs(v);
  if (typeof v === 'object') {
    const o = v as JsonObject;
    for (const k of ['systemtime', 'text', 'value', 'timestamp']) {
      for (const [ok, ov] of Object.entries(o)) {
        if (normKey(ok) === k) {
          const t = parseTs(ov);
          if (t !== null) return t;
        }
      }
    }
    return null;
  }
  const s = String(v).trim();
  if (/^-?\d+(\.\d+)?$/.test(s)) return numTs(Number(s));
  // Sysmon UtcTime and other zone-less export timestamps are UTC.
  if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?$/.test(s)) {
    const ms = Date.parse(`${s.replace(' ', 'T')}Z`);
    if (Number.isFinite(ms)) return ms;
  }
  const ms = Date.parse(s);
  return Number.isFinite(ms) ? ms : null;
}

interface Indexed {
  leaf: Map<string, JsonValue>;
  path: Map<string, JsonValue>;
}

function indexRecord(rec: JsonObject): Indexed {
  const leaf = new Map<string, JsonValue>();
  const path = new Map<string, JsonValue>();
  const walk = (v: JsonValue, prefix: string, depth: number): void => {
    if (!v || typeof v !== 'object' || Array.isArray(v) || depth > 4) return;
    for (const [k, val] of Object.entries(v as JsonObject)) {
      const nk = normKey(k);
      const p = prefix ? `${prefix}.${nk}` : nk;
      if (!path.has(p)) path.set(p, val);
      if (val && typeof val === 'object' && !Array.isArray(val)) walk(val, p, depth + 1);
      else if (!leaf.has(nk)) leaf.set(nk, val);
    }
  };
  walk(rec, '', 0);
  return { leaf, path };
}

function pick(idx: Indexed, aliases: string[]): JsonValue | undefined {
  for (const a of aliases) {
    const v = idx.path.get(a);
    if (v !== undefined && v !== null && v !== '') return v;
  }
  for (const a of aliases) {
    const v = idx.leaf.get(a);
    if (v !== undefined && v !== null && v !== '') return v;
  }
  return undefined;
}

const asStr = (v: JsonValue | undefined): string | null => {
  if (v === undefined || v === null) return null;
  if (typeof v === 'string') {
    const s = v.trim();
    return s === '' || s === '-' ? null : s; // '-' is a common null placeholder in exports
  }
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return null;
};

const asNum = (v: JsonValue | undefined): number | null => {
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  if (typeof v === 'string' && v.trim() !== '') {
    const n = Number(v);
    return Number.isFinite(n) ? n : null;
  }
  return null;
};

const PROTO_NAMES: Record<number, string> = { 1: 'icmp', 6: 'tcp', 17: 'udp' };

function asProto(v: JsonValue | undefined): string | null {
  const n = asNum(v);
  if (n !== null && Number.isInteger(n)) return PROTO_NAMES[n] ?? `proto-${n}`;
  const s = asStr(v);
  return s ? s.toLowerCase() : null;
}

const IPv6 = /^(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/;

function extractIps(v: JsonValue | undefined): string[] | null {
  if (v === undefined || v === null) return null;
  const items = Array.isArray(v) ? v : [v];
  const out: string[] = [];
  for (const item of items) {
    const s = typeof item === 'string' ? item : '';
    for (const tok of s.split(/[\s,;()]+/)) {
      const t = tok.replace(/^\[|\]$/g, '');
      const mapped = /^(?:::ffff:)?((?:\d{1,3}\.){3}\d{1,3})$/i.exec(t);
      if (mapped) out.push(mapped[1]);
      else if (t.includes(':') && IPv6.test(t)) out.push(t);
    }
  }
  const uniq = [...new Set(out)];
  return uniq.length ? uniq.slice(0, 16) : null;
}

const ALIASES = {
  ts: ['systemtime', 'utctime', 'timestamp', 'eventtime', 'timegenerated', 'creationtime', 'creationdate', 'createddatetime', 'timecreated', 'datetime', 'eventtimestamp', 'loggedtime', 'edgestarttimestamp', 'ts', 'time'],
  src_ip: ['srcip', 'sourceip', 'sourceipaddress', 'calleripaddress', 'callerip', 'clientip', 'clientipaddress', 'actoripaddress', 'ipaddress', 'sourceaddress', 'srcaddress'],
  dst_ip: ['dstip', 'destip', 'destinationip', 'destinationipaddress', 'destinationaddress', 'dstaddress'],
  src_port: ['srcport', 'sourceport'],
  dst_port: ['dstport', 'destinationport', 'destport'],
  proto: ['proto', 'protocol', 'transport', 'networktransport', 'protoname'],
  dst_host: ['dsthost', 'desthost', 'destinationhost', 'qname', 'queryname', 'dnsquestionname', 'dnshost', 'httphost', 'clientrequesthost', 'sni', 'servername', 'tlsservername'],
  uri: ['uri', 'url', 'requesturi', 'uripath', 'csuristem', 'httptarget', 'targeturl', 'clientrequesturi'],
  method: ['method', 'httpmethod', 'requestmethod', 'csmethod', 'verb', 'clientrequestmethod'],
  status: ['status', 'statuscode', 'httpstatus', 'scstatus', 'responsecode', 'edgeresponsestatus'],
  user_agent: ['useragent', 'httpuseragent', 'csuseragent', 'ua', 'clientrequestuseragent'],
  bytes_sent: ['bytessent', 'sentbyte', 'bytesout', 'outbytes', 'csbytes', 'sendbytes', 'clientbytes'],
  bytes_recv: ['bytesrecv', 'rcvdbyte', 'bytesin', 'inbytes', 'scbytes', 'receivebytes', 'edgeresponsebytes'],
  duration_ms: ['durationms'],
  rcode: ['rcode', 'rcodename'],
  qtype: ['qtype', 'qtypename', 'querytype'],
  dns_answers: ['dnsanswers', 'queryresults', 'answers'],
  src_zone: ['srczone', 'srcintf', 'sourceinterface', 'srcinterface'],
  dst_zone: ['dstzone', 'dstintf', 'destinationinterface', 'dstinterface'],
  tls_version: ['tlsversion', 'tlsprotocol', 'sslversion', 'protocolversion', 'tlsversionname'],
  tls_cipher: ['tlscipher', 'ciphersuite', 'sslcipher', 'ciphername', 'cipher'],
  tls_ja3: ['ja3', 'ja3hash', 'ja3fingerprint'],
  tls_cert_subject: ['certsubject', 'tlssubject', 'subjectdn', 'certificatesubject'],
  tls_cert_issuer: ['certissuer', 'tlsissuer', 'issuerdn', 'certificateissuer'],
};

export function mapJsonRecord(rec: JsonObject): EventRow {
  const idx = indexRecord(rec);
  const row: EventRow = {};
  const ts = parseTs(pick(idx, ALIASES.ts));
  if (ts !== null) row.ts = ts;
  const srcIp = asStr(pick(idx, ALIASES.src_ip));
  if (srcIp) row.src_ip = srcIp;
  const dstIp = asStr(pick(idx, ALIASES.dst_ip));
  if (dstIp) row.dst_ip = dstIp;
  const srcPort = asNum(pick(idx, ALIASES.src_port));
  if (srcPort !== null) row.src_port = srcPort;
  const dstPort = asNum(pick(idx, ALIASES.dst_port));
  if (dstPort !== null) row.dst_port = dstPort;
  const proto = asProto(pick(idx, ALIASES.proto));
  if (proto) row.proto = proto;
  const dstHost = asStr(pick(idx, ALIASES.dst_host));
  if (dstHost) row.dst_host = dstHost.replace(/:\d+$/, '').replace(/\.$/, '').toLowerCase();
  const uri = asStr(pick(idx, ALIASES.uri));
  if (uri) row.uri = uri;
  const method = asStr(pick(idx, ALIASES.method));
  if (method) row.method = method.toUpperCase();
  const status = asNum(pick(idx, ALIASES.status));
  if (status !== null) row.status = status;
  const ua = asStr(pick(idx, ALIASES.user_agent));
  if (ua) row.user_agent = ua;
  const sent = asNum(pick(idx, ALIASES.bytes_sent));
  if (sent !== null) row.bytes_sent = sent;
  const recv = asNum(pick(idx, ALIASES.bytes_recv));
  if (recv !== null) row.bytes_recv = recv;
  const dur = asNum(pick(idx, ALIASES.duration_ms));
  if (dur !== null) row.duration_ms = dur;
  const rcode = asStr(pick(idx, ALIASES.rcode));
  if (rcode) row.rcode = rcode;
  const qtype = asStr(pick(idx, ALIASES.qtype));
  if (qtype) row.qtype = qtype;
  const answers = extractIps(pick(idx, ALIASES.dns_answers));
  if (answers) row.dns_answers = answers;
  const tlsVersion = asStr(pick(idx, ALIASES.tls_version));
  if (tlsVersion) row.tls_version = tlsVersion;
  const tlsCipher = asStr(pick(idx, ALIASES.tls_cipher));
  if (tlsCipher) row.tls_cipher = tlsCipher;
  const tlsJa3 = asStr(pick(idx, ALIASES.tls_ja3));
  if (tlsJa3) row.tls_ja3 = tlsJa3;
  const tlsCertSubject = asStr(pick(idx, ALIASES.tls_cert_subject));
  if (tlsCertSubject) row.tls_cert_subject = tlsCertSubject;
  const tlsCertIssuer = asStr(pick(idx, ALIASES.tls_cert_issuer));
  if (tlsCertIssuer) row.tls_cert_issuer = tlsCertIssuer;
  const srcZone = asStr(pick(idx, ALIASES.src_zone));
  if (srcZone) row.src_zone = srcZone;
  const dstZone = asStr(pick(idx, ALIASES.dst_zone));
  if (dstZone) row.dst_zone = dstZone;
  row.raw_line = JSON.stringify(rec);
  return row;
}

export function isMapped(r: EventRow): boolean {
  return Boolean(r.src_ip || r.dst_ip || r.dst_host || r.uri || r.method || r.user_agent || r.dst_port);
}

export async function readJsonEvents(file: string, onEvent: (e: EventRow) => void): Promise<JsonReadResult> {
  const res: JsonReadResult = { rows: 0, mapped: 0, rawOnly: 0, skipped: 0 };
  const emit = (value: JsonValue | undefined): void => {
    if (Array.isArray(value)) {
      for (const item of value) emit(item);
      return;
    }
    if (!value || typeof value !== 'object') {
      res.skipped++;
      return;
    }
    const rec = value as JsonObject;
    if (Object.keys(rec).length === 0) {
      res.skipped++;
      return;
    }
    const nested = expandEnvelope(rec);
    if (nested) {
      for (const item of nested) emit(item);
      return;
    }
    const row = mapJsonRecord(rec);
    if (isMapped(row)) res.mapped++;
    else res.rawOnly++;
    res.rows++;
    onEvent(row);
  };
  for await (const raw of topLevelValues(file)) {
    let parsed: JsonValue;
    try {
      parsed = JSON.parse(raw) as JsonValue;
    } catch {
      res.skipped++;
      continue;
    }
    emit(parsed);
  }
  return res;
}
