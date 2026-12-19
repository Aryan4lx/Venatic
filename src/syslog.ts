// Syslog connector (RFC 3164 / RFC 5424): extracts the syslog frame, then maps
// FortiOS KV, IIS W3C, pfSense filterlog and Cisco ASA connection lines into
// normalized events. Unknown lines are retained as raw-only events.
import { createReadStream } from 'node:fs';
import { createGunzip } from 'node:zlib';
import { createInterface } from 'node:readline';
import { parseFortiKv, parseIisRaw } from './siem.js';
import type { EventRow } from './store.js';

export interface SyslogReadResult {
  rows: number; // mapped + raw-only retained lines
  fortinet: number;
  iis: number;
  pfsense: number;
  cisco: number;
  rawOnly: number;
  skipped: number; // empty lines
}

const MONTHS = {
  Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11,
} satisfies Record<string, number>;

interface Frame {
  ts: number | null;
  message: string;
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
  if (s.startsWith('-')) {
    s = s.slice(1);
    if (s.startsWith(' ')) s = s.slice(1);
  } else {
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
  }
  return { ts, message: s };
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
      return { ts, message: m[6] };
    }
  }
  return { ts: null, message: line.replace(/^<\d{1,3}>/, '') };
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
  return {
    ts,
    src_ip: src,
    src_port: numOrNull(f[20]),
    dst_ip: dst,
    dst_port: numOrNull(f[21]),
    proto,
    bytes_sent: numOrNull(f[17]),
  };
}

/** Cisco ASA connection build/teardown (302013/302015 build, 302014/302016 teardown). */
export function parseCiscoAsa(msg: string, ts: number | null): EventRow | null {
  const code = /%ASA-\d-(302013|302014|302015|302016):/.exec(msg);
  if (!code) return null;
  const conn = /\bfor\s+([^:\s]+):([^\s/]+)\/(\d+)(?:\s+\([^)]*\))?\s+to\s+([^:\s]+):([^\s/]+)\/(\d+)/i.exec(msg);
  if (!conn) return null;
  const [, srcZone, srcIp, srcPort, dstZone, dstIp, dstPort] = conn;
  const protoWord = /\b(TCP|UDP|ICMP)\b/i.exec(msg)?.[1]?.toLowerCase() ?? null;
  const dur = /duration\s+(\d+):(\d{2}):(\d{2})/.exec(msg);
  const bytes = /\bbytes\s+(\d+)/.exec(msg);
  const row: EventRow = {
    ts,
    src_ip: srcIp,
    src_port: Number(srcPort),
    dst_ip: dstIp,
    dst_port: Number(dstPort),
    proto: protoWord ?? (code[1] === '302015' || code[1] === '302016' ? 'udp' : 'tcp'),
    src_zone: srcZone,
    dst_zone: dstZone,
  };
  if (dur) row.duration_ms = Number(dur[1]) * 3600000 + Number(dur[2]) * 60000 + Number(dur[3]) * 1000;
  if (bytes) row.bytes_sent = Number(bytes[1]);
  return row;
}

export type SyslogKind = 'fortinet' | 'iis' | 'pfsense' | 'cisco' | 'raw';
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
  if (!row && /%ASA-\d-(302013|302014|302015|302016):/.test(msg)) {
    row = parseCiscoAsa(msg, frame.ts);
    if (row) kind = 'cisco';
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
  const res: SyslogReadResult = { rows: 0, fortinet: 0, iis: 0, pfsense: 0, cisco: 0, rawOnly: 0, skipped: 0 };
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
