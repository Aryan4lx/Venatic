import { createReadStream, type Dirent } from 'node:fs';
import { readdir, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { createGunzip } from 'node:zlib';
import { createInterface } from 'node:readline';
import type { EventRow } from './store.js';
import { normalizeRcode } from './normalize.js';

const num = (v?: string): number | null => {
  if (v === undefined) return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
};
const str = (v?: string): string | null => (v === undefined ? null : v);

/** Zeek writes separators as "\x09" escapes in the #separator directive. */
function unescapeZeek(s: string): string {
  return s.replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
}

export interface ZeekHeader {
  path: string; // zeek log type: conn, dns, http, ssl, ...
  fields: string[];
  sep: string;
  empty: string;
  unset: string;
}

export async function* zeekRecords(file: string): AsyncGenerator<{ header: ZeekHeader; data: string[] }> {
  const stream = createReadStream(file);
  const input = file.toLowerCase().endsWith('.gz') ? stream.pipe(createGunzip()) : stream;
  const rl = createInterface({ input, crlfDelay: Infinity });
  const header: ZeekHeader = { path: '', fields: [], sep: '\t', empty: '(empty)', unset: '-' };
  // fallback: infer log type from filename (conn.log, dns.log.gz, http@...log)
  const base = file.split(/[\\/]/).pop() ?? '';
  header.path = base.replace(/\.log(\.gz)?$/i, '').replace(/@.*$/, '');
  try {
    for await (const line of rl) {
      if (line.startsWith('#')) {
        // zeek delimits directive names with a space (only #separator) or the
        // separator char itself (#path, #fields, ...)
        const rest = line.slice(1);
        const sepIdx = rest.indexOf(header.sep);
        const spIdx = rest.indexOf(' ');
        let end = sepIdx;
        if (sepIdx === -1 || (spIdx !== -1 && spIdx < sepIdx)) end = spIdx;
        if (end === -1) continue;
        const key = rest.slice(0, end);
        const val = rest.slice(end + 1);
        if (key === 'separator') header.sep = unescapeZeek(val);
        else if (key === 'path') header.path = val.trim();
        else if (key === 'empty_field') header.empty = unescapeZeek(val);
        else if (key === 'unset_field') header.unset = unescapeZeek(val);
        else if (key === 'fields') header.fields = val.split(header.sep);
        continue;
      }
      if (!header.fields.length) continue;
      yield { header, data: line.split(header.sep) };
    }
  } finally {
    if (input !== stream) input.destroy();
    stream.destroy();
  }
}

/** zeek `answers` vector -> IP literals only (A/AAAA; CNAMEs dropped), capped to keep rows small. */
function ips(v: string | undefined): string[] | undefined {
  if (!v) return undefined;
  const out = v.split(',').filter((s) => /^(\d{1,3}\.){3}\d{1,3}$/.test(s) || /^[0-9a-fA-F:]+$/.test(s) && s.includes(':'));
  return out.length ? out.slice(0, 16) : undefined;
}

function zeekFlag(v: string | undefined): number | undefined {
  if (v === undefined) return undefined;
  const x = v.toLowerCase();
  if (x === 't' || x === 'true' || x === '1') return 1;
  if (x === 'f' || x === 'false' || x === '0') return 0;
  return undefined;
}

function zeekTtls(v: string | undefined): number[] | undefined {
  if (!v) return undefined;
  const out = v.split(',').map((s) => s.trim()).filter((s) => s !== '').map(Number).filter((n) => Number.isFinite(n));
  return out.length ? out : undefined;
}

type FieldGetter = (f: string) => string | undefined;
type MsGetter = (f: string) => number | null;
type OptNumGetter = (f: string) => number | null | undefined;

function mapFilesEvent(get: FieldGetter, ms: MsGetter): EventRow | null {
  const row: EventRow = {
    ts: ms('ts'),
    src_ip: ips(get('tx_hosts'))?.[0] ?? null,
    dst_ip: ips(get('rx_hosts'))?.[0] ?? null,
    flow_uid: get('conn_uids')?.split(',')[0]?.trim() || undefined,
    file_name: get('filename'),
    mime_type: get('mime_type'),
  };
  const sha = get('sha256');
  if (sha && /^[a-f0-9]{64}$/i.test(sha)) row.file_hash = sha.toLowerCase();
  return row.file_name || row.file_hash ? row : null;
}

const SMB_ACTIONS: Record<string, string> = {
  OPEN: 'open',
  READ: 'read',
  WRITE: 'write',
  RENAME: 'renamed',
  DELETE: 'deleted',
  SET_ATTRIBUTES: 'set_attributes',
};

function smbAction(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const lower = raw.toLowerCase();
  const m = /^smb_file_(\w+)$/.exec(lower);
  return (m && SMB_ACTIONS[m[1].toUpperCase()]) ?? lower;
}

function mapSmbFilesEvent(get: FieldGetter, ms: MsGetter): EventRow {
  const path = get('path');
  const name = get('name');
  return {
    ts: ms('ts'),
    src_ip: str(get('id.orig_h')),
    dst_ip: str(get('id.resp_h')),
    flow_uid: get('uid'),
    action: smbAction(get('action')),
    file_name: path && name ? `${path}\\${name}` : name ?? path,
    file_hash: null,
    app: 'smb',
  };
}

function authResult(v: string | undefined): string | undefined {
  const f = zeekFlag(v);
  return f === 1 ? 'success' : f === 0 ? 'fail' : undefined;
}

function mapKerberosEvent(get: FieldGetter, ms: MsGetter): EventRow {
  return {
    ts: ms('ts'),
    src_ip: str(get('id.orig_h')),
    dst_ip: str(get('id.resp_h')),
    flow_uid: get('uid'),
    user_name: get('client'),
    auth_result: authResult(get('success')),
    error_msg: get('error_msg'),
    app: 'kerberos',
  };
}

function mapNtlmEvent(get: FieldGetter, ms: MsGetter): EventRow {
  return {
    ts: ms('ts'),
    src_ip: str(get('id.orig_h')),
    dst_ip: str(get('id.resp_h')),
    flow_uid: get('uid'),
    user_name: get('username'),
    auth_result: authResult(get('success')),
    error_msg: get('status'),
    app: 'ntlm',
  };
}

function mapNoticeEvent(get: FieldGetter, ms: MsGetter, optNum: OptNumGetter): EventRow {
  const parts = [
    ['note', get('note')],
    ['msg', get('msg')],
    ['sub', get('sub')],
  ].filter((p): p is [string, string] => p[1] !== undefined).map(([k, v]) => `${k}=${v}`);
  return {
    ts: ms('ts'),
    src_ip: get('id.orig_h') ?? get('src'),
    src_port: optNum('id.orig_p') ?? optNum('p'),
    dst_ip: get('id.resp_h') ?? get('dst'),
    dst_port: optNum('id.resp_p'),
    proto: get('proto'),
    threat_name: get('note'),
    threat_type: 'zeek-notice',
    flow_uid: get('uid'),
    raw_line: parts.length ? parts.join('|') : undefined,
  };
}

function mapWeirdEvent(get: FieldGetter, ms: MsGetter): EventRow | null {
  const row: EventRow = {
    ts: ms('ts'),
    src_ip: get('id.orig_h'),
    dst_ip: get('id.resp_h'),
    threat_name: get('name'),
    threat_type: 'zeek-weird',
    flow_uid: get('uid'),
    raw_line: get('addl'),
  };
  return row.threat_name || row.raw_line ? row : null;
}

function mapEvent(h: ZeekHeader, data: string[]): EventRow | null {
  const get = (f: string): string | undefined => {
    const i = h.fields.indexOf(f);
    if (i === -1) return undefined;
    const v = data[i] ?? '';
    return v === h.unset || v === h.empty || v === '' ? undefined : v;
  };
  const ms = (f: string): number | null => {
    const s = num(get(f));
    return s === null ? null : Math.round(s * 1000);
  };
  const optNum = (f: string): number | null | undefined => {
    const raw = get(f);
    if (raw === undefined) return undefined;
    const n = Number(raw);
    return Number.isFinite(n) ? n : null;
  };
  const row: EventRow = {};
  switch (h.path) {
    case 'conn':
      row.ts = ms('ts');
      row.src_ip = str(get('id.orig_h'));
      row.src_port = num(get('id.orig_p'));
      row.dst_ip = str(get('id.resp_h'));
      row.dst_port = num(get('id.resp_p'));
      row.proto = str(get('proto'));
      row.duration_ms = ms('duration');
      row.bytes_sent = num(get('orig_bytes'));
      row.bytes_recv = num(get('resp_bytes'));
      row.flow_uid = get('uid');
      row.community_id = get('community_id');
      row.conn_state = get('conn_state');
      row.history = get('history');
      row.app = get('service');
      row.src_pkts = optNum('orig_pkts');
      row.dst_pkts = optNum('resp_pkts');
      return row.src_ip && row.dst_ip ? row : null;
    case 'dns':
      row.ts = ms('ts');
      row.src_ip = str(get('id.orig_h'));
      row.dst_ip = str(get('id.resp_h'));
      row.dst_port = num(get('id.resp_p'));
      row.proto = str(get('proto'));
      row.dst_host = str(get('query'))?.replace(/\.$/, '');
      row.rcode = normalizeRcode(str(get('rcode_name')));
      row.qtype = str(get('qtype_name'));
      row.dns_answers = ips(get('answers'));
      row.flow_uid = get('uid');
      row.dns_ttls = zeekTtls(get('TTLs'));
      row.dns_rejected = zeekFlag(get('rejected')) === 1 ? 1 : undefined;
      return row.dst_host ? row : null;
    case 'http':
      row.ts = ms('ts');
      row.src_ip = str(get('id.orig_h'));
      row.dst_ip = str(get('id.resp_h'));
      row.src_port = optNum('id.orig_p');
      row.dst_port = num(get('id.resp_p'));
      row.proto = 'tcp';
      row.dst_host = str(get('host'))?.replace(/:\d+$/, '');
      row.method = str(get('method'));
      row.uri = str(get('uri'));
      row.status = num(get('status_code'));
      row.user_agent = str(get('user_agent'));
      row.bytes_sent = num(get('request_body_len'));
      row.bytes_recv = num(get('response_body_len'));
      row.flow_uid = get('uid');
      row.http_referrer = get('referrer');
      row.http_status_msg = get('status_msg');
      return row.src_ip ? row : null;
    case 'ssl':
      row.ts = ms('ts');
      row.src_ip = str(get('id.orig_h'));
      row.src_port = num(get('id.orig_p'));
      row.dst_ip = str(get('id.resp_h'));
      row.dst_port = num(get('id.resp_p'));
      row.proto = 'tls';
      row.dst_host = str(get('server_name'))?.replace(/:\d+$/, '').replace(/\.$/, '').toLowerCase() ?? null;
      row.tls_version = str(get('version'));
      row.tls_cipher = str(get('cipher'));
      row.tls_ja3 = str(get('ja3'));
      row.tls_cert_subject = str(get('subject'));
      row.tls_cert_issuer = str(get('issuer'));
      row.flow_uid = get('uid');
      row.tls_ja3s = get('ja3s');
      row.tls_validation = get('validation_status');
      row.tls_sni_match = zeekFlag(get('sni_matches_cert'));
      return row.src_ip && row.dst_ip ? row : null;
    case 'files':
      return mapFilesEvent(get, ms);
    case 'smb_files':
      return mapSmbFilesEvent(get, ms);
    case 'kerberos':
      return mapKerberosEvent(get, ms);
    case 'ntlm':
      return mapNtlmEvent(get, ms);
    case 'notice':
      return mapNoticeEvent(get, ms, optNum);
    case 'weird':
      return mapWeirdEvent(get, ms);
    default:
      return null; // other zeek logs are unsupported for now
  }
}

export type ZeekAsset =
  | { kind: 'host'; ip: string; hostnames: string[]; macs: string[] }
  | { kind: 'service'; ip: string; port: number; proto: string; service: string }
  | { kind: 'software'; ip: string; softwareType: string; name: string; version: string };

const isIpLike = (v: string): boolean => /^(\d{1,3}\.){3}\d{1,3}$/.test(v) || (v.includes(':') && /^[0-9a-fA-F:]+$/.test(v));
function splitVec(v: string | undefined): string[] {
  if (!v) return [];
  return v.split(',').map((s) => s.trim()).filter((s) => s !== '' && s !== '-');
}

/** Zeek asset logs: known_hosts / known_services / software (inventory, not traffic). */
function mapAsset(h: ZeekHeader, data: string[]): ZeekAsset[] {
  const get = (f: string): string | undefined => {
    const i = h.fields.indexOf(f);
    if (i === -1) return undefined;
    const v = data[i] ?? '';
    return v === h.unset || v === h.empty || v === '' ? undefined : v;
  };
  if (h.path === 'known_hosts') {
    const host = get('host');
    const ip = get('ip') ?? (host && isIpLike(host) ? host : undefined);
    if (!ip) return [];
    const hostnames = splitVec(get('hostnames'));
    if (host && !isIpLike(host) && !hostnames.includes(host)) hostnames.push(host);
    return [{ kind: 'host', ip, hostnames, macs: splitVec(get('mac')) }];
  }
  if (h.path === 'known_services') {
    const ip = get('host');
    const port = num(get('port'));
    if (!ip || port === null) return [];
    const proto = get('transport') ?? get('proto') ?? '';
    const services = splitVec(get('service_name') ?? get('service'));
    if (!services.length) services.push('');
    return services.map((service) => ({ kind: 'service' as const, ip, port, proto, service }));
  }
  if (h.path === 'software') {
    const ip = get('host');
    const name = get('name') ?? get('unparsed_version');
    if (!ip || !name) return [];
    return [{ kind: 'software', ip, softwareType: get('software_type') ?? '', name, version: get('version') ?? get('unparsed_version') ?? '' }];
  }
  return [];
}

export interface ZeekFileResult {
  file: string;
  kind: string; // conn | dns | http | ssl | known_hosts | known_services | software | <skipped type>
  rows: number;
  skipped: number;
}

/** Stream one Zeek log file (TSV or .gz), calling onEvent for every mapped row. */
export async function readZeekLog(
  file: string,
  onEvent: (e: EventRow) => void,
  onAsset?: (a: ZeekAsset) => void,
): Promise<ZeekFileResult> {
  let kind = '';
  let rows = 0;
  let skipped = 0;
  for await (const { header, data } of zeekRecords(file)) {
    kind = header.path;
    const e = mapEvent(header, data);
    if (e) {
      onEvent(e);
      rows++;
      continue;
    }
    let produced = false;
    if (onAsset) {
      for (const a of mapAsset(header, data)) {
        onAsset(a);
        rows++;
        produced = true;
      }
    }
    if (!produced) skipped++;
  }
  return { file, kind: kind || 'unknown', rows, skipped };
}

async function walkLogFiles(dir: string): Promise<string[]> {
  const out: string[] = [];
  const entries: Dirent[] = await readdir(dir, { withFileTypes: true });
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...(await walkLogFiles(p)));
    else if (/\.log(\.gz)?$/i.test(e.name)) out.push(p);
  }
  return out.sort((a, b) => a.localeCompare(b));
}

/**
 * Read a Zeek log file or a directory of them (recursively), calling onEvent
 * for every mapped row. Returns per-file summaries.
 */
export async function readZeek(
  target: string,
  onEvent: (e: EventRow) => void,
  onAsset?: (a: ZeekAsset) => void,
): Promise<ZeekFileResult[]> {
  const st = await stat(target);
  const files = st.isDirectory() ? await walkLogFiles(target) : [target];
  const results: ZeekFileResult[] = [];
  for (const f of files) results.push(await readZeekLog(f, onEvent, onAsset));
  return results;
}
