import type { DatabaseSync } from 'node:sqlite';
import { createDataset } from '../../store.js';
import { importInventory } from '../../inventory.js';
import { addIntel } from '../../intel.js';
import { trainAutoencoder } from '../../nn.js';
import { trainLineAutoencoder } from '../../loglines.js';

export interface EvalRow {
  ts?: number;
  src_ip?: string;
  dst_ip?: string;
  dst_port?: number;
  proto?: string;
  duration_ms?: number;
  bytes_sent?: number;
  bytes_recv?: number;
  rcode?: string | number;
  qtype?: string | number;
  dst_host?: string;
  method?: string;
  uri?: string;
  status?: number;
  user_agent?: string;
  tls_version?: string;
  tls_cipher?: string;
  tls_ja3?: string;
  tls_cert_subject?: string;
  tls_cert_issuer?: string;
  src_zone?: string;
  dst_zone?: string;
  dns_answers?: string;
  raw_line?: string;
  src_port?: number;
  action?: string;
  rule_id?: string;
  rule_name?: string;
  app?: string;
  app_category?: string;
  src_zone_role?: string;
  dst_zone_role?: string;
  user_name?: string;
  session_id?: string;
  threat_name?: string;
  threat_type?: string;
  severity?: string;
  flow_uid?: string;
  community_id?: string;
  conn_state?: string;
  history?: string;
  src_pkts?: number;
  dst_pkts?: number;
  nat_src_ip?: string;
  nat_dst_ip?: string;
  nat_src_port?: number;
  nat_dst_port?: number;
  file_hash?: string;
  file_name?: string;
  mime_type?: string;
  tls_ja3s?: string;
  tls_validation?: string;
  tls_sni_match?: number;
  http_referrer?: string;
  http_status_msg?: string;
  dns_ttls?: string;
  dns_rejected?: number;
  auth_result?: string;
  error_msg?: string;
}

export interface EvalCtx {
  db: DatabaseSync;
  dbPath: string;
  tenant: string;
}

export interface EvalFixture {
  hunt: string;
  explanation: string;
  adversarial: string[];
  benign: string[];
  params?: Record<string, string>;
  fpBudget?: number;
  // Model training is not bit-reproducible; golden compares stable identities for those hunts.
  golden?: (findings: unknown[]) => unknown[];
  setup: (ctx: EvalCtx) => Promise<void> | void;
}

export function insertEvent(db: DatabaseSync, datasetId: number, row: EvalRow): void {
  const cols: [string, string | number | null][] = [
    ['dataset_id', datasetId],
    ...(['ts', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'dst_host', 'proto', 'duration_ms',
      'bytes_sent', 'bytes_recv', 'rcode', 'qtype', 'dns_answers', 'method', 'uri', 'status', 'user_agent',
      'tls_version', 'tls_cipher', 'tls_ja3', 'tls_cert_subject', 'tls_cert_issuer',
      'src_zone', 'dst_zone', 'raw_line',
      'action', 'rule_id', 'rule_name', 'app', 'app_category', 'src_zone_role', 'dst_zone_role',
      'user_name', 'session_id', 'threat_name', 'threat_type', 'severity', 'flow_uid', 'community_id',
      'conn_state', 'history', 'src_pkts', 'dst_pkts', 'nat_src_ip', 'nat_dst_ip', 'nat_src_port',
      'nat_dst_port', 'file_hash', 'file_name', 'mime_type', 'tls_ja3s', 'tls_validation', 'tls_sni_match',
      'http_referrer', 'http_status_msg', 'dns_ttls', 'dns_rejected', 'auth_result', 'error_msg'] as const)
      .map((key): [string, string | number | null] => [key, row[key] ?? null]),
  ];
  db.prepare(`INSERT INTO events (${cols.map(([name]) => name).join(', ')}) VALUES (${cols.map(() => '?').join(', ')})`)
    .run(...cols.map(([, value]) => value));
}

function events(ctx: EvalCtx, label = 'events1', kind = 'events'): number {
  return createDataset(ctx.db, ctx.tenant, label, kind).id;
}

function addAsset(ctx: EvalCtx, name: string, ip: string, role: string, site: string): void {
  ctx.db.prepare('INSERT INTO assets (tenant, kind, name, ip, site, role) VALUES (?,?,?,?,?,?)').run(ctx.tenant, 'host', name, ip, site, role);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36';
const SCANNER_UA = 'python-requests/2.31';

export const EVAL_FIXTURES: EvalFixture[] = [
  {
    hunt: 'beaconing',
    explanation: 'A host connects to one external endpoint every 60s with small, consistent volume; a benign host has bursty spacing.',
    adversarial: ['10.0.0.5'],
    benign: ['10.9.9.9'],
    params: { 'min-conns': '20' },
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 30; i++) insertEvent(ctx.db, ds, { ts: 1_000_000 + i * 60_000 + Math.round(Math.sin(i) * 1000), src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 443, proto: 'tcp', bytes_sent: 1024, bytes_recv: 4096 });
      let ts = 0;
      let seed = 42;
      for (let i = 0; i < 30; i++) {
        seed = (seed * 1103515245 + 12345) & 0x7fffffff;
        ts += 5000 + (seed % 1_500_000);
        insertEvent(ctx.db, ds, { ts, src_ip: '10.9.9.9', dst_ip: '93.184.216.34', dst_port: 443, proto: 'tcp', bytes_sent: 1024, bytes_recv: 4096 });
      }
    },
  },
  {
    hunt: 'fft-beacons',
    explanation: 'A low-rate periodic beacon with jitter is found by frequency analysis; random background traffic is not periodic.',
    adversarial: ['10.0.0.5'],
    benign: ['10.0.0.9'],
    params: { 'min-conns': '60' },
    setup(ctx) {
      const ds = events(ctx);
      const base = 1_700_000_000_000;
      const period = 1_200_000;
      const span = 48 * 3600_000;
      for (let t = base; t < base + span; t += period + (Math.sin(t / 9e7) * 0.3 + Math.cos(t / 2.3e7) * 0.3) * 360_000) {
        insertEvent(ctx.db, ds, { ts: Math.round(t), src_ip: '10.0.0.5', dst_ip: '198.51.100.9', dst_port: 443, proto: 'tcp', bytes_sent: 100, bytes_recv: 200 });
      }
      for (let i = 0; i < 200; i++) {
        insertEvent(ctx.db, ds, { ts: base + Math.floor((Math.sin(i * 7.3) * span) / 2 + span / 2), src_ip: '10.0.0.9', dst_ip: `198.51.100.${i % 20}`, dst_port: 80, proto: 'tcp' });
      }
    },
  },
  {
    hunt: 'long-conns',
    explanation: 'One connection lasts two hours; a normal connection lasts under a minute.',
    adversarial: ['10.0.1.2'],
    benign: ['10.0.1.9'],
    params: { 'min-duration': '3600000' },
    setup(ctx) {
      const ds = events(ctx);
      insertEvent(ctx.db, ds, { ts: 1000, src_ip: '10.0.1.2', dst_ip: '198.51.100.9', dst_port: 8443, proto: 'tcp', duration_ms: 7_200_000 });
      insertEvent(ctx.db, ds, { ts: 2000, src_ip: '10.0.1.9', dst_ip: '198.51.100.9', dst_port: 443, proto: 'tcp', duration_ms: 59_000 });
    },
  },
  {
    hunt: 'volume',
    explanation: 'A data hog transfers more than peers; normal hosts transfer modestly.',
    adversarial: ['10.9.9.9'],
    benign: ['10.0.0.1'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 30; i++) insertEvent(ctx.db, ds, { ts: 1000 + i, src_ip: '10.9.9.9', dst_ip: `172.16.0.${i}`, dst_port: 443, proto: 'tcp', bytes_sent: 500_000_000, bytes_recv: 500_000_000 });
      for (let h = 1; h <= 10; h++) for (let i = 0; i < 4; i++) insertEvent(ctx.db, ds, { ts: 2000 + h * 10 + i, src_ip: `10.0.0.${h}`, dst_ip: '93.184.216.34', dst_port: 443, proto: 'tcp', bytes_sent: 130_000, bytes_recv: 130_000 });
    },
  },
  {
    hunt: 'dnstunnel',
    explanation: 'A host sends many high-entropy TXT queries under one domain; a benign host makes a few normal queries.',
    adversarial: ['evil-c2.net'],
    benign: ['10.0.0.9'],
    params: { 'min-conns': '30' },
    setup(ctx) {
      const ds = events(ctx);
      let seed = 12345;
      for (let i = 0; i < 60; i++) {
        let label = '';
        for (let j = 0; j < 24; j++) {
          seed = (seed * 1103515245 + 12345) & 0x7fffffff;
          label += 'abcdefghijklmnopqrstuvwxyz0123456789'[seed % 36];
        }
        insertEvent(ctx.db, ds, { ts: 1000 + i * 60, src_ip: '10.0.0.5', dst_host: `${label}.x7q9k2.evil-c2.net`, rcode: i % 3 === 0 ? 'NXDOMAIN' : 'NOERROR', qtype: i % 2 === 0 ? 'TXT' : 'A' });
      }
      for (let i = 0; i < 10; i++) insertEvent(ctx.db, ds, { ts: 1000 + i * 60, src_ip: '10.0.0.9', dst_host: 'www.google.com', rcode: 'NOERROR', qtype: 'A' });
    },
  },
  {
    hunt: 'dns-clusters',
    explanation: 'Random-looking tunnel names form a distinct dense cluster away from normal domains.',
    adversarial: ['zy9x2m'],
    benign: ['10.0.0.2'],
    setup(ctx) {
      const ds = events(ctx);
      const normal = ['mail.google.com', 'www.microsoft.com', 'updates.office.com', 'login.salesforce.com', 'cdn.jsdelivr.net', 'slack.com', 'zoom.us', 'docs.google.com'];
      for (let i = 0; i < 80; i++) for (const host of normal) insertEvent(ctx.db, ds, { ts: 1000 + i, src_ip: '10.0.0.2', dst_ip: '1.2.3.4', dst_host: host, rcode: 'NOERROR', qtype: 'A' });
      for (let i = 0; i < 15; i++) {
        const label = `${String.fromCharCode(97 + ((i * 7 + 3) % 26))}${i}`;
        insertEvent(ctx.db, ds, { ts: 2000 + i, src_ip: '10.0.0.66', dst_ip: '6.6.6.6', dst_host: `${label}.zy9x2m.badguy.net`, rcode: 'NOERROR', qtype: 'TXT' });
      }
      insertEvent(ctx.db, ds, { ts: 3000, src_ip: '10.0.0.2', dst_ip: '1.2.3.4', dst_host: '4.3.2.1.in-addr.arpa', rcode: 'NOERROR', qtype: 'PTR' });
    },
  },
  {
    hunt: 'lateral',
    explanation: 'A workstation touches a server, then makes the same internal service port connection to an external host.',
    adversarial: ['10.9.9.9'],
    benign: ['10.0.1.200'],
    setup(ctx) {
      const ds = events(ctx);
      const pairs: [string, number][] = [['10.0.1.1', 0], ['10.0.1.2', 1000], ['10.0.1.3', 2000]];
      for (const [src, ts] of pairs) insertEvent(ctx.db, ds, { ts, src_ip: src, dst_ip: '10.0.1.200', dst_port: 445, proto: 'tcp', bytes_sent: 100, bytes_recv: 100 });
      insertEvent(ctx.db, ds, { ts: 30_000, src_ip: '10.0.1.50', dst_ip: '10.0.1.200', dst_port: 445, proto: 'tcp', bytes_sent: 100, bytes_recv: 100 });
      for (let i = 0; i < 3; i++) insertEvent(ctx.db, ds, { ts: 80_000 + i * 500, src_ip: '10.0.1.50', dst_ip: '10.9.9.9', dst_port: 445, proto: 'tcp', bytes_sent: 50, bytes_recv: 50 });
    },
  },
  {
    hunt: 'scan',
    explanation: 'A host sweeps many destination ports with tiny replies; a benign host reuses the same ports with normal traffic.',
    adversarial: ['10.0.0.5'],
    benign: ['10.0.0.6'],
    setup(ctx) {
      const ds = events(ctx);
      let n = 0;
      for (let h = 0; h < 12; h++) for (let p = 0; p < 10; p++, n++) {
        const dst = `10.0.1.${h + 1}`;
        const port = 20 + p * 3;
        insertEvent(ctx.db, ds, { ts: 1000 + n, src_ip: '10.0.0.5', dst_ip: dst, dst_port: port, proto: 'tcp', bytes_sent: 1, bytes_recv: 0 });
        insertEvent(ctx.db, ds, { ts: 2000 + n, src_ip: '10.0.0.6', dst_ip: dst, dst_port: port, proto: 'tcp', bytes_sent: 5000, bytes_recv: 20_000 });
      }
    },
  },
  {
    hunt: 'transfer',
    explanation: 'A host downloads an executable, then connects to a new destination; previously seen destinations stay quiet.',
    adversarial: ['10.0.1.99'],
    benign: ['10.0.1.1'],
    setup(ctx) {
      const ds = events(ctx);
      for (const [i, dst] of ['10.0.1.1', '10.0.1.2'].entries()) insertEvent(ctx.db, ds, { ts: 1000 + i * 1000, src_ip: '10.0.0.5', dst_ip: dst, dst_port: 443, proto: 'tcp' });
      insertEvent(ctx.db, ds, { ts: 60_000, src_ip: '10.0.0.5', dst_ip: '198.51.100.9', dst_port: 443, proto: 'tcp', uri: '/x.exe', status: 200, bytes_sent: 500, bytes_recv: 3_000_000 });
      insertEvent(ctx.db, ds, { ts: 260_000, src_ip: '10.0.0.5', dst_ip: '10.0.1.99', dst_port: 443, proto: 'tcp', bytes_sent: 200, bytes_recv: 1000 });
    },
  },
  {
    hunt: 'exfil',
    explanation: 'A host uploads several megabytes to an external endpoint; a benign host downloads heavily instead.',
    adversarial: ['10.0.0.5'],
    benign: ['10.0.0.6'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 5; i++) insertEvent(ctx.db, ds, { ts: 1000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '198.51.100.20', dst_port: 443, proto: 'tcp', bytes_sent: 2_000_000, bytes_recv: 50_000 });
      for (let i = 0; i < 10; i++) insertEvent(ctx.db, ds, { ts: 2000 + i * 1000, src_ip: '10.0.0.6', dst_ip: '198.51.100.21', dst_port: 443, proto: 'tcp', bytes_sent: 100_000, bytes_recv: 20_000_000 });
    },
  },
  {
    hunt: 'policy',
    explanation: 'Two clients connect to a known service port on two servers; only one server reverses that client role.',
    adversarial: ['10.0.0.9'],
    benign: ['10.0.0.10'],
    params: { label: 'week2' },
    async setup(ctx) {
      const week1 = events(ctx, 'week1');
      insertEvent(ctx.db, week1, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.9', dst_port: 445, proto: 'tcp' });
      insertEvent(ctx.db, week1, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.10', dst_port: 445, proto: 'tcp' });
      await sleep(2);
      const week2 = events(ctx, 'week2');
      for (const [i, dst] of ['10.0.0.9', '10.0.0.10'].entries()) {
        insertEvent(ctx.db, week2, { ts: 1000 + i, src_ip: '10.0.0.5', dst_ip: dst, dst_port: 445, proto: 'tcp' });
        insertEvent(ctx.db, week2, { ts: 1010 + i, src_ip: '10.0.0.6', dst_ip: dst, dst_port: 445, proto: 'tcp' });
      }
      insertEvent(ctx.db, week2, { ts: 1020, src_ip: '10.0.0.7', dst_ip: '10.0.0.10', dst_port: 445, proto: 'tcp' });
    },
  },
  {
    hunt: 'gaps',
    explanation: 'A new internal host appears in the latest window while an existing host stays present.',
    adversarial: ['10.0.0.77'],
    benign: ['10.0.0.5'],
    async setup(ctx) {
      const week1 = events(ctx, 'week1');
      insertEvent(ctx.db, week1, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445, proto: 'tcp' });
      await sleep(2);
      const week2 = events(ctx, 'week2');
      insertEvent(ctx.db, week2, { ts: 2000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445, proto: 'tcp' });
      insertEvent(ctx.db, week2, { ts: 2001, src_ip: '10.0.0.77', dst_ip: '10.0.0.2', dst_port: 445, proto: 'tcp' });
    },
  },
  {
    hunt: 'web',
    explanation: 'A scanner triggers many 404s with a scripted user agent; a benign browser gets normal responses.',
    adversarial: ['10.0.0.5'],
    benign: ['10.0.0.6'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 22; i++) insertEvent(ctx.db, ds, { ts: 1000 + i, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 80, proto: 'tcp', method: 'GET', uri: `/wp-${i}.php`, status: 404, user_agent: SCANNER_UA });
      for (let i = 0; i < 5; i++) insertEvent(ctx.db, ds, { ts: 2000 + i, src_ip: '10.0.0.6', dst_ip: '10.0.0.2', dst_port: 80, proto: 'tcp', method: 'GET', uri: '/page', status: 200, user_agent: BROWSER_UA });
    },
  },
  {
    hunt: 'ddns-c2',
    explanation: 'A host resolves a dynamic-DNS C2 domain repeatedly; a benign host resolves an intranet name.',
    adversarial: ['hopto.org'],
    benign: ['10.0.0.6'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 5; i++) insertEvent(ctx.db, ds, { ts: 1000 + i * 600, src_ip: '10.0.0.5', dst_ip: '198.51.100.53', dst_port: 53, proto: 'udp', dst_host: 'mybox.hopto.org', qtype: 'A', rcode: 'NOERROR' });
      insertEvent(ctx.db, ds, { ts: 1001, src_ip: '10.0.0.6', dst_ip: '10.0.0.2', dst_port: 53, proto: 'udp', dst_host: 'intranet.example', qtype: 'A', rcode: 'NOERROR' });
    },
  },
  {
    hunt: 'resp-outlier',
    explanation: 'A request with an unusual path returns a huge response compared with the same host and path baseline.',
    adversarial: ['export=all'],
    benign: ['10.0.0.5'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 10; i++) insertEvent(ctx.db, ds, { ts: 1000 + i * 30, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_host: 'intranet.example', uri: '/app/index.php', status: 200, bytes_recv: 3000 });
      insertEvent(ctx.db, ds, { ts: 1400, src_ip: '10.0.0.7', dst_ip: '10.0.0.2', dst_host: 'intranet.example', uri: '/app/index.php?export=all', status: 200, bytes_recv: 20_000_000 });
    },
  },
  {
    hunt: 'pcr',
    explanation: 'A host uploads far more than it downloads to an external endpoint; a balanced host does not.',
    adversarial: ['10.0.0.5'],
    benign: ['10.0.0.6'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 10; i++) insertEvent(ctx.db, ds, { ts: 1000 + i * 100, src_ip: '10.0.0.5', dst_ip: '198.51.100.9', dst_port: 443, proto: 'tcp', bytes_sent: 5_000_000, bytes_recv: 10_000 });
      insertEvent(ctx.db, ds, { ts: 1500, src_ip: '10.0.0.5', dst_ip: '10.0.1.2', dst_port: 80, proto: 'tcp', bytes_sent: 5000, bytes_recv: 400_000 });
      for (let i = 0; i < 5; i++) insertEvent(ctx.db, ds, { ts: 2000 + i * 100, src_ip: '10.0.0.6', dst_ip: '198.51.100.9', dst_port: 443, proto: 'tcp', bytes_sent: 100_000, bytes_recv: 100_000 });
    },
  },
  {
    hunt: 'ingress',
    explanation: 'An external address opens server ports on internal hosts; an internal client connection does not match.',
    adversarial: ['203.0.113.50'],
    benign: ['10.0.0.5'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 3; i++) insertEvent(ctx.db, ds, { ts: 1000 + i, src_ip: '203.0.113.50', dst_ip: '10.0.1.20', dst_port: 3389, proto: 'tcp' });
      for (let i = 0; i < 2; i++) insertEvent(ctx.db, ds, { ts: 2000 + i, src_ip: '203.0.113.50', dst_ip: '10.0.1.21', dst_port: 22, proto: 'tcp' });
      insertEvent(ctx.db, ds, { ts: 1500, src_ip: '10.0.0.5', dst_ip: '10.0.1.20', dst_port: 3389, proto: 'tcp' });
    },
  },
  {
    hunt: 'rare-uri',
    explanation: 'A single request hits a rare high-risk path; normal paths recur across users.',
    adversarial: ['/admin/backup.zip'],
    benign: ['/assets/app.9f2c1.js'],
    setup(ctx) {
      const ds = events(ctx);
      insertEvent(ctx.db, ds, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_host: 'intranet.example', method: 'GET', uri: '/admin/backup.zip', status: 200, bytes_recv: 3000 });
      insertEvent(ctx.db, ds, { ts: 1001, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_host: 'intranet.example', method: 'GET', uri: '/assets/app.9f2c1.js', status: 200, bytes_recv: 800 });
      for (let i = 0; i < 15; i++) insertEvent(ctx.db, ds, { ts: 2000 + i, src_ip: `10.0.0.${(i % 5) + 1}`, dst_ip: '10.0.0.2', dst_host: 'intranet.example', method: 'GET', uri: '/app/report.php', status: 200, bytes_recv: 2500 });
    },
  },
  {
    hunt: 'dga',
    explanation: 'A host receives a burst of NXDOMAIN responses for random-looking domains; a host with a normal query does not.',
    adversarial: ['10.0.0.5'],
    benign: ['10.0.0.6'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 60; i++) insertEvent(ctx.db, ds, { ts: 1000 + i, src_ip: '10.0.0.5', dst_host: `rand${i}.example`, rcode: 'NXDOMAIN', qtype: 'A' });
      insertEvent(ctx.db, ds, { ts: 2000, src_ip: '10.0.0.6', dst_host: 'normal.example', rcode: 'NOERROR', qtype: 'A' });
    },
  },
  {
    hunt: 'auth-brute',
    explanation: 'One source fails login twenty times in a burst; a successful normal request is not flagged.',
    adversarial: ['10.0.0.9'],
    benign: ['10.0.0.5'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 20; i++) insertEvent(ctx.db, ds, { ts: 1000 + i, src_ip: '10.0.0.9', dst_ip: '10.0.0.2', dst_host: 'desktop-ex01.example', method: 'POST', uri: '/api/login', status: 401, bytes_recv: 400 });
      insertEvent(ctx.db, ds, { ts: 2000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_host: 'desktop-ex01.example', method: 'GET', uri: '/app/report.php', status: 200, bytes_recv: 3000 });
    },
  },
  {
    hunt: 'dns-lookalike',
    explanation: 'A host queries a digit-spoofed brand domain; the real brand domain stays quiet.',
    adversarial: ['paypa1.com'],
    benign: ['paypal.com', 'intranet.example'],
    setup(ctx) {
      const ds = events(ctx);
      insertEvent(ctx.db, ds, { ts: 1000, src_ip: '10.0.0.5', dst_host: 'paypa1.com', qtype: 'A', rcode: 'NOERROR' });
      insertEvent(ctx.db, ds, { ts: 1001, src_ip: '10.0.0.5', dst_host: 'paypal.com', qtype: 'A', rcode: 'NOERROR' });
      insertEvent(ctx.db, ds, { ts: 1002, src_ip: '10.0.0.5', dst_host: 'intranet.example', qtype: 'A', rcode: 'NOERROR' });
    },
  },
  {
    hunt: 'auth-spray',
    explanation: 'One source fails identity sign-ins across many accounts in Entra and O365 formats; a shared source with normal successes is not flagged.',
    adversarial: ['203.0.113.66'],
    benign: ['198.51.100.10'],
    setup(ctx) {
      const ds = events(ctx);
      const failed = (i: number) => JSON.stringify({ createdDateTime: `2026-01-05T10:00:${String(i).padStart(2, '0')}Z`, userPrincipalName: `user${i}@example.com`, ipAddress: '203.0.113.66', status: { errorCode: 50126 } });
      for (let i = 1; i <= 8; i++) {
        insertEvent(ctx.db, ds, { ts: 1000 + i, src_ip: '203.0.113.66', raw_line: failed(i) });
        insertEvent(ctx.db, ds, { ts: 1100 + i, src_ip: '203.0.113.66', raw_line: failed(i) });
      }
      insertEvent(ctx.db, ds, { ts: 1200, src_ip: '203.0.113.66', raw_line: JSON.stringify({ Operation: 'UserLoginFailed', UserId: 'user9@example.com', ClientIP: '203.0.113.66' }) });
      for (let i = 1; i <= 6; i++) {
        insertEvent(ctx.db, ds, { ts: 2000 + i, src_ip: '198.51.100.10', raw_line: JSON.stringify({ createdDateTime: `2026-01-05T11:00:0${i}Z`, userPrincipalName: `staff${i}@example.com`, ipAddress: '198.51.100.10', status: { errorCode: 0 } }) });
      }
      insertEvent(ctx.db, ds, { ts: 2100, src_ip: '198.51.100.10', raw_line: JSON.stringify({ Operation: 'UserLoginFailed', UserId: 'staff1@example.com', ClientIP: '198.51.100.10' }) });
    },
  },
  {
    hunt: 'cloud-control',
    explanation: 'CloudTrail shows root console login, audit-log stop and internet-open ingress; failed tampering and private ingress stay quiet.',
    adversarial: ['root account performed', 'StopLogging', '0.0.0.0/0'],
    benign: ['GetObject', '10.0.0.0/8', 'failed-operator'],
    params: { limit: '10' },
    setup(ctx) {
      const ds = events(ctx);
      insertEvent(ctx.db, ds, { ts: 1000, src_ip: '203.0.113.50', raw_line: JSON.stringify({ eventName: 'ConsoleLogin', userIdentity: { type: 'Root', arn: 'arn:aws:iam::123456789012:root' }, sourceIPAddress: '203.0.113.50', responseElements: { ConsoleLogin: 'Success' } }) });
      insertEvent(ctx.db, ds, { ts: 1001, src_ip: '198.51.100.4', raw_line: JSON.stringify({ eventName: 'StopLogging', userIdentity: { type: 'IAMUser', userName: 'jsmith' }, sourceIPAddress: '198.51.100.4', requestParameters: { trailName: 'org-trail' } }) });
      insertEvent(ctx.db, ds, { ts: 1002, src_ip: '198.51.100.4', raw_line: JSON.stringify({ eventName: 'AuthorizeSecurityGroupIngress', userIdentity: { type: 'IAMUser', userName: 'jsmith' }, sourceIPAddress: '198.51.100.4', requestParameters: { ipPermissions: { items: [{ ipRanges: { items: [{ cidrIp: '0.0.0.0/0' }] }, fromPort: 22 }] } } }) });
      insertEvent(ctx.db, ds, { ts: 1003, src_ip: '198.51.100.8', raw_line: JSON.stringify({ eventName: 'StopLogging', userIdentity: { type: 'IAMUser', userName: 'failed-operator' }, errorCode: 'AccessDenied' }) });
      insertEvent(ctx.db, ds, { ts: 1004, src_ip: '198.51.100.4', raw_line: JSON.stringify({ eventName: 'AuthorizeSecurityGroupIngress', userIdentity: { type: 'IAMUser', userName: 'jsmith' }, requestParameters: { ipPermissions: { items: [{ ipRanges: { items: [{ cidrIp: '10.0.0.0/8' }] }, fromPort: 22 }] } } }) });
      insertEvent(ctx.db, ds, { ts: 1005, src_ip: '198.51.100.4', raw_line: JSON.stringify({ eventName: 'GetObject', userIdentity: { type: 'IAMUser', userName: 'jsmith' }, requestParameters: { bucketName: 'reports' } }) });
    },
  },
  {
    hunt: 'impossible-travel',
    explanation: 'One account succeeds from New York then London an hour later; same-country and failed foreign sign-ins stay quiet.',
    adversarial: ['jsmith@example.com'],
    benign: ['benign@example.com'],
    setup(ctx) {
      const ds = events(ctx);
      const sign = (ts: number, user: string, country: string, city: string, lat: number, lon: number, code = 0) =>
        insertEvent(ctx.db, ds, {
          ts,
          src_ip: '203.0.113.70',
          raw_line: JSON.stringify({ userPrincipalName: user, ipAddress: '203.0.113.70', status: { errorCode: code }, location: { countryOrRegion: country, city, geoCoordinates: { latitude: lat, longitude: lon } } }),
        });
      sign(1_000_000, 'jsmith@example.com', 'US', 'New York', 40.71, -74.0);
      sign(1_000_000 + 3600_000, 'jsmith@example.com', 'GB', 'London', 51.5, -0.12);
      sign(1_000_000, 'benign@example.com', 'US', 'New York', 40.71, -74.0);
      sign(1_000_000 + 3600_000, 'benign@example.com', 'US', 'Boston', 42.36, -71.06);
      sign(1_000_000 + 7200_000, 'benign@example.com', 'FR', 'Paris', 48.85, 2.35, 50126);
    },
  },
  {
    hunt: 'tls-weak',
    explanation: 'An external endpoint offers TLS 1.0 with a self-signed certificate; current TLS with a trusted issuer and internal legacy TLS are ignored.',
    adversarial: ['203.0.113.77'],
    benign: ['203.0.113.88', '10.0.0.9'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 4; i++) {
        insertEvent(ctx.db, ds, { ts: 1_000_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.77', dst_port: 443, proto: 'tls', dst_host: 'legacy.example', tls_version: 'TLSv10', tls_cipher: 'TLS_RSA_WITH_AES_128_CBC_SHA', tls_cert_subject: 'CN=legacy.example', tls_cert_issuer: 'CN=legacy.example' });
      }
      for (let i = 0; i < 4; i++) {
        insertEvent(ctx.db, ds, { ts: 1_001_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.88', dst_port: 443, proto: 'tls', dst_host: 'good.example', tls_version: 'TLSv13', tls_cipher: 'TLS_AES_128_GCM_SHA256', tls_cert_subject: 'CN=good.example', tls_cert_issuer: 'CN=Example Trust CA' });
      }
      for (let i = 0; i < 4; i++) {
        insertEvent(ctx.db, ds, { ts: 1_002_000 + i * 1000, src_ip: '10.0.0.6', dst_ip: '10.0.0.9', dst_port: 8443, proto: 'tls', tls_version: 'TLSv10', tls_cert_subject: 'CN=internal-app', tls_cert_issuer: 'CN=internal-app' });
      }
    },
  },
  {
    hunt: 'tls-nonstd-port',
    explanation: 'Repeated TLS sessions to an external endpoint on an uncommon port; TLS on standard ports and internal services are ignored.',
    adversarial: ['203.0.113.66'],
    benign: ['203.0.113.70', '203.0.113.71', '10.0.0.9'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 5; i++) {
        insertEvent(ctx.db, ds, { ts: 2_000_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 4444, proto: 'tls', dst_host: 'sync-update.example', tls_version: 'TLSv12' });
      }
      for (let i = 0; i < 5; i++) {
        insertEvent(ctx.db, ds, { ts: 2_001_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.70', dst_port: 443, proto: 'tls', dst_host: 'www.example.com', tls_version: 'TLSv13' });
        insertEvent(ctx.db, ds, { ts: 2_002_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.71', dst_port: 8443, proto: 'tls', dst_host: 'portal.example.com', tls_version: 'TLSv13' });
        insertEvent(ctx.db, ds, { ts: 2_003_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.9', dst_port: 4444, proto: 'tls', tls_version: 'TLSv12' });
      }
    },
  },
  {
    hunt: 'http-nonstd-port',
    explanation: 'Repeated HTTP requests to an external endpoint on an uncommon port; HTTP on standard web ports, internal services and two-request noise are ignored.',
    adversarial: ['203.0.113.66'],
    benign: ['203.0.113.70', '10.0.0.9', '203.0.113.67'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 5; i++) {
        insertEvent(ctx.db, ds, { ts: 3_000_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 4444, dst_host: 'sync-update.example', method: 'GET', uri: '/api/status', status: 200 });
        insertEvent(ctx.db, ds, { ts: 3_001_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.70', dst_port: 8080, dst_host: 'portal.example.com', method: 'GET', uri: '/', status: 200 });
        insertEvent(ctx.db, ds, { ts: 3_002_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.9', dst_port: 4444, dst_host: 'internal-app', method: 'GET', uri: '/health', status: 200 });
      }
      for (let i = 0; i < 2; i++) {
        insertEvent(ctx.db, ds, { ts: 3_003_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.67', dst_port: 9000, dst_host: 'oneoff.example', method: 'GET', uri: '/ping', status: 200 });
      }
    },
  },
  {
    hunt: 'http-encoded-uri',
    explanation: 'An internal host sends repeated base64-shaped payloads in URL query strings to an external host; normal URLs, hex IDs, JWTs, static assets, internal-only pairs and one-off requests are ignored.',
    adversarial: ['203.0.113.80'],
    benign: ['203.0.113.81', '203.0.113.82', '10.0.0.9'],
    setup(ctx) {
      const ds = events(ctx);
      const payloads = [
        'eyJ1c2VyIjoianNtaXRoIiwic3RhZ2UiOiJwYXlyb2xsLTIwMjYuemlwIiwic2VxIjoxfQ==',
        'eyJ1c2VyIjoianNtaXRoIiwic3RhZ2UiOiJwYXlyb2xsLTIwMjYuemlwIiwic2VxIjoyfQ==',
        'eyJ1c2VyIjoianNtaXRoIiwic3RhZ2UiOiJwYXlyb2xsLTIwMjYuemlwIiwic2VxIjozfQ==',
      ];
      for (let i = 0; i < 6; i++) {
        insertEvent(ctx.db, ds, { ts: 4_000_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.80', dst_port: 443, dst_host: 'telemetry-sync.example', method: 'GET', uri: `/collect?d=${payloads[i % 3]}`, status: 200 });
      }
      const hex = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';
      const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJqc21pdGgifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
      for (let i = 0; i < 4; i++) {
        insertEvent(ctx.db, ds, { ts: 4_001_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.81', dst_port: 443, dst_host: 'www.example.com', method: 'GET', uri: `/files/${hex}`, status: 200 });
        insertEvent(ctx.db, ds, { ts: 4_002_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.81', dst_port: 443, dst_host: 'www.example.com', method: 'GET', uri: `/search?q=threat+hunting&token=${jwt}`, status: 200 });
        insertEvent(ctx.db, ds, { ts: 4_003_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.81', dst_port: 443, dst_host: 'www.example.com', method: 'GET', uri: '/assets/app.AbCdEf1234567890GhIjKlMnOpQrStUvWxYz0123456789-bundle.js', status: 200 });
        insertEvent(ctx.db, ds, { ts: 4_004_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.9', dst_port: 80, dst_host: 'internal-app', method: 'GET', uri: `/internal?d=${payloads[0]}`, status: 200 });
      }
      insertEvent(ctx.db, ds, { ts: 4_005_000, src_ip: '10.0.0.5', dst_ip: '203.0.113.82', dst_port: 443, dst_host: 'oneoff.example', method: 'GET', uri: `/once?d=${payloads[0]}`, status: 200 });
    },
  },
  {
    hunt: 'fast-flux',
    explanation: 'A domain returns rotating A records while a benign CDN domain keeps a stable set.',
    adversarial: ['flux.evil-c2.net'],
    benign: ['cdn.example.com'],
    setup(ctx) {
      const ds = events(ctx);
      const ts = 1_760_000_000_000;
      for (let i = 0; i < 4; i++) insertEvent(ctx.db, ds, { ts: ts + i * 1000, src_ip: '10.0.0.5', dst_host: 'flux.evil-c2.net', qtype: 'A', rcode: 'NOERROR', dns_answers: JSON.stringify(['1.2.3.4', '5.6.7.8']) });
      for (let i = 0; i < 4; i++) insertEvent(ctx.db, ds, { ts: ts + 4000 + i * 1000, src_ip: '10.0.0.5', dst_host: 'flux.evil-c2.net', qtype: 'A', rcode: 'NOERROR', dns_answers: JSON.stringify(['9.10.11.12', '13.14.15.16']) });
      for (let i = 0; i < 8; i++) insertEvent(ctx.db, ds, { ts: ts + i * 1000, src_ip: '10.0.0.9', dst_host: 'cdn.example.com', qtype: 'A', rcode: 'NOERROR', dns_answers: JSON.stringify(['101.1.1.1', '102.2.2.2', '103.3.3.3', '104.4.4.4']) });
    },
  },
  {
    hunt: 'misconfig',
    explanation: 'An internal host bypasses the resolver by querying public DNS directly; the internal resolver is normal.',
    adversarial: ['10.0.0.5'],
    benign: ['10.0.0.2'],
    setup(ctx) {
      const ds = events(ctx);
      insertEvent(ctx.db, ds, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '8.8.8.8', dst_port: 53, proto: 'udp', bytes_sent: 60, bytes_recv: 120 });
      insertEvent(ctx.db, ds, { ts: 1001, src_ip: '10.0.0.5', dst_ip: '1.1.1.1', dst_port: 53, proto: 'udp', bytes_sent: 60, bytes_recv: 120 });
      insertEvent(ctx.db, ds, { ts: 1002, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 53, proto: 'udp', bytes_sent: 60, bytes_recv: 120 });
      insertEvent(ctx.db, ds, { ts: 1003, src_ip: '10.0.0.2', dst_ip: '8.8.8.8', dst_port: 53, proto: 'udp', bytes_sent: 60, bytes_recv: 120 });
    },
  },
  {
    hunt: 'intel',
    explanation: 'A host contacts an indicator-listed domain; benign traffic is unrelated.',
    adversarial: ['c2.evil.com'],
    benign: ['10.0.0.6'],
    setup(ctx) {
      const ds = events(ctx);
      insertEvent(ctx.db, ds, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '198.51.100.7', dst_port: 443, proto: 'tcp', dst_host: 'c2.evil.com.' });
      insertEvent(ctx.db, ds, { ts: 2000, src_ip: '10.0.0.6', dst_ip: '198.51.100.7', dst_port: 443, proto: 'tcp', dst_host: 'safe.test' });
      addIntel(ctx.db, ctx.tenant, { value: 'evil.com' });
    },
  },
  {
    hunt: 'coverage',
    explanation: 'One internal range generates traffic but no DNS lookups; another generates both.',
    adversarial: ['10.1.1.0/24'],
    benign: ['10.2.2.0/24'],
    setup(ctx) {
      const ds = events(ctx);
      insertEvent(ctx.db, ds, { ts: 1000, src_ip: '10.1.1.5', dst_ip: '203.0.113.9', dst_port: 443, proto: 'tcp' });
      insertEvent(ctx.db, ds, { ts: 1001, src_ip: '10.1.1.5', dst_ip: '10.1.1.9', dst_port: 445, proto: 'tcp' });
      insertEvent(ctx.db, ds, { ts: 2000, src_ip: '10.2.2.5', dst_ip: '203.0.113.9', dst_port: 443, proto: 'tcp' });
      insertEvent(ctx.db, ds, { ts: 2001, src_ip: '10.2.2.5', dst_host: 'portal.example.com', rcode: 0, qtype: 1 });
    },
  },
  {
    hunt: 'chokepoints',
    explanation: 'A subnet routes external fetches through one proxy; one direct-egress host does not make the subnet a funnel.',
    adversarial: ['10.1.1.0/24'],
    benign: ['10.1.1.8'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 1; i <= 3; i++) insertEvent(ctx.db, ds, { ts: 1000 + i, src_ip: `10.1.1.${i}`, dst_ip: '10.1.0.1', dst_port: 3128, proto: 'tcp' });
      for (let i = 1; i <= 8; i++) insertEvent(ctx.db, ds, { ts: 2000 + i, src_ip: '10.1.0.1', dst_ip: `203.0.113.${i}`, dst_port: 443, proto: 'tcp' });
      insertEvent(ctx.db, ds, { ts: 2500, src_ip: '10.1.0.1', dst_host: 'portal.example.com', rcode: 'NOERROR', qtype: 'A' });
      insertEvent(ctx.db, ds, { ts: 3000, src_ip: '10.1.1.8', dst_ip: '203.0.113.9', dst_port: 443, proto: 'tcp' });
    },
  },
  {
    hunt: 'inventory',
    explanation: 'An internal host contacts an undeclared external IP; declared hosts and subnets are known.',
    adversarial: ['10.9.9.9'],
    benign: ['10.7.0.5'],
    setup(ctx) {
      importInventory(ctx.db, ctx.tenant, [
        ['Server Name', 'IP Address', 'Subnet', 'Site', 'Role'],
        ['srv01', '10.7.0.5', '', 'HQ', 'server'],
        ['branch net', '', '10.7.0.0/24', 'Branch', ''],
      ], {});
      const ds = events(ctx);
      insertEvent(ctx.db, ds, { ts: 1000, src_ip: '10.7.0.5', dst_ip: '10.9.9.9', dst_port: 443, proto: 'tcp' });
      insertEvent(ctx.db, ds, { ts: 1001, src_ip: '10.7.0.6', dst_ip: '10.7.0.5', dst_port: 445, proto: 'tcp' });
    },
  },
  {
    hunt: 'drift',
    explanation: 'A baseline week learns hosts and destinations; the following week introduces a new host and pair.',
    adversarial: ['10.9.9.9'],
    benign: ['10.7.0.2'],
    async setup(ctx) {
      const base = events(ctx, 'baseline-week');
      for (let i = 1; i <= 4; i++) insertEvent(ctx.db, base, { ts: Date.UTC(2026, 0, 5, 9 + i), src_ip: `10.7.0.${i}`, dst_ip: '10.7.0.9', dst_port: 443, proto: 'tcp', bytes_sent: 10, bytes_recv: 10 });
      insertEvent(ctx.db, base, { ts: Date.UTC(2026, 0, 5, 12), src_ip: '10.7.0.1', dst_ip: '203.0.113.1', dst_port: 443, proto: 'tcp', dst_host: 'Portal.Example.com' });
      for (let i = 0; i < 12; i++) insertEvent(ctx.db, base, { ts: Date.UTC(2026, 0, 5, 13, i), src_ip: '10.7.0.7', dst_ip: '10.7.0.9', dst_port: 445, proto: 'tcp', bytes_sent: 5, bytes_recv: 5 });
      for (let i = 0; i < 6; i++) insertEvent(ctx.db, base, { ts: Date.UTC(2026, 0, 5, 14, i), src_ip: '10.7.0.6', dst_ip: `10.8.0.${i + 1}`, dst_port: 80, proto: 'tcp' });
      await sleep(2);
      const subject = events(ctx, 'subject-week');
      insertEvent(ctx.db, subject, { ts: Date.UTC(2026, 0, 12, 10), src_ip: '10.9.9.9', dst_ip: '203.0.113.9', dst_port: 443, proto: 'tcp' });
      insertEvent(ctx.db, subject, { ts: Date.UTC(2026, 0, 12, 11), src_ip: '10.7.0.1', dst_ip: '10.9.9.9', dst_port: 445, proto: 'tcp' });
    },
  },
  {
    hunt: 'peers',
    explanation: 'A host sends and receives far more bytes than its declared peer group; baseline peers stay near the median.',
    adversarial: ['10.7.0.9'],
    benign: ['10.7.0.1'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 30; i++) for (const h of [1, 2, 3]) insertEvent(ctx.db, ds, { ts: Date.UTC(2026, 0, 12, 10, i), src_ip: `10.7.0.${h}`, dst_ip: '10.7.0.200', dst_port: 443, proto: 'tcp', bytes_sent: 100, bytes_recv: 100 });
      for (let i = 0; i < 40; i++) insertEvent(ctx.db, ds, { ts: Date.UTC(2026, 0, 12, 10, i), src_ip: '10.7.0.9', dst_ip: '10.7.0.200', dst_port: 443, proto: 'tcp', bytes_sent: 5000, bytes_recv: 5000 });
      addAsset(ctx, 'PC-01', '10.7.0.1', 'workstation', 'HQ');
      addAsset(ctx, 'PC-02', '10.7.0.2', 'workstation', 'HQ');
      addAsset(ctx, 'PC-03', '10.7.0.3', 'workstation', 'HQ');
      addAsset(ctx, 'PC-09', '10.7.0.9', 'workstation', 'HQ');
    },
  },
  {
    hunt: 'epochs',
    explanation: 'A host is active for two weeks then disappears; a new host appears in the latest week.',
    adversarial: ['10.7.0.5'],
    benign: ['10.7.0.100'],
    async setup(ctx) {
      for (let w = 0; w < 3; w++) {
        const ds = events(ctx, `week-${w}`);
        insertEvent(ctx.db, ds, w < 2 ? { ts: Date.UTC(2026, 0, 12 + w * 7, 10), src_ip: '10.7.0.5', dst_ip: '10.7.0.9', dst_port: 443, proto: 'tcp', bytes_sent: 100, bytes_recv: 100 } : { ts: Date.UTC(2026, 0, 27, 10), src_ip: '10.7.0.9', dst_ip: '10.7.0.100', dst_port: 443, proto: 'tcp', bytes_sent: 100, bytes_recv: 100 });
        if (w < 2) await sleep(2);
      }
      addAsset(ctx, 'OLDPC', '10.7.0.5', 'workstation', 'HQ');
    },
  },
  {
    hunt: 'ml-anomaly',
    explanation: 'An autoencoder trained on normal host traffic reconstructs one outlier host with high error.',
    adversarial: ['10.0.0.250'],
    benign: ['10.0.0.1'],
    params: { limit: '1' },
    golden: (findings) => findings.map((f) => ({ ip: (f as { ip: string }).ip })),
    async setup(ctx) {
      const ds = events(ctx);
      const base = 1_700_000_000_000;
      for (let h = 0; h < 30; h++) for (let i = 0; i < 20; i++) {
        insertEvent(ctx.db, ds, { ts: base + i * 3_600_000, src_ip: `10.0.${h}.${(h % 50) + 1}`, dst_ip: `93.184.216.${i % 8}`, dst_port: 443, proto: 'tcp', duration_ms: 500 + i, bytes_sent: 800, bytes_recv: 4000 });
      }
      for (let i = 0; i < 200; i++) {
        insertEvent(ctx.db, ds, { ts: base + (i % 4) * 3_600_000, src_ip: '10.0.0.250', dst_ip: `45.77.${i % 30}.${(i % 17) + 1}`, dst_port: 8443, proto: 'tcp', duration_ms: 100, bytes_sent: 500_000, bytes_recv: 100 });
      }
      await trainAutoencoder(ctx.db, ds, ctx.dbPath, ctx.tenant, 'events1', 12);
    },
  },
  {
    hunt: 'ml-lines',
    explanation: 'A token autoencoder trained on routine log lines flags one line with unusual tokens.',
    adversarial: ['unknown operand'],
    benign: ['action="accept"'],
    params: { limit: '1' },
    golden: (findings) => findings.map((f) => ({ line: (f as { line: string }).line })),
    async setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 20; i++) {
        insertEvent(ctx.db, ds, { raw_line: 'type="traffic" action="accept" srcip=10.0.0.1 dstip=198.51.100.1 policyid=1 msg="session started ok"' });
      }
      insertEvent(ctx.db, ds, { raw_line: 'type="traffic" action="deny" srcip=172.20.21.40 dstip=198.51.100.9 policyid=0 msg="unknown operand kernel rejection audit failure"' });
      await trainLineAutoencoder(ctx.db, ds, ctx.dbPath, ctx.tenant, 'events1', 15);
    },
  },
  {
    hunt: 'iso-forest',
    explanation: 'Isolation forest scores one high-volume host as a strong outlier against normal hosts.',
    adversarial: ['10.0.1.200'],
    benign: ['10.0.1.1'],
    params: { limit: '1' },
    setup(ctx) {
      const ds = events(ctx);
      const base = Date.parse('2026-10-31T10:00:00Z');
      for (let h = 0; h < 13; h++) for (let i = 0; i < 8; i++) {
        insertEvent(ctx.db, ds, { ts: base + i * 600_000, src_ip: `10.0.1.${h + 1}`, dst_ip: h % 2 ? '10.0.0.2' : '10.0.0.3', dst_port: 443, proto: 'tcp', duration_ms: 500 + i * 10, bytes_sent: 800, bytes_recv: 4000 });
      }
      for (let i = 0; i < 120; i++) {
        insertEvent(ctx.db, ds, { ts: base + i * 60_000, src_ip: '10.0.1.200', dst_ip: `45.77.${i % 25}.${(i % 13) + 1}`, dst_port: 8443, proto: 'tcp', duration_ms: 100, bytes_sent: 500_000, bytes_recv: 100 });
      }
    },
  },
  {
    hunt: 'ensemble',
    explanation: 'An ensemble run over a host with strong exfiltration behavior surfaces that host as a high-scoring row.',
    adversarial: ['10.0.0.5'],
    benign: ['10.0.0.6'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 5; i++) insertEvent(ctx.db, ds, { ts: 1000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '198.51.100.20', dst_port: 443, proto: 'tcp', bytes_sent: 2_000_000, bytes_recv: 50_000 });
      for (let i = 0; i < 10; i++) insertEvent(ctx.db, ds, { ts: 2000 + i * 1000, src_ip: '10.0.0.6', dst_ip: '198.51.100.21', dst_port: 443, proto: 'tcp', bytes_sent: 100_000, bytes_recv: 20_000_000 });
    },
  },
  {
    hunt: 'deny-spike',
    explanation: 'A scanning host is denied across many ports in a burst; benign allowed web traffic is ignored.',
    adversarial: ['10.0.0.66'],
    benign: ['10.0.0.5'],
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 25; i++) insertEvent(ctx.db, ds, { ts: 10_000 + i * 1000, src_ip: '10.0.0.66', dst_ip: '203.0.113.50', dst_port: 20 + (i % 10), proto: 'tcp', action: 'deny' });
      for (let i = 0; i < 25; i++) insertEvent(ctx.db, ds, { ts: 20_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.51', dst_port: 443, proto: 'tcp', action: 'allow' });
    },
  },
  {
    hunt: 'exfil-app',
    explanation: 'A host uploads 30 MB versus 1 MB received to an external host over allowed SSL; small uploads and denied bulk are ignored.',
    adversarial: ['10.0.0.66'],
    benign: ['10.0.0.5'],
    setup(ctx) {
      const ds = events(ctx);
      insertEvent(ctx.db, ds, { ts: 1000, src_ip: '10.0.0.66', dst_ip: '203.0.113.50', dst_port: 443, proto: 'tcp', action: 'allow', app: 'ssl', bytes_sent: 30_000_000, bytes_recv: 1_000_000, duration_ms: 5000 });
      insertEvent(ctx.db, ds, { ts: 2000, src_ip: '10.0.0.5', dst_ip: '203.0.113.51', dst_port: 443, proto: 'tcp', action: 'allow', app: 'ssl', bytes_sent: 500_000, bytes_recv: 100_000, duration_ms: 1000 });
      insertEvent(ctx.db, ds, { ts: 3000, src_ip: '10.0.0.7', dst_ip: '203.0.113.52', dst_port: 443, proto: 'tcp', action: 'deny', app: 'ssl', bytes_sent: 30_000_000, bytes_recv: 0, duration_ms: 500 });
    },
  },
  {
    hunt: 'policy-anomaly',
    explanation: 'A rule never seen in the tenant earlier window is flagged as new; a rule seen in both windows is ignored.',
    adversarial: ['secret-egress'],
    benign: ['allow-web'],
    params: { limit: '1' },
    setup(ctx) {
      const prev = events(ctx, 'events0');
      insertEvent(ctx.db, prev, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 443, proto: 'tcp', action: 'allow', rule_id: '1', rule_name: 'allow-web', src_zone: 'inside', dst_zone: 'outside' });
      const ds = events(ctx, 'events1');
      insertEvent(ctx.db, ds, { ts: 2000, src_ip: '10.0.0.5', dst_ip: '203.0.113.51', dst_port: 443, proto: 'tcp', action: 'allow', rule_id: '1', rule_name: 'allow-web', src_zone: 'inside', dst_zone: 'outside' });
      insertEvent(ctx.db, ds, { ts: 3000, src_ip: '10.0.0.66', dst_ip: '203.0.113.52', dst_port: 8443, proto: 'tcp', action: 'allow', rule_id: '77', rule_name: 'secret-egress', src_zone: 'inside', dst_zone: 'outside' });
    },
  },
  {
    hunt: 'smb-lateral',
    explanation: 'A source touching three internal SMB targets and writing to ADMIN$ is flagged; a single SMB print-share hit stays quiet.',
    adversarial: ['10.0.0.77'],
    benign: ['10.0.0.5'],
    params: { limit: '1' },
    setup(ctx) {
      const ds = events(ctx);
      for (const dst of ['10.0.0.21', '10.0.0.22', '10.0.0.23']) {
        insertEvent(ctx.db, ds, { ts: 1000, src_ip: '10.0.0.77', dst_ip: dst, dst_port: 445, proto: 'tcp', action: 'SMB_FILE_OPEN', app: 'smb' });
      }
      insertEvent(ctx.db, ds, { ts: 1100, src_ip: '10.0.0.77', dst_ip: '10.0.0.21', dst_port: 445, proto: 'tcp', action: 'SMB_FILE_WRITE', app: 'smb', file_name: '\\\\filesrv\\ADMIN$\\payload.bin' });
      insertEvent(ctx.db, ds, { ts: 2000, src_ip: '10.0.0.5', dst_ip: '10.0.0.30', dst_port: 445, proto: 'tcp', action: 'SMB_FILE_OPEN', app: 'smb', file_name: '\\\\print01\\PRINT$\\job.doc' });
    },
  },
  {
    hunt: 'network-auth',
    explanation: 'A source/user pair with 15 Kerberos and NTLM failures is flagged; one benign failure stays quiet.',
    adversarial: ['10.0.0.88', 'jsmith'],
    benign: ['10.0.0.5'],
    params: { limit: '1' },
    setup(ctx) {
      const ds = events(ctx);
      for (let i = 0; i < 15; i++) {
        insertEvent(ctx.db, ds, { ts: 1000 + i, src_ip: '10.0.0.88', dst_ip: i % 2 ? '10.0.0.20' : '10.0.0.21', dst_port: 88, proto: 'udp', app: i % 3 ? 'kerberos' : 'ntlm', auth_result: 'fail', user_name: 'jsmith', error_msg: 'KDC_ERR_PREAUTH_FAILED' });
      }
      insertEvent(ctx.db, ds, { ts: 2000, src_ip: '10.0.0.5', dst_ip: '10.0.0.20', dst_port: 88, proto: 'udp', app: 'kerberos', auth_result: 'fail', user_name: 'bob', error_msg: 'KDC_ERR_PREAUTH_FAILED' });
    },
  },
  {
    hunt: 'file-intel',
    explanation: 'A transferred file whose SHA-256 matches a known-bad tenant indicator is flagged; an unlisted file stays quiet.',
    adversarial: ['dropper.exe'],
    benign: ['10.0.0.5'],
    params: { limit: '1' },
    setup(ctx) {
      const hash = 'a'.repeat(64);
      addIntel(ctx.db, ctx.tenant, { value: hash, note: 'known dropper' });
      const ds = events(ctx);
      insertEvent(ctx.db, ds, { ts: 1000, src_ip: '10.0.0.66', dst_ip: '203.0.113.50', dst_port: 443, proto: 'tcp', action: 'allow', file_hash: hash, file_name: 'dropper.exe' });
      insertEvent(ctx.db, ds, { ts: 2000, src_ip: '10.0.0.5', dst_ip: '203.0.113.51', dst_port: 443, proto: 'tcp', action: 'allow', file_hash: 'e'.repeat(64), file_name: 'report.pdf' });
    },
  },
  {
    hunt: 'tls-anomaly',
    explanation: 'An external TLS session with an invalid certificate and SNI mismatch is flagged; a valid external certificate stays quiet.',
    adversarial: ['203.0.113.99'],
    benign: ['203.0.113.20'],
    params: { limit: '1' },
    setup(ctx) {
      const ds = events(ctx);
      insertEvent(ctx.db, ds, { ts: 1000, src_ip: '10.0.0.66', dst_ip: '203.0.113.99', dst_host: 'bad.example', dst_port: 443, proto: 'tcp', app: 'ssl', tls_validation: 'invalid', tls_sni_match: 0, tls_version: 'TLSv12', tls_cert_issuer: 'CN=Untrusted', tls_cert_subject: 'CN=bad.example' });
      insertEvent(ctx.db, ds, { ts: 2000, src_ip: '10.0.0.5', dst_ip: '203.0.113.20', dst_host: 'good.example', dst_port: 443, proto: 'tcp', app: 'ssl', tls_validation: 'ok', tls_sni_match: 1, tls_version: 'TLSv13', tls_cert_issuer: 'CN=Good CA', tls_cert_subject: 'CN=good.example' });
    },
  },
];
