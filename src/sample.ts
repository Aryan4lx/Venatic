import type { DatabaseSync } from 'node:sqlite';
import { createDataset, deleteDataset, getDataset, HostWriter, listDatasets, EventWriter } from './store.js';

export const SAMPLE_LABEL = 'sample-events';
export const DEMO_TENANT = 'demo';

function writeSampleEvents(db: DatabaseSync, tenant: string, label: string): number {
  const ds = createDataset(db, tenant, label, 'events');
  const w = new EventWriter(db, ds.id);
  const start = Date.parse('2026-10-31T10:00:00Z');
  for (let i = 0; i < 45; i++) {
    w.add({
      ts: start + i * 60000 + (i % 2) * 500,
      src_ip: '10.0.0.5',
      dst_ip: '203.0.113.66',
      dst_port: 443,
      proto: 'tcp',
      action: i % 5 === 0 ? 'deny' : 'allow',
      app: 'ssl',
      rule_id: i % 5 === 0 ? '10' : '20',
      rule_name: i % 5 === 0 ? 'default-deny' : 'allow-outbound',
      duration_ms: 100,
      bytes_sent: 500,
      bytes_recv: 5000,
      raw_line: i === 0 ? 'type=traffic action=accept srcip=10.0.0.5 dstip=203.0.113.66 msg="sample beacon"' : undefined,
    });
  }
  w.add({
    ts: start,
    src_ip: '10.0.0.9',
    dst_ip: '198.51.100.20',
    dst_port: 8443,
    proto: 'tcp',
    action: 'allow',
    app: 'ssl',
    rule_id: '20',
    rule_name: 'allow-outbound',
    duration_ms: 7200000,
    bytes_sent: 500000,
    bytes_recv: 50000,
    raw_line: 'sample long connection',
  });
  w.flush();
  db.prepare('UPDATE datasets SET row_count = ? WHERE id = ?').run(w.rowsSeen, ds.id);
  return w.rowsSeen;
}

function writeDnsBaseline(db: DatabaseSync, tenant: string, label: string, hosts: [string, number][]): number {
  const ds = createDataset(db, tenant, label, 'dns');
  const w = new HostWriter(db, ds.id);
  for (const [host, count] of hosts) w.add(host, count);
  w.flush();
  db.prepare('UPDATE datasets SET row_count = ? WHERE id = ?').run(w.rowsSeen, ds.id);
  return w.rowsSeen;
}

/** deterministic synthetic events: a clear beacon plus one long connection, ready for a first hunt. */
export function seedSampleDataset(db: DatabaseSync, tenant: string, replace = false): { label: string; rows: number; summary: string[] } {
  const existing = getDataset(db, tenant, SAMPLE_LABEL);
  if (existing && !replace) {
    throw new Error(`dataset '${SAMPLE_LABEL}' already exists for tenant '${tenant}' - enable replace to overwrite it`);
  }
  if (existing) deleteDataset(db, existing.id);
  const rows = writeSampleEvents(db, tenant, SAMPLE_LABEL);
  return {
    label: SAMPLE_LABEL,
    rows,
    summary: [
      'synthetic sample data: 45 periodic connections to 203.0.113.66:443 plus one long connection to 198.51.100.20:8443',
      'safe to remove; contains no real host or customer data',
    ],
  };
}

export interface DemoDataset { label: string; kind: string; rows: number }

export interface DemoResult { tenant: string; datasets: DemoDataset[]; rows: number; summary: string[] }

/** deterministic offline demo tenant: events for hunts/triage plus two DNS windows for baseline diff. */
export function seedDemoTenant(db: DatabaseSync, replace = false): DemoResult {
  const existing = listDatasets(db, DEMO_TENANT);
  if (existing.length && !replace) {
    throw new Error(`demo tenant '${DEMO_TENANT}' already has datasets - enable replace to reset them`);
  }
  for (const ds of existing) deleteDataset(db, ds.id);

  const datasets: DemoDataset[] = [
    { label: 'demo-events', kind: 'events', rows: writeSampleEvents(db, DEMO_TENANT, 'demo-events') },
    {
      label: 'demo-dns-week1',
      kind: 'dns',
      rows: writeDnsBaseline(db, DEMO_TENANT, 'demo-dns-week1', [['alpha.example', 10], ['beta.example', 16], ['shared.example', 5]]),
    },
    {
      label: 'demo-dns-week2',
      kind: 'dns',
      rows: writeDnsBaseline(db, DEMO_TENANT, 'demo-dns-week2', [['alpha.example', 30], ['shared.example', 5], ['gamma.example', 99]]),
    },
  ];
  return {
    tenant: DEMO_TENANT,
    datasets,
    rows: datasets.reduce((n, d) => n + d.rows, 0),
    summary: [
      'synthetic demo tenant: demo-events (beacon + long connection), demo-dns-week1 and demo-dns-week2 for baseline diff',
      'safe to remove; contains no real host or customer data',
    ],
  };
}
