import type { DatabaseSync } from 'node:sqlite';
import { createDataset, deleteDataset, getDataset, EventWriter } from './store.js';

export const SAMPLE_LABEL = 'sample-events';

/** deterministic synthetic events: a clear beacon plus one long connection, ready for a first hunt. */
export function seedSampleDataset(db: DatabaseSync, tenant: string, replace = false): { label: string; rows: number; summary: string[] } {
  const existing = getDataset(db, tenant, SAMPLE_LABEL);
  if (existing && !replace) {
    throw new Error(`dataset '${SAMPLE_LABEL}' already exists for tenant '${tenant}' - enable replace to overwrite it`);
  }
  if (existing) deleteDataset(db, existing.id);
  const ds = createDataset(db, tenant, SAMPLE_LABEL, 'events');
  const w = new EventWriter(db, ds.id);
  const start = Date.parse('2026-10-31T10:00:00Z');
  for (let i = 0; i < 45; i++) {
    w.add({
      ts: start + i * 60000 + (i % 2) * 500,
      src_ip: '10.0.0.5',
      dst_ip: '203.0.113.66',
      dst_port: 443,
      proto: 'tcp',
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
    duration_ms: 7200000,
    bytes_sent: 500000,
    bytes_recv: 50000,
    raw_line: 'sample long connection',
  });
  w.flush();
  db.prepare('UPDATE datasets SET row_count = ? WHERE id = ?').run(w.rowsSeen, ds.id);
  return {
    label: SAMPLE_LABEL,
    rows: w.rowsSeen,
    summary: [
      'synthetic sample data: 45 periodic connections to 203.0.113.66:443 plus one long connection to 198.51.100.20:8443',
      'safe to remove; contains no real host or customer data',
    ],
  };
}
