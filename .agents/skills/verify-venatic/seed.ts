// Seed a fixture db for verify-venatic: known signals, deterministic results.
// Run: npx tsx .agents/skills/verify-venatic/seed.ts   (prints the temp dir)
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset, HostWriter, EventWriter, refreshRowCount } from '../../../src/store.js';

const dir = mkdtempSync(join(tmpdir(), 'th-verify-'));
const db = openDb(join(dir, 'verify.db'));

// dns baselines: week1 -> week2 diff must be added=1 removed=1 changed=1
const week1 = createDataset(db, 'acme', 'week1');
const w1 = new HostWriter(db, week1.id);
for (const [h, c] of [['alpha.com', 10], ['beta.com', 5]] as [string, number][]) w1.add(h, c);
w1.flush();
refreshRowCount(db, week1.id);

const week2 = createDataset(db, 'acme', 'week2');
const w2 = new HostWriter(db, week2.id);
for (const [h, c] of [['alpha.com', 30], ['new-c2.evil.net', 99]] as [string, number][]) w2.add(h, c);
w2.flush();
refreshRowCount(db, week2.id);

// events: 45-conn beacon at 60s (alternating 500ms jitter) + one 2h connection
const ev = createDataset(db, 'acme', 'zeek-test', 'events');
const ew = new EventWriter(db, ev.id);
const start = Date.parse('2026-10-31T10:00:00Z');
for (let i = 0; i < 45; i++) {
  ew.add({ ts: start + i * 60000 + (i % 2) * 500, src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 443, proto: 'tcp', duration_ms: 100, bytes_sent: 500, bytes_recv: 5000 });
}
ew.add({ ts: start, src_ip: '10.0.0.9', dst_ip: '10.0.0.2', dst_port: 22, proto: 'tcp', duration_ms: 7200000, bytes_sent: 1, bytes_recv: 1 });
ew.flush();
// note: events datasets get row_count from the ingest path; direct seeding leaves it 0

// ml-gui: training needs >= 30 hosts with source IPs
const mlEv = createDataset(db, 'ml-gui', 'ml-events', 'events');
const mw = new EventWriter(db, mlEv.id);
for (let i = 0; i < 30; i++) {
  mw.add({ ts: start + i * 60000, src_ip: `10.1.0.${i + 1}`, dst_ip: '10.1.9.1', dst_port: 443, proto: 'tcp', duration_ms: 100, bytes_sent: 500, bytes_recv: 5000 });
}
mw.flush();

db.close();
console.log(`seeded ${dir}`);
