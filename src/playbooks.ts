// Tenant hunt playbooks: ordered steps over existing hunts, saved views, thresholds and notes,
// with per-dataset resume progress and a run-manifest-backed JSON export/import format.
import type { DatabaseSync } from 'node:sqlite';
import { getHunt, THRESHOLD_HUNTS } from './huntcatalog.js';
import { listSavedQueries } from './book.js';
import { buildPlaybookManifest, type RunManifest } from './evidence.js';

export interface PlaybookStep {
  hunt: string;
  view?: string;
  minScore?: number;
  note?: string;
}

export interface Playbook {
  id: number;
  tenant: string;
  name: string;
  steps: PlaybookStep[];
  createdAt: string;
  updatedAt: string;
  progress: PlaybookProgress[];
}

export interface PlaybookInput {
  id?: number;
  name: string;
  steps: unknown;
}

export interface PlaybookProgress {
  datasetLabel: string;
  stepIndex: number;
  completed: boolean;
  updatedAt: string;
}

export interface PlaybookExport {
  schema: 'venatic.playbook.v1';
  generatedAt: string;
  tool: { name: string; version: string };
  playbook: { name: string; steps: PlaybookStep[] };
  manifest: RunManifest;
}

export const PLAYBOOK_SCHEMA = 'venatic.playbook.v1';
export const MAX_PLAYBOOK_STEPS = 50;

const HUNT_RE = /^[a-z0-9][a-z0-9_-]*$/;

function ensureSchema(db: DatabaseSync): void {
  db.exec(`CREATE TABLE IF NOT EXISTS playbooks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant TEXT NOT NULL,
    name TEXT NOT NULL,
    steps_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`);
  db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_playbooks_name ON playbooks(tenant, name COLLATE NOCASE)');
  db.exec(`CREATE TABLE IF NOT EXISTS playbook_progress (
    tenant TEXT NOT NULL,
    playbook_id INTEGER NOT NULL,
    dataset_label TEXT NOT NULL,
    step_index INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant, playbook_id, dataset_label)
  )`);
}

function cleanTenant(tenant: string): string {
  const t = (tenant ?? '').trim();
  if (!t) throw new Error('tenant is required');
  return t;
}

function cleanName(value: unknown): string {
  const name = String(value ?? '').trim();
  if (!name) throw new Error('playbook name is required');
  if (name.length > 80) throw new Error('playbook name is too long (max 80 characters)');
  return name;
}

function cleanDatasetLabel(value: unknown): string {
  const label = String(value ?? '').trim();
  if (!label) throw new Error('datasetLabel is required');
  if (label.length > 200) throw new Error('datasetLabel is too long (max 200 characters)');
  return label;
}

function cleanStep(raw: unknown, index: number): PlaybookStep {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new Error(`step ${index + 1} must be an object`);
  const s = raw as Record<string, unknown>;
  const hunt = String(s.hunt ?? '').trim().toLowerCase();
  if (!hunt) throw new Error(`step ${index + 1}: hunt is required`);
  if (!HUNT_RE.test(hunt) || !getHunt(hunt)) throw new Error(`step ${index + 1}: unknown hunt '${hunt}'`);
  const step: PlaybookStep = { hunt };
  if (s.view !== undefined && s.view !== null) {
    const view = String(s.view).trim();
    if (view.length > 80) throw new Error(`step ${index + 1}: view is too long (max 80 characters)`);
    if (view) step.view = view;
  }
  if (s.minScore !== undefined && s.minScore !== null && s.minScore !== '') {
    const minScore = typeof s.minScore === 'number' ? s.minScore : Number(s.minScore);
    if (!Number.isInteger(minScore) || minScore < 0 || minScore > 100) {
      throw new Error(`step ${index + 1}: minScore must be an integer between 0 and 100`);
    }
    if (!(THRESHOLD_HUNTS as readonly string[]).includes(hunt)) {
      throw new Error(`step ${index + 1}: hunt '${hunt}' has no numeric score (thresholds apply to scored hunts: ${THRESHOLD_HUNTS.join(', ')})`);
    }
    step.minScore = minScore;
  }
  if (s.note !== undefined && s.note !== null) {
    const note = String(s.note).trim();
    if (note.length > 500) throw new Error(`step ${index + 1}: note is too long (max 500 characters)`);
    if (note) step.note = note;
  }
  return step;
}

function cleanSteps(raw: unknown): PlaybookStep[] {
  if (!Array.isArray(raw)) throw new Error('steps must be an array');
  if (raw.length === 0) throw new Error('a playbook needs at least one step');
  if (raw.length > MAX_PLAYBOOK_STEPS) throw new Error(`a playbook allows at most ${MAX_PLAYBOOK_STEPS} steps`);
  return raw.map((s, i) => cleanStep(s, i));
}

function checkViewConflicts(db: DatabaseSync, tenant: string, steps: PlaybookStep[]): void {
  const views = listSavedQueries(db, tenant);
  for (let i = 0; i < steps.length; i++) {
    const step = steps[i];
    if (!step.view) continue;
    const view = views.find((v) => v.name.toLowerCase() === step.view!.toLowerCase());
    if (view && view.detector !== 'all' && view.detector !== step.hunt) {
      throw new Error(`step ${i + 1}: saved view '${view.name}' filters detector '${view.detector}', which conflicts with hunt '${step.hunt}' (save the view with detector 'all' or '${step.hunt}')`);
    }
  }
}

function rowToProgress(row: Record<string, unknown>, stepCount: number): PlaybookProgress {
  const stored = Math.max(0, Number(row.stepIndex) || 0);
  const stepIndex = Math.min(stored, stepCount);
  return {
    datasetLabel: String(row.datasetLabel),
    stepIndex,
    completed: stepIndex >= stepCount,
    updatedAt: String(row.updatedAt),
  };
}

function progressFor(db: DatabaseSync, tenant: string, playbookId: number, stepCount: number): PlaybookProgress[] {
  const rows = db
    .prepare('SELECT dataset_label AS datasetLabel, step_index AS stepIndex, updated_at AS updatedAt FROM playbook_progress WHERE tenant = ? AND playbook_id = ? ORDER BY dataset_label')
    .all(tenant, playbookId) as Record<string, unknown>[];
  return rows.map((r) => rowToProgress(r, stepCount));
}

function rowToPlaybook(db: DatabaseSync, row: Record<string, unknown>): Playbook {
  const steps = JSON.parse(String(row.stepsJson)) as PlaybookStep[];
  const id = Number(row.id);
  return {
    id,
    tenant: String(row.tenant),
    name: String(row.name),
    steps,
    createdAt: String(row.createdAt),
    updatedAt: String(row.updatedAt),
    progress: progressFor(db, String(row.tenant), id, steps.length),
  };
}

export function listPlaybooks(db: DatabaseSync, tenant: string): Playbook[] {
  ensureSchema(db);
  const t = cleanTenant(tenant);
  const rows = db
    .prepare('SELECT id, tenant, name, steps_json AS stepsJson, created_at AS createdAt, updated_at AS updatedAt FROM playbooks WHERE tenant = ? ORDER BY name COLLATE NOCASE, id')
    .all(t) as Record<string, unknown>[];
  return rows.map((r) => rowToPlaybook(db, r));
}

export function getPlaybook(db: DatabaseSync, tenant: string, id: number): Playbook | undefined {
  ensureSchema(db);
  const t = cleanTenant(tenant);
  if (!Number.isInteger(id) || id <= 0) throw new Error('id must be a positive integer');
  const row = db
    .prepare('SELECT id, tenant, name, steps_json AS stepsJson, created_at AS createdAt, updated_at AS updatedAt FROM playbooks WHERE id = ? AND tenant = ?')
    .get(id, t) as Record<string, unknown> | undefined;
  return row ? rowToPlaybook(db, row) : undefined;
}

export function savePlaybook(db: DatabaseSync, tenant: string, input: PlaybookInput): Playbook {
  ensureSchema(db);
  const t = cleanTenant(tenant);
  const name = cleanName(input.name);
  const steps = cleanSteps(input.steps);
  checkViewConflicts(db, t, steps);
  const json = JSON.stringify(steps);
  const byName = db
    .prepare('SELECT id FROM playbooks WHERE tenant = ? AND name = ? COLLATE NOCASE')
    .get(t, name) as { id: number } | undefined;
  let targetId: number | undefined;
  if (input.id !== undefined && input.id !== null) {
    if (!Number.isInteger(input.id) || input.id <= 0) throw new Error('id must be a positive integer');
    const own = getPlaybook(db, t, input.id);
    if (!own) throw new Error(`no playbook #${input.id}`);
    if (byName && Number(byName.id) !== input.id) throw new Error(`playbook name '${name}' is already used by #${byName.id}`);
    targetId = input.id;
  } else if (byName) {
    targetId = Number(byName.id);
  }
  if (targetId !== undefined) {
    db.prepare("UPDATE playbooks SET name = ?, steps_json = ?, updated_at = datetime('now') WHERE id = ? AND tenant = ?").run(name, json, targetId, t);
    return getPlaybook(db, t, targetId)!;
  }
  const res = db
    .prepare("INSERT INTO playbooks (tenant, name, steps_json, created_at, updated_at) VALUES (?, ?, ?, datetime('now'), datetime('now'))")
    .run(t, name, json);
  return getPlaybook(db, t, Number(res.lastInsertRowid))!;
}

export function removePlaybook(db: DatabaseSync, tenant: string, id: number): boolean {
  ensureSchema(db);
  const t = cleanTenant(tenant);
  if (!Number.isInteger(id) || id <= 0) throw new Error('id must be a positive integer');
  const res = db.prepare('DELETE FROM playbooks WHERE id = ? AND tenant = ?').run(id, t);
  if (Number(res.changes) > 0) db.prepare('DELETE FROM playbook_progress WHERE tenant = ? AND playbook_id = ?').run(t, id);
  return Number(res.changes) > 0;
}

export function savePlaybookProgress(db: DatabaseSync, tenant: string, id: number, datasetLabel: string, stepIndex: number): PlaybookProgress {
  ensureSchema(db);
  const t = cleanTenant(tenant);
  const playbook = getPlaybook(db, t, id);
  if (!playbook) throw new Error(`no playbook #${id}`);
  const label = cleanDatasetLabel(datasetLabel);
  if (!Number.isInteger(stepIndex) || stepIndex < 0 || stepIndex > playbook.steps.length) {
    throw new Error(`stepIndex must be an integer between 0 and ${playbook.steps.length}`);
  }
  db.prepare(`INSERT INTO playbook_progress (tenant, playbook_id, dataset_label, step_index, updated_at)
    VALUES (?, ?, ?, ?, datetime('now'))
    ON CONFLICT(tenant, playbook_id, dataset_label) DO UPDATE SET step_index = excluded.step_index, updated_at = datetime('now')`)
    .run(t, id, label, stepIndex);
  const row = db
    .prepare('SELECT dataset_label AS datasetLabel, step_index AS stepIndex, updated_at AS updatedAt FROM playbook_progress WHERE tenant = ? AND playbook_id = ? AND dataset_label = ?')
    .get(t, id, label) as Record<string, unknown>;
  return rowToProgress(row, playbook.steps.length);
}

export function exportPlaybook(db: DatabaseSync, tenant: string, id: number, label?: string | null): PlaybookExport {
  const t = cleanTenant(tenant);
  const playbook = getPlaybook(db, t, id);
  if (!playbook) throw new Error(`no playbook #${id}`);
  const manifest = buildPlaybookManifest(db, t, label ?? null, { name: playbook.name, steps: playbook.steps });
  return {
    schema: PLAYBOOK_SCHEMA,
    generatedAt: manifest.generatedAt,
    tool: manifest.tool,
    playbook: { name: playbook.name, steps: playbook.steps },
    manifest,
  };
}

export function importPlaybook(db: DatabaseSync, tenant: string, doc: unknown): Playbook {
  const t = cleanTenant(tenant);
  if (doc === null || typeof doc !== 'object' || Array.isArray(doc)) throw new Error('playbook document must be a JSON object');
  const d = doc as Record<string, unknown>;
  let playbook: unknown;
  if (d.schema === PLAYBOOK_SCHEMA) {
    if (d.manifest !== undefined) {
      const m = d.manifest;
      if (m === null || typeof m !== 'object' || Array.isArray(m) || (m as Record<string, unknown>).schema !== 'venatic.run.v1') {
        throw new Error('manifest must be a venatic.run.v1 run manifest');
      }
    }
    playbook = d.playbook;
  } else if (d.schema === 'venatic.run.v1') {
    playbook = d.playbook;
  } else {
    throw new Error(`unsupported playbook document schema '${String(d.schema ?? '')}' (expected ${PLAYBOOK_SCHEMA} or venatic.run.v1)`);
  }
  if (playbook === null || typeof playbook !== 'object' || Array.isArray(playbook)) throw new Error('playbook object is required');
  const p = playbook as Record<string, unknown>;
  return savePlaybook(db, t, { name: typeof p.name === 'string' ? p.name : '', steps: p.steps });
}

export function playbookFilename(tenant: string, name: string): string {
  const slug = (s: string) => s.replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80) || 'playbook';
  return `venatic-playbook-${slug(tenant)}-${slug(name)}.json`;
}
