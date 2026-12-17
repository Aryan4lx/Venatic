// Analyst hunting book: persistent notes on findings and saved triage queue views.
import type { DatabaseSync } from 'node:sqlite';

export interface BookNote {
  id: number;
  tenant: string;
  hunt: string;
  subject: string;
  detail: string;
  note: string;
  createdAt: string;
  updatedAt: string;
}

export interface NoteInput {
  hunt: string;
  subject: string;
  detail?: string;
  note: string;
}

export interface SavedQuery {
  id: number;
  tenant: string;
  name: string;
  sev: string;
  detector: string;
  sort: string;
  search: string;
  grouped: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface SavedQueryInput {
  name: string;
  sev?: string;
  detector?: string;
  sort?: string;
  search?: string;
  grouped?: boolean;
}

export interface Book {
  notes: BookNote[];
  queries: SavedQuery[];
}

const HUNT_RE = /^[a-z0-9][a-z0-9_-]*$/;
const SEV_LEVELS = new Set(['all', 'high', 'medium', 'low']);
const SORTS = new Set(['score', 'subject', 'detector']);

function ensureSchema(db: DatabaseSync): void {
  db.exec(`CREATE TABLE IF NOT EXISTS book_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant TEXT NOT NULL,
    hunt TEXT NOT NULL,
    subject TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(tenant, hunt, subject)
  )`);
  db.exec(`CREATE TABLE IF NOT EXISTS saved_queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant TEXT NOT NULL,
    name TEXT NOT NULL,
    sev TEXT NOT NULL DEFAULT 'all',
    detector TEXT NOT NULL DEFAULT 'all',
    sort TEXT NOT NULL DEFAULT 'score',
    search TEXT NOT NULL DEFAULT '',
    grouped INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`);
  db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_saved_queries_name ON saved_queries(tenant, name COLLATE NOCASE)');
}

function rowToNote(row: Record<string, unknown>): BookNote {
  return {
    id: Number(row.id),
    tenant: String(row.tenant),
    hunt: String(row.hunt),
    subject: String(row.subject),
    detail: String(row.detail),
    note: String(row.note),
    createdAt: String(row.createdAt),
    updatedAt: String(row.updatedAt),
  };
}

function rowToQuery(row: Record<string, unknown>): SavedQuery {
  return {
    id: Number(row.id),
    tenant: String(row.tenant),
    name: String(row.name),
    sev: String(row.sev),
    detector: String(row.detector),
    sort: String(row.sort),
    search: String(row.search),
    grouped: Number(row.grouped) !== 0,
    createdAt: String(row.createdAt),
    updatedAt: String(row.updatedAt),
  };
}

function cleanTenant(tenant: string): string {
  const t = (tenant ?? '').trim();
  if (!t) throw new Error('tenant is required');
  return t;
}

function cleanHunt(hunt: unknown): string {
  const h = String(hunt ?? '').trim().toLowerCase();
  if (!h) throw new Error('hunt is required');
  if (!HUNT_RE.test(h)) throw new Error(`invalid hunt '${h}'`);
  return h;
}

function cleanText(value: unknown, field: string, max: number, required: boolean): string {
  const s = String(value ?? '').trim();
  if (required && !s) throw new Error(`${field} is required`);
  if (s.length > max) throw new Error(`${field} is too long (max ${max} characters)`);
  return s;
}

function getNoteById(db: DatabaseSync, id: number): BookNote {
  const row = db
    .prepare('SELECT id, tenant, hunt, subject, detail, note, created_at AS createdAt, updated_at AS updatedAt FROM book_notes WHERE id = ?')
    .get(id) as Record<string, unknown>;
  return rowToNote(row);
}

export function listNotes(db: DatabaseSync, tenant: string): BookNote[] {
  ensureSchema(db);
  const rows = db
    .prepare('SELECT id, tenant, hunt, subject, detail, note, created_at AS createdAt, updated_at AS updatedAt FROM book_notes WHERE tenant = ? ORDER BY updated_at DESC, id DESC')
    .all(tenant) as Record<string, unknown>[];
  return rows.map(rowToNote);
}

export function saveNote(db: DatabaseSync, tenant: string, input: NoteInput): BookNote {
  ensureSchema(db);
  const t = cleanTenant(tenant);
  const hunt = cleanHunt(input.hunt);
  const subject = cleanText(input.subject, 'subject', 512, true);
  const detail = cleanText(input.detail, 'detail', 2000, false);
  const note = cleanText(input.note, 'note', 2000, true);
  const existing = db
    .prepare('SELECT id FROM book_notes WHERE tenant = ? AND hunt = ? AND subject = ?')
    .get(t, hunt, subject) as { id: number } | undefined;
  if (existing) {
    db.prepare("UPDATE book_notes SET detail = ?, note = ?, updated_at = datetime('now') WHERE id = ?").run(detail, note, existing.id);
    return getNoteById(db, Number(existing.id));
  }
  const res = db
    .prepare("INSERT INTO book_notes (tenant, hunt, subject, detail, note, created_at, updated_at) VALUES (?, ?, ?, ?, ?, datetime('now'), datetime('now'))")
    .run(t, hunt, subject, detail, note);
  return getNoteById(db, Number(res.lastInsertRowid));
}

export function removeNote(db: DatabaseSync, tenant: string, hunt: string, subject: string): boolean {
  ensureSchema(db);
  const t = cleanTenant(tenant);
  const h = cleanHunt(hunt);
  const s = cleanText(subject, 'subject', 512, true);
  const res = db.prepare('DELETE FROM book_notes WHERE tenant = ? AND hunt = ? AND subject = ?').run(t, h, s);
  return Number(res.changes) > 0;
}

export function listSavedQueries(db: DatabaseSync, tenant: string): SavedQuery[] {
  ensureSchema(db);
  const rows = db
    .prepare('SELECT id, tenant, name, sev, detector, sort, search, grouped, created_at AS createdAt, updated_at AS updatedAt FROM saved_queries WHERE tenant = ? ORDER BY name COLLATE NOCASE, id')
    .all(tenant) as Record<string, unknown>[];
  return rows.map(rowToQuery);
}

function getQueryById(db: DatabaseSync, id: number): SavedQuery {
  const row = db
    .prepare('SELECT id, tenant, name, sev, detector, sort, search, grouped, created_at AS createdAt, updated_at AS updatedAt FROM saved_queries WHERE id = ?')
    .get(id) as Record<string, unknown>;
  return rowToQuery(row);
}

function normalizedQuery(input: SavedQueryInput): Omit<SavedQuery, 'id' | 'tenant' | 'createdAt' | 'updatedAt'> {
  const name = cleanText(input.name, 'view name', 80, true);
  const sev = String(input.sev ?? 'all').trim().toLowerCase();
  if (!SEV_LEVELS.has(sev)) throw new Error(`invalid severity '${sev}' (one of: all, high, medium, low)`);
  const detector = String(input.detector ?? 'all').trim().toLowerCase();
  if (detector !== 'all' && !HUNT_RE.test(detector)) throw new Error(`invalid detector '${detector}'`);
  const sort = String(input.sort ?? 'score').trim().toLowerCase();
  if (!SORTS.has(sort)) throw new Error(`invalid sort '${sort}' (one of: score, subject, detector)`);
  const search = cleanText(input.search, 'search', 200, false);
  return { name, sev, detector, sort, search, grouped: input.grouped !== false };
}

export function saveSavedQuery(db: DatabaseSync, tenant: string, input: SavedQueryInput): SavedQuery {
  ensureSchema(db);
  const t = cleanTenant(tenant);
  const q = normalizedQuery(input);
  const existing = db
    .prepare('SELECT id FROM saved_queries WHERE tenant = ? AND name = ? COLLATE NOCASE')
    .get(t, q.name) as { id: number } | undefined;
  if (existing) {
    db.prepare("UPDATE saved_queries SET name = ?, sev = ?, detector = ?, sort = ?, search = ?, grouped = ?, updated_at = datetime('now') WHERE id = ?")
      .run(q.name, q.sev, q.detector, q.sort, q.search, q.grouped ? 1 : 0, existing.id);
    return getQueryById(db, Number(existing.id));
  }
  const res = db
    .prepare("INSERT INTO saved_queries (tenant, name, sev, detector, sort, search, grouped, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))")
    .run(t, q.name, q.sev, q.detector, q.sort, q.search, q.grouped ? 1 : 0);
  return getQueryById(db, Number(res.lastInsertRowid));
}

export function removeSavedQuery(db: DatabaseSync, tenant: string, id: number): boolean {
  ensureSchema(db);
  const t = cleanTenant(tenant);
  if (!Number.isInteger(id) || id <= 0) throw new Error('id must be a positive integer');
  const res = db.prepare('DELETE FROM saved_queries WHERE id = ? AND tenant = ?').run(id, t);
  return Number(res.changes) > 0;
}

export function getBook(db: DatabaseSync, tenant: string): Book {
  const t = cleanTenant(tenant);
  return { notes: listNotes(db, t), queries: listSavedQueries(db, t) };
}
