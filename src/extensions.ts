// Local hunt modules: opt-in, operator-installed detection code loaded from
// THREATHUNT_MODULE_DIR. Modules are trusted local code (in-process, no
// sandbox); see docs/EXTENSIONS.md for the contract and safety boundary.
import { lstatSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join, resolve, sep } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { HUNT_CATALOG, getHunt, type HuntDefinition, type HuntFamily, type HuntSeverity } from './huntcatalog.js';

const MODULE_DIR_ENV = 'THREATHUNT_MODULE_DIR';
const MAX_MODULES = 32;
const MAX_MODULE_BYTES = 256 * 1024;
const MAX_FINDINGS = 1000;
const MODULE_FILE_RE = /\.(mjs|cjs|js)$/;
const HUNT_ID_RE = /^[a-z0-9][a-z0-9_-]{0,39}$/;
const FAMILIES: readonly HuntFamily[] = ['traffic', 'dns', 'web', 'auth', 'host', 'policy', 'coverage', 'ml', 'intel', 'triage'];
const SEVERITIES: readonly HuntSeverity[] = ['high', 'medium', 'low', 'info'];

export interface LocalHuntDataset {
  id: number;
  label: string;
  row_count: number;
  imported_at: string;
}

export interface LocalHuntContext {
  /** Read-only connection to the venatic store; writes fail at the SQLite layer. */
  db: DatabaseSync;
  dbPath: string;
  tenant: string;
  dataset: LocalHuntDataset;
  limit: number;
}

export interface LocalHuntFinding {
  hunt: string;
  subject: string;
  score: number;
  detail: string;
}

/** What a module file must export (default export for ESM, module.exports for CJS). */
export interface LocalHuntModule {
  apiVersion: 1;
  id: string;
  label: string;
  family: HuntFamily;
  purpose: string;
  defaultSeverity: HuntSeverity;
  optionsHelp?: string;
  run(ctx: LocalHuntContext): unknown[] | Promise<unknown[]>;
}

export interface RegisteredLocalHunt {
  def: HuntDefinition;
  run: LocalHuntModule['run'];
}

interface RegistryState {
  dir: string | null;
  modules: RegisteredLocalHunt[];
  errors: string[];
}

let cached: RegistryState | null = null;

function errMsg(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function reqStr(value: unknown, field: string, file: string, max: number): string {
  if (typeof value !== 'string' || !value.trim()) throw new Error(`${file}: ${field} must be a non-empty string`);
  const s = value.trim();
  if (s.length > max) throw new Error(`${file}: ${field} is too long (max ${max} characters)`);
  return s;
}

function registerOne(candidate: unknown, file: string, seen: Set<string>): RegisteredLocalHunt {
  if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
    throw new Error(`${file}: must export a hunt module object`);
  }
  const m = candidate as Record<string, unknown>;
  if (m.apiVersion !== 1) throw new Error(`${file}: unsupported apiVersion '${String(m.apiVersion)}' (expected 1)`);
  const id = reqStr(m.id, 'id', file, 40);
  if (!HUNT_ID_RE.test(id)) throw new Error(`${file}: id '${id}' must be lowercase letters, digits, '-' or '_'`);
  if (getHunt(id)) throw new Error(`${file}: hunt id '${id}' collides with a built-in hunt`);
  if (seen.has(id)) throw new Error(`${file}: duplicate hunt id '${id}'`);
  if (typeof m.family !== 'string' || !FAMILIES.includes(m.family as HuntFamily)) {
    throw new Error(`${file}: family must be one of ${FAMILIES.join(', ')}`);
  }
  if (typeof m.defaultSeverity !== 'string' || !SEVERITIES.includes(m.defaultSeverity as HuntSeverity)) {
    throw new Error(`${file}: defaultSeverity must be one of ${SEVERITIES.join(', ')}`);
  }
  if (typeof m.run !== 'function') throw new Error(`${file}: run(ctx) must be a function`);
  const def: HuntDefinition = {
    id,
    label: reqStr(m.label, 'label', file, 80),
    family: m.family as HuntFamily,
    purpose: reqStr(m.purpose, 'purpose', file, 200),
    dataset: 'events',
    tenantOnly: false,
    requiredModel: null,
    supportsSuppressions: true,
    supportsThresholds: false,
    supportsSchedules: true,
    renderer: 'custom',
    version: 1,
    defaultSeverity: m.defaultSeverity as HuntSeverity,
    optionsHelp: m.optionsHelp === undefined ? 'runs on an events dataset; only --limit applies' : reqStr(m.optionsHelp, 'optionsHelp', file, 200),
  };
  seen.add(id);
  return { def, run: m.run as LocalHuntModule['run'] };
}

function loadDir(dir: string, modules: RegisteredLocalHunt[], errors: string[]): void {
  let realDir: string;
  try {
    if (!statSync(dir).isDirectory()) {
      errors.push(`${dir}: module dir is not a directory`);
      return;
    }
    realDir = realpathSync(dir);
  } catch {
    errors.push(`${dir}: module dir does not exist`);
    return;
  }
  let names: string[];
  try {
    names = readdirSync(dir).filter((n) => MODULE_FILE_RE.test(n)).sort();
  } catch (err) {
    errors.push(`${dir}: ${errMsg(err)}`);
    return;
  }
  const req = createRequire(join(realDir, 'venatic-module-loader.cjs'));
  const seen = new Set<string>();
  for (const name of names) {
    if (modules.length >= MAX_MODULES) {
      errors.push(`${dir}: too many modules (max ${MAX_MODULES})`);
      break;
    }
    const full = join(dir, name);
    let real: string;
    try {
      const lst = lstatSync(full);
      if (lst.isSymbolicLink()) {
        errors.push(`${name}: symlinks are not allowed`);
        continue;
      }
      if (!lst.isFile()) {
        errors.push(`${name}: not a regular file`);
        continue;
      }
      if (lst.size > MAX_MODULE_BYTES) {
        errors.push(`${name}: too large (max ${MAX_MODULE_BYTES} bytes)`);
        continue;
      }
      real = realpathSync(full);
    } catch (err) {
      errors.push(`${name}: ${errMsg(err)}`);
      continue;
    }
    if (!real.startsWith(realDir + sep)) {
      errors.push(`${name}: resolves outside the module dir`);
      continue;
    }
    let loaded: unknown;
    try {
      loaded = req(real);
    } catch (err) {
      errors.push(`${name}: ${errMsg(err)}`);
      continue;
    }
    const candidate = loaded && typeof loaded === 'object' && 'default' in loaded ? (loaded as { default: unknown }).default : loaded;
    try {
      modules.push(registerOne(candidate, name, seen));
    } catch (err) {
      errors.push(errMsg(err));
    }
  }
}

function loadRegistry(): RegistryState {
  const raw = (process.env[MODULE_DIR_ENV] ?? '').trim();
  const dir = raw ? resolve(raw) : null;
  if (cached && cached.dir === dir) return cached;
  const modules: RegisteredLocalHunt[] = [];
  const errors: string[] = [];
  if (dir) loadDir(dir, modules, errors);
  cached = { dir, modules, errors };
  return cached;
}

/** Loaded local hunt modules (empty when THREATHUNT_MODULE_DIR is unset). */
export function localHunts(): readonly RegisteredLocalHunt[] {
  return loadRegistry().modules;
}

/** Module load/validation errors for the configured directory; never throws. */
export function localHuntErrors(): readonly string[] {
  return loadRegistry().errors;
}

export function getLocalHunt(id: string): RegisteredLocalHunt | undefined {
  return localHunts().find((m) => m.def.id === id);
}

/** Built-in catalog followed by registered local hunt definitions. */
export function allHuntCatalog(): readonly HuntDefinition[] {
  const local = localHunts();
  return local.length ? [...HUNT_CATALOG, ...local.map((m) => m.def)] : HUNT_CATALOG;
}

export function allHuntIds(): readonly string[] {
  return allHuntCatalog().map((d) => d.id);
}

function validateFinding(hunt: string, item: unknown, i: number): LocalHuntFinding {
  const where = `local hunt '${hunt}' finding[${i}]`;
  if (!item || typeof item !== 'object' || Array.isArray(item)) throw new Error(`${where} must be an object`);
  const f = item as Record<string, unknown>;
  if (typeof f.subject !== 'string' || !f.subject.trim()) throw new Error(`${where}.subject must be a non-empty string`);
  const subject = f.subject.trim();
  if (subject.length > 512) throw new Error(`${where}.subject is too long (max 512)`);
  if (typeof f.score !== 'number' || !Number.isFinite(f.score) || f.score < 0 || f.score > 100) {
    throw new Error(`${where}.score must be a number between 0 and 100`);
  }
  if (typeof f.detail !== 'string') throw new Error(`${where}.detail must be a string`);
  if (f.detail.length > 2000) throw new Error(`${where}.detail is too long (max 2000)`);
  return { hunt, subject, score: f.score, detail: f.detail };
}

/**
 * Run a registered module against a read-only connection, validate its output
 * and normalize to {hunt, subject, score, detail}. Findings beyond `limit`
 * (capped at 1000) are dropped.
 */
export async function runLocalHunt(
  mod: RegisteredLocalHunt,
  opts: { dbPath: string; tenant: string; dataset: LocalHuntDataset; limit: number },
): Promise<LocalHuntFinding[]> {
  const limit = Math.max(1, Math.min(MAX_FINDINGS, Math.floor(opts.limit) || 25));
  const db = new DatabaseSync(opts.dbPath, { readOnly: true });
  try {
    const raw = await mod.run({ db, dbPath: opts.dbPath, tenant: opts.tenant, dataset: opts.dataset, limit });
    if (!Array.isArray(raw)) throw new Error(`local hunt '${mod.def.id}' must return an array of findings`);
    return raw.slice(0, limit).map((item, i) => validateFinding(mod.def.id, item, i));
  } finally {
    try {
      db.close();
    } catch {
      // module may have closed the connection itself
    }
  }
}
