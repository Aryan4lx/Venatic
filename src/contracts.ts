// Shared API contracts: error envelope, finding shape, CSV columns and route registry.
import type { DiffKind } from './store.js';
import { getHunt } from './huntcatalog.js';
import { EVENT_CSV_COLUMNS } from './events.js';

export const API_ERROR_CODES = [
  'bad_request', 'unauthorized', 'forbidden', 'conflict', 'payload_too_large',
  'not_found', 'internal_error', 'bad_gateway',
] as const;
export type ApiErrorCode = (typeof API_ERROR_CODES)[number];

export interface ApiErrorBody {
  error: string;
  code: ApiErrorCode;
  details?: unknown;
}

export function isApiErrorCode(value: unknown): value is ApiErrorCode {
  return typeof value === 'string' && (API_ERROR_CODES as readonly string[]).includes(value);
}

export function errorCodeForStatus(status: number): ApiErrorCode {
  switch (status) {
    case 400: return 'bad_request';
    case 401: return 'unauthorized';
    case 403: return 'forbidden';
    case 404: return 'not_found';
    case 409: return 'conflict';
    case 413: return 'payload_too_large';
    case 502: return 'bad_gateway';
    default: return status >= 500 ? 'internal_error' : 'bad_request';
  }
}

export function apiErrorBody(status: number, message: string, code?: ApiErrorCode, details?: unknown): ApiErrorBody {
  const body: ApiErrorBody = { error: message, code: code ?? errorCodeForStatus(status) };
  if (details !== undefined) body.details = details;
  return body;
}

export interface FindingEvidenceRef {
  dataset: string;
  datasetKind: string;
  hunt: string;
  subject: string;
}

/** One normalized finding shape returned by the ensemble queue, CLI and evidence packs. */
export interface Finding {
  hunt: string;
  subject: string;
  score: number;
  detail: string;
  detectorVersion: string;
  evidence: FindingEvidenceRef[];
}

export function detectorVersionFor(hunt: string): string {
  return `${hunt}@${getHunt(hunt)?.version ?? 1}`;
}

export function toFinding<T extends { hunt: string; subject: string; score: number; detail: string }>(
  row: T,
  dataset: { label: string; kind: string },
): T & Finding {
  return {
    ...row,
    detectorVersion: detectorVersionFor(row.hunt),
    evidence: [{ dataset: dataset.label, datasetKind: dataset.kind, hunt: row.hunt, subject: row.subject }],
  };
}

export const QUEUE_CSV_COLUMNS = ['score', 'detector', 'subject', 'why'] as const;

export function diffCsvColumns(kind: DiffKind): readonly string[] {
  return ['type', kind === 'events' ? 'destination' : 'hostname', 'count_baseline', 'count_incoming'];
}

export function diffCsvRow(
  type: 'new' | 'removed' | 'changed',
  row: { hostname: string; count?: number | null; oldCount?: number; newCount?: number },
): unknown[] {
  if (type === 'new') return ['new', row.hostname, null, row.count ?? null];
  if (type === 'removed') return ['removed', row.hostname, row.count ?? null, null];
  return ['changed', row.hostname, row.oldCount ?? null, row.newCount ?? null];
}

export interface ApiRoute {
  readonly method: 'GET' | 'POST' | 'ANY';
  readonly path: string;
  readonly response: 'json' | 'csv' | 'html' | 'js' | 'download';
}

/** Route registry kept in sync with src/web/server.ts by contracts.test.ts. */
export const API_ROUTES: readonly ApiRoute[] = [
  { method: 'POST', path: '/api/stage', response: 'json' },
  { method: 'POST', path: '/api/import', response: 'json' },
  { method: 'POST', path: '/api/import-preview', response: 'json' },
  { method: 'POST', path: '/api/import-sample', response: 'json' },
  { method: 'POST', path: '/api/demo-tenant', response: 'json' },
  { method: 'POST', path: '/api/ml-train', response: 'json' },
  { method: 'POST', path: '/api/ml-lines-train', response: 'json' },
  { method: 'POST', path: '/api/ml-proto-train', response: 'json' },
  { method: 'ANY', path: '/api/proto-scan', response: 'json' },
  { method: 'POST', path: '/api/evidence', response: 'download' },
  { method: 'POST', path: '/api/brief/preview', response: 'json' },
  { method: 'POST', path: '/api/brief', response: 'json' },
  { method: 'ANY', path: '/', response: 'html' },
  { method: 'ANY', path: '/chart.umd.js', response: 'js' },
  { method: 'ANY', path: '/api/tenants', response: 'json' },
  { method: 'ANY', path: '/api/datasets', response: 'json' },
  { method: 'GET', path: '/api/diagnostics', response: 'json' },
  { method: 'GET', path: '/api/activity', response: 'json' },
  { method: 'ANY', path: '/api/models', response: 'json' },
  { method: 'POST', path: '/api/datasets/delete', response: 'json' },
  { method: 'ANY', path: '/api/diff', response: 'json' },
  { method: 'ANY', path: '/api/diff-csv', response: 'csv' },
  { method: 'GET', path: '/api/suppressions', response: 'json' },
  { method: 'POST', path: '/api/suppressions', response: 'json' },
  { method: 'POST', path: '/api/suppressions/delete', response: 'json' },
  { method: 'GET', path: '/api/quality', response: 'json' },
  { method: 'GET', path: '/api/correlation', response: 'json' },
  { method: 'GET', path: '/api/attack-coverage', response: 'json' },
  { method: 'GET', path: '/api/feedback', response: 'json' },
  { method: 'POST', path: '/api/feedback', response: 'json' },
  { method: 'POST', path: '/api/feedback/delete', response: 'json' },
  { method: 'GET', path: '/api/thresholds', response: 'json' },
  { method: 'POST', path: '/api/thresholds', response: 'json' },
  { method: 'POST', path: '/api/thresholds/delete', response: 'json' },
  { method: 'GET', path: '/api/book', response: 'json' },
  { method: 'POST', path: '/api/book/notes', response: 'json' },
  { method: 'POST', path: '/api/book/notes/delete', response: 'json' },
  { method: 'POST', path: '/api/book/queries', response: 'json' },
  { method: 'POST', path: '/api/book/queries/delete', response: 'json' },
  { method: 'GET', path: '/api/playbooks', response: 'json' },
  { method: 'POST', path: '/api/playbooks', response: 'json' },
  { method: 'POST', path: '/api/playbooks/progress', response: 'json' },
  { method: 'POST', path: '/api/playbooks/export', response: 'json' },
  { method: 'POST', path: '/api/playbooks/import', response: 'json' },
  { method: 'POST', path: '/api/playbooks/delete', response: 'json' },
  { method: 'GET', path: '/api/iobs', response: 'json' },
  { method: 'POST', path: '/api/iobs', response: 'json' },
  { method: 'POST', path: '/api/iobs/evaluate', response: 'json' },
  { method: 'POST', path: '/api/iobs/export', response: 'json' },
  { method: 'POST', path: '/api/iobs/import', response: 'json' },
  { method: 'POST', path: '/api/iobs/delete', response: 'json' },
  { method: 'GET', path: '/api/intel', response: 'json' },
  { method: 'POST', path: '/api/intel', response: 'json' },
  { method: 'POST', path: '/api/intel/delete', response: 'json' },
  { method: 'GET', path: '/api/schedules', response: 'json' },
  { method: 'GET', path: '/api/schedule-runs', response: 'json' },
  { method: 'POST', path: '/api/schedules', response: 'json' },
  { method: 'POST', path: '/api/schedules/delete', response: 'json' },
  { method: 'POST', path: '/api/schedules/run', response: 'json' },
  { method: 'POST', path: '/api/run-all', response: 'json' },
  { method: 'GET', path: '/api/jobs', response: 'json' },
  { method: 'GET', path: '/api/job', response: 'json' },
  { method: 'POST', path: '/api/jobs/cancel', response: 'json' },
  { method: 'POST', path: '/api/jobs/retry', response: 'json' },
  { method: 'ANY', path: '/api/hunts', response: 'json' },
  { method: 'ANY', path: '/api/hunt-catalog', response: 'json' },
  { method: 'ANY', path: '/api/contracts', response: 'json' },
  { method: 'ANY', path: '/api/hunt', response: 'json' },
  { method: 'ANY', path: '/api/inventory', response: 'json' },
  { method: 'ANY', path: '/api/netmap', response: 'json' },
  { method: 'POST', path: '/api/import-inventory', response: 'json' },
  { method: 'ANY', path: '/api/zeek-assets', response: 'json' },
  { method: 'ANY', path: '/api/assets', response: 'json' },
  { method: 'ANY', path: '/api/profile', response: 'json' },
  { method: 'ANY', path: '/api/host', response: 'json' },
  { method: 'ANY', path: '/api/events-csv', response: 'csv' },
  { method: 'ANY', path: '/api/events', response: 'json' },
];

export function apiContracts() {
  return {
    csv: {
      queue: [...QUEUE_CSV_COLUMNS],
      events: [...EVENT_CSV_COLUMNS],
      diff: { dns: [...diffCsvColumns('dns')], events: [...diffCsvColumns('events')] },
    },
    finding: {
      required: ['hunt', 'subject', 'score', 'detail', 'detectorVersion', 'evidence'],
      evidenceRef: ['dataset', 'datasetKind', 'hunt', 'subject'],
    },
    errors: { codes: [...API_ERROR_CODES] },
  };
}
