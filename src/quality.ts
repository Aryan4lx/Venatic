// Local disposition-quality report: confirm/false-positive rates, tuning suggestions (never applied), weekly digest.
import type { DatabaseSync } from 'node:sqlite';
import { listFeedback, type FeedbackVerdict, type FindingFeedback } from './feedback.js';
import { globToRegExp, huntMatches, listSuppressions, type SuppressionRule } from './suppressions.js';
import { SCORED_HUNTS, listThresholds, type HuntThreshold } from './thresholds.js';

export interface QualityCounts {
  confirmed: number;
  falsePositive: number;
  needsFollowUp: number;
  total: number;
}

export interface HuntQuality extends QualityCounts {
  hunt: string;
  falsePositiveRate: number | null;
  confirmRate: number | null;
}

export interface PatternQuality {
  hunt: string;
  pattern: string;
  verdict: FeedbackVerdict;
  note: string;
  updatedAt: string;
}

export interface QualitySuggestion {
  kind: 'suppress' | 'threshold';
  hunt: string;
  pattern?: string;
  currentMinScore?: number;
  suggestedMinScore?: number;
  reason: string;
}

export interface QualityDigest {
  days: number;
  since: string;
  counts: QualityCounts;
  hunts: string[];
  needsFollowUp: PatternQuality[];
}

export interface QualityReport {
  tenant: string;
  totals: QualityCounts;
  byHunt: HuntQuality[];
  byPattern: PatternQuality[];
  suggestions: QualitySuggestion[];
  digest: QualityDigest;
}

export interface QualityOptions {
  days?: number;
  now?: Date;
}

const MIN_DECIDED_FOR_THRESHOLD = 3;
const FALSE_POSITIVE_RATE_FOR_THRESHOLD = 0.5;
const THRESHOLD_STEP = 10;

function emptyCounts(): QualityCounts {
  return { confirmed: 0, falsePositive: 0, needsFollowUp: 0, total: 0 };
}

function addVerdict(counts: QualityCounts, verdict: FeedbackVerdict): void {
  counts.total++;
  if (verdict === 'confirmed') counts.confirmed++;
  else if (verdict === 'false-positive') counts.falsePositive++;
  else counts.needsFollowUp++;
}

function pct(part: number, whole: number): number | null {
  return whole > 0 ? Math.round((part / whole) * 100) : null;
}

function parseUtc(value: string): number {
  const t = Date.parse(`${value.replace(' ', 'T')}Z`);
  return Number.isFinite(t) ? t : NaN;
}

function toPattern(r: FindingFeedback): PatternQuality {
  return { hunt: r.hunt, pattern: r.pattern, verdict: r.verdict, note: r.note, updatedAt: r.updatedAt };
}

function isCoveredBySuppressions(rules: readonly SuppressionRule[], hunt: string, pattern: string): boolean {
  const needle = pattern.toLowerCase();
  return rules.some((s) => {
    if (hunt === '*') {
      if (s.hunt !== '*') return false;
    } else if (!huntMatches(s.hunt, hunt, true)) {
      return false;
    }
    return s.pattern.toLowerCase() === needle || globToRegExp(s.pattern).test(pattern);
  });
}

/** Compute the tenant's disposition quality report from stored feedback, suppressions and thresholds. */
export function qualityReport(db: DatabaseSync, tenant: string, opts: QualityOptions = {}): QualityReport {
  const t = tenant.trim();
  if (!t) throw new Error('tenant is required');
  const days = opts.days ?? 7;
  if (!Number.isFinite(days) || days <= 0) throw new Error('days must be a positive number');
  const now = opts.now ?? new Date();

  const feedback = listFeedback(db, t);
  const suppressions = listSuppressions(db, t);
  const thresholds = listThresholds(db, t);
  const thresholdByHunt = new Map<string, HuntThreshold>(thresholds.map((x) => [x.hunt, x]));

  const totals = emptyCounts();
  const huntCounts = new Map<string, QualityCounts>();
  for (const rule of feedback) {
    addVerdict(totals, rule.verdict);
    let c = huntCounts.get(rule.hunt);
    if (!c) {
      c = emptyCounts();
      huntCounts.set(rule.hunt, c);
    }
    addVerdict(c, rule.verdict);
  }

  const byHunt: HuntQuality[] = [...huntCounts.entries()]
    .map(([hunt, c]) => {
      const decided = c.confirmed + c.falsePositive;
      return {
        hunt,
        ...c,
        falsePositiveRate: pct(c.falsePositive, decided),
        confirmRate: pct(c.confirmed, decided),
      };
    })
    .sort((a, b) => b.total - a.total || a.hunt.localeCompare(b.hunt));

  const byPattern: PatternQuality[] = feedback
    .map(toPattern)
    .sort((a, b) => a.hunt.localeCompare(b.hunt) || a.pattern.localeCompare(b.pattern));

  const suggestions: QualitySuggestion[] = [];
  for (const h of byHunt) {
    if (h.hunt === '*' || !(SCORED_HUNTS as readonly string[]).includes(h.hunt)) continue;
    const decided = h.confirmed + h.falsePositive;
    if (decided < MIN_DECIDED_FOR_THRESHOLD) continue;
    if (h.falsePositive / decided < FALSE_POSITIVE_RATE_FOR_THRESHOLD) continue;
    const existing = thresholdByHunt.get(h.hunt);
    const currentMinScore = existing ? existing.minScore : 0;
    if (currentMinScore >= 100) continue;
    const suggestedMinScore = Math.min(100, currentMinScore + THRESHOLD_STEP);
    suggestions.push({
      kind: 'threshold',
      hunt: h.hunt,
      currentMinScore,
      suggestedMinScore,
      reason: `${h.falsePositive} of ${decided} decided dispositions for '${h.hunt}' are false-positive (${h.falsePositiveRate}%) - consider raising its minimum score from ${currentMinScore} to ${suggestedMinScore}`,
    });
  }
  for (const p of byPattern) {
    if (p.verdict !== 'false-positive') continue;
    if (isCoveredBySuppressions(suppressions, p.hunt, p.pattern)) continue;
    suggestions.push({
      kind: 'suppress',
      hunt: p.hunt,
      pattern: p.pattern,
      reason: `'${p.pattern}' is marked false-positive for '${p.hunt}' and no suppression covers it - consider adding a suppression`,
    });
  }

  const sinceMs = now.getTime() - days * 86400000;
  const recent = byPattern.filter((p) => {
    const ts = parseUtc(p.updatedAt);
    return Number.isFinite(ts) && ts >= sinceMs;
  });
  const digestCounts = emptyCounts();
  for (const p of recent) addVerdict(digestCounts, p.verdict);
  const digest: QualityDigest = {
    days,
    since: new Date(sinceMs).toISOString(),
    counts: digestCounts,
    hunts: [...new Set(recent.map((p) => p.hunt))].sort(),
    needsFollowUp: recent.filter((p) => p.verdict === 'needs-follow-up'),
  };

  return { tenant: t, totals, byHunt, byPattern, suggestions, digest };
}
