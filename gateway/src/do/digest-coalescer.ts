import { WfgEventSchema, type WfgEvent } from "@wfg/protocol";
import { z } from "zod";
import { formatSequenceCursor } from "./ring-buffer.js";

export const DigestWindowSchema = z.enum(["1m", "5m", "15m", "30m"]);
export type DigestWindow = z.infer<typeof DigestWindowSchema>;

export const DIGEST_WINDOWS: readonly DigestWindow[] = ["1m", "5m", "15m", "30m"];

export const DEFAULT_DIGEST_WINDOW: DigestWindow = "5m";

export const DIGEST_WINDOW_MS: Readonly<Record<DigestWindow, number>> = {
  "1m": 60 * 1000,
  "5m": 5 * 60 * 1000,
  "15m": 15 * 60 * 1000,
  "30m": 30 * 60 * 1000,
};

const HOUR_MS = 60 * 60 * 1000;
const BRANCH_SCOPE_KEY = "__branch__";
const CURSOR_REGEX = /^seq_\d+$/;

export const CheckDigestEntrySchema = z.object({
  key: z.string(),
  name: z.string(),
  headSha: z.string().optional(),
  state: z.string().optional(),
  conclusion: z.string().nullable().optional(),
  seq: z.number().int().nonnegative(),
  transitions: z.number().int().positive(),
  url: z.string().url().optional(),
});
export type CheckDigestEntry = z.infer<typeof CheckDigestEntrySchema>;

export const ChecksSummarySchema = z.object({
  passedCount: z.number().int().nonnegative(),
  failedChecks: z.array(z.string()),
  pendingCount: z.number().int().nonnegative(),
  neutralCount: z.number().int().nonnegative(),
  cancelledCount: z.number().int().nonnegative(),
  checks: z.array(CheckDigestEntrySchema),
});
export type ChecksSummary = z.infer<typeof ChecksSummarySchema>;

export const CommentDigestEntrySchema = z.object({
  key: z.string(),
  event: z.string(),
  actor: z.string().optional(),
  action: z.string().optional(),
  marker: z.string().optional(),
  url: z.string().url().optional(),
  seq: z.number().int().nonnegative(),
  editCount: z.number().int().nonnegative(),
  transitions: z.number().int().positive(),
});
export type CommentDigestEntry = z.infer<typeof CommentDigestEntrySchema>;

export const DigestBatchSchema = z.object({
  repo: z.string(),
  windowStartCursor: z.string().regex(CURSOR_REGEX),
  windowEndCursor: z.string().regex(CURSOR_REGEX),
  latestHeadSha: z.string().optional(),
  supersededShas: z.array(z.string()),
  urgent: z.boolean(),
  urgentTriggers: z.array(z.string()),
  morningDigest: z.boolean(),
  droppedCount: z.number().int().nonnegative(),
  checksSummary: ChecksSummarySchema,
  commentSummaries: z.array(CommentDigestEntrySchema),
  events: z.array(WfgEventSchema),
});
export type DigestBatch = z.infer<typeof DigestBatchSchema>;

export interface EventFilterConfig {
  readonly selfActor?: string | undefined;
  readonly ignoreBots?: boolean | undefined;
  readonly ignoreBotPatterns?: readonly string[] | undefined;
}

export interface CoalesceDigestOptions extends EventFilterConfig {
  readonly urgentOn?: readonly string[] | undefined;
  readonly morningDigest?: boolean | undefined;
  readonly extraDroppedCount?: number | undefined;
}

export function matchGlob(pattern: string, input: string): boolean {
  const p = pattern.toLowerCase();
  const s = input.toLowerCase();
  let pi = 0;
  let si = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (si < s.length) {
    const pc = p[pi];
    const sc = s[si];
    if (pc === "?" || pc === sc) {
      pi += 1;
      si += 1;
    } else if (pc === "*") {
      starIdx = pi;
      matchIdx = si;
      pi += 1;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx += 1;
      si = matchIdx;
    } else {
      return false;
    }
  }

  while (pi < p.length && p[pi] === "*") {
    pi += 1;
  }

  return pi === p.length;
}

export function shouldIgnoreEvent(event: WfgEvent, config: EventFilterConfig): boolean {
  const actor = event.actor;
  if (config.selfActor && actor && actor.toLowerCase() === config.selfActor.toLowerCase()) {
    return true;
  }
  if (config.ignoreBots && event.actorIsBot) {
    return true;
  }
  if (actor && config.ignoreBotPatterns && config.ignoreBotPatterns.length > 0) {
    for (const pattern of config.ignoreBotPatterns) {
      if (matchGlob(pattern, actor)) {
        return true;
      }
    }
  }
  return false;
}

export function matchUrgentTriggers(
  event: WfgEvent,
  urgentOn: readonly string[],
): string[] {
  if (urgentOn.length === 0) {
    return [];
  }
  const triggers: string[] = [];
  const ev = event.event.toLowerCase();
  const action = event.action?.toLowerCase() ?? "";
  const state = event.state?.toLowerCase() ?? "";
  const conclusion = event.conclusion?.toLowerCase() ?? "";

  for (const rawPredicate of urgentOn) {
    const predicate = rawPredicate.trim().toLowerCase();
    if (!predicate) {
      continue;
    }
    let matched = false;

    if (predicate === "queue.ejected") {
      const normalMerge =
        state === "merged" || conclusion === "merged" || action === "merged";
      matched =
        (ev === "merge_group" &&
          !normalMerge &&
          (action === "destroyed" || state === "ejected" || conclusion === "ejected")) ||
        (ev === "queue" && action === "ejected") ||
        action === "ejected" ||
        state === "ejected";
    } else if (predicate === "pr.conflicting") {
      matched =
        (ev === "pull_request" && (state === "conflicting" || action === "conflicting")) ||
        state === "conflicting" ||
        conclusion === "conflicting";
    } else if (predicate === "deploy.approval_needed") {
      matched =
        (ev === "deployment_review" && (action === "requested" || state === "pending")) ||
        (ev === "deployment_status" && state === "waiting") ||
        state === "approval_needed";
    } else {
      const candidates = [
        ev,
        action ? `${ev}.${action}` : "",
        action ? `${ev}:${action}` : "",
        action,
        state,
        conclusion,
      ].filter((value) => value.length > 0);
      matched = candidates.some((candidate) => matchGlob(predicate, candidate));
    }

    if (matched && !triggers.includes(rawPredicate)) {
      triggers.push(rawPredicate);
    }
  }

  return triggers;
}

const FAILURE_CONCLUSIONS = new Set<string>([
  "failure",
  "timed_out",
  "action_required",
  "startup_failure",
]);

const PASS_CONCLUSIONS = new Set<string>(["success"]);
const NEUTRAL_CONCLUSIONS = new Set<string>(["neutral", "skipped", "stale"]);
const CANCELLED_CONCLUSIONS = new Set<string>(["cancelled"]);

const COMMENT_EVENTS = new Set<string>([
  "issue_comment",
  "pull_request_review_comment",
  "pull_request_review",
  "discussion_comment",
]);

function isFailureEvent(event: WfgEvent): boolean {
  const conclusion = event.conclusion?.toLowerCase();
  const state = event.state?.toLowerCase();
  if (conclusion && FAILURE_CONCLUSIONS.has(conclusion)) {
    return true;
  }
  if (event.event === "status" && (state === "failure" || state === "error")) {
    return true;
  }
  return false;
}

function isHeadPushEvent(event: WfgEvent): boolean {
  return (
    event.event === "push" ||
    (event.event === "pull_request" && event.action === "synchronize")
  );
}

function isPrConflictEvent(event: WfgEvent): boolean {
  const state = event.state?.toLowerCase();
  const action = event.action?.toLowerCase();
  return (
    event.event === "pull_request" &&
    (state === "conflicting" || action === "conflicting")
  );
}

function isPrConflictResolvedEvent(event: WfgEvent): boolean {
  const state = event.state?.toLowerCase();
  const action = event.action?.toLowerCase();
  if (event.event !== "pull_request") {
    return false;
  }
  return (
    state === "clean" ||
    state === "mergeable" ||
    state === "merged" ||
    action === "closed" ||
    action === "merged" ||
    action === "rebased"
  );
}

function eventPrScopeKey(event: WfgEvent): string {
  if (event.prNumbers.length === 0) {
    return BRANCH_SCOPE_KEY;
  }
  return event.prNumbers
    .slice()
    .sort((a, b) => a - b)
    .join(",");
}

function eventScopes(event: WfgEvent): readonly string[] {
  if (event.prNumbers.length === 0) {
    return [BRANCH_SCOPE_KEY];
  }
  return event.prNumbers.map((pr) => `pr:${String(pr)}`);
}

interface ScopeHead {
  readonly headSha: string;
  readonly pushSeq: number;
}

export function coalesceDigestEvents(
  rawEvents: readonly WfgEvent[],
  options: CoalesceDigestOptions = {},
): DigestBatch | null {
  if (rawEvents.length === 0) {
    return null;
  }

  const ordered = rawEvents.slice().sort((a, b) => a.seq - b.seq);
  const firstEvent = ordered[0];
  const lastEvent = ordered[ordered.length - 1];
  if (!firstEvent || !lastEvent) {
    return null;
  }

  const extraDropped =
    options.extraDroppedCount !== undefined && Number.isFinite(options.extraDroppedCount)
      ? Math.max(0, Math.trunc(options.extraDroppedCount))
      : 0;
  let droppedCount = extraDropped;
  const filtered: WfgEvent[] = [];
  for (const event of ordered) {
    if (shouldIgnoreEvent(event, options)) {
      droppedCount += 1;
    } else {
      filtered.push(event);
    }
  }

  if (filtered.length === 0) {
    return null;
  }

  // Track latest head push per PR scope (and separately for empty prNumbers branch pushes).
  const latestHeadByScope = new Map<string, ScopeHead>();
  let latestOverallHeadSha: string | undefined;
  let latestOverallPushSeq = -1;

  for (const event of filtered) {
    if (!isHeadPushEvent(event) || !event.headSha) {
      continue;
    }
    if (event.seq >= latestOverallPushSeq) {
      latestOverallHeadSha = event.headSha;
      latestOverallPushSeq = event.seq;
    }
    for (const scope of eventScopes(event)) {
      const existing = latestHeadByScope.get(scope);
      if (!existing || event.seq >= existing.pushSeq) {
        latestHeadByScope.set(scope, { headSha: event.headSha, pushSeq: event.seq });
      }
    }
  }

  const supersededSet = new Set<string>();
  const morningDigest = options.morningDigest ?? false;
  const activeEvents: WfgEvent[] = [];

  for (const event of filtered) {
    let isSuperseded = false;
    if (event.headSha !== undefined) {
      const scopes = eventScopes(event);
      for (const scope of scopes) {
        const latest = latestHeadByScope.get(scope);
        if (latest && latest.headSha !== event.headSha && event.seq < latest.pushSeq) {
          isSuperseded = true;
          supersededSet.add(event.headSha);
          break;
        }
      }
    }

    if (isSuperseded) {
      if (morningDigest) {
        droppedCount += 1;
        continue;
      }
      if (!isFailureEvent(event)) {
        droppedCount += 1;
        continue;
      }
    }
    activeEvents.push(event);
  }

  if (activeEvents.length === 0) {
    return null;
  }

  const resolvedConflictPrs = new Map<number, number>();
  if (morningDigest) {
    for (const event of activeEvents) {
      if (isPrConflictResolvedEvent(event)) {
        for (const prNumber of event.prNumbers) {
          const prev = resolvedConflictPrs.get(prNumber) ?? -1;
          if (event.seq > prev) {
            resolvedConflictPrs.set(prNumber, event.seq);
          }
        }
      }
    }
  }

  const checkBuckets = new Map<string, { latest: WfgEvent; transitions: number }>();
  const statusBuckets = new Map<string, WfgEvent>();
  const commentBuckets = new Map<
    string,
    { latest: WfgEvent; editCount: number; transitions: number }
  >();
  const remainingEvents: WfgEvent[] = [];
  const urgentTriggers: string[] = [];
  const urgentList = options.urgentOn ?? [];

  for (const event of activeEvents) {
    if (morningDigest && isPrConflictEvent(event)) {
      const resolved =
        event.prNumbers.length > 0 &&
        event.prNumbers.every((pr) => (resolvedConflictPrs.get(pr) ?? -1) > event.seq);
      if (resolved) {
        droppedCount += 1;
        continue;
      }
    }

    const triggers = matchUrgentTriggers(event, urgentList);
    for (const trigger of triggers) {
      if (!urgentTriggers.includes(trigger)) {
        urgentTriggers.push(trigger);
      }
    }

    const prScope = eventPrScopeKey(event);

    if (event.event === "check_run") {
      const name = event.context ?? event.marker ?? "check_run";
      const key = `${prScope}::${event.headSha ?? "unknown"}::${name}`;
      const existing = checkBuckets.get(key);
      if (existing) {
        droppedCount += 1;
        checkBuckets.set(key, {
          latest: event.seq >= existing.latest.seq ? event : existing.latest,
          transitions: existing.transitions + 1,
        });
      } else {
        checkBuckets.set(key, { latest: event, transitions: 1 });
      }
      continue;
    }

    if (event.event === "status") {
      const key = `${prScope}::${event.headSha ?? "unknown"}::${event.context ?? "status"}`;
      const existing = statusBuckets.get(key);
      if (existing) {
        droppedCount += 1;
      }
      if (!existing || event.seq >= existing.seq) {
        statusBuckets.set(key, event);
      }
      continue;
    }

    if (COMMENT_EVENTS.has(event.event)) {
      const identity = event.marker ?? event.url ?? event.deliveryId;
      const key = `${event.event}::${prScope}::${identity}`;
      const isEdit = event.action?.toLowerCase() === "edited";
      const existing = commentBuckets.get(key);
      if (existing) {
        droppedCount += 1;
        commentBuckets.set(key, {
          latest: event.seq >= existing.latest.seq ? event : existing.latest,
          editCount: existing.editCount + (isEdit ? 1 : 0),
          transitions: existing.transitions + 1,
        });
      } else {
        commentBuckets.set(key, {
          latest: event,
          editCount: isEdit ? 1 : 0,
          transitions: 1,
        });
      }
      continue;
    }

    remainingEvents.push(event);
  }

  const checks: CheckDigestEntry[] = [];
  let passedCount = 0;
  let pendingCount = 0;
  let neutralCount = 0;
  let cancelledCount = 0;
  const failedChecks: string[] = [];

  for (const [key, bucket] of checkBuckets.entries()) {
    const ev = bucket.latest;
    const name = ev.context ?? ev.marker ?? "check_run";
    const conclusion = ev.conclusion?.toLowerCase();
    const state = ev.state?.toLowerCase();

    if (conclusion && PASS_CONCLUSIONS.has(conclusion)) {
      passedCount += 1;
    } else if (conclusion && FAILURE_CONCLUSIONS.has(conclusion)) {
      failedChecks.push(name);
    } else if (conclusion && CANCELLED_CONCLUSIONS.has(conclusion)) {
      cancelledCount += 1;
    } else if (conclusion && NEUTRAL_CONCLUSIONS.has(conclusion)) {
      neutralCount += 1;
    } else if (state !== "completed" || conclusion === undefined || conclusion === null) {
      pendingCount += 1;
    }

    checks.push({
      key,
      name,
      seq: ev.seq,
      transitions: bucket.transitions,
      ...(ev.headSha !== undefined ? { headSha: ev.headSha } : {}),
      ...(ev.state !== undefined ? { state: ev.state } : {}),
      ...(ev.conclusion !== undefined ? { conclusion: ev.conclusion } : {}),
      ...(ev.url !== undefined ? { url: ev.url } : {}),
    });
    remainingEvents.push(ev);
  }
  checks.sort((a, b) => a.seq - b.seq);

  for (const ev of statusBuckets.values()) {
    remainingEvents.push(ev);
  }

  const commentSummaries: CommentDigestEntry[] = [];
  for (const [key, bucket] of commentBuckets.entries()) {
    const ev = bucket.latest;
    commentSummaries.push({
      key,
      event: ev.event,
      seq: ev.seq,
      editCount: bucket.editCount,
      transitions: bucket.transitions,
      ...(ev.actor !== undefined ? { actor: ev.actor } : {}),
      ...(ev.action !== undefined ? { action: ev.action } : {}),
      ...(ev.marker !== undefined ? { marker: ev.marker } : {}),
      ...(ev.url !== undefined ? { url: ev.url } : {}),
    });
    remainingEvents.push(ev);
  }
  commentSummaries.sort((a, b) => a.seq - b.seq);
  remainingEvents.sort((a, b) => a.seq - b.seq);

  if (remainingEvents.length === 0 && checks.length === 0 && commentSummaries.length === 0) {
    return null;
  }

  const batch: DigestBatch = {
    repo: firstEvent.repo,
    windowStartCursor: formatSequenceCursor(firstEvent.seq),
    windowEndCursor: formatSequenceCursor(lastEvent.seq),
    supersededShas: Array.from(supersededSet),
    urgent: urgentTriggers.length > 0,
    urgentTriggers,
    morningDigest,
    droppedCount,
    checksSummary: {
      passedCount,
      failedChecks,
      pendingCount,
      neutralCount,
      cancelledCount,
      checks,
    },
    commentSummaries,
    events: remainingEvents,
    ...(latestOverallHeadSha !== undefined
      ? { latestHeadSha: latestOverallHeadSha }
      : {}),
  };

  return DigestBatchSchema.parse(batch);
}

export class WakeBudgetTracker {
  private timestamps: number[];

  public constructor(initialTimestamps: readonly number[] = []) {
    this.timestamps = initialTimestamps.slice().sort((a, b) => a - b);
  }

  public prune(nowMs: number): void {
    const cutoff = nowMs - HOUR_MS;
    this.timestamps = this.timestamps.filter((ts) => ts > cutoff);
  }

  public recordWake(nowMs: number): void {
    this.prune(nowMs);
    this.timestamps.push(nowMs);
  }

  public getWakeCount(nowMs: number): number {
    this.prune(nowMs);
    return this.timestamps.length;
  }

  public getTimestamps(nowMs: number): readonly number[] {
    this.prune(nowMs);
    return this.timestamps.slice();
  }

  public remainingBudget(maxWakesPerHour: number, nowMs: number): number {
    this.prune(nowMs);
    return Math.max(0, maxWakesPerHour - this.timestamps.length);
  }

  public effectiveWindowMs(
    baseWindow: DigestWindow,
    maxWakesPerHour: number,
    nowMs: number,
  ): number {
    this.prune(nowMs);
    const baseMs = DIGEST_WINDOW_MS[baseWindow];
    const used = this.timestamps.length;
    if (used === 0 || !Number.isSafeInteger(maxWakesPerHour) || maxWakesPerHour <= 0) {
      return baseMs;
    }

    const oldest = this.timestamps[0];
    if (oldest === undefined) {
      return baseMs;
    }

    const remaining = maxWakesPerHour - used;
    const msUntilOldestExpires = Math.max(0, oldest + HOUR_MS - nowMs);
    if (remaining <= 0) {
      return Math.max(baseMs, msUntilOldestExpires);
    }

    const targetSpacingMs = Math.ceil(msUntilOldestExpires / (remaining + 1));
    const requiredMs = Math.max(baseMs, targetSpacingMs);

    for (const candidate of DIGEST_WINDOWS) {
      const candidateMs = DIGEST_WINDOW_MS[candidate];
      if (candidateMs >= requiredMs) {
        return candidateMs;
      }
    }
    return requiredMs;
  }
}
