import {
  DEFAULT_CANCEL_GRACE_MS,
  DEFAULT_STARTUP_GRACE_MS,
  EXIT_CODE,
  FailureHintSchema,
  MergeableStateSchema,
  PullRequestStateSchema,
  SafeHttpUrlSchema,
  VerdictSchema,
  type CheckStatus,
  type ExitCode,
  type FailureHint,
  type MergeableState,
  type PredicateEvaluation,
  type PullRequestState,
  type QuietReq,
  type QuietStream,
  type Verdict,
  type WaitTarget,
} from "@wfg/protocol";
import { evaluateCompositePredicate } from "./composite.js";
import { z } from "zod";
import {
  compareIsoTimestamps,
  dictGet,
  getCommentActivityTimestamp,
  type CheckRunRecord,
  type CommitStatusRecord,
  type DeploymentRecord,
  type PendingDeploymentRecord,
  type PullRequestRecord,
  type RepoState,
  type ReviewRecord,
  type WorkflowRunRecord,
} from "./state.js";

const PLACEHOLDER_UPDATED_AT = "1970-01-01T00:00:00.000Z";

export interface EvaluatePredicateContext {
  readonly armedAtMs?: number;
  readonly compositeStateJson?: string;
  readonly onCompositeStateChange?: (nextJson: string) => void;
}

export interface ExplainPullRequestOptions {
  readonly headSha?: string;
  readonly ignore?: readonly string[];
  readonly quiet?: readonly QuietReq[];
}

export const PrExplainSchema = z.object({
  number: z.number().int().positive(),
  state: z.union([PullRequestStateSchema, z.literal("UNKNOWN")]),
  draft: z.boolean(),
  merged: z.boolean(),
  headSha: z.string(),
  baseRef: z.string().nullable(),
  mergeable: MergeableStateSchema,
  unresolvedThreads: z.number().int().nonnegative(),
  pendingChecks: z.array(z.string()).readonly(),
  failingChecks: z.array(z.string()).readonly(),
  failureHints: z.array(FailureHintSchema).readonly(),
  latestActivityAt: z.string().nullable(),
  evaluatedVerdict: z.union([VerdictSchema, z.literal("PENDING")]),
  reason: z.string(),
  url: SafeHttpUrlSchema.optional(),
});

export type PrExplain = z.infer<typeof PrExplainSchema>;

export interface EffectiveCheckRun {
  readonly id: number;
  readonly name: string;
  readonly status: CheckStatus;
  readonly conclusion: string | null;
  readonly startedAt?: string;
  readonly completedAt?: string;
  readonly updatedAt: string;
  readonly runAttempt: number;
  readonly workflowRunId?: number;
  readonly appSlug?: string;
  readonly url?: string;
}

interface CheckLikeItem {
  readonly name: string;
  readonly kind: "check_run" | "workflow_run";
  readonly status: CheckStatus;
  readonly conclusion: string | null;
  readonly completedAt?: string;
  readonly updatedAt: string;
  readonly runId?: number;
  readonly runAttempt?: number;
  readonly checkRunId?: number;
  readonly appSlug?: string;
  readonly url?: string;
}

const PASSING_CONCLUSIONS: readonly string[] = ["success", "neutral", "skipped"];
const MAX_GLOB_PATTERN_LENGTH = 256;
const MAX_GLOB_VALUE_LENGTH = 1024;
const MAX_GLOB_ITERATIONS = 16_384;

function collapseConsecutiveStars(pattern: string): string {
  let collapsed = "";
  let prevStar = false;
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === "*") {
      if (!prevStar) {
        collapsed += "*";
        prevStar = true;
      }
    } else {
      collapsed += ch ?? "";
      prevStar = false;
    }
  }
  return collapsed;
}

function isCatchAllPattern(pattern: string): boolean {
  return collapseConsecutiveStars(pattern) === "*";
}

export function matchGlob(pattern: string, value: string): boolean {
  if (pattern.length > MAX_GLOB_PATTERN_LENGTH || value.length > MAX_GLOB_VALUE_LENGTH) {
    return false;
  }
  const normalized = collapseConsecutiveStars(pattern);
  let patternIdx = 0;
  let valueIdx = 0;
  let starIdx = -1;
  let matchIdx = 0;
  let iterations = 0;

  while (valueIdx < value.length) {
    iterations += 1;
    if (iterations > MAX_GLOB_ITERATIONS) {
      return false;
    }
    const pChar = normalized[patternIdx];
    const vChar = value[valueIdx];
    if (patternIdx < normalized.length && (pChar === "?" || pChar === vChar)) {
      patternIdx += 1;
      valueIdx += 1;
    } else if (patternIdx < normalized.length && pChar === "*") {
      starIdx = patternIdx;
      matchIdx = valueIdx;
      patternIdx += 1;
    } else if (starIdx !== -1) {
      patternIdx = starIdx + 1;
      matchIdx += 1;
      valueIdx = matchIdx;
    } else {
      return false;
    }
  }

  while (patternIdx < normalized.length && normalized[patternIdx] === "*") {
    patternIdx += 1;
  }

  return patternIdx === normalized.length;
}

function matchesGlobList(value: string, patterns: readonly string[]): boolean {
  return patterns.some((pattern) => matchGlob(pattern, value));
}

export function normalizeCheckRun(
  check: CheckRunRecord,
  parentRun?: WorkflowRunRecord,
): EffectiveCheckRun {
  let status: CheckStatus = check.status;
  let conclusion: string | null = check.conclusion;
  const effectiveAttempt = Math.max(check.runAttempt, parentRun?.runAttempt ?? 1);
  const effectiveRunStartedAt = check.runStartedAt ?? parentRun?.runStartedAt;
  let resetToQueued = false;

  if (
    effectiveAttempt > 1 &&
    check.completedAt !== undefined &&
    effectiveRunStartedAt !== undefined
  ) {
    const completedMs = Date.parse(check.completedAt);
    const startedMs = Date.parse(effectiveRunStartedAt);
    if (Number.isFinite(completedMs) && Number.isFinite(startedMs) && completedMs < startedMs) {
      status = "queued";
      conclusion = null;
      resetToQueued = true;
    }
  }

  if (!resetToQueued && (status === "in_progress" || status === "queued") && conclusion !== null) {
    status = "completed";
  }

  return {
    id: check.id,
    name: check.name,
    status,
    conclusion,
    ...(check.startedAt !== undefined ? { startedAt: check.startedAt } : {}),
    ...(check.completedAt !== undefined ? { completedAt: check.completedAt } : {}),
    updatedAt: check.updatedAt,
    runAttempt: effectiveAttempt,
    ...(check.workflowRunId !== undefined ? { workflowRunId: check.workflowRunId } : {}),
    ...(check.appSlug !== undefined ? { appSlug: check.appSlug } : {}),
    ...(check.url !== undefined ? { url: check.url } : {}),
  };
}

export function getTriggerFamily(triggerEvent: string): string {
  const lower = triggerEvent.toLowerCase();
  if (
    lower === "pull_request" ||
    lower === "pull_request_target" ||
    lower === "pull_request_review" ||
    lower === "pull_request_review_comment"
  ) {
    return "pull_request";
  }
  return lower;
}

function compareWorkflowRunsForSuperseding(a: WorkflowRunRecord, b: WorkflowRunRecord): number {
  const aMs = Date.parse(a.createdAt);
  const bMs = Date.parse(b.createdAt);
  const aSec = Number.isFinite(aMs) ? Math.floor(aMs / 1000) : 0;
  const bSec = Number.isFinite(bMs) ? Math.floor(bMs / 1000) : 0;

  if (aSec !== bSec) {
    return aSec - bSec;
  }

  const aCancelled = a.conclusion === "cancelled";
  const bCancelled = b.conclusion === "cancelled";
  if (aCancelled !== bCancelled) {
    return aCancelled ? -1 : 1;
  }

  if (Number.isFinite(aMs) && Number.isFinite(bMs) && aMs !== bMs) {
    return aMs - bMs;
  }

  return a.id - b.id;
}

function compareCheckRunsSameName(a: EffectiveCheckRun, b: EffectiveCheckRun): number {
  if (a.runAttempt !== b.runAttempt) {
    return a.runAttempt - b.runAttempt;
  }
  const aCancelled = a.status === "completed" && a.conclusion === "cancelled";
  const bCancelled = b.status === "completed" && b.conclusion === "cancelled";
  const aActive = a.status !== "completed";
  const bActive = b.status !== "completed";
  if (aCancelled && bActive) {
    return -1;
  }
  if (bCancelled && aActive) {
    return 1;
  }
  if (a.startedAt !== undefined && b.startedAt !== undefined) {
    const aMs = Date.parse(a.startedAt);
    const bMs = Date.parse(b.startedAt);
    const aSec = Number.isFinite(aMs) ? Math.floor(aMs / 1000) : 0;
    const bSec = Number.isFinite(bMs) ? Math.floor(bMs / 1000) : 0;
    if (aSec !== bSec) {
      return aSec - bSec;
    }
    if (aCancelled !== bCancelled) {
      return aCancelled ? -1 : 1;
    }
    if (Number.isFinite(aMs) && Number.isFinite(bMs) && aMs !== bMs) {
      return aMs - bMs;
    }
  } else if (aCancelled !== bCancelled) {
    return aCancelled ? -1 : 1;
  }
  const timeCmp = compareIsoTimestamps(a.updatedAt, b.updatedAt);
  if (timeCmp !== 0) {
    return timeCmp;
  }
  return a.id - b.id;
}

function isNonPassingConclusion(conclusion: string | null): boolean {
  return conclusion !== null && !PASSING_CONCLUSIONS.includes(conclusion);
}

export function resolveEffectiveItemsForSha(
  workflowRuns: readonly WorkflowRunRecord[],
  checkRuns: readonly CheckRunRecord[],
): readonly CheckLikeItem[] {
  const runById = new Map<number, WorkflowRunRecord>();
  for (const run of workflowRuns) {
    runById.set(run.id, run);
  }

  const checksByRunId = new Map<number, EffectiveCheckRun[]>();
  const standaloneChecks: EffectiveCheckRun[] = [];

  for (const check of checkRuns) {
    const parentRun = check.workflowRunId !== undefined ? runById.get(check.workflowRunId) : undefined;
    const normalized = normalizeCheckRun(check, parentRun);
    if (parentRun !== undefined) {
      const existing = checksByRunId.get(parentRun.id) ?? [];
      existing.push(normalized);
      checksByRunId.set(parentRun.id, existing);
    } else {
      standaloneChecks.push(normalized);
    }
  }

  const groups = new Map<string, WorkflowRunRecord[]>();
  for (const run of workflowRuns) {
    const groupKey = `${run.workflowKey}::${getTriggerFamily(run.triggerEvent)}`;
    const group = groups.get(groupKey) ?? [];
    group.push(run);
    groups.set(groupKey, group);
  }

  const effectiveItems: CheckLikeItem[] = [];

  for (const groupRuns of groups.values()) {
    const sorted = [...groupRuns].sort(compareWorkflowRunsForSuperseding);
    const nonSkipped = sorted.filter((run) => run.conclusion !== "skipped");

    if (nonSkipped.length === 0) {
      const latestSkipped = sorted[sorted.length - 1];
      if (latestSkipped !== undefined) {
        effectiveItems.push({
          name: latestSkipped.name,
          kind: "workflow_run",
          status: latestSkipped.status,
          conclusion: latestSkipped.conclusion,
          updatedAt: latestSkipped.updatedAt,
          runId: latestSkipped.id,
          runAttempt: latestSkipped.runAttempt,
          ...(latestSkipped.url !== undefined ? { url: latestSkipped.url } : {}),
        });
      }
      continue;
    }

    const winningJobByName = new Map<string, EffectiveCheckRun>();
    const latestRun = nonSkipped[nonSkipped.length - 1];

    for (let runIndex = 0; runIndex < nonSkipped.length; runIndex += 1) {
      const run = nonSkipped[runIndex];
      if (run === undefined) {
        continue;
      }
      const isSupersededByLaterRun = runIndex < nonSkipped.length - 1;
      const runChecks = checksByRunId.get(run.id) ?? [];

      if (isSupersededByLaterRun && run.conclusion === "cancelled") {
        continue;
      }

      if (runChecks.length === 0) {
        if (!isSupersededByLaterRun) {
          effectiveItems.push({
            name: run.name,
            kind: "workflow_run",
            status: run.status,
            conclusion: run.conclusion,
            updatedAt: run.updatedAt,
            runId: run.id,
            runAttempt: run.runAttempt,
            ...(run.url !== undefined ? { url: run.url } : {}),
          });
        }
        continue;
      }

      const bestInsideRun = new Map<string, EffectiveCheckRun>();
      for (const check of runChecks) {
        const prev = bestInsideRun.get(check.name);
        if (prev === undefined || compareCheckRunsSameName(check, prev) > 0) {
          bestInsideRun.set(check.name, check);
        }
      }

      for (const [jobName, check] of bestInsideRun.entries()) {
        winningJobByName.set(jobName, check);
      }
    }

    if (latestRun !== undefined) {
      const latestRunChecks = checksByRunId.get(latestRun.id) ?? [];
      if (latestRunChecks.length > 0) {
        const hasPendingJob = latestRunChecks.some((check) => check.status !== "completed");
        const hasNonPassingJob = latestRunChecks.some(
          (check) => check.status === "completed" && isNonPassingConclusion(check.conclusion),
        );
        if (latestRun.status !== "completed" && !hasPendingJob) {
          effectiveItems.push({
            name: latestRun.name,
            kind: "workflow_run",
            status: latestRun.status,
            conclusion: latestRun.conclusion,
            updatedAt: latestRun.updatedAt,
            runId: latestRun.id,
            runAttempt: latestRun.runAttempt,
            ...(latestRun.url !== undefined ? { url: latestRun.url } : {}),
          });
        } else if (
          latestRun.status === "completed" &&
          isNonPassingConclusion(latestRun.conclusion) &&
          !hasNonPassingJob
        ) {
          effectiveItems.push({
            name: latestRun.name,
            kind: "workflow_run",
            status: latestRun.status,
            conclusion: latestRun.conclusion,
            updatedAt: latestRun.updatedAt,
            runId: latestRun.id,
            runAttempt: latestRun.runAttempt,
            ...(latestRun.url !== undefined ? { url: latestRun.url } : {}),
          });
        }
      }
    }

    for (const check of winningJobByName.values()) {
      effectiveItems.push({
        name: check.name,
        kind: "check_run",
        status: check.status,
        conclusion: check.conclusion,
        ...(check.completedAt !== undefined ? { completedAt: check.completedAt } : {}),
        updatedAt: check.updatedAt,
        checkRunId: check.id,
        ...(check.workflowRunId !== undefined ? { runId: check.workflowRunId } : {}),
        runAttempt: check.runAttempt,
        ...(check.appSlug !== undefined ? { appSlug: check.appSlug } : {}),
        ...(check.url !== undefined ? { url: check.url } : {}),
      });
    }
  }

  const standaloneByName = new Map<string, EffectiveCheckRun>();
  for (const check of standaloneChecks) {
    const prev = standaloneByName.get(check.name);
    if (prev === undefined || compareCheckRunsSameName(check, prev) > 0) {
      standaloneByName.set(check.name, check);
    }
  }

  for (const check of standaloneByName.values()) {
    effectiveItems.push({
      name: check.name,
      kind: "check_run",
      status: check.status,
      conclusion: check.conclusion,
      ...(check.completedAt !== undefined ? { completedAt: check.completedAt } : {}),
      updatedAt: check.updatedAt,
      checkRunId: check.id,
      ...(check.workflowRunId !== undefined ? { runId: check.workflowRunId } : {}),
      runAttempt: check.runAttempt,
      ...(check.appSlug !== undefined ? { appSlug: check.appSlug } : {}),
      ...(check.url !== undefined ? { url: check.url } : {}),
    });
  }

  return effectiveItems;
}

const SAFE_REPO_SLUG_FOR_CLI_REGEX =
  /^[a-z0-9][a-z0-9_.-]*\/[a-z0-9][a-z0-9_.-]*$/i;

function buildLogCommand(
  repo: string,
  runId: number | undefined,
  runAttempt: number | undefined,
  checkRunId: number | undefined,
): string | undefined {
  if (!SAFE_REPO_SLUG_FOR_CLI_REGEX.test(repo)) {
    return undefined;
  }
  if (runId !== undefined) {
    if (runAttempt !== undefined) {
      return `gh run view ${runId} --repo ${repo} --attempt ${runAttempt} --log-failed`;
    }
    return `gh run view ${runId} --repo ${repo} --log-failed`;
  }
  if (checkRunId !== undefined) {
    return `gh api repos/${repo}/check-runs/${checkRunId}`;
  }
  return undefined;
}

function buildItemFailureHint(repo: string, item: CheckLikeItem): FailureHint {
  const logCommand = buildLogCommand(repo, item.runId, item.runAttempt, item.checkRunId);
  return {
    name: item.name,
    kind: item.kind,
    conclusion: item.conclusion ?? "failed",
    ...(item.runId !== undefined ? { runId: item.runId } : {}),
    ...(item.runAttempt !== undefined ? { runAttempt: item.runAttempt } : {}),
    ...(item.checkRunId !== undefined ? { checkRunId: item.checkRunId } : {}),
    ...(item.appSlug !== undefined ? { appSlug: item.appSlug } : {}),
    ...(item.url !== undefined ? { url: item.url } : {}),
    ...(logCommand !== undefined ? { logCommand } : {}),
  };
}

function buildStatusFailureHint(status: CommitStatusRecord): FailureHint {
  return {
    name: status.context,
    kind: "commit_status",
    conclusion: status.state,
    ...(status.targetUrl !== undefined ? { url: status.targetUrl } : {}),
  };
}

function makeCursor(state: RepoState): string {
  return `seq_${state.lastSeq}`;
}

function terminal(
  state: RepoState,
  targetLabel: string,
  verdict: Verdict,
  exitCode: ExitCode,
  extras?: {
    readonly headSha?: string;
    readonly failingChecks?: readonly string[];
    readonly pendingChecks?: readonly string[];
    readonly unresolvedThreads?: number;
    readonly reason?: string;
    readonly url?: string;
    readonly nextHint?: string;
    readonly failureHints?: readonly FailureHint[];
  },
): PredicateEvaluation {
  const failureHints = extras?.failureHints;
  const firstHintLogCommand = failureHints?.find((hint) => hint.logCommand !== undefined)?.logCommand;
  const nextHint = extras?.nextHint ?? firstHintLogCommand;
  return {
    status: "terminal",
    output: {
      verdict,
      exitCode,
      repo: state.repo,
      target: targetLabel,
      cursor: makeCursor(state),
      failingChecks: [...(extras?.failingChecks ?? [])],
      pendingChecks: [...(extras?.pendingChecks ?? [])],
      ...(extras?.headSha !== undefined && extras.headSha.length > 0
        ? { headSha: extras.headSha }
        : {}),
      ...(extras?.unresolvedThreads !== undefined
        ? { unresolvedThreads: extras.unresolvedThreads }
        : {}),
      ...(extras?.reason !== undefined ? { reason: extras.reason } : {}),
      ...(extras?.url !== undefined ? { url: extras.url } : {}),
      ...(nextHint !== undefined ? { nextHint } : {}),
      ...(failureHints !== undefined && failureHints.length > 0
        ? { failureHints: [...failureHints] }
        : {}),
    },
  };
}

function pending(
  reason: string,
  pendingChecks: readonly string[] = [],
  failingChecks: readonly string[] = [],
  nextCheckAtMs?: number,
): PredicateEvaluation {
  return {
    status: "pending",
    reason,
    pendingChecks: [...pendingChecks],
    failingChecks: [...failingChecks],
    ...(nextCheckAtMs !== undefined ? { nextCheckAtMs } : {}),
  };
}

export function getMergeQueueRemovalReason(
  state: RepoState,
  pr: PullRequestRecord,
): string | undefined {
  return pr.mergeQueueRemovalReason ?? dictGet(state.mergeGroupRemovals, pr.headSha)?.reason;
}

const PROGRESSED_DEPLOYMENT_STATES: readonly string[] = [
  "in_progress",
  "success",
  "failure",
  "error",
];

function compareDeploymentsNewestFirst(a: DeploymentRecord, b: DeploymentRecord): number {
  const timeCmp = compareIsoTimestamps(b.updatedAt, a.updatedAt);
  if (timeCmp !== 0) {
    return timeCmp;
  }
  if (b.seq !== a.seq) {
    return b.seq - a.seq;
  }
  return b.id - a.id;
}

function getLatestDeploymentsByEnv(
  state: RepoState,
  headSha: string,
): Map<string, DeploymentRecord> {
  const latestByEnv = new Map<string, DeploymentRecord>();
  for (const dep of Object.values(state.deployments)) {
    if (dep.headSha !== headSha) {
      continue;
    }
    const envLower = dep.environment.toLowerCase();
    const prev = latestByEnv.get(envLower);
    if (prev === undefined || compareDeploymentsNewestFirst(dep, prev) < 0) {
      latestByEnv.set(envLower, dep);
    }
  }
  return latestByEnv;
}

function getPendingDeploymentsForSha(
  state: RepoState,
  headSha: string,
): readonly PendingDeploymentRecord[] {
  const matches: PendingDeploymentRecord[] = [];
  const seenEnvs = new Set<string>();
  for (const pd of Object.values(state.pendingDeployments)) {
    if (pd.headSha === headSha) {
      matches.push(pd);
      seenEnvs.add(pd.environment.toLowerCase());
    }
  }

  for (const [envLower, latest] of getLatestDeploymentsByEnv(state, headSha).entries()) {
    if (latest.isPendingProtection && !seenEnvs.has(envLower)) {
      seenEnvs.add(envLower);
      matches.push({
        key: `dep:${latest.id}:${envLower}`,
        environment: latest.environment,
        state: latest.state,
        deploymentId: latest.id,
        ...(latest.headSha !== undefined ? { headSha: latest.headSha } : {}),
        updatedAt: latest.updatedAt,
        seq: latest.seq,
        ...(latest.url !== undefined ? { url: latest.url } : {}),
      });
    }
  }
  return matches;
}

function getPendingDeploymentsForRun(
  state: RepoState,
  run: WorkflowRunRecord,
): readonly PendingDeploymentRecord[] {
  const found: PendingDeploymentRecord[] = [...run.pendingDeployments];
  const seenKeys = new Set<string>(found.map((entry) => entry.key));
  for (const pd of Object.values(state.pendingDeployments)) {
    if (pd.workflowRunId === run.id && !seenKeys.has(pd.key)) {
      found.push(pd);
      seenKeys.add(pd.key);
    }
  }
  return found;
}

export function getUnresolvedThreadCount(pr: PullRequestRecord): number {
  const threadEntries = Object.values(pr.threads);
  const enumeratedUnresolved = threadEntries.filter((thread) => !thread.isResolved).length;
  if (pr.unresolvedThreadsCount !== undefined) {
    return Math.max(pr.unresolvedThreadsCount, enumeratedUnresolved);
  }
  return enumeratedUnresolved;
}

export function getLatestDecisiveReviewsByAuthor(
  reviews: readonly ReviewRecord[],
): readonly ReviewRecord[] {
  const byAuthor = new Map<string, ReviewRecord[]>();
  for (const review of reviews) {
    if (review.state === "PENDING") {
      continue;
    }
    const authorKey = (review.author ?? `review:${review.id}`).toLowerCase();
    const list = byAuthor.get(authorKey) ?? [];
    list.push(review);
    byAuthor.set(authorKey, list);
  }

  const results: ReviewRecord[] = [];
  for (const authorReviews of byAuthor.values()) {
    authorReviews.sort((a, b) => {
      const cmp = compareIsoTimestamps(a.submittedAt, b.submittedAt);
      return cmp !== 0 ? cmp : a.id - b.id;
    });
    let currentDecisive: ReviewRecord | undefined;
    for (const review of authorReviews) {
      if (
        review.state === "APPROVED" ||
        review.state === "CHANGES_REQUESTED" ||
        review.state === "DISMISSED"
      ) {
        currentDecisive = review;
      } else if (currentDecisive === undefined) {
        currentDecisive = review;
      }
    }
    if (currentDecisive !== undefined) {
      results.push(currentDecisive);
    }
  }
  return results;
}

export function hasUnresolvedChangesRequested(reviews: readonly ReviewRecord[]): boolean {
  const orderedByAuthor = new Map<string, ReviewRecord[]>();
  for (const review of reviews) {
    if (review.state === "PENDING") {
      continue;
    }
    const authorKey = (review.author ?? `review:${review.id}`).toLowerCase();
    const list = orderedByAuthor.get(authorKey) ?? [];
    list.push(review);
    orderedByAuthor.set(authorKey, list);
  }

  for (const authorReviews of orderedByAuthor.values()) {
    authorReviews.sort((a, b) => {
      const cmp = compareIsoTimestamps(a.submittedAt, b.submittedAt);
      return cmp !== 0 ? cmp : a.id - b.id;
    });
    let blocking = false;
    for (const rev of authorReviews) {
      if (rev.state === "CHANGES_REQUESTED") {
        blocking = true;
      } else if (rev.state === "APPROVED" || rev.state === "DISMISSED") {
        blocking = false;
      }
    }
    if (blocking) {
      return true;
    }
  }
  return false;
}

export function matchesActorFilter(
  actor: string | undefined,
  includeAuthor: string | undefined,
  excludeAuthors: readonly string[] | undefined,
): boolean {
  const lowerActor = actor?.toLowerCase();
  if (includeAuthor !== undefined) {
    if (lowerActor !== includeAuthor.toLowerCase()) {
      return false;
    }
  }
  if (excludeAuthors !== undefined && excludeAuthors.length > 0 && lowerActor !== undefined) {
    if (excludeAuthors.some((entry) => entry.toLowerCase() === lowerActor)) {
      return false;
    }
  }
  return true;
}

function normalizeMarkerToken(value: string): string {
  let trimmed = value.trim();
  if (trimmed.startsWith("<!--") && trimmed.endsWith("-->") && trimmed.length >= 7) {
    trimmed = trimmed.slice(4, -3).trim();
  }
  return trimmed;
}

export function matchesMarkerFilter(
  markers: readonly string[],
  requiredMarker: string | undefined,
): boolean {
  if (requiredMarker === undefined) {
    return true;
  }
  const normalized = normalizeMarkerToken(requiredMarker);
  if (normalized.length === 0) {
    return false;
  }
  return markers.some((entry) => entry.trim() === normalized);
}

interface CiEvaluationOutcome {
  readonly status: "green" | "pending" | "failed" | "usage_error";
  readonly reason: string;
  readonly pendingChecks: readonly string[];
  readonly failingChecks: readonly string[];
  readonly failureHints: readonly FailureHint[];
  readonly nextCheckAtMs?: number;
}

export function evaluateCiCollection(params: {
  readonly repo: string;
  readonly items: readonly CheckLikeItem[];
  readonly statuses: readonly CommitStatusRecord[];
  readonly ignore: readonly string[];
  readonly awaitCheck: readonly string[];
  readonly startupGraceMs: number;
  readonly cancelGraceMs: number;
  readonly lastPushAt?: string;
  readonly nowMs: number;
  readonly until?: "green" | "complete";
  readonly failFast?: boolean;
}): CiEvaluationOutcome {
  const filteredItems = params.items.filter(
    (item) => !matchesGlobList(item.name, params.ignore),
  );
  const filteredStatuses = params.statuses.filter(
    (st) => !matchesGlobList(st.context, params.ignore),
  );

  const registeredNames: string[] = [
    ...filteredItems.map((item) => item.name),
    ...filteredStatuses.map((st) => st.context),
  ];

  const lastPushMs =
    params.lastPushAt !== undefined ? Date.parse(params.lastPushAt) : Number.NaN;
  const inStartupGap =
    Number.isFinite(lastPushMs) && params.nowMs - lastPushMs < params.startupGraceMs;
  const startupWakeAtMs = inStartupGap ? lastPushMs + params.startupGraceMs : undefined;

  if (params.awaitCheck.some(isCatchAllPattern)) {
    return {
      status: "usage_error",
      reason: "awaitCheck contains a catch-all pattern leaving zero non-awaited checks",
      pendingChecks: registeredNames,
      failingChecks: [],
      failureHints: [],
    };
  }

  if (params.awaitCheck.length > 0 && registeredNames.length > 0) {
    const matchedCount = registeredNames.filter((name) =>
      matchesGlobList(name, params.awaitCheck),
    ).length;
    if (matchedCount === registeredNames.length) {
      if (inStartupGap && startupWakeAtMs !== undefined) {
        return {
          status: "pending",
          reason: "AWAIT_CHECK_STARTUP_GAP",
          pendingChecks: registeredNames,
          failingChecks: [],
          failureHints: [],
          nextCheckAtMs: startupWakeAtMs,
        };
      }
      return {
        status: "usage_error",
        reason: "awaitCheck patterns match 100% of registered checks",
        pendingChecks: registeredNames,
        failingChecks: [],
        failureHints: [],
      };
    }
  }

  const missingAwaited = params.awaitCheck.filter(
    (pattern) => !registeredNames.some((name) => matchGlob(pattern, name)),
  );

  if (registeredNames.length === 0) {
    if (inStartupGap && startupWakeAtMs !== undefined) {
      return {
        status: "pending",
        reason: "NO_CHECKS",
        pendingChecks: [],
        failingChecks: [],
        failureHints: [],
        nextCheckAtMs: startupWakeAtMs,
      };
    }
    if (missingAwaited.length > 0) {
      return {
        status: "pending",
        reason: "AWAITING_CHECK",
        pendingChecks: missingAwaited,
        failingChecks: [],
        failureHints: [],
      };
    }
    return {
      status: "green",
      reason: "NO_CHECKS_AFTER_GRACE",
      pendingChecks: [],
      failingChecks: [],
      failureHints: [],
    };
  }

  const pendingChecks: string[] = [];
  const failingChecks: string[] = [];
  const failingStatuses: string[] = [];
  const itemFailureHints: FailureHint[] = [];
  const statusFailureHints: FailureHint[] = [];
  let activeItemCount = 0;
  let nextCheckAtMs: number | undefined;

  const trackWake = (wakeMs: number): void => {
    if (nextCheckAtMs === undefined || wakeMs < nextCheckAtMs) {
      nextCheckAtMs = wakeMs;
    }
  };

  for (const item of filteredItems) {
    if (item.status !== "completed") {
      pendingChecks.push(item.name);
      activeItemCount += 1;
      continue;
    }
    if (item.conclusion === "cancelled") {
      const cancelledMs = Date.parse(item.completedAt ?? item.updatedAt);
      if (Number.isFinite(cancelledMs) && params.nowMs - cancelledMs < params.cancelGraceMs) {
        pendingChecks.push(item.name);
        activeItemCount += 1;
        trackWake(cancelledMs + params.cancelGraceMs);
      } else {
        failingChecks.push(item.name);
        itemFailureHints.push(buildItemFailureHint(params.repo, item));
      }
      continue;
    }
    if (item.conclusion !== null && PASSING_CONCLUSIONS.includes(item.conclusion)) {
      continue;
    }
    failingChecks.push(item.name);
    itemFailureHints.push(buildItemFailureHint(params.repo, item));
  }

  for (const st of filteredStatuses) {
    if (st.state === "pending") {
      pendingChecks.push(st.context);
    } else if (st.state === "failure" || st.state === "error") {
      failingStatuses.push(st.context);
      statusFailureHints.push(buildStatusFailureHint(st));
    }
  }

  if (filteredItems.length === 0 && inStartupGap && startupWakeAtMs !== undefined) {
    trackWake(startupWakeAtMs);
    if (failingStatuses.length > 0) {
      return {
        status: "pending",
        reason: "COMMIT_STATUS_HOLD",
        pendingChecks,
        failingChecks: [],
        failureHints: [],
        nextCheckAtMs: startupWakeAtMs,
      };
    }
    if (filteredStatuses.length > 0) {
      return {
        status: "pending",
        reason: "NO_CHECKS",
        pendingChecks,
        failingChecks: [],
        failureHints: [],
        nextCheckAtMs: startupWakeAtMs,
      };
    }
  }

  if (params.failFast === true) {
    const failFastFailing =
      activeItemCount > 0 ? failingChecks : [...failingChecks, ...failingStatuses];
    const failFastHints =
      activeItemCount > 0 ? itemFailureHints : [...itemFailureHints, ...statusFailureHints];
    if (failFastFailing.length > 0) {
      return {
        status: "failed",
        reason: `${failFastFailing.length} check(s) failed`,
        pendingChecks,
        failingChecks: failFastFailing,
        failureHints: failFastHints,
      };
    }
  }

  if (missingAwaited.length > 0) {
    const combinedPending = [...pendingChecks, ...missingAwaited];
    return {
      status: "pending",
      reason: "AWAITING_CHECK",
      pendingChecks: combinedPending,
      failingChecks: activeItemCount > 0 ? failingChecks : [...failingChecks, ...failingStatuses],
      failureHints:
        activeItemCount > 0 ? itemFailureHints : [...itemFailureHints, ...statusFailureHints],
      ...(nextCheckAtMs !== undefined ? { nextCheckAtMs } : {}),
    };
  }

  if (pendingChecks.length > 0) {
    const reason =
      failingStatuses.length > 0 && activeItemCount > 0
        ? "COMMIT_STATUS_HOLD"
        : nextCheckAtMs !== undefined
          ? "CANCEL_GRACE"
          : "CHECKS_PENDING";
    return {
      status: "pending",
      reason,
      pendingChecks,
      failingChecks: activeItemCount > 0 ? failingChecks : [...failingChecks, ...failingStatuses],
      failureHints:
        activeItemCount > 0 ? itemFailureHints : [...itemFailureHints, ...statusFailureHints],
      ...(nextCheckAtMs !== undefined ? { nextCheckAtMs } : {}),
    };
  }

  const allFailing = [...failingChecks, ...failingStatuses];
  const allHints = [...itemFailureHints, ...statusFailureHints];
  if (allFailing.length > 0) {
    return {
      status: "failed",
      reason: `${allFailing.length} check(s) failed`,
      pendingChecks: [],
      failingChecks: allFailing,
      failureHints: allHints,
    };
  }

  return {
    status: "green",
    reason: "ALL_CHECKS_GREEN",
    pendingChecks: [],
    failingChecks: [],
    failureHints: [],
  };
}

export function collectShaCiData(
  state: RepoState,
  headSha: string,
): {
  readonly workflowRuns: readonly WorkflowRunRecord[];
  readonly checkRuns: readonly CheckRunRecord[];
  readonly statuses: readonly CommitStatusRecord[];
} {
  return {
    workflowRuns: Object.values(state.workflowRuns).filter((run) => run.headSha === headSha),
    checkRuns: Object.values(state.checkRuns).filter((check) => check.headSha === headSha),
    statuses: Object.values(state.commitStatuses).filter((st) => st.headSha === headSha),
  };
}

function parseActivityMs(iso: string | undefined): number | undefined {
  if (iso === undefined || iso.length === 0 || iso === PLACEHOLDER_UPDATED_AT) {
    return undefined;
  }
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? ms : undefined;
}

function trackMaxMs(current: number | undefined, candidate: number | undefined): number | undefined {
  if (candidate === undefined) {
    return current;
  }
  if (current === undefined || candidate > current) {
    return candidate;
  }
  return current;
}

function isExcludedByAuthorList(
  actor: string | undefined,
  excludeAuthors: readonly string[] | undefined,
): boolean {
  if (excludeAuthors === undefined || excludeAuthors.length === 0 || actor === undefined) {
    return false;
  }
  return !matchesActorFilter(actor, undefined, excludeAuthors);
}

function findLatestQuietActivityMs(
  state: RepoState,
  pr: PullRequestRecord,
  stream: QuietStream,
  excludeAuthor: readonly string[] | undefined,
): number | undefined {
  let latest: number | undefined;
  const includeReview = stream === "review" || stream === "all";
  const includeComments = stream === "comments" || stream === "all";
  const includeChecks = stream === "checks" || stream === "all";

  if (includeReview) {
    for (const review of Object.values(pr.reviews)) {
      if (isExcludedByAuthorList(review.author, excludeAuthor)) {
        continue;
      }
      latest = trackMaxMs(latest, parseActivityMs(review.submittedAt));
    }
    for (const comment of Object.values(pr.comments)) {
      if (comment.commentKind !== "review") {
        continue;
      }
      if (isExcludedByAuthorList(comment.author, excludeAuthor)) {
        continue;
      }
      latest = trackMaxMs(latest, parseActivityMs(getCommentActivityTimestamp(comment)));
    }
    for (const thread of Object.values(pr.threads)) {
      if (isExcludedByAuthorList(thread.actor, excludeAuthor)) {
        continue;
      }
      latest = trackMaxMs(latest, parseActivityMs(thread.updatedAt));
    }
  }

  if (includeComments) {
    for (const comment of Object.values(pr.comments)) {
      if (isExcludedByAuthorList(comment.author, excludeAuthor)) {
        continue;
      }
      latest = trackMaxMs(latest, parseActivityMs(getCommentActivityTimestamp(comment)));
    }
  }

  if (includeChecks && pr.headSha.length > 0) {
    for (const check of Object.values(state.checkRuns)) {
      if (check.headSha !== pr.headSha) {
        continue;
      }
      if (
        isExcludedByAuthorList(check.appSlug, excludeAuthor) ||
        isExcludedByAuthorList(check.actor, excludeAuthor)
      ) {
        continue;
      }
      latest = trackMaxMs(latest, parseActivityMs(check.updatedAt));
      latest = trackMaxMs(latest, parseActivityMs(check.completedAt));
      latest = trackMaxMs(latest, parseActivityMs(check.startedAt));
    }
    for (const run of Object.values(state.workflowRuns)) {
      if (run.headSha !== pr.headSha) {
        continue;
      }
      if (isExcludedByAuthorList(run.actor, excludeAuthor)) {
        continue;
      }
      latest = trackMaxMs(latest, parseActivityMs(run.updatedAt));
      latest = trackMaxMs(latest, parseActivityMs(run.createdAt));
      latest = trackMaxMs(latest, parseActivityMs(run.runStartedAt));
    }
    for (const status of Object.values(state.commitStatuses)) {
      if (status.headSha !== pr.headSha) {
        continue;
      }
      if (isExcludedByAuthorList(status.actor, excludeAuthor)) {
        continue;
      }
      latest = trackMaxMs(latest, parseActivityMs(status.updatedAt));
    }
  }

  for (const entry of state.events) {
    if (
      isExcludedByAuthorList(entry.actor, excludeAuthor) ||
      isExcludedByAuthorList(entry.appSlug, excludeAuthor)
    ) {
      continue;
    }
    const matchesPrNumber = entry.prNumbers.includes(pr.number);
    const matchesSha = pr.headSha.length > 0 && entry.headSha === pr.headSha;
    const isReviewEvent =
      entry.event === "pull_request_review" ||
      entry.event === "pull_request_review_comment" ||
      entry.event === "pull_request_review_thread";
    const isCommentEvent =
      entry.event === "issue_comment" || entry.event === "pull_request_review_comment";
    const isCheckEvent =
      entry.event === "check_run" || entry.event === "workflow_run" || entry.event === "status";
    const matchesCurrentHeadCheck =
      entry.headSha !== undefined ? matchesSha : matchesPrNumber;

    if (
      (includeReview && isReviewEvent && matchesPrNumber) ||
      (includeComments && isCommentEvent && matchesPrNumber) ||
      (includeChecks && isCheckEvent && matchesCurrentHeadCheck)
    ) {
      latest = trackMaxMs(latest, parseActivityMs(entry.receivedAt));
    }
  }

  return latest;
}

export function evaluateQuietRequirements(
  state: RepoState,
  pr: PullRequestRecord,
  quietReqs: readonly QuietReq[] | undefined,
  excludeAuthor: readonly string[] | undefined,
  nowMs: number,
  armedAtMs: number | undefined,
): { readonly pending: false } | { readonly pending: true; readonly dueAtMs: number } {
  if (quietReqs === undefined || quietReqs.length === 0) {
    return { pending: false };
  }
  let maxDueAtMs: number | undefined;
  for (const req of quietReqs) {
    const quietMs = req.seconds * 1000;
    const latestMs = findLatestQuietActivityMs(state, pr, req.stream, excludeAuthor);
    let dueAtMs: number;
    if (armedAtMs !== undefined) {
      const baselineMs = latestMs !== undefined ? Math.max(armedAtMs, latestMs) : armedAtMs;
      dueAtMs = baselineMs + quietMs;
    } else {
      dueAtMs = latestMs !== undefined ? latestMs + quietMs : 0;
    }
    if (nowMs < dueAtMs && (maxDueAtMs === undefined || dueAtMs > maxDueAtMs)) {
      maxDueAtMs = dueAtMs;
    }
  }
  if (maxDueAtMs !== undefined) {
    return { pending: true, dueAtMs: maxDueAtMs };
  }
  return { pending: false };
}

function getPrTargetNumbers(
  target: Extract<WaitTarget, { readonly kind: "pr_ready" | "pr_ci" | "pr_quiet" }>,
): readonly number[] {
  const unique: number[] = [target.prNumber];
  for (const num of target.prNumbers ?? []) {
    if (!unique.includes(num)) {
      unique.push(num);
    }
  }
  return unique;
}

function formatTargetLabel(target: WaitTarget): string {
  switch (target.kind) {
    case "pr_ready": {
      const nums = getPrTargetNumbers(target);
      return nums.map((n) => `pr#${n}`).join(",");
    }
    case "pr_ci": {
      const nums = getPrTargetNumbers(target);
      return `${nums.map((n) => `pr#${n}`).join(",")}:ci`;
    }
    case "pr_quiet": {
      const nums = getPrTargetNumbers(target);
      return `${nums.map((n) => `pr#${n}`).join(",")}:quiet`;
    }
    case "pr_review":
      return `pr#${target.prNumber}:review`;
    case "pr_comment":
      return `pr#${target.prNumber}:comment`;
    case "pr_label":
      return `pr#${target.prNumber}:label`;
    case "pr_queue":
      return `pr#${target.prNumber}:queue`;
    case "pr_closed":
      return `pr#${target.prNumber}:closed`;
    case "run":
      return target.runId !== undefined ? `run#${target.runId}` : `run:${target.workflowName ?? "latest"}`;
    case "status":
      return `status:${target.context}`;
    case "issue":
      return `issue#${target.issueNumber}`;
    case "release":
      return target.tagPattern !== undefined ? `release:${target.tagPattern}` : "release";
    case "deploy":
      return target.environment !== undefined ? `deploy:${target.environment}` : "deploy";
    case "event":
      return target.action !== undefined ? `event:${target.eventType}.${target.action}` : `event:${target.eventType}`;
    case "composite":
      return target.label ?? "composite";
  }
}

function evaluateSinglePrTarget(
  state: RepoState,
  target: Extract<WaitTarget, { readonly kind: "pr_ready" | "pr_ci" | "pr_quiet" }>,
  prNumber: number,
  nowMs: number,
  armedAtMs: number | undefined,
): PredicateEvaluation {
  const singleLabel =
    target.kind === "pr_ci"
      ? `pr#${prNumber}:ci`
      : target.kind === "pr_quiet"
        ? `pr#${prNumber}:quiet`
        : `pr#${prNumber}`;
  const pr = dictGet(state.pullRequests, String(prNumber));
  if (pr === undefined) {
    return pending("PR_NOT_FOUND");
  }

  if (
    target.headSha !== undefined &&
    target.followHead !== true &&
    pr.headSha.length > 0 &&
    pr.headSha !== target.headSha
  ) {
    return terminal(state, singleLabel, "SUPERSEDED", EXIT_CODE.SUPERSEDED, {
      headSha: pr.headSha,
      reason: `head moved from ${target.headSha} to ${pr.headSha}`,
      ...(pr.url !== undefined ? { url: pr.url } : {}),
    });
  }

  const removalReason = getMergeQueueRemovalReason(state, pr);
  if (removalReason !== undefined && removalReason.toLowerCase() === "merged") {
    return terminal(state, singleLabel, "MERGED", EXIT_CODE.MATCH, {
      headSha: pr.headSha,
      reason: removalReason,
      ...(pr.url !== undefined ? { url: pr.url } : {}),
    });
  }

  if (pr.merged || pr.state === "MERGED") {
    return terminal(state, singleLabel, "MERGED", EXIT_CODE.MATCH, {
      headSha: pr.headSha,
      ...(pr.url !== undefined ? { url: pr.url } : {}),
    });
  }

  if (pr.state === "CLOSED") {
    return terminal(state, singleLabel, "CLOSED_UNMERGED", EXIT_CODE.NEGATIVE_VERDICT, {
      headSha: pr.headSha,
      ...(pr.url !== undefined ? { url: pr.url } : {}),
    });
  }

  if (target.kind === "pr_quiet") {
    const quiet = evaluateQuietRequirements(
      state,
      pr,
      target.quiet,
      target.excludeAuthor,
      nowMs,
      armedAtMs,
    );
    if (quiet.pending) {
      return pending("QUIET_WINDOW_PENDING", [], [], quiet.dueAtMs);
    }
    return terminal(state, singleLabel, "QUIET", EXIT_CODE.MATCH, {
      headSha: pr.headSha,
      reason: "QUIET_WINDOW_ELAPSED",
      ...(pr.url !== undefined ? { url: pr.url } : {}),
    });
  }

  const pendingDeps = getPendingDeploymentsForSha(state, pr.headSha);
  if (pendingDeps.length > 0) {
    return terminal(state, singleLabel, "PENDING_DEPLOYMENT", EXIT_CODE.BLOCKED, {
      headSha: pr.headSha,
      pendingChecks: pendingDeps.map((entry) => entry.environment),
      reason: `pending deployment approval: ${pendingDeps.map((entry) => entry.environment).join(", ")}`,
      ...(pr.url !== undefined ? { url: pr.url } : {}),
    });
  }

  if (target.kind === "pr_ready") {
    if (pr.mergeableState?.toLowerCase() === "waiting") {
      const hasResolvedDeployment =
        pr.headSha.length > 0 &&
        Array.from(getLatestDeploymentsByEnv(state, pr.headSha).values()).some(
          (dep) =>
            !dep.isPendingProtection &&
            PROGRESSED_DEPLOYMENT_STATES.includes(dep.state.toLowerCase()) &&
            compareIsoTimestamps(dep.updatedAt, pr.updatedAt) >= 0,
        );
      if (!hasResolvedDeployment) {
        return terminal(state, singleLabel, "PENDING_DEPLOYMENT", EXIT_CODE.BLOCKED, {
          headSha: pr.headSha,
          reason: "pull request mergeable state is waiting",
          ...(pr.url !== undefined ? { url: pr.url } : {}),
        });
      }
    }

    if (pr.mergeable === "CONFLICTING") {
      return terminal(state, singleLabel, "CONFLICTING", EXIT_CODE.BLOCKED, {
        headSha: pr.headSha,
        reason: "pull request has merge conflicts",
        ...(pr.url !== undefined ? { url: pr.url } : {}),
      });
    }

    if (pr.draft && target.allowDraft !== true) {
      return pending("DRAFT");
    }

    if (hasUnresolvedChangesRequested(Object.values(pr.reviews))) {
      return terminal(state, singleLabel, "CHANGES_REQUESTED", EXIT_CODE.NEGATIVE_VERDICT, {
        headSha: pr.headSha,
        reason: "reviewer requested changes",
        ...(pr.url !== undefined ? { url: pr.url } : {}),
      });
    }
  }

  const shaData = collectShaCiData(state, pr.headSha);
  const items = resolveEffectiveItemsForSha(shaData.workflowRuns, shaData.checkRuns);
  const ci = evaluateCiCollection({
    repo: state.repo,
    items,
    statuses: shaData.statuses,
    ignore: target.ignore ?? [],
    awaitCheck: target.awaitCheck ?? [],
    startupGraceMs: target.startupGraceMs ?? DEFAULT_STARTUP_GRACE_MS,
    cancelGraceMs: target.cancelGraceMs ?? DEFAULT_CANCEL_GRACE_MS,
    ...(pr.lastPushAt !== undefined ? { lastPushAt: pr.lastPushAt } : {}),
    ...(target.until !== undefined ? { until: target.until } : {}),
    ...(target.failFast !== undefined ? { failFast: target.failFast } : {}),
    nowMs,
  });

  if (ci.status === "usage_error") {
    return terminal(state, singleLabel, "USAGE_ERROR", EXIT_CODE.USAGE_ERROR, {
      headSha: pr.headSha,
      pendingChecks: ci.pendingChecks,
      reason: ci.reason,
      ...(pr.url !== undefined ? { url: pr.url } : {}),
    });
  }

  if (ci.status === "failed") {
    return terminal(state, singleLabel, "CI_FAILED", EXIT_CODE.NEGATIVE_VERDICT, {
      headSha: pr.headSha,
      failingChecks: ci.failingChecks,
      reason: ci.reason,
      ...(pr.url !== undefined ? { url: pr.url } : {}),
      failureHints: ci.failureHints,
    });
  }

  if (ci.status === "pending") {
    return pending(ci.reason, ci.pendingChecks, ci.failingChecks, ci.nextCheckAtMs);
  }

  if (target.kind === "pr_ci") {
    const quiet = evaluateQuietRequirements(
      state,
      pr,
      target.quiet,
      target.excludeAuthor,
      nowMs,
      armedAtMs,
    );
    if (quiet.pending) {
      return pending("QUIET_WINDOW_PENDING", [], [], quiet.dueAtMs);
    }
    const verdict = target.until === "complete" ? "COMPLETE" : "GREEN";
    return terminal(state, singleLabel, verdict, EXIT_CODE.MATCH, {
      headSha: pr.headSha,
      ...(pr.url !== undefined ? { url: pr.url } : {}),
    });
  }

  if (pr.mergeable === "UNKNOWN" && target.requireMergeable !== false) {
    return pending("MERGEABLE_UNKNOWN");
  }

  const unresolvedThreads = getUnresolvedThreadCount(pr);
  if (unresolvedThreads > 0 && target.allowThreads !== true) {
    return terminal(state, singleLabel, "THREADS_OPEN", EXIT_CODE.BLOCKED, {
      headSha: pr.headSha,
      unresolvedThreads,
      reason: `${unresolvedThreads} unresolved review thread(s)`,
      ...(pr.url !== undefined ? { url: pr.url } : {}),
    });
  }

  const quiet = evaluateQuietRequirements(
    state,
    pr,
    target.quiet,
    target.excludeAuthor,
    nowMs,
    armedAtMs,
  );
  if (quiet.pending) {
    return pending("QUIET_WINDOW_PENDING", [], [], quiet.dueAtMs);
  }

  return terminal(state, singleLabel, "READY", EXIT_CODE.MATCH, {
    headSha: pr.headSha,
    unresolvedThreads,
    ...(pr.url !== undefined ? { url: pr.url } : {}),
  });
}

export function explainPullRequest(
  state: RepoState,
  prNumber: number,
  options: ExplainPullRequestOptions = {},
  nowMs: number = Date.now(),
): PrExplain {
  const pr = dictGet(state.pullRequests, String(prNumber));
  const target: WaitTarget = {
    kind: "pr_ready",
    prNumber,
    ...(options.headSha !== undefined ? { headSha: options.headSha } : {}),
    ...(options.ignore !== undefined && options.ignore.length > 0
      ? { ignore: [...options.ignore] }
      : {}),
    ...(options.quiet !== undefined && options.quiet.length > 0
      ? { quiet: [...options.quiet] }
      : {}),
  };
  const evaluation = evaluatePredicate(state, target, nowMs);
  const evaluatedVerdict: Verdict | "PENDING" =
    evaluation.status === "terminal" ? evaluation.output.verdict : "PENDING";
  const reason =
    evaluation.status === "terminal"
      ? (evaluation.output.reason ?? evaluation.output.verdict)
      : evaluation.reason;

  if (pr === undefined) {
    return {
      number: prNumber,
      state: "UNKNOWN",
      draft: false,
      merged: false,
      headSha: "",
      baseRef: null,
      mergeable: "UNKNOWN",
      unresolvedThreads: 0,
      pendingChecks: [],
      failingChecks: [],
      failureHints: [],
      latestActivityAt: null,
      evaluatedVerdict,
      reason,
    };
  }

  const shaData = collectShaCiData(state, pr.headSha);
  const items = resolveEffectiveItemsForSha(shaData.workflowRuns, shaData.checkRuns);
  const ci = evaluateCiCollection({
    repo: state.repo,
    items,
    statuses: shaData.statuses,
    ignore: options.ignore ?? [],
    awaitCheck: [],
    startupGraceMs: DEFAULT_STARTUP_GRACE_MS,
    cancelGraceMs: DEFAULT_CANCEL_GRACE_MS,
    ...(pr.lastPushAt !== undefined ? { lastPushAt: pr.lastPushAt } : {}),
    nowMs,
  });

  let latestMs: number | undefined;
  latestMs = trackMaxMs(latestMs, parseActivityMs(pr.updatedAt));
  latestMs = trackMaxMs(latestMs, parseActivityMs(pr.lastPushAt));
  for (const rev of Object.values(pr.reviews)) {
    latestMs = trackMaxMs(latestMs, parseActivityMs(rev.submittedAt));
  }
  for (const comment of Object.values(pr.comments)) {
    latestMs = trackMaxMs(latestMs, parseActivityMs(getCommentActivityTimestamp(comment)));
  }
  for (const thread of Object.values(pr.threads)) {
    latestMs = trackMaxMs(latestMs, parseActivityMs(thread.updatedAt));
  }
  for (const check of shaData.checkRuns) {
    latestMs = trackMaxMs(latestMs, parseActivityMs(check.updatedAt));
    latestMs = trackMaxMs(latestMs, parseActivityMs(check.completedAt));
    latestMs = trackMaxMs(latestMs, parseActivityMs(check.startedAt));
  }
  for (const run of shaData.workflowRuns) {
    latestMs = trackMaxMs(latestMs, parseActivityMs(run.updatedAt));
    latestMs = trackMaxMs(latestMs, parseActivityMs(run.createdAt));
    latestMs = trackMaxMs(latestMs, parseActivityMs(run.runStartedAt));
  }
  for (const status of shaData.statuses) {
    latestMs = trackMaxMs(latestMs, parseActivityMs(status.updatedAt));
  }
  const latestEventMs = findLatestQuietActivityMs(state, pr, "all", undefined);
  latestMs = trackMaxMs(latestMs, latestEventMs);

  return {
    number: pr.number,
    state: pr.state,
    draft: pr.draft,
    merged: pr.merged,
    headSha: pr.headSha,
    baseRef: pr.baseRef ?? null,
    mergeable: pr.mergeable,
    unresolvedThreads: getUnresolvedThreadCount(pr),
    pendingChecks: ci.pendingChecks,
    failingChecks: ci.failingChecks,
    failureHints: ci.failureHints,
    latestActivityAt: latestMs !== undefined ? new Date(latestMs).toISOString() : null,
    evaluatedVerdict,
    reason,
    ...(pr.url !== undefined ? { url: pr.url } : {}),
  };
}

export function evaluatePredicate(
  state: RepoState,
  target: WaitTarget,
  nowMs: number = Date.now(),
  context?: EvaluatePredicateContext,
): PredicateEvaluation {
  const targetLabel = formatTargetLabel(target);
  const armedAtMs = context?.armedAtMs;

  switch (target.kind) {
    case "pr_ready":
    case "pr_ci":
    case "pr_quiet": {
      const prNumbers = getPrTargetNumbers(target);
      if (prNumbers.length === 1) {
        return evaluateSinglePrTarget(
          state,
          target,
          prNumbers[0] ?? target.prNumber,
          nowMs,
          armedAtMs,
        );
      }

      const positiveResults: Extract<PredicateEvaluation, { readonly status: "terminal" }>[] = [];
      let firstPendingReason: string | undefined;
      const pendingChecks: string[] = [];
      const failingChecks: string[] = [];
      let earliestNextCheckAtMs: number | undefined;

      for (const prNumber of prNumbers) {
        const result = evaluateSinglePrTarget(state, target, prNumber, nowMs, armedAtMs);
        if (result.status === "terminal") {
          if (result.output.exitCode !== EXIT_CODE.MATCH) {
            return result;
          }
          positiveResults.push(result);
        } else {
          if (firstPendingReason === undefined) {
            firstPendingReason = result.reason;
          }
          for (const check of result.pendingChecks) {
            if (!pendingChecks.includes(check)) {
              pendingChecks.push(check);
            }
          }
          for (const check of result.failingChecks) {
            if (!failingChecks.includes(check)) {
              failingChecks.push(check);
            }
          }
          if (
            result.nextCheckAtMs !== undefined &&
            (earliestNextCheckAtMs === undefined || result.nextCheckAtMs < earliestNextCheckAtMs)
          ) {
            earliestNextCheckAtMs = result.nextCheckAtMs;
          }
        }
      }

      if (firstPendingReason !== undefined) {
        return pending(firstPendingReason, pendingChecks, failingChecks, earliestNextCheckAtMs);
      }

      const allMerged = positiveResults.every((entry) => entry.output.verdict === "MERGED");
      const verdict: Verdict = allMerged
        ? "MERGED"
        : target.kind === "pr_ci"
          ? target.until === "complete"
            ? "COMPLETE"
            : "GREEN"
          : target.kind === "pr_quiet"
            ? "QUIET"
            : "READY";
      const first = positiveResults[0]?.output;
      const totalUnresolved =
        target.kind === "pr_ready"
          ? positiveResults.reduce((sum, entry) => sum + (entry.output.unresolvedThreads ?? 0), 0)
          : undefined;
      return terminal(state, targetLabel, verdict, EXIT_CODE.MATCH, {
        ...(first?.headSha !== undefined ? { headSha: first.headSha } : {}),
        ...(totalUnresolved !== undefined ? { unresolvedThreads: totalUnresolved } : {}),
        ...(target.kind === "pr_quiet" && !allMerged ? { reason: "QUIET_WINDOW_ELAPSED" } : {}),
        ...(first?.url !== undefined ? { url: first.url } : {}),
      });
    }

    case "pr_review": {
      const pr = dictGet(state.pullRequests, String(target.prNumber));
      if (pr === undefined) {
        return pending("PR_NOT_FOUND");
      }
      const removalReason = getMergeQueueRemovalReason(state, pr);
      if (removalReason !== undefined && removalReason.toLowerCase() === "merged") {
        return terminal(state, targetLabel, "MERGED", EXIT_CODE.MATCH, {
          headSha: pr.headSha,
          reason: removalReason,
          ...(pr.url !== undefined ? { url: pr.url } : {}),
        });
      }
      if (pr.merged || pr.state === "MERGED") {
        return terminal(state, targetLabel, "MERGED", EXIT_CODE.MATCH, {
          headSha: pr.headSha,
          ...(pr.url !== undefined ? { url: pr.url } : {}),
        });
      }
      if (pr.state === "CLOSED") {
        return terminal(state, targetLabel, "CLOSED_UNMERGED", EXIT_CODE.NEGATIVE_VERDICT, {
          headSha: pr.headSha,
          ...(pr.url !== undefined ? { url: pr.url } : {}),
        });
      }

      const sinceMs = target.since !== undefined ? Date.parse(target.since) : undefined;
      const filteredReviews = Object.values(pr.reviews).filter((rev) => {
        if (rev.state === "PENDING") {
          return false;
        }
        if (target.sinceSeq !== undefined && rev.seq <= target.sinceSeq) {
          return false;
        }
        if (sinceMs !== undefined && Number.isFinite(sinceMs)) {
          if (Date.parse(rev.submittedAt) <= sinceMs) {
            return false;
          }
        }
        if (!matchesActorFilter(rev.author, target.author, target.excludeAuthor)) {
          return false;
        }
        if (!matchesMarkerFilter(rev.markers, target.marker)) {
          return false;
        }
        return true;
      });

      if (filteredReviews.length === 0) {
        return pending("AWAITING_REVIEW");
      }

      if (target.state !== undefined) {
        if (target.state === "COMMENTED") {
          const matchedCommented = filteredReviews.find((rev) => rev.state === "COMMENTED");
          if (matchedCommented === undefined) {
            return pending("AWAITING_MATCHING_REVIEW_STATE");
          }
          return terminal(state, targetLabel, "REVIEWED", EXIT_CODE.MATCH, {
            headSha: pr.headSha,
            reason: matchedCommented.state,
            ...(matchedCommented.url !== undefined ? { url: matchedCommented.url } : {}),
          });
        }
        const decisive = getLatestDecisiveReviewsByAuthor(filteredReviews);
        const matched = decisive.find((rev) => rev.state === target.state);
        if (matched === undefined) {
          return pending("AWAITING_MATCHING_REVIEW_STATE");
        }
        const isNegative = matched.state === "CHANGES_REQUESTED";
        return terminal(
          state,
          targetLabel,
          isNegative ? "CHANGES_REQUESTED" : "REVIEWED",
          isNegative ? EXIT_CODE.NEGATIVE_VERDICT : EXIT_CODE.MATCH,
          {
            headSha: pr.headSha,
            reason: matched.state,
            ...(matched.url !== undefined ? { url: matched.url } : {}),
          },
        );
      }

      const decisive = getLatestDecisiveReviewsByAuthor(filteredReviews);
      const changesReq = decisive.find((rev) => rev.state === "CHANGES_REQUESTED");
      if (changesReq !== undefined) {
        return terminal(state, targetLabel, "CHANGES_REQUESTED", EXIT_CODE.NEGATIVE_VERDICT, {
          headSha: pr.headSha,
          reason:
            changesReq.author !== undefined
              ? `changes requested by ${changesReq.author}`
              : "changes requested",
          ...(changesReq.url !== undefined ? { url: changesReq.url } : {}),
        });
      }

      if (target.requireApproval === true) {
        const approval = decisive.find((rev) => rev.state === "APPROVED");
        if (approval === undefined) {
          return pending("AWAITING_APPROVAL");
        }
        return terminal(state, targetLabel, "REVIEWED", EXIT_CODE.MATCH, {
          headSha: pr.headSha,
          reason: "APPROVED",
          ...(approval.url !== undefined ? { url: approval.url } : {}),
        });
      }

      const activeReview = decisive.find((rev) => rev.state !== "DISMISSED");
      if (activeReview === undefined) {
        return pending("REVIEWS_DISMISSED");
      }
      return terminal(state, targetLabel, "REVIEWED", EXIT_CODE.MATCH, {
        headSha: pr.headSha,
        reason: activeReview.state,
        ...(activeReview.url !== undefined ? { url: activeReview.url } : {}),
      });
    }

    case "pr_comment": {
      const pr = dictGet(state.pullRequests, String(target.prNumber));
      if (pr === undefined) {
        return pending("PR_NOT_FOUND");
      }
      const sinceMs = target.since !== undefined ? Date.parse(target.since) : undefined;
      const matches = Object.values(pr.comments).filter((comment) => {
        if (target.sinceSeq !== undefined && comment.seq <= target.sinceSeq) {
          return false;
        }
        const activityMs = Date.parse(getCommentActivityTimestamp(comment));
        if (sinceMs !== undefined && Number.isFinite(sinceMs) && activityMs <= sinceMs) {
          return false;
        }
        if (!matchesActorFilter(comment.author, target.author, target.excludeAuthor)) {
          return false;
        }
        if (!matchesMarkerFilter(comment.markers, target.marker)) {
          return false;
        }
        return true;
      });
      if (matches.length === 0) {
        return pending("AWAITING_COMMENT");
      }
      const latest = matches.sort((a, b) =>
        compareIsoTimestamps(getCommentActivityTimestamp(b), getCommentActivityTimestamp(a)),
      )[0];
      return terminal(state, targetLabel, "COMMENTED", EXIT_CODE.MATCH, {
        headSha: pr.headSha,
        ...(latest?.author !== undefined ? { reason: `comment by ${latest.author}` } : {}),
        ...(latest?.url !== undefined ? { url: latest.url } : {}),
      });
    }

    case "pr_label": {
      const pr = dictGet(state.pullRequests, String(target.prNumber));
      if (pr === undefined) {
        return pending("PR_NOT_FOUND");
      }
      const targetLabels = [target.label, ...(target.labels ?? [])].map((entry) =>
        entry.toLowerCase(),
      );
      const prLabels = new Set<string>(pr.labels.map((entry) => entry.toLowerCase()));
      const mode = target.mode ?? "present";
      if (pr.isPlaceholder === true && mode === "absent") {
        return pending("AWAITING_PR_STATE", []);
      }
      const matched =
        mode === "absent"
          ? targetLabels.every((entry) => !prLabels.has(entry))
          : targetLabels.every((entry) => prLabels.has(entry));
      if (!matched) {
        return pending("AWAITING_LABEL");
      }
      return terminal(state, targetLabel, "LABEL_MATCHED", EXIT_CODE.MATCH, {
        headSha: pr.headSha,
        reason: target.label,
        ...(pr.url !== undefined ? { url: pr.url } : {}),
      });
    }

    case "pr_queue": {
      const pr = dictGet(state.pullRequests, String(target.prNumber));
      if (pr === undefined) {
        return pending("PR_NOT_FOUND");
      }
      const removalReason = getMergeQueueRemovalReason(state, pr);
      if (pr.merged || pr.state === "MERGED") {
        return terminal(state, targetLabel, "MERGED", EXIT_CODE.MATCH, {
          headSha: pr.headSha,
          ...(pr.url !== undefined ? { url: pr.url } : {}),
        });
      }
      if (removalReason !== undefined && removalReason.toLowerCase() === "merged") {
        return terminal(state, targetLabel, "MERGED", EXIT_CODE.MATCH, {
          headSha: pr.headSha,
          reason: removalReason,
          ...(pr.url !== undefined ? { url: pr.url } : {}),
        });
      }
      if (removalReason !== undefined) {
        return terminal(state, targetLabel, "EJECTED", EXIT_CODE.NEGATIVE_VERDICT, {
          headSha: pr.headSha,
          reason: removalReason,
          ...(pr.url !== undefined ? { url: pr.url } : {}),
        });
      }
      const mgRemoval = dictGet(state.mergeGroupRemovals, pr.headSha);
      if (mgRemoval !== undefined) {
        if (mgRemoval.reason?.toLowerCase() === "merged") {
          return terminal(state, targetLabel, "MERGED", EXIT_CODE.MATCH, {
            headSha: pr.headSha,
            reason: mgRemoval.reason,
            ...(pr.url !== undefined ? { url: pr.url } : {}),
          });
        }
        return terminal(state, targetLabel, "EJECTED", EXIT_CODE.NEGATIVE_VERDICT, {
          headSha: pr.headSha,
          reason: mgRemoval.reason ?? "removed_from_merge_queue",
          ...(pr.url !== undefined ? { url: pr.url } : {}),
        });
      }
      if (pr.state === "CLOSED") {
        return terminal(state, targetLabel, "CLOSED_UNMERGED", EXIT_CODE.NEGATIVE_VERDICT, {
          headSha: pr.headSha,
          ...(pr.url !== undefined ? { url: pr.url } : {}),
        });
      }
      return pending("IN_MERGE_QUEUE");
    }

    case "pr_closed": {
      const pr = dictGet(state.pullRequests, String(target.prNumber));
      if (pr === undefined) {
        return pending("PR_NOT_FOUND");
      }
      const removalReason = getMergeQueueRemovalReason(state, pr);
      if (removalReason !== undefined && removalReason.toLowerCase() === "merged") {
        return terminal(state, targetLabel, "MERGED", EXIT_CODE.MATCH, {
          headSha: pr.headSha,
          reason: removalReason,
          ...(pr.url !== undefined ? { url: pr.url } : {}),
        });
      }
      if (pr.merged || pr.state === "MERGED") {
        return terminal(state, targetLabel, "MERGED", EXIT_CODE.MATCH, {
          headSha: pr.headSha,
          ...(pr.url !== undefined ? { url: pr.url } : {}),
        });
      }
      if (pr.state === "CLOSED") {
        return terminal(state, targetLabel, "CLOSED_UNMERGED", EXIT_CODE.NEGATIVE_VERDICT, {
          headSha: pr.headSha,
          ...(pr.url !== undefined ? { url: pr.url } : {}),
        });
      }
      return pending("PR_OPEN");
    }

    case "run": {
      const allRuns = Object.values(state.workflowRuns);
      let run: WorkflowRunRecord | undefined;
      if (target.runId !== undefined) {
        run = dictGet(state.workflowRuns, String(target.runId));
      } else {
        const candidates = allRuns.filter((entry) => {
          if (target.workflowId !== undefined && entry.workflowId !== target.workflowId) {
            return false;
          }
          if (
            target.workflowName !== undefined &&
            entry.name.toLowerCase() !== target.workflowName.toLowerCase()
          ) {
            return false;
          }
          if (target.branch !== undefined && entry.branch !== target.branch) {
            return false;
          }
          if (target.headSha !== undefined && entry.headSha !== target.headSha) {
            return false;
          }
          return true;
        });
        const nonSkippedCandidates = candidates.filter((entry) => entry.conclusion !== "skipped");
        const pool = nonSkippedCandidates.length > 0 ? nonSkippedCandidates : candidates;
        run = pool.sort(compareWorkflowRunsForSuperseding)[pool.length - 1];
      }

      if (run === undefined) {
        return pending("RUN_NOT_FOUND");
      }

      if (target.runAttempt !== undefined) {
        if (run.runAttempt < target.runAttempt) {
          return pending("AWAITING_RUN_ATTEMPT", [run.name]);
        }
        if (run.runAttempt > target.runAttempt) {
          return terminal(state, targetLabel, "SUPERSEDED", EXIT_CODE.SUPERSEDED, {
            headSha: run.headSha,
            reason: `run attempt moved from ${target.runAttempt} to ${run.runAttempt}`,
            ...(run.url !== undefined ? { url: run.url } : {}),
          });
        }
      }

      const pendingDeps = getPendingDeploymentsForRun(state, run);
      if (pendingDeps.length > 0) {
        return terminal(state, targetLabel, "PENDING_DEPLOYMENT", EXIT_CODE.BLOCKED, {
          headSha: run.headSha,
          pendingChecks: pendingDeps.map((entry) => entry.environment),
          reason: `pending deployment approval: ${pendingDeps.map((entry) => entry.environment).join(", ")}`,
          ...(run.url !== undefined ? { url: run.url } : {}),
        });
      }

      const sameFamilyLater = allRuns.some(
        (candidate) =>
          candidate.headSha === run.headSha &&
          candidate.workflowKey === run.workflowKey &&
          getTriggerFamily(candidate.triggerEvent) === getTriggerFamily(run.triggerEvent) &&
          candidate.conclusion !== "skipped" &&
          candidate.id !== run.id &&
          compareWorkflowRunsForSuperseding(candidate, run) > 0,
      );
      if (run.conclusion === "cancelled" && sameFamilyLater) {
        return terminal(state, targetLabel, "SUPERSEDED", EXIT_CODE.SUPERSEDED, {
          headSha: run.headSha,
          reason: "run superseded by a newer workflow run",
          ...(run.url !== undefined ? { url: run.url } : {}),
        });
      }

      const cancelGraceMs = target.cancelGraceMs ?? DEFAULT_CANCEL_GRACE_MS;
      const bestByJobName = new Map<string, EffectiveCheckRun>();
      for (const check of Object.values(state.checkRuns)) {
        if (check.workflowRunId !== run.id) {
          continue;
        }
        const normalized = normalizeCheckRun(check, run);
        const prev = bestByJobName.get(normalized.name);
        if (prev === undefined || compareCheckRunsSameName(normalized, prev) > 0) {
          bestByJobName.set(normalized.name, normalized);
        }
      }
      const runChecks = [...bestByJobName.values()];

      let filteredCiGreen = false;
      let hasIgnoredNonPassingJob = false;
      if (runChecks.length > 0) {
        const ignore = target.ignore ?? [];
        const awaitCheck = target.awaitCheck ?? [];
        hasIgnoredNonPassingJob = runChecks.some(
          (check) =>
            check.status === "completed" &&
            isNonPassingConclusion(check.conclusion) &&
            matchesGlobList(check.name, ignore),
        );
        const ci = evaluateCiCollection({
          repo: state.repo,
          items: runChecks.map((check) => ({
            name: check.name,
            kind: "check_run",
            status: check.status,
            conclusion: check.conclusion,
            ...(check.completedAt !== undefined ? { completedAt: check.completedAt } : {}),
            updatedAt: check.updatedAt,
            checkRunId: check.id,
            runId: check.workflowRunId ?? run.id,
            runAttempt: check.runAttempt,
            ...(check.appSlug !== undefined ? { appSlug: check.appSlug } : {}),
            ...(check.url !== undefined ? { url: check.url } : {}),
          })),
          statuses: [],
          ignore,
          awaitCheck,
          startupGraceMs: target.startupGraceMs ?? DEFAULT_STARTUP_GRACE_MS,
          cancelGraceMs,
          nowMs,
        });
        if (ci.status === "usage_error") {
          return terminal(state, targetLabel, "USAGE_ERROR", EXIT_CODE.USAGE_ERROR, {
            headSha: run.headSha,
            pendingChecks: ci.pendingChecks,
            reason: ci.reason,
            ...(run.url !== undefined ? { url: run.url } : {}),
          });
        }
        if (ci.status === "pending") {
          return pending(ci.reason, ci.pendingChecks, ci.failingChecks, ci.nextCheckAtMs);
        }
        if (ci.status === "failed") {
          return terminal(state, targetLabel, "CI_FAILED", EXIT_CODE.NEGATIVE_VERDICT, {
            headSha: run.headSha,
            failingChecks: ci.failingChecks,
            reason: ci.reason,
            ...(run.url !== undefined ? { url: run.url } : {}),
            failureHints: ci.failureHints,
          });
        }
        filteredCiGreen = true;
      }

      if (run.status !== "completed") {
        return pending("RUN_IN_PROGRESS", [run.name]);
      }

      if (
        filteredCiGreen &&
        ((run.conclusion !== null && PASSING_CONCLUSIONS.includes(run.conclusion)) ||
          hasIgnoredNonPassingJob)
      ) {
        return terminal(state, targetLabel, "COMPLETE", EXIT_CODE.MATCH, {
          headSha: run.headSha,
          reason: run.conclusion ?? "success",
          ...(run.url !== undefined ? { url: run.url } : {}),
        });
      }

      if (run.conclusion === "cancelled") {
        const cancelledMs = Date.parse(run.updatedAt);
        if (Number.isFinite(cancelledMs) && nowMs - cancelledMs < cancelGraceMs) {
          return pending("CANCEL_GRACE", [run.name], [], cancelledMs + cancelGraceMs);
        }
        return terminal(state, targetLabel, "CI_FAILED", EXIT_CODE.NEGATIVE_VERDICT, {
          headSha: run.headSha,
          failingChecks: [run.name],
          reason: "cancelled",
          ...(run.url !== undefined ? { url: run.url } : {}),
          failureHints: [
            buildItemFailureHint(state.repo, {
              name: run.name,
              kind: "workflow_run",
              status: run.status,
              conclusion: "cancelled",
              updatedAt: run.updatedAt,
              runId: run.id,
              runAttempt: run.runAttempt,
              ...(run.url !== undefined ? { url: run.url } : {}),
            }),
          ],
        });
      }

      if (run.conclusion !== null && PASSING_CONCLUSIONS.includes(run.conclusion)) {
        return terminal(state, targetLabel, "COMPLETE", EXIT_CODE.MATCH, {
          headSha: run.headSha,
          reason: run.conclusion,
          ...(run.url !== undefined ? { url: run.url } : {}),
        });
      }

      return terminal(state, targetLabel, "CI_FAILED", EXIT_CODE.NEGATIVE_VERDICT, {
        headSha: run.headSha,
        failingChecks: [run.name],
        reason: run.conclusion ?? "failed",
        ...(run.url !== undefined ? { url: run.url } : {}),
        failureHints: [
          buildItemFailureHint(state.repo, {
            name: run.name,
            kind: "workflow_run",
            status: run.status,
            conclusion: run.conclusion ?? "failed",
            updatedAt: run.updatedAt,
            runId: run.id,
            runAttempt: run.runAttempt,
            ...(run.url !== undefined ? { url: run.url } : {}),
          }),
        ],
      });
    }

    case "status": {
      const sha = target.headSha ?? target.ref;
      if (!target.context.includes("*") && !target.context.includes("?")) {
        const entry = dictGet(state.commitStatuses, `${sha}:${target.context}`);
        if (entry === undefined) {
          return pending("STATUS_MISSING", [target.context]);
        }
        if (entry.state === "pending") {
          return pending("STATUS_PENDING", [target.context]);
        }
        if (entry.state === "success") {
          return terminal(state, targetLabel, "GREEN", EXIT_CODE.MATCH, {
            headSha: entry.headSha,
            reason: entry.state,
            ...(entry.targetUrl !== undefined ? { url: entry.targetUrl } : {}),
          });
        }
        return terminal(state, targetLabel, "CI_FAILED", EXIT_CODE.NEGATIVE_VERDICT, {
          headSha: entry.headSha,
          failingChecks: [entry.context],
          reason: entry.state,
          ...(entry.targetUrl !== undefined ? { url: entry.targetUrl } : {}),
          failureHints: [buildStatusFailureHint(entry)],
        });
      }

      const matches = Object.values(state.commitStatuses).filter(
        (st) => st.headSha === sha && matchGlob(target.context, st.context),
      );
      if (matches.length === 0) {
        return pending("STATUS_MISSING", [target.context]);
      }

      const sortLatest = (a: CommitStatusRecord, b: CommitStatusRecord): number => {
        const cmp = compareIsoTimestamps(b.updatedAt, a.updatedAt);
        return cmp !== 0 ? cmp : b.context.localeCompare(a.context);
      };

      const failing = matches
        .filter((st) => st.state === "failure" || st.state === "error")
        .sort(sortLatest);
      if (failing.length > 0) {
        const latestFailing = failing[0];
        return terminal(state, targetLabel, "CI_FAILED", EXIT_CODE.NEGATIVE_VERDICT, {
          ...(latestFailing !== undefined ? { headSha: latestFailing.headSha } : {}),
          failingChecks: failing.map((st) => st.context),
          ...(latestFailing !== undefined ? { reason: latestFailing.state } : {}),
          ...(latestFailing?.targetUrl !== undefined ? { url: latestFailing.targetUrl } : {}),
          failureHints: failing.map((st) => buildStatusFailureHint(st)),
        });
      }

      const pendingMatches = matches.filter((st) => st.state === "pending");
      if (pendingMatches.length > 0) {
        return pending(
          "STATUS_PENDING",
          pendingMatches.map((st) => st.context),
        );
      }

      const latestSuccess = [...matches].sort(sortLatest)[0];
      return terminal(state, targetLabel, "GREEN", EXIT_CODE.MATCH, {
        ...(latestSuccess !== undefined ? { headSha: latestSuccess.headSha } : {}),
        ...(latestSuccess !== undefined ? { reason: latestSuccess.state } : {}),
        ...(latestSuccess?.targetUrl !== undefined ? { url: latestSuccess.targetUrl } : {}),
      });
    }

    case "issue": {
      const issue = dictGet(state.issues, String(target.issueNumber));
      if (issue === undefined) {
        return pending("ISSUE_NOT_FOUND");
      }
      const mode =
        target.mode ??
        (target.label !== undefined || (target.labels !== undefined && target.labels.length > 0)
          ? "label"
          : target.assignee !== undefined
            ? "assigned"
            : target.state !== undefined
              ? "state"
              : "comment");
      if (mode === "comment") {
        const sinceMs = target.since !== undefined ? Date.parse(target.since) : undefined;
        const matches = Object.values(issue.comments).filter((comment) => {
          if (target.sinceSeq !== undefined && comment.seq <= target.sinceSeq) {
            return false;
          }
          const activityMs = Date.parse(getCommentActivityTimestamp(comment));
          if (sinceMs !== undefined && Number.isFinite(sinceMs) && activityMs <= sinceMs) {
            return false;
          }
          if (!matchesActorFilter(comment.author, target.author, target.excludeAuthor)) {
            return false;
          }
          if (!matchesMarkerFilter(comment.markers, target.marker)) {
            return false;
          }
          return true;
        });
        if (matches.length === 0) {
          return pending("AWAITING_ISSUE_COMMENT");
        }
        const latest = matches.sort((a, b) =>
          compareIsoTimestamps(getCommentActivityTimestamp(b), getCommentActivityTimestamp(a)),
        )[0];
        return terminal(state, targetLabel, "COMMENTED", EXIT_CODE.MATCH, {
          ...(latest?.author !== undefined ? { reason: `comment by ${latest.author}` } : {}),
          ...(latest?.url !== undefined ? { url: latest.url } : {}),
        });
      }

      if (mode === "label") {
        const requestedLabels: string[] = [];
        if (target.label !== undefined) {
          requestedLabels.push(target.label);
        }
        for (const extra of target.labels ?? []) {
          if (!requestedLabels.some((entry) => entry.toLowerCase() === extra.toLowerCase())) {
            requestedLabels.push(extra);
          }
        }
        if (requestedLabels.length === 0) {
          return pending("LABEL_NOT_SPECIFIED");
        }
        const labelMode = target.labelMode ?? "present";
        if (issue.isPlaceholder === true && labelMode === "absent") {
          return pending("AWAITING_ISSUE_STATE", []);
        }
        const issueLabelsLower = new Set<string>(
          issue.labels.map((entry) => entry.toLowerCase()),
        );
        const matched =
          labelMode === "absent"
            ? requestedLabels.every((entry) => !issueLabelsLower.has(entry.toLowerCase()))
            : requestedLabels.every((entry) => issueLabelsLower.has(entry.toLowerCase()));
        if (matched) {
          return terminal(state, targetLabel, "LABEL_MATCHED", EXIT_CODE.MATCH, {
            reason: requestedLabels.join(","),
            ...(issue.url !== undefined ? { url: issue.url } : {}),
          });
        }
        return pending("AWAITING_ISSUE_LABEL");
      }

      if (mode === "assigned") {
        if (issue.isPlaceholder === true) {
          return pending("AWAITING_ISSUE_STATE", []);
        }
        if (issue.assignees.length === 0) {
          return pending("AWAITING_ISSUE_ASSIGNEE");
        }
        if (
          target.assignee !== undefined &&
          !issue.assignees.some(
            (entry) => entry.toLowerCase() === target.assignee?.toLowerCase(),
          )
        ) {
          return pending("AWAITING_ISSUE_ASSIGNEE");
        }
        if (
          target.excludeAuthor !== undefined &&
          target.excludeAuthor.length > 0 &&
          issue.lastAssignedActor !== undefined &&
          !matchesActorFilter(issue.lastAssignedActor, undefined, target.excludeAuthor)
        ) {
          return pending("AWAITING_ISSUE_ASSIGNEE");
        }
        if (
          target.sinceSeq !== undefined &&
          (issue.lastAssignedSeq === undefined || issue.lastAssignedSeq <= target.sinceSeq)
        ) {
          return pending("AWAITING_ISSUE_ASSIGNEE");
        }
        if (target.since !== undefined) {
          const sinceMs = Date.parse(target.since);
          if (Number.isFinite(sinceMs)) {
            const assignedMs =
              issue.lastAssignedAt !== undefined ? Date.parse(issue.lastAssignedAt) : Number.NaN;
            if (!Number.isFinite(assignedMs) || assignedMs <= sinceMs) {
              return pending("AWAITING_ISSUE_ASSIGNEE");
            }
          }
        }
        const matchedAssignee =
          target.assignee ?? issue.lastAssignee ?? issue.assignees[0] ?? "assigned";
        return terminal(state, targetLabel, "EVENT_MATCHED", EXIT_CODE.MATCH, {
          reason: matchedAssignee,
          ...(issue.url !== undefined ? { url: issue.url } : {}),
        });
      }

      if (mode === "closed") {
        if (issue.isPlaceholder === true) {
          return pending("AWAITING_ISSUE_STATE", []);
        }
        if (issue.state === "CLOSED") {
          return terminal(state, targetLabel, "EVENT_MATCHED", EXIT_CODE.MATCH, {
            reason: "closed",
            ...(issue.url !== undefined ? { url: issue.url } : {}),
          });
        }
        return pending("ISSUE_OPEN");
      }

      if (issue.isPlaceholder === true) {
        return pending("AWAITING_ISSUE_STATE", []);
      }

      if (target.state !== undefined) {
        if (issue.state === target.state) {
          return terminal(state, targetLabel, "COMPLETE", EXIT_CODE.MATCH, {
            reason: issue.state,
            ...(issue.url !== undefined ? { url: issue.url } : {}),
          });
        }
        return pending("AWAITING_ISSUE_STATE");
      }
      if (issue.state === "CLOSED") {
        return terminal(state, targetLabel, "CLOSED_UNMERGED", EXIT_CODE.NEGATIVE_VERDICT, {
          reason: "closed",
          ...(issue.url !== undefined ? { url: issue.url } : {}),
        });
      }
      return pending("ISSUE_OPEN");
    }

    case "release": {
      const sinceMs = target.since !== undefined ? Date.parse(target.since) : undefined;
      const matching = Object.values(state.releases).filter((rel) => {
        if (rel.draft && target.includeDraft !== true) {
          return false;
        }
        if (rel.prerelease && target.includePrerelease !== true) {
          return false;
        }
        if (target.tagPattern !== undefined && !matchGlob(target.tagPattern, rel.tagName)) {
          return false;
        }
        if (target.sinceSeq !== undefined && rel.seq <= target.sinceSeq) {
          return false;
        }
        if (sinceMs !== undefined && Number.isFinite(sinceMs)) {
          const ts = Date.parse(rel.publishedAt ?? rel.updatedAt);
          if (ts <= sinceMs) {
            return false;
          }
        }
        return true;
      });
      if (matching.length === 0) {
        return pending("AWAITING_RELEASE");
      }
      const latest = matching.sort((a, b) =>
        compareIsoTimestamps(b.publishedAt ?? b.updatedAt, a.publishedAt ?? a.updatedAt),
      )[0];
      return terminal(state, targetLabel, "COMPLETE", EXIT_CODE.MATCH, {
        ...(latest?.tagName !== undefined ? { reason: latest.tagName } : {}),
        ...(latest?.url !== undefined ? { url: latest.url } : {}),
      });
    }

    case "deploy": {
      const envLower = target.environment?.toLowerCase();
      const pendingLabelChecks = target.environment !== undefined ? [target.environment] : [];
      let requiredHeadSha = target.headSha;
      if (target.prNumber !== undefined) {
        const pr = dictGet(state.pullRequests, String(target.prNumber));
        if (pr === undefined) {
          return pending("PR_NOT_FOUND");
        }
        requiredHeadSha = pr.headSha;
      }

      const sinceMs = target.since !== undefined ? Date.parse(target.since) : undefined;
      const matchingPending = Object.values(state.pendingDeployments).filter((pd) => {
        if (envLower !== undefined && pd.environment.toLowerCase() !== envLower) {
          return false;
        }
        if (target.sinceSeq !== undefined && pd.seq <= target.sinceSeq) {
          return false;
        }
        if (sinceMs !== undefined && Number.isFinite(sinceMs) && pd.updatedAt.length > 0) {
          if (Date.parse(pd.updatedAt) <= sinceMs) {
            return false;
          }
        }
        if (requiredHeadSha !== undefined && pd.headSha !== requiredHeadSha) {
          return false;
        }
        return true;
      });

      if (matchingPending.length > 0) {
        const pendingEnvs = matchingPending.map((entry) => entry.environment);
        return terminal(state, targetLabel, "PENDING_DEPLOYMENT", EXIT_CODE.BLOCKED, {
          ...(requiredHeadSha !== undefined ? { headSha: requiredHeadSha } : {}),
          pendingChecks: pendingEnvs,
          reason: `pending deployment approval: ${target.environment ?? pendingEnvs.join(", ")}`,
        });
      }

      const matchingDeployments = Object.values(state.deployments).filter((dep) => {
        if (envLower !== undefined && dep.environment.toLowerCase() !== envLower) {
          return false;
        }
        if (target.sinceSeq !== undefined && dep.seq <= target.sinceSeq) {
          return false;
        }
        if (requiredHeadSha !== undefined && dep.headSha !== requiredHeadSha) {
          return false;
        }
        if (target.ref !== undefined && dep.ref !== target.ref) {
          return false;
        }
        if (sinceMs !== undefined && Number.isFinite(sinceMs)) {
          if (Date.parse(dep.updatedAt) <= sinceMs) {
            return false;
          }
        }
        return true;
      });

      if (matchingDeployments.length === 0) {
        return pending("AWAITING_DEPLOYMENT", pendingLabelChecks);
      }

      const latest = matchingDeployments.sort(compareDeploymentsNewestFirst)[0];
      if (latest === undefined) {
        return pending("AWAITING_DEPLOYMENT", pendingLabelChecks);
      }

      if (latest.isPendingProtection) {
        return terminal(state, targetLabel, "PENDING_DEPLOYMENT", EXIT_CODE.BLOCKED, {
          ...(latest.headSha !== undefined ? { headSha: latest.headSha } : {}),
          pendingChecks: [latest.environment],
          reason: latest.state,
          ...(latest.url !== undefined ? { url: latest.url } : {}),
        });
      }

      const lowerState = latest.state.toLowerCase();
      if (lowerState === "success") {
        return terminal(state, targetLabel, "DEPLOYED", EXIT_CODE.MATCH, {
          ...(latest.headSha !== undefined ? { headSha: latest.headSha } : {}),
          reason: latest.state,
          ...(latest.url !== undefined ? { url: latest.url } : {}),
        });
      }
      if (lowerState === "failure" || lowerState === "error") {
        return terminal(state, targetLabel, "CI_FAILED", EXIT_CODE.NEGATIVE_VERDICT, {
          ...(latest.headSha !== undefined ? { headSha: latest.headSha } : {}),
          failingChecks: [latest.environment],
          reason: latest.state,
          ...(latest.url !== undefined ? { url: latest.url } : {}),
        });
      }
      return pending("DEPLOYMENT_IN_PROGRESS", [latest.environment]);
    }

    case "event": {
      const sinceMs = target.since !== undefined ? Date.parse(target.since) : undefined;
      const matched = state.events.find((entry) => {
        if (entry.event !== target.eventType) {
          return false;
        }
        if (target.action !== undefined && entry.action !== target.action) {
          return false;
        }
        if (target.sinceSeq !== undefined && entry.seq <= target.sinceSeq) {
          return false;
        }
        if (sinceMs !== undefined && Number.isFinite(sinceMs)) {
          if (Date.parse(entry.receivedAt) <= sinceMs) {
            return false;
          }
        }
        if (!matchesActorFilter(entry.actor, target.actor, target.excludeAuthor)) {
          return false;
        }
        if (!matchesMarkerFilter(entry.markers, target.marker)) {
          return false;
        }
        if (target.prNumber !== undefined && !entry.prNumbers.includes(target.prNumber)) {
          return false;
        }
        return true;
      });

      if (matched === undefined) {
        return pending("AWAITING_EVENT");
      }
      return terminal(state, targetLabel, "EVENT_MATCHED", EXIT_CODE.MATCH, {
        ...(matched.headSha !== undefined ? { headSha: matched.headSha } : {}),
        reason: matched.action !== undefined ? `${matched.event}.${matched.action}` : matched.event,
        ...(matched.url !== undefined ? { url: matched.url } : {}),
      });
    }

    case "composite":
      return evaluateCompositePredicate(state, target, nowMs, context);
  }
}
