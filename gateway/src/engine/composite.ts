import {
  EXIT_CODE,
  type ClauseResult,
  type ClauseValue,
  type CompositeExpr,
  type CompositeTarget,
  type ExitCode,
  type FailureHint,
  type PredicateEvaluation,
  type Verdict,
  DEFAULT_CANCEL_GRACE_MS,
  DEFAULT_STARTUP_GRACE_MS,
} from "@wfg/protocol";
import { z } from "zod";
import {
  collectShaCiData,
  evaluateCiCollection,
  evaluateQuietRequirements,
  getLatestDecisiveReviewsByAuthor,
  getMergeQueueRemovalReason,
  getUnresolvedThreadCount,
  hasUnresolvedChangesRequested,
  matchesActorFilter,
  matchesMarkerFilter,
  resolveEffectiveItemsForSha,
  type EvaluatePredicateContext,
} from "./predicates.js";
import {
  dictGet,
  type PullRequestRecord,
  type RepoState,
  type ReviewRecord,
} from "./state.js";

const MAX_EXPLANATION_ITEMS = 32;

export const SequenceCursorStateSchema = z.object({
  stageIndex: z.number().int().nonnegative(),
  stageArmedAtMs: z.number().int().nonnegative(),
  stageSinceSeq: z.number().int().nonnegative(),
});

export type SequenceCursorState = z.infer<typeof SequenceCursorStateSchema>;

export const CompositeEvalStateSchema = z.object({
  version: z.literal(1),
  armedAtMs: z.number().int().nonnegative(),
  armedSeq: z.number().int().nonnegative(),
  sequences: z.record(z.string(), SequenceCursorStateSchema),
  holdTrueSinceMs: z.record(z.string(), z.number().int().nonnegative()),
  deadlineArmedAtMs: z.record(z.string(), z.number().int().nonnegative()),
});

export type CompositeEvalState = z.infer<typeof CompositeEvalStateSchema>;

interface MutableCompositeState {
  version: 1;
  armedAtMs: number;
  armedSeq: number;
  sequences: Record<string, SequenceCursorState>;
  holdTrueSinceMs: Record<string, number>;
  deadlineArmedAtMs: Record<string, number>;
}

interface TerminalOutcome {
  readonly verdict: Verdict;
  readonly exitCode: ExitCode;
  readonly reason: string;
  readonly headSha?: string;
  readonly url?: string;
  readonly failingChecks?: readonly string[];
  readonly pendingChecks?: readonly string[];
  readonly failureHints?: readonly FailureHint[];
  readonly unresolvedThreads?: number;
}

interface EvalResult {
  readonly truth: ClauseValue;
  readonly terminalNegative?: TerminalOutcome;
  readonly reason?: string;
  readonly decidedBy: readonly string[];
  readonly clauses: readonly ClauseResult[];
  readonly pendingChecks: readonly string[];
  readonly failingChecks: readonly string[];
  readonly failureHints: readonly FailureHint[];
  readonly unresolvedThreads?: number;
  readonly nextCheckAtMs?: number;
  readonly headSha?: string;
  readonly url?: string;
}

function setKey<V>(record: Record<string, V>, key: string, value: V): void {
  Object.defineProperty(record, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function getKey<V>(record: Readonly<Record<string, V>>, key: string): V | undefined {
  if (!Object.hasOwn(record, key)) {
    return undefined;
  }
  return record[key];
}

function deleteKey<V>(record: Record<string, V>, key: string): void {
  if (Object.hasOwn(record, key)) {
    Reflect.deleteProperty(record, key);
  }
}

function parseCompositeState(
  rawJson: string | undefined,
  state: RepoState,
  target: CompositeTarget,
  nowMs: number,
  armedAtMs: number | undefined,
): MutableCompositeState {
  if (rawJson !== undefined && rawJson.length > 0) {
    try {
      const decoded: unknown = JSON.parse(rawJson);
      const parsed = CompositeEvalStateSchema.safeParse(decoded);
      if (parsed.success) {
        const sequences: Record<string, SequenceCursorState> = {};
        for (const [k, v] of Object.entries(parsed.data.sequences)) {
          setKey(sequences, k, v);
        }
        const holdTrueSinceMs: Record<string, number> = {};
        for (const [k, v] of Object.entries(parsed.data.holdTrueSinceMs)) {
          setKey(holdTrueSinceMs, k, v);
        }
        const deadlineArmedAtMs: Record<string, number> = {};
        for (const [k, v] of Object.entries(parsed.data.deadlineArmedAtMs)) {
          setKey(deadlineArmedAtMs, k, v);
        }
        return {
          version: 1,
          armedAtMs: parsed.data.armedAtMs,
          armedSeq: parsed.data.armedSeq,
          sequences,
          holdTrueSinceMs,
          deadlineArmedAtMs,
        };
      }
    } catch {
      // Fall through to fresh state initialization.
    }
  }
  return {
    version: 1,
    armedAtMs: armedAtMs ?? nowMs,
    armedSeq: target.sinceSeq ?? state.lastSeq,
    sequences: {},
    holdTrueSinceMs: {},
    deadlineArmedAtMs: {},
  };
}

function dedupeStrings(items: readonly string[], limit: number = MAX_EXPLANATION_ITEMS): string[] {
  const out: string[] = [];
  for (const item of items) {
    if (!out.includes(item)) {
      out.push(item);
      if (out.length >= limit) {
        break;
      }
    }
  }
  return out;
}

function dedupeFailureHints(items: readonly FailureHint[]): FailureHint[] {
  const seen = new Set<string>();
  const out: FailureHint[] = [];
  for (const hint of items) {
    const key = `${hint.kind}:${hint.name}:${hint.conclusion}:${hint.checkRunId ?? ""}:${hint.runId ?? ""}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(hint);
    }
  }
  return out;
}

function minOptional(a: number | undefined, b: number | undefined): number | undefined {
  if (a === undefined) {
    return b;
  }
  if (b === undefined) {
    return a;
  }
  return a < b ? a : b;
}

export function collectLeafNodes(
  expr: CompositeExpr,
  out: Extract<CompositeExpr, { readonly op: "leaf" }>[] = [],
): Extract<CompositeExpr, { readonly op: "leaf" }>[] {
  switch (expr.op) {
    case "leaf":
      out.push(expr);
      break;
    case "allOf":
    case "either":
      for (const child of expr.children) {
        collectLeafNodes(child, out);
      }
      break;
    case "sequence":
      for (const stage of expr.stages) {
        collectLeafNodes(stage, out);
      }
      break;
    case "negate":
    case "holdFor":
    case "deadline":
      collectLeafNodes(expr.child, out);
      break;
  }
  return out;
}

export function collectCompositePrNumbers(expr: CompositeExpr): number[] {
  const unique = new Set<number>();
  for (const leaf of collectLeafNodes(expr)) {
    unique.add(leaf.prNumber);
  }
  return Array.from(unique).sort((a, b) => a - b);
}

export function collectCompositeHeadShas(target: CompositeTarget): string[] {
  const unique = new Set<string>();
  if (target.headSha !== undefined && target.headSha.trim().length > 0) {
    unique.add(target.headSha.trim());
  }
  for (const leaf of collectLeafNodes(target.expr)) {
    if (leaf.headSha !== undefined && leaf.headSha.trim().length > 0) {
      unique.add(leaf.headSha.trim());
    }
  }
  return Array.from(unique).sort();
}

function clearNestedNodeState(
  evalState: MutableCompositeState,
  expr: CompositeExpr,
  pathPrefix: string,
): void {
  for (const key of Object.keys(evalState.sequences)) {
    if (key === pathPrefix || key.startsWith(`${pathPrefix}.`)) {
      deleteKey(evalState.sequences, key);
    }
  }
  const visit = (node: CompositeExpr): void => {
    switch (node.op) {
      case "leaf":
        break;
      case "allOf":
      case "either":
        for (const child of node.children) {
          visit(child);
        }
        break;
      case "sequence":
        for (const stage of node.stages) {
          visit(stage);
        }
        break;
      case "negate":
        visit(node.child);
        break;
      case "holdFor":
        deleteKey(evalState.holdTrueSinceMs, node.id);
        visit(node.child);
        break;
      case "deadline":
        deleteKey(evalState.deadlineArmedAtMs, node.id);
        visit(node.child);
        break;
    }
  };
  visit(expr);
}

function makeTerminalOutput(
  state: RepoState,
  targetLabel: string,
  outcome: TerminalOutcome,
  decidedBy: readonly string[],
  clauses: readonly ClauseResult[],
): PredicateEvaluation {
  const limitedDecided = dedupeStrings(decidedBy);
  const limitedClauses = clauses.slice(0, MAX_EXPLANATION_ITEMS);
  const failureHints = outcome.failureHints ?? [];
  const firstHintLog = failureHints.find((hint) => hint.logCommand !== undefined)?.logCommand;
  return {
    status: "terminal",
    output: {
      verdict: outcome.verdict,
      exitCode: outcome.exitCode,
      repo: state.repo,
      target: targetLabel,
      cursor: `seq_${state.lastSeq}`,
      failingChecks: [...(outcome.failingChecks ?? [])],
      pendingChecks: [...(outcome.pendingChecks ?? [])],
      ...(outcome.headSha !== undefined && outcome.headSha.length > 0
        ? { headSha: outcome.headSha }
        : {}),
      ...(outcome.unresolvedThreads !== undefined
        ? { unresolvedThreads: outcome.unresolvedThreads }
        : {}),
      reason: outcome.reason,
      ...(outcome.url !== undefined ? { url: outcome.url } : {}),
      ...(firstHintLog !== undefined ? { nextHint: firstHintLog } : {}),
      ...(failureHints.length > 0 ? { failureHints: [...failureHints] } : {}),
      ...(limitedDecided.length > 0 ? { decidedBy: limitedDecided } : {}),
      ...(limitedClauses.length > 0 ? { clauses: limitedClauses } : {}),
    },
  };
}

function capSha(sha: string): string {
  return sha.length > 40 ? sha.slice(0, 40) : sha;
}

function checkHeadPinSupersession(
  state: RepoState,
  target: CompositeTarget,
  targetLabel: string,
): PredicateEvaluation | null {
  const leaves = collectLeafNodes(target.expr);
  if (target.headSha !== undefined && target.followHead !== true) {
    const pinnedPrs =
      target.defaultPrNumber !== undefined
        ? [target.defaultPrNumber]
        : collectCompositePrNumbers(target.expr);
    for (const prNumber of pinnedPrs) {
      const prLeaves = leaves.filter((leaf) => leaf.prNumber === prNumber);
      if (prLeaves.length > 0 && prLeaves.every((leaf) => leaf.followHead === true)) {
        continue;
      }
      const pr = dictGet(state.pullRequests, String(prNumber));
      if (pr !== undefined && pr.isPlaceholder !== true && pr.headSha.length > 0) {
        if (pr.headSha !== target.headSha) {
          const reason = `head moved from ${capSha(target.headSha)} to ${capSha(pr.headSha)}`;
          const clause: ClauseResult = {
            id: `head_pr${prNumber}`,
            prNumber,
            predicate: "head_sha_pin",
            value: "false",
            reason,
          };
          return makeTerminalOutput(
            state,
            targetLabel,
            {
              verdict: "SUPERSEDED",
              exitCode: EXIT_CODE.SUPERSEDED,
              reason: "HEAD_SHA_MOVED",
              headSha: pr.headSha,
              ...(pr.url !== undefined ? { url: pr.url } : {}),
            },
            [clause.id],
            [clause],
          );
        }
      }
    }
  }

  for (const leaf of leaves) {
    if (leaf.headSha === undefined || leaf.followHead === true) {
      continue;
    }
    const pr = dictGet(state.pullRequests, String(leaf.prNumber));
    if (pr !== undefined && pr.isPlaceholder !== true && pr.headSha.length > 0) {
      if (pr.headSha !== leaf.headSha) {
        const reason = `head moved from ${capSha(leaf.headSha)} to ${capSha(pr.headSha)}`;
        const clause: ClauseResult = {
          id: leaf.id,
          prNumber: leaf.prNumber,
          predicate: leaf.spec.predicate,
          value: "false",
          reason,
        };
        return makeTerminalOutput(
          state,
          targetLabel,
          {
            verdict: "SUPERSEDED",
            exitCode: EXIT_CODE.SUPERSEDED,
            reason: "HEAD_SHA_MOVED",
            headSha: pr.headSha,
            ...(pr.url !== undefined ? { url: pr.url } : {}),
          },
          [leaf.id],
          [clause],
        );
      }
    }
  }

  return null;
}

function isSeededPr(pr: PullRequestRecord | undefined): pr is PullRequestRecord {
  return pr !== undefined && pr.isPlaceholder !== true;
}

function leafResult(
  leaf: Extract<CompositeExpr, { readonly op: "leaf" }>,
  value: ClauseValue,
  extras?: {
    readonly reason?: string;
    readonly dueAtMs?: number;
    readonly seq?: number;
    readonly pendingChecks?: readonly string[];
    readonly failingChecks?: readonly string[];
    readonly failureHints?: readonly FailureHint[];
    readonly unresolvedThreads?: number;
    readonly nextCheckAtMs?: number;
    readonly terminalNegative?: TerminalOutcome;
    readonly headSha?: string;
    readonly url?: string;
  },
): EvalResult {
  const clause: ClauseResult = {
    id: leaf.id,
    prNumber: leaf.prNumber,
    predicate: leaf.spec.predicate,
    value,
    ...(extras?.reason !== undefined ? { reason: extras.reason } : {}),
    ...(extras?.dueAtMs !== undefined ? { dueAtMs: extras.dueAtMs } : {}),
    ...(extras?.seq !== undefined ? { seq: extras.seq } : {}),
  };
  return {
    truth: value,
    ...(extras?.terminalNegative !== undefined
      ? { terminalNegative: extras.terminalNegative }
      : {}),
    ...(extras?.reason !== undefined ? { reason: extras.reason } : {}),
    decidedBy: [leaf.id],
    clauses: [clause],
    pendingChecks: [...(extras?.pendingChecks ?? [])],
    failingChecks: [...(extras?.failingChecks ?? [])],
    failureHints: [...(extras?.failureHints ?? [])],
    ...(extras?.unresolvedThreads !== undefined
      ? { unresolvedThreads: extras.unresolvedThreads }
      : {}),
    ...(extras?.nextCheckAtMs !== undefined ? { nextCheckAtMs: extras.nextCheckAtMs } : {}),
    ...(extras?.headSha !== undefined ? { headSha: extras.headSha } : {}),
    ...(extras?.url !== undefined ? { url: extras.url } : {}),
  };
}

function closedUnmergedOutcome(pr: PullRequestRecord): TerminalOutcome {
  return {
    verdict: "CLOSED_UNMERGED",
    exitCode: EXIT_CODE.NEGATIVE_VERDICT,
    reason: "CLOSED_UNMERGED",
    headSha: pr.headSha,
    ...(pr.url !== undefined ? { url: pr.url } : {}),
  };
}

function filterMatchingReviews(
  reviews: readonly ReviewRecord[],
  author: string | undefined,
  excludeAuthor: readonly string[] | undefined,
  marker: string | undefined,
): ReviewRecord[] {
  return reviews.filter((rev) => {
    if (rev.state === "PENDING") {
      return false;
    }
    if (!matchesActorFilter(rev.author, author, excludeAuthor)) {
      return false;
    }
    if (!matchesMarkerFilter(rev.markers, marker)) {
      return false;
    }
    return true;
  });
}

function evaluateLeaf(
  state: RepoState,
  leaf: Extract<CompositeExpr, { readonly op: "leaf" }>,
  nowMs: number,
  stageArmedAtMs: number,
  stageSinceSeq: number,
): EvalResult {
  const pr = dictGet(state.pullRequests, String(leaf.prNumber));
  if (!isSeededPr(pr)) {
    return leafResult(leaf, "unknown", { reason: "PR_NOT_SEEDED" });
  }

  const headSha = pr.headSha;
  const url = pr.url;

  switch (leaf.spec.predicate) {
    case "ci_green": {
      if (pr.state === "CLOSED" && !pr.merged) {
        return leafResult(leaf, "false", {
          reason: "CLOSED_UNMERGED",
          headSha,
          ...(url !== undefined ? { url } : {}),
          terminalNegative: closedUnmergedOutcome(pr),
        });
      }
      const shaData = collectShaCiData(state, pr.headSha);
      const items = resolveEffectiveItemsForSha(shaData.workflowRuns, shaData.checkRuns);
      const ci = evaluateCiCollection({
        repo: state.repo,
        items,
        statuses: shaData.statuses,
        ignore: leaf.spec.except ?? [],
        awaitCheck: leaf.spec.awaitCheck ?? [],
        startupGraceMs: leaf.spec.startupGraceMs ?? DEFAULT_STARTUP_GRACE_MS,
        cancelGraceMs: leaf.spec.cancelGraceMs ?? DEFAULT_CANCEL_GRACE_MS,
        ...(pr.lastPushAt !== undefined ? { lastPushAt: pr.lastPushAt } : {}),
        ...(leaf.spec.failFast !== undefined ? { failFast: leaf.spec.failFast } : {}),
        nowMs,
      });
      if (ci.status === "usage_error") {
        return leafResult(leaf, "false", {
          reason: ci.reason,
          pendingChecks: ci.pendingChecks,
          headSha,
          ...(url !== undefined ? { url } : {}),
          terminalNegative: {
            verdict: "USAGE_ERROR",
            exitCode: EXIT_CODE.USAGE_ERROR,
            reason: ci.reason,
            pendingChecks: ci.pendingChecks,
            headSha,
            ...(url !== undefined ? { url } : {}),
          },
        });
      }
      if (ci.status === "green") {
        return leafResult(leaf, "true", {
          reason: ci.reason,
          headSha,
          ...(url !== undefined ? { url } : {}),
        });
      }
      if (ci.status === "pending") {
        return leafResult(leaf, "unknown", {
          reason: ci.reason,
          pendingChecks: ci.pendingChecks,
          failingChecks: ci.failingChecks,
          failureHints: ci.failureHints,
          ...(ci.nextCheckAtMs !== undefined ? { nextCheckAtMs: ci.nextCheckAtMs } : {}),
          headSha,
          ...(url !== undefined ? { url } : {}),
        });
      }
      if (ci.status === "failed" && leaf.spec.failFast === true) {
        return leafResult(leaf, "false", {
          reason: ci.reason,
          failingChecks: ci.failingChecks,
          failureHints: ci.failureHints,
          headSha,
          ...(url !== undefined ? { url } : {}),
          terminalNegative: {
            verdict: "CI_FAILED",
            exitCode: EXIT_CODE.NEGATIVE_VERDICT,
            reason: ci.reason,
            failingChecks: ci.failingChecks,
            failureHints: ci.failureHints,
            headSha,
            ...(url !== undefined ? { url } : {}),
          },
        });
      }
      return leafResult(leaf, "false", {
        reason: ci.reason,
        pendingChecks: ci.pendingChecks,
        failingChecks: ci.failingChecks,
        failureHints: ci.failureHints,
        ...(ci.nextCheckAtMs !== undefined ? { nextCheckAtMs: ci.nextCheckAtMs } : {}),
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }

    case "ci_failed": {
      const shaData = collectShaCiData(state, pr.headSha);
      const items = resolveEffectiveItemsForSha(shaData.workflowRuns, shaData.checkRuns);
      if (items.length === 0 && shaData.statuses.length === 0) {
        return leafResult(leaf, "unknown", {
          reason: "NO_CHECKS",
          headSha,
          ...(url !== undefined ? { url } : {}),
        });
      }
      const ci = evaluateCiCollection({
        repo: state.repo,
        items,
        statuses: shaData.statuses,
        ignore: leaf.spec.except ?? [],
        awaitCheck: [],
        startupGraceMs: DEFAULT_STARTUP_GRACE_MS,
        cancelGraceMs: DEFAULT_CANCEL_GRACE_MS,
        ...(pr.lastPushAt !== undefined ? { lastPushAt: pr.lastPushAt } : {}),
        failFast: true,
        nowMs,
      });
      if (ci.status === "failed") {
        return leafResult(leaf, "true", {
          reason: ci.reason,
          failingChecks: ci.failingChecks,
          failureHints: ci.failureHints,
          headSha,
          ...(url !== undefined ? { url } : {}),
        });
      }
      if (ci.status === "green") {
        return leafResult(leaf, "false", {
          reason: ci.reason,
          headSha,
          ...(url !== undefined ? { url } : {}),
        });
      }
      return leafResult(leaf, "unknown", {
        reason: ci.reason,
        pendingChecks: ci.pendingChecks,
        ...(ci.nextCheckAtMs !== undefined ? { nextCheckAtMs: ci.nextCheckAtMs } : {}),
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }

    case "ci_complete": {
      if (pr.state === "CLOSED" && !pr.merged) {
        return leafResult(leaf, "false", {
          reason: "CLOSED_UNMERGED",
          headSha,
          ...(url !== undefined ? { url } : {}),
          terminalNegative: closedUnmergedOutcome(pr),
        });
      }
      const shaData = collectShaCiData(state, pr.headSha);
      const items = resolveEffectiveItemsForSha(shaData.workflowRuns, shaData.checkRuns);
      const ci = evaluateCiCollection({
        repo: state.repo,
        items,
        statuses: shaData.statuses,
        ignore: leaf.spec.except ?? [],
        awaitCheck: [],
        startupGraceMs: leaf.spec.startupGraceMs ?? DEFAULT_STARTUP_GRACE_MS,
        cancelGraceMs: leaf.spec.cancelGraceMs ?? DEFAULT_CANCEL_GRACE_MS,
        ...(pr.lastPushAt !== undefined ? { lastPushAt: pr.lastPushAt } : {}),
        until: "complete",
        nowMs,
      });
      if (ci.status === "usage_error") {
        return leafResult(leaf, "false", {
          reason: ci.reason,
          headSha,
          ...(url !== undefined ? { url } : {}),
          terminalNegative: {
            verdict: "USAGE_ERROR",
            exitCode: EXIT_CODE.USAGE_ERROR,
            reason: ci.reason,
            headSha,
            ...(url !== undefined ? { url } : {}),
          },
        });
      }
      if (ci.status === "green" || ci.status === "failed") {
        return leafResult(leaf, "true", {
          reason: "CI_COMPLETE",
          failingChecks: ci.failingChecks,
          failureHints: ci.failureHints,
          headSha,
          ...(url !== undefined ? { url } : {}),
        });
      }
      return leafResult(leaf, "false", {
        reason: ci.reason,
        pendingChecks: ci.pendingChecks,
        failingChecks: ci.failingChecks,
        failureHints: ci.failureHints,
        ...(ci.nextCheckAtMs !== undefined ? { nextCheckAtMs: ci.nextCheckAtMs } : {}),
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }

    case "threads_resolved": {
      const count = getUnresolvedThreadCount(pr);
      return leafResult(leaf, count === 0 ? "true" : "false", {
        reason: count === 0 ? "THREADS_RESOLVED" : `${count} unresolved review thread(s)`,
        unresolvedThreads: count,
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }

    case "threads_open": {
      const count = getUnresolvedThreadCount(pr);
      return leafResult(leaf, count > 0 ? "true" : "false", {
        reason: count > 0 ? `${count} unresolved review thread(s)` : "NO_OPEN_THREADS",
        unresolvedThreads: count,
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }

    case "review_approved": {
      const filtered = filterMatchingReviews(
        Object.values(pr.reviews),
        leaf.spec.author,
        leaf.spec.excludeAuthor,
        leaf.spec.marker,
      );
      const decisive = getLatestDecisiveReviewsByAuthor(filtered);
      const hasApproval = decisive.some((rev) => rev.state === "APPROVED");
      const hasBlocking = hasUnresolvedChangesRequested(filtered);
      const ok = hasApproval && !hasBlocking;
      return leafResult(leaf, ok ? "true" : "false", {
        reason: ok ? "APPROVED" : hasBlocking ? "CHANGES_REQUESTED" : "AWAITING_APPROVAL",
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }

    case "review_changes_requested": {
      const filtered = filterMatchingReviews(
        Object.values(pr.reviews),
        leaf.spec.author,
        leaf.spec.excludeAuthor,
        leaf.spec.marker,
      );
      const hasBlocking = hasUnresolvedChangesRequested(filtered);
      return leafResult(leaf, hasBlocking ? "true" : "false", {
        reason: hasBlocking ? "CHANGES_REQUESTED" : "NO_CHANGES_REQUESTED",
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }

    case "review_submitted": {
      const spec = leaf.spec;
      const matches = Object.values(pr.reviews).filter((rev) => {
        if (rev.state === "PENDING") {
          return false;
        }
        if (rev.seq <= stageSinceSeq) {
          return false;
        }
        if (spec.state !== undefined && rev.state !== spec.state) {
          return false;
        }
        if (!matchesActorFilter(rev.author, spec.author, spec.excludeAuthor)) {
          return false;
        }
        if (!matchesMarkerFilter(rev.markers, spec.marker)) {
          return false;
        }
        return true;
      });
      if (matches.length === 0) {
        return leafResult(leaf, "false", {
          reason: "AWAITING_REVIEW",
          headSha,
          ...(url !== undefined ? { url } : {}),
        });
      }
      const matched = matches.sort((a, b) => b.seq - a.seq)[0];
      return leafResult(leaf, "true", {
        reason: matched?.state ?? "REVIEW_SUBMITTED",
        ...(matched !== undefined ? { seq: matched.seq } : {}),
        headSha,
        ...(matched?.url !== undefined ? { url: matched.url } : url !== undefined ? { url } : {}),
      });
    }

    case "comment_new": {
      const spec = leaf.spec;
      const matches = Object.values(pr.comments).filter((comment) => {
        if (comment.seq <= stageSinceSeq) {
          return false;
        }
        if (!matchesActorFilter(comment.author, spec.author, spec.excludeAuthor)) {
          return false;
        }
        if (!matchesMarkerFilter(comment.markers, spec.marker)) {
          return false;
        }
        return true;
      });
      if (matches.length === 0) {
        return leafResult(leaf, "false", {
          reason: "AWAITING_COMMENT",
          headSha,
          ...(url !== undefined ? { url } : {}),
        });
      }
      const matched = matches.sort((a, b) => b.seq - a.seq)[0];
      return leafResult(leaf, "true", {
        reason:
          matched?.author !== undefined ? `comment by ${matched.author}` : "COMMENT_RECEIVED",
        ...(matched !== undefined ? { seq: matched.seq } : {}),
        headSha,
        ...(matched?.url !== undefined ? { url: matched.url } : url !== undefined ? { url } : {}),
      });
    }

    case "quiet": {
      const quiet = evaluateQuietRequirements(
        state,
        pr,
        [{ stream: leaf.spec.stream, seconds: leaf.spec.seconds }],
        leaf.spec.excludeAuthor,
        nowMs,
        stageArmedAtMs,
      );
      if (quiet.pending) {
        return leafResult(leaf, "false", {
          reason: "QUIET_WINDOW_PENDING",
          dueAtMs: quiet.dueAtMs,
          nextCheckAtMs: quiet.dueAtMs,
          headSha,
          ...(url !== undefined ? { url } : {}),
        });
      }
      return leafResult(leaf, "true", {
        reason: "QUIET_WINDOW_ELAPSED",
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }

    case "label_present": {
      const targetLower = leaf.spec.label.toLowerCase();
      const present = pr.labels.some((entry) => entry.toLowerCase() === targetLower);
      return leafResult(leaf, present ? "true" : "false", {
        reason: present ? `label ${leaf.spec.label} present` : `awaiting label ${leaf.spec.label}`,
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }

    case "label_absent": {
      const targetLower = leaf.spec.label.toLowerCase();
      const present = pr.labels.some((entry) => entry.toLowerCase() === targetLower);
      return leafResult(leaf, !present ? "true" : "false", {
        reason: !present ? `label ${leaf.spec.label} absent` : `label ${leaf.spec.label} present`,
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }

    case "label_added": {
      const targetLower = leaf.spec.label.toLowerCase();
      const matched = state.events.find(
        (entry) =>
          entry.event === "pull_request" &&
          entry.action === "labeled" &&
          entry.seq > stageSinceSeq &&
          entry.prNumbers.includes(leaf.prNumber) &&
          entry.label !== undefined &&
          entry.label.toLowerCase() === targetLower,
      );
      if (matched !== undefined) {
        return leafResult(leaf, "true", {
          reason: `label ${leaf.spec.label} added`,
          seq: matched.seq,
          headSha,
          ...(url !== undefined ? { url } : {}),
        });
      }
      return leafResult(leaf, "false", {
        reason: `awaiting label added ${leaf.spec.label}`,
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }

    case "label_removed": {
      const targetLower = leaf.spec.label.toLowerCase();
      const matched = state.events.find(
        (entry) =>
          entry.event === "pull_request" &&
          entry.action === "unlabeled" &&
          entry.seq > stageSinceSeq &&
          entry.prNumbers.includes(leaf.prNumber) &&
          entry.label !== undefined &&
          entry.label.toLowerCase() === targetLower,
      );
      if (matched !== undefined) {
        return leafResult(leaf, "true", {
          reason: `label ${leaf.spec.label} removed`,
          seq: matched.seq,
          headSha,
          ...(url !== undefined ? { url } : {}),
        });
      }
      return leafResult(leaf, "false", {
        reason: `awaiting label removed ${leaf.spec.label}`,
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }

    case "draft":
      return leafResult(leaf, pr.draft ? "true" : "false", {
        reason: pr.draft ? "DRAFT" : "NOT_DRAFT",
        headSha,
        ...(url !== undefined ? { url } : {}),
      });

    case "mergeable": {
      if (pr.state === "CLOSED" && !pr.merged) {
        return leafResult(leaf, "false", {
          reason: "CLOSED_UNMERGED",
          headSha,
          ...(url !== undefined ? { url } : {}),
          terminalNegative: closedUnmergedOutcome(pr),
        });
      }
      if (pr.mergeable === "MERGEABLE") {
        return leafResult(leaf, "true", {
          reason: "MERGEABLE",
          headSha,
          ...(url !== undefined ? { url } : {}),
        });
      }
      if (pr.mergeable === "CONFLICTING") {
        return leafResult(leaf, "false", {
          reason: "CONFLICTING",
          headSha,
          ...(url !== undefined ? { url } : {}),
        });
      }
      return leafResult(leaf, "unknown", {
        reason: "MERGEABLE_UNKNOWN",
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }

    case "merged": {
      const removalReason = getMergeQueueRemovalReason(state, pr);
      if (
        pr.merged ||
        pr.state === "MERGED" ||
        (removalReason !== undefined && removalReason.toLowerCase() === "merged")
      ) {
        return leafResult(leaf, "true", {
          reason: "MERGED",
          headSha,
          ...(url !== undefined ? { url } : {}),
        });
      }
      if (pr.state === "CLOSED") {
        return leafResult(leaf, "false", {
          reason: "CLOSED_UNMERGED",
          headSha,
          ...(url !== undefined ? { url } : {}),
          terminalNegative: closedUnmergedOutcome(pr),
        });
      }
      return leafResult(leaf, "false", {
        reason: "NOT_MERGED",
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }

    case "closed": {
      const isClosedOrMerged = pr.state === "CLOSED" || pr.state === "MERGED" || pr.merged;
      return leafResult(leaf, isClosedOrMerged ? "true" : "false", {
        reason: isClosedOrMerged
          ? pr.merged || pr.state === "MERGED"
            ? "MERGED"
            : "CLOSED"
          : "OPEN",
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }

    case "queue": {
      const removalReason = getMergeQueueRemovalReason(state, pr);
      if (
        pr.merged ||
        pr.state === "MERGED" ||
        (removalReason !== undefined && removalReason.toLowerCase() === "merged")
      ) {
        return leafResult(leaf, "true", {
          reason: removalReason ?? "MERGED",
          headSha,
          ...(url !== undefined ? { url } : {}),
        });
      }
      if (removalReason !== undefined) {
        return leafResult(leaf, "false", {
          reason: removalReason,
          headSha,
          ...(url !== undefined ? { url } : {}),
          terminalNegative: {
            verdict: "EJECTED",
            exitCode: EXIT_CODE.NEGATIVE_VERDICT,
            reason: removalReason,
            headSha,
            ...(url !== undefined ? { url } : {}),
          },
        });
      }
      if (pr.state === "CLOSED") {
        return leafResult(leaf, "false", {
          reason: "CLOSED_UNMERGED",
          headSha,
          ...(url !== undefined ? { url } : {}),
          terminalNegative: closedUnmergedOutcome(pr),
        });
      }
      return leafResult(leaf, "false", {
        reason: "IN_MERGE_QUEUE",
        headSha,
        ...(url !== undefined ? { url } : {}),
      });
    }
  }
}

function evaluateNode(
  state: RepoState,
  node: CompositeExpr,
  evalState: MutableCompositeState,
  nowMs: number,
  stageArmedAtMs: number,
  stageSinceSeq: number,
  path: string,
): EvalResult {
  switch (node.op) {
    case "leaf":
      return evaluateLeaf(state, node, nowMs, stageArmedAtMs, stageSinceSeq);

    case "allOf": {
      const allClauses: ClauseResult[] = [];
      const allDecided: string[] = [];
      const pendingChecks: string[] = [];
      const failingChecks: string[] = [];
      const failureHints: FailureHint[] = [];
      let unresolvedThreads: number | undefined;
      let nextCheckAtMs: number | undefined;
      let hasFalse = false;
      let hasUnknown = false;
      let firstReason: string | undefined;
      let firstHeadSha: string | undefined;
      let firstUrl: string | undefined;

      for (let i = 0; i < node.children.length; i += 1) {
        const child = node.children[i];
        if (child === undefined) {
          continue;
        }
        const res = evaluateNode(
          state,
          child,
          evalState,
          nowMs,
          stageArmedAtMs,
          stageSinceSeq,
          `${path}.a${i}`,
        );
        allClauses.push(...res.clauses);
        allDecided.push(...res.decidedBy);
        for (const check of res.pendingChecks) {
          if (!pendingChecks.includes(check)) {
            pendingChecks.push(check);
          }
        }
        for (const check of res.failingChecks) {
          if (!failingChecks.includes(check)) {
            failingChecks.push(check);
          }
        }
        failureHints.push(...res.failureHints);
        if (res.unresolvedThreads !== undefined) {
          unresolvedThreads = (unresolvedThreads ?? 0) + res.unresolvedThreads;
        }
        nextCheckAtMs = minOptional(nextCheckAtMs, res.nextCheckAtMs);
        if (firstHeadSha === undefined && res.headSha !== undefined) {
          firstHeadSha = res.headSha;
        }
        if (firstUrl === undefined && res.url !== undefined) {
          firstUrl = res.url;
        }
        if (res.terminalNegative !== undefined) {
          return {
            truth: "false",
            terminalNegative: res.terminalNegative,
            reason: res.terminalNegative.reason,
            decidedBy: dedupeStrings(res.decidedBy),
            clauses: allClauses,
            pendingChecks,
            failingChecks,
            failureHints: dedupeFailureHints(failureHints),
            ...(unresolvedThreads !== undefined ? { unresolvedThreads } : {}),
            ...(res.headSha !== undefined ? { headSha: res.headSha } : {}),
            ...(res.url !== undefined ? { url: res.url } : {}),
          };
        }
        if (res.truth === "false") {
          hasFalse = true;
          if (firstReason === undefined && res.reason !== undefined) {
            firstReason = res.reason;
          }
        } else if (res.truth === "unknown") {
          hasUnknown = true;
          if (firstReason === undefined && res.reason !== undefined) {
            firstReason = res.reason;
          }
        }
      }

      if (!hasFalse && !hasUnknown) {
        return {
          truth: "true",
          reason: "COMPOSITE_MATCH",
          decidedBy: dedupeStrings(allDecided),
          clauses: allClauses,
          pendingChecks,
          failingChecks,
          failureHints: dedupeFailureHints(failureHints),
          ...(unresolvedThreads !== undefined ? { unresolvedThreads } : {}),
          ...(firstHeadSha !== undefined ? { headSha: firstHeadSha } : {}),
          ...(firstUrl !== undefined ? { url: firstUrl } : {}),
        };
      }

      return {
        truth: hasFalse ? "false" : "unknown",
        reason: firstReason ?? (hasFalse ? "CONDITION_PENDING" : "UNKNOWN_STATE"),
        decidedBy: dedupeStrings(allDecided),
        clauses: allClauses,
        pendingChecks,
        failingChecks,
        failureHints: dedupeFailureHints(failureHints),
        ...(unresolvedThreads !== undefined ? { unresolvedThreads } : {}),
        ...(nextCheckAtMs !== undefined ? { nextCheckAtMs } : {}),
        ...(firstHeadSha !== undefined ? { headSha: firstHeadSha } : {}),
        ...(firstUrl !== undefined ? { url: firstUrl } : {}),
      };
    }

    case "either": {
      const collectedClauses: ClauseResult[] = [];
      const pendingChecks: string[] = [];
      const failingChecks: string[] = [];
      const failureHints: FailureHint[] = [];
      let nextCheckAtMs: number | undefined;
      let hasUnknown = false;
      let firstTerminalNegative: TerminalOutcome | undefined;
      let firstTerminalDecided: readonly string[] = [];
      let firstReason: string | undefined;
      let nonTerminalCount = 0;

      for (let i = 0; i < node.children.length; i += 1) {
        const child = node.children[i];
        if (child === undefined) {
          continue;
        }
        const res = evaluateNode(
          state,
          child,
          evalState,
          nowMs,
          stageArmedAtMs,
          stageSinceSeq,
          `${path}.e${i}`,
        );
        collectedClauses.push(...res.clauses);
        if (res.truth === "true") {
          return {
            truth: "true",
            reason: res.reason ?? "COMPOSITE_MATCH",
            decidedBy: dedupeStrings(res.decidedBy),
            clauses: collectedClauses,
            pendingChecks: res.pendingChecks,
            failingChecks: res.failingChecks,
            failureHints: dedupeFailureHints(res.failureHints),
            ...(res.unresolvedThreads !== undefined
              ? { unresolvedThreads: res.unresolvedThreads }
              : {}),
            ...(res.headSha !== undefined ? { headSha: res.headSha } : {}),
            ...(res.url !== undefined ? { url: res.url } : {}),
          };
        }
        if (res.terminalNegative !== undefined) {
          if (res.terminalNegative.verdict === "USAGE_ERROR") {
            return {
              truth: "false",
              terminalNegative: res.terminalNegative,
              reason: res.terminalNegative.reason,
              decidedBy: dedupeStrings(res.decidedBy),
              clauses: collectedClauses,
              pendingChecks: res.pendingChecks,
              failingChecks: res.failingChecks,
              failureHints: dedupeFailureHints(res.failureHints),
              ...(res.headSha !== undefined ? { headSha: res.headSha } : {}),
              ...(res.url !== undefined ? { url: res.url } : {}),
            };
          }
          if (firstTerminalNegative === undefined) {
            firstTerminalNegative = res.terminalNegative;
            firstTerminalDecided = res.decidedBy;
          }
          continue;
        }
        nonTerminalCount += 1;
        for (const check of res.pendingChecks) {
          if (!pendingChecks.includes(check)) {
            pendingChecks.push(check);
          }
        }
        for (const check of res.failingChecks) {
          if (!failingChecks.includes(check)) {
            failingChecks.push(check);
          }
        }
        failureHints.push(...res.failureHints);
        nextCheckAtMs = minOptional(nextCheckAtMs, res.nextCheckAtMs);
        if (firstReason === undefined && res.reason !== undefined) {
          firstReason = res.reason;
        }
        if (res.truth === "unknown") {
          hasUnknown = true;
        }
      }

      if (nonTerminalCount === 0 && firstTerminalNegative !== undefined) {
        return {
          truth: "false",
          terminalNegative: firstTerminalNegative,
          reason: firstTerminalNegative.reason,
          decidedBy: dedupeStrings(firstTerminalDecided),
          clauses: collectedClauses,
          pendingChecks: [],
          failingChecks: [...(firstTerminalNegative.failingChecks ?? [])],
          failureHints: [...(firstTerminalNegative.failureHints ?? [])],
          ...(firstTerminalNegative.headSha !== undefined
            ? { headSha: firstTerminalNegative.headSha }
            : {}),
          ...(firstTerminalNegative.url !== undefined ? { url: firstTerminalNegative.url } : {}),
        };
      }

      return {
        truth: hasUnknown ? "unknown" : "false",
        reason: firstReason ?? "AWAITING_BRANCH",
        decidedBy: [],
        clauses: collectedClauses,
        pendingChecks,
        failingChecks,
        failureHints: dedupeFailureHints(failureHints),
        ...(nextCheckAtMs !== undefined ? { nextCheckAtMs } : {}),
      };
    }

    case "negate": {
      const res = evaluateNode(
        state,
        node.child,
        evalState,
        nowMs,
        stageArmedAtMs,
        stageSinceSeq,
        `${path}.n`,
      );
      if (node.child.op === "leaf" && node.child.spec.predicate === "closed") {
        const flipped: ClauseValue =
          res.truth === "true" ? "false" : res.truth === "false" ? "true" : "unknown";
        return {
          ...res,
          truth: flipped,
          reason:
            flipped === "true"
              ? "NOT_CLOSED"
              : flipped === "false"
                ? "CLOSED"
                : (res.reason ?? "UNKNOWN_STATE"),
        };
      }
      if (
        node.child.op === "leaf" &&
        node.child.spec.predicate === "merged" &&
        res.terminalNegative?.verdict === "CLOSED_UNMERGED"
      ) {
        const { terminalNegative: _ignored, ...rest } = res;
        return {
          ...rest,
          truth: "true",
          reason: "NOT_MERGED",
        };
      }
      if (res.terminalNegative !== undefined) {
        return res;
      }
      const flipped: ClauseValue =
        res.truth === "true" ? "false" : res.truth === "false" ? "true" : "unknown";
      return {
        ...res,
        truth: flipped,
        reason:
          flipped === "unknown"
            ? (res.reason ?? "UNKNOWN_STATE")
            : flipped === "true"
              ? "NEGATED_MATCH"
              : "NEGATED_FALSE",
      };
    }

    case "sequence": {
      const existing = getKey(evalState.sequences, path);
      let cursor: SequenceCursorState = existing ?? {
        stageIndex: 0,
        stageArmedAtMs,
        stageSinceSeq,
      };
      if (existing === undefined) {
        setKey(evalState.sequences, path, cursor);
      }

      const accumulatedClauses: ClauseResult[] = [];
      let lastDecided: readonly string[] = [];

      while (cursor.stageIndex < node.stages.length) {
        const stage = node.stages[cursor.stageIndex];
        if (stage === undefined) {
          break;
        }
        const stagePath = `${path}.s${cursor.stageIndex}`;
        const res = evaluateNode(
          state,
          stage,
          evalState,
          nowMs,
          cursor.stageArmedAtMs,
          cursor.stageSinceSeq,
          stagePath,
        );
        accumulatedClauses.push(...res.clauses);
        lastDecided = res.decidedBy;

        if (res.terminalNegative !== undefined) {
          return {
            ...res,
            clauses: accumulatedClauses,
          };
        }

        if (res.truth === "true") {
          if (cursor.stageIndex + 1 < node.stages.length) {
            const nextIndex = cursor.stageIndex + 1;
            const nextStage = node.stages[nextIndex];
            if (nextStage !== undefined) {
              clearNestedNodeState(evalState, nextStage, `${path}.s${nextIndex}`);
            }
            let maxMatchedSeq: number | undefined;
            for (const clause of res.clauses) {
              if (clause.seq !== undefined && (maxMatchedSeq === undefined || clause.seq > maxMatchedSeq)) {
                maxMatchedSeq = clause.seq;
              }
            }
            cursor = {
              stageIndex: nextIndex,
              stageArmedAtMs: nowMs,
              stageSinceSeq: maxMatchedSeq ?? state.lastSeq,
            };
            setKey(evalState.sequences, path, cursor);
            continue;
          }
          return {
            ...res,
            truth: "true",
            decidedBy: dedupeStrings(lastDecided),
            clauses: accumulatedClauses,
          };
        }

        return {
          ...res,
          clauses: accumulatedClauses,
        };
      }

      return {
        truth: "false",
        reason: "SEQUENCE_PENDING",
        decidedBy: [],
        clauses: accumulatedClauses,
        pendingChecks: [],
        failingChecks: [],
        failureHints: [],
      };
    }

    case "holdFor": {
      const res = evaluateNode(
        state,
        node.child,
        evalState,
        nowMs,
        stageArmedAtMs,
        stageSinceSeq,
        `${path}.h`,
      );
      if (res.terminalNegative !== undefined) {
        deleteKey(evalState.holdTrueSinceMs, node.id);
        return res;
      }
      if (res.truth === "true") {
        const existingSince = getKey(evalState.holdTrueSinceMs, node.id);
        const trueSince = existingSince ?? nowMs;
        if (existingSince === undefined) {
          setKey(evalState.holdTrueSinceMs, node.id, trueSince);
        }
        const dueAtMs = trueSince + node.durationMs;
        if (nowMs >= dueAtMs) {
          const holdClause: ClauseResult = {
            id: node.id,
            predicate: "hold_for",
            value: "true",
            reason: "HOLD_DURATION_ELAPSED",
          };
          return {
            ...res,
            truth: "true",
            reason: "HOLD_DURATION_ELAPSED",
            decidedBy: dedupeStrings([node.id, ...res.decidedBy]),
            clauses: [...res.clauses, holdClause],
          };
        }
        const holdClause: ClauseResult = {
          id: node.id,
          predicate: "hold_for",
          value: "false",
          reason: "HOLD_WINDOW_PENDING",
          dueAtMs,
        };
        const nextWake = minOptional(res.nextCheckAtMs, dueAtMs);
        return {
          ...res,
          truth: "false",
          reason: "HOLD_WINDOW_PENDING",
          ...(nextWake !== undefined ? { nextCheckAtMs: nextWake } : {}),
          clauses: [...res.clauses, holdClause],
        };
      }
      deleteKey(evalState.holdTrueSinceMs, node.id);
      return res;
    }

    case "deadline": {
      const existingArmed = getKey(evalState.deadlineArmedAtMs, node.id);
      const armedAt = existingArmed ?? stageArmedAtMs;
      if (existingArmed === undefined) {
        setKey(evalState.deadlineArmedAtMs, node.id, armedAt);
      }
      const res = evaluateNode(
        state,
        node.child,
        evalState,
        nowMs,
        stageArmedAtMs,
        stageSinceSeq,
        `${path}.d`,
      );
      if (res.truth === "true" || res.terminalNegative !== undefined) {
        return res;
      }
      const deadlineAtMs = armedAt + node.withinMs;
      if (nowMs >= deadlineAtMs) {
        if (node.otherwise === "wake") {
          const clause: ClauseResult = {
            id: node.id,
            predicate: "deadline",
            value: "true",
            reason: "STAGE_DEADLINE_WAKE",
          };
          return {
            truth: "true",
            reason: "STAGE_DEADLINE_WAKE",
            decidedBy: [node.id],
            clauses: [...res.clauses, clause],
            pendingChecks: res.pendingChecks,
            failingChecks: res.failingChecks,
            failureHints: res.failureHints,
            ...(res.headSha !== undefined ? { headSha: res.headSha } : {}),
            ...(res.url !== undefined ? { url: res.url } : {}),
          };
        }
        const clause: ClauseResult = {
          id: node.id,
          predicate: "deadline",
          value: "false",
          reason: "STAGE_DEADLINE_EXCEEDED",
        };
        return {
          truth: "false",
          reason: "STAGE_DEADLINE_EXCEEDED",
          decidedBy: [node.id],
          clauses: [...res.clauses, clause],
          pendingChecks: res.pendingChecks,
          failingChecks: res.failingChecks,
          failureHints: res.failureHints,
          terminalNegative: {
            verdict: "TIMEOUT",
            exitCode: EXIT_CODE.TIMEOUT,
            reason: "STAGE_DEADLINE_EXCEEDED",
            ...(res.pendingChecks.length > 0 ? { pendingChecks: res.pendingChecks } : {}),
            ...(res.failingChecks.length > 0 ? { failingChecks: res.failingChecks } : {}),
            ...(res.failureHints.length > 0 ? { failureHints: res.failureHints } : {}),
            ...(res.headSha !== undefined ? { headSha: res.headSha } : {}),
            ...(res.url !== undefined ? { url: res.url } : {}),
          },
        };
      }
      const clause: ClauseResult = {
        id: node.id,
        predicate: "deadline",
        value: "false",
        reason: "DEADLINE_ACTIVE",
        dueAtMs: deadlineAtMs,
      };
      const nextWake = minOptional(res.nextCheckAtMs, deadlineAtMs);
      return {
        ...res,
        clauses: [...res.clauses, clause],
        ...(nextWake !== undefined ? { nextCheckAtMs: nextWake } : {}),
      };
    }
  }
}

export function evaluateCompositePredicate(
  state: RepoState,
  target: CompositeTarget,
  nowMs: number = Date.now(),
  context?: EvaluatePredicateContext,
): PredicateEvaluation {
  const targetLabel = target.label ?? "composite";

  const superseded = checkHeadPinSupersession(state, target, targetLabel);
  if (superseded !== null) {
    return superseded;
  }

  const evalState = parseCompositeState(
    context?.compositeStateJson,
    state,
    target,
    nowMs,
    context?.armedAtMs,
  );
  const beforeJson = JSON.stringify(evalState);

  const root = evaluateNode(
    state,
    target.expr,
    evalState,
    nowMs,
    evalState.armedAtMs,
    evalState.armedSeq,
    "root",
  );

  const afterJson = JSON.stringify(evalState);
  if (afterJson !== beforeJson || context?.compositeStateJson === undefined) {
    context?.onCompositeStateChange?.(afterJson);
  }

  if (root.terminalNegative !== undefined) {
    return makeTerminalOutput(state, targetLabel, root.terminalNegative, root.decidedBy, root.clauses);
  }

  if (root.truth === "true") {
    const distinctPrs = collectCompositePrNumbers(target.expr);
    let singleHeadSha: string | undefined;
    let singleUrl: string | undefined;
    if (distinctPrs.length === 1 && distinctPrs[0] !== undefined) {
      const pr = dictGet(state.pullRequests, String(distinctPrs[0]));
      if (pr !== undefined && pr.headSha.length > 0) {
        singleHeadSha = pr.headSha;
      }
      singleUrl = pr?.url;
    } else if (root.headSha !== undefined) {
      singleHeadSha = root.headSha;
      singleUrl = root.url;
    }
    return makeTerminalOutput(
      state,
      targetLabel,
      {
        verdict: "READY",
        exitCode: EXIT_CODE.MATCH,
        reason: root.reason ?? "COMPOSITE_MATCH",
        ...(singleHeadSha !== undefined ? { headSha: singleHeadSha } : {}),
        ...(singleUrl !== undefined ? { url: singleUrl } : {}),
        ...(root.unresolvedThreads !== undefined
          ? { unresolvedThreads: root.unresolvedThreads }
          : {}),
        failingChecks: root.failingChecks,
        pendingChecks: root.pendingChecks,
        failureHints: root.failureHints,
      },
      root.decidedBy,
      root.clauses,
    );
  }

  return {
    status: "pending",
    reason: root.reason ?? "COMPOSITE_PENDING",
    pendingChecks: [...root.pendingChecks],
    failingChecks: [...root.failingChecks],
    ...(root.nextCheckAtMs !== undefined ? { nextCheckAtMs: root.nextCheckAtMs } : {}),
  };
}
