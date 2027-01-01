import {
  CheckStatusSchema,
  CommitStatusStateSchema,
  MergeableStateSchema,
  PullRequestStateSchema,
  RepoSnapshotSchema,
  ReviewStateSchema,
  type CheckRunSnapshot,
  type CheckStatus,
  type CommentSnapshot,
  type CommitStatusSnapshot,
  type CommitStatusState,
  type MergeableState,
  type PendingDeploymentSnapshot,
  type PullRequestState,
  type RepoSnapshot,
  type ReviewState,
  type WorkflowRunSnapshot,
} from "@wfg/protocol";
import { z } from "zod";
import type { NormalizedWebhookRecord } from "../webhooks/normalize.js";

export const DEFAULT_MAX_DELIVERY_IDS = 10_000;
export const DEFAULT_MAX_EVENTS = 500;
export const DEFAULT_MAX_ENTITIES = 2_000;
export const DEFAULT_MAX_NESTED_ENTITIES = 500;
const PLACEHOLDER_UPDATED_AT = "1970-01-01T00:00:00.000Z";

export function dictGet<V>(record: Readonly<Record<string, V>>, key: string): V | undefined {
  if (!Object.hasOwn(record, key)) {
    return undefined;
  }
  return record[key];
}

export function dictSet<V>(
  record: Readonly<Record<string, V>>,
  key: string,
  value: V,
  maxSize: number = DEFAULT_MAX_ENTITIES,
): Readonly<Record<string, V>> {
  const copy: Record<string, V> = {};
  const entries = Object.entries(record);
  const exists = Object.hasOwn(record, key);
  const startIdx = !exists && entries.length >= maxSize ? entries.length - maxSize + 1 : 0;
  for (let i = startIdx; i < entries.length; i += 1) {
    const entry = entries[i];
    if (entry === undefined) {
      continue;
    }
    const [k, v] = entry;
    if (k === key) {
      continue;
    }
    Object.defineProperty(copy, k, {
      value: v,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  Object.defineProperty(copy, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
  return copy;
}

export function dictDelete<V>(
  record: Readonly<Record<string, V>>,
  key: string,
): Readonly<Record<string, V>> {
  if (!Object.hasOwn(record, key)) {
    return record;
  }
  const copy: Record<string, V> = {};
  for (const [k, v] of Object.entries(record)) {
    if (k === key) {
      continue;
    }
    Object.defineProperty(copy, k, {
      value: v,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return copy;
}

function setMutableKey<V>(target: Record<string, V>, key: string, value: V): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function trimMutableRecord<V>(target: Record<string, V>, maxSize: number): Record<string, V> {
  const entries = Object.entries(target);
  if (entries.length <= maxSize) {
    return target;
  }
  const trimmed: Record<string, V> = {};
  for (let i = entries.length - maxSize; i < entries.length; i += 1) {
    const entry = entries[i];
    if (entry !== undefined) {
      setMutableKey(trimmed, entry[0], entry[1]);
    }
  }
  return trimmed;
}

export interface CheckRunRecord {
  readonly id: number;
  readonly name: string;
  readonly headSha: string;
  readonly status: CheckStatus;
  readonly conclusion: string | null;
  readonly startedAt?: string;
  readonly completedAt?: string;
  readonly runStartedAt?: string;
  readonly workflowRunId?: number;
  readonly checkSuiteId?: number;
  readonly runAttempt: number;
  readonly appSlug?: string;
  readonly actor?: string;
  readonly updatedAt: string;
  readonly url?: string;
  readonly prNumbers: readonly number[];
}

export interface CheckSuiteRecord {
  readonly id: number;
  readonly headSha: string;
  readonly status: CheckStatus;
  readonly conclusion: string | null;
  readonly appSlug?: string;
  readonly updatedAt: string;
  readonly prNumbers: readonly number[];
}

export interface WorkflowRunRecord {
  readonly id: number;
  readonly workflowId?: number;
  readonly workflowKey: string;
  readonly name: string;
  readonly triggerEvent: string;
  readonly headSha: string;
  readonly branch?: string;
  readonly status: CheckStatus;
  readonly conclusion: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly runStartedAt?: string;
  readonly runAttempt: number;
  readonly actor?: string;
  readonly pendingDeployments: readonly PendingDeploymentRecord[];
  readonly url?: string;
  readonly prNumbers: readonly number[];
}

export interface CommitStatusRecord {
  readonly context: string;
  readonly state: CommitStatusState;
  readonly headSha: string;
  readonly actor?: string;
  readonly targetUrl?: string;
  readonly updatedAt: string;
}

export interface ReviewRecord {
  readonly id: number;
  readonly author?: string;
  readonly actorIsBot: boolean;
  readonly state: ReviewState;
  readonly commitId?: string;
  readonly submittedAt: string;
  readonly markers: readonly string[];
  readonly seq: number;
  readonly url?: string;
}

export interface ReviewThreadRecord {
  readonly id: string;
  readonly isResolved: boolean;
  readonly updatedAt: string;
  readonly actor?: string;
}

export interface CommentRecord {
  readonly key: string;
  readonly id: number;
  readonly author?: string;
  readonly actorIsBot: boolean;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly markers: readonly string[];
  readonly isPrComment: boolean;
  readonly commentKind: "issue" | "review";
  readonly seq: number;
  readonly url?: string;
}

export interface MergeGroupRemovalRecord {
  readonly headSha: string;
  readonly action: string;
  readonly reason?: string;
  readonly removedAt: string;
}

export interface PendingDeploymentRecord {
  readonly key: string;
  readonly environment: string;
  readonly state: string;
  readonly deploymentId?: number;
  readonly headSha?: string;
  readonly workflowRunId?: number;
  readonly updatedAt: string;
  readonly seq: number;
  readonly url?: string;
}

export interface DeploymentRecord {
  readonly id: number;
  readonly environment: string;
  readonly headSha?: string;
  readonly ref?: string;
  readonly state: string;
  readonly isPendingProtection: boolean;
  readonly protectionResolvedAt?: string;
  readonly updatedAt: string;
  readonly seq: number;
  readonly url?: string;
}

export interface ReleaseRecord {
  readonly id: number;
  readonly tagName: string;
  readonly draft: boolean;
  readonly prerelease: boolean;
  readonly publishedAt?: string;
  readonly updatedAt: string;
  readonly action?: string;
  readonly seq: number;
  readonly url?: string;
}

export interface AdvisoryRecord {
  readonly ghsaId: string;
  readonly severity: string;
  readonly state: string;
  readonly publishedAt?: string;
  readonly updatedAt: string;
  readonly action?: string;
  readonly url?: string;
}

export interface PullRequestRecord {
  readonly number: number;
  readonly state: PullRequestState;
  readonly draft: boolean;
  readonly merged: boolean;
  readonly mergeable: MergeableState;
  readonly mergeableState?: string;
  readonly headSha: string;
  readonly baseRef?: string;
  readonly labels: readonly string[];
  readonly lastPushAt?: string;
  readonly mergeQueueRemovalReason?: string;
  readonly mergeQueueRemovedAt?: string;
  readonly unresolvedThreadsCount?: number;
  readonly updatedAt: string;
  readonly isPlaceholder?: boolean;
  readonly url?: string;
  readonly reviews: Readonly<Record<string, ReviewRecord>>;
  readonly threads: Readonly<Record<string, ReviewThreadRecord>>;
  readonly comments: Readonly<Record<string, CommentRecord>>;
}

export interface IssueRecord {
  readonly number: number;
  readonly state: "OPEN" | "CLOSED";
  readonly labels: readonly string[];
  readonly assignees: readonly string[];
  readonly updatedAt: string;
  readonly isPlaceholder?: boolean;
  readonly lastAssignedSeq?: number;
  readonly lastAssignedActor?: string;
  readonly lastAssignedAt?: string;
  readonly lastAssignee?: string;
  readonly url?: string;
  readonly comments: Readonly<Record<string, CommentRecord>>;
}

export interface RecordedEventEntry {
  readonly seq: number;
  readonly deliveryId: string;
  readonly event: string;
  readonly action?: string;
  readonly receivedAt: string;
  readonly prNumbers: readonly number[];
  readonly headSha?: string;
  readonly actor?: string;
  readonly appSlug?: string;
  readonly actorIsBot: boolean;
  readonly label?: string;
  readonly marker?: string;
  readonly markers: readonly string[];
  readonly url?: string;
}

export interface RepoState {
  readonly repo: string;
  readonly lastSeq: number;
  readonly maxDeliveryIds: number;
  readonly seenDeliveryIds: readonly string[];
  readonly pullRequests: Readonly<Record<string, PullRequestRecord>>;
  readonly issues: Readonly<Record<string, IssueRecord>>;
  readonly checkRuns: Readonly<Record<string, CheckRunRecord>>;
  readonly checkSuites: Readonly<Record<string, CheckSuiteRecord>>;
  readonly workflowRuns: Readonly<Record<string, WorkflowRunRecord>>;
  readonly commitStatuses: Readonly<Record<string, CommitStatusRecord>>;
  readonly mergeGroupRemovals: Readonly<Record<string, MergeGroupRemovalRecord>>;
  readonly deployments: Readonly<Record<string, DeploymentRecord>>;
  readonly pendingDeployments: Readonly<Record<string, PendingDeploymentRecord>>;
  readonly releases: Readonly<Record<string, ReleaseRecord>>;
  readonly advisories: Readonly<Record<string, AdvisoryRecord>>;
  readonly events: readonly RecordedEventEntry[];
}

export function compareIsoTimestamps(left: string, right: string): number {
  const leftMs = Date.parse(left);
  const rightMs = Date.parse(right);
  if (Number.isFinite(leftMs) && Number.isFinite(rightMs)) {
    return leftMs - rightMs;
  }
  if (left < right) {
    return -1;
  }
  if (left > right) {
    return 1;
  }
  return 0;
}

export function getCommentActivityTimestamp(comment: {
  readonly createdAt: string;
  readonly updatedAt: string;
}): string {
  return compareIsoTimestamps(comment.updatedAt, comment.createdAt) >= 0
    ? comment.updatedAt
    : comment.createdAt;
}

function makeWorkflowKey(workflowId: number | undefined, name: string): string {
  return workflowId !== undefined ? `id:${workflowId}` : `name:${name}`;
}

function makePendingKey(entry: {
  readonly environment: string;
  readonly deploymentId?: number;
  readonly headSha?: string;
  readonly workflowRunId?: number;
}): string {
  const env = entry.environment.toLowerCase();
  if (entry.workflowRunId !== undefined) {
    return `wf:${entry.workflowRunId}:${env}`;
  }
  if (entry.deploymentId !== undefined) {
    return `dep:${entry.deploymentId}:${env}`;
  }
  if (entry.headSha !== undefined) {
    return `sha:${entry.headSha}:${env}`;
  }
  return `env:${env}`;
}

function toPendingRecord(entry: PendingDeploymentSnapshot, seq: number): PendingDeploymentRecord {
  const key = makePendingKey({
    environment: entry.environment,
    ...(entry.deploymentId !== undefined ? { deploymentId: entry.deploymentId } : {}),
    ...(entry.headSha !== undefined ? { headSha: entry.headSha } : {}),
    ...(entry.workflowRunId !== undefined ? { workflowRunId: entry.workflowRunId } : {}),
  });
  return {
    key,
    environment: entry.environment,
    state: entry.state,
    ...(entry.deploymentId !== undefined ? { deploymentId: entry.deploymentId } : {}),
    ...(entry.headSha !== undefined ? { headSha: entry.headSha } : {}),
    ...(entry.workflowRunId !== undefined ? { workflowRunId: entry.workflowRunId } : {}),
    updatedAt: entry.updatedAt,
    seq,
    ...(entry.url !== undefined ? { url: entry.url } : {}),
  };
}

function addBounded<T>(items: readonly T[], value: T, maxItems: number): readonly T[] {
  const next = [...items, value];
  if (next.length <= maxItems) {
    return next;
  }
  return next.slice(next.length - maxItems);
}

function extractMarkersFromRecord(record: NormalizedWebhookRecord): readonly string[] {
  const detail = record.detail;
  switch (detail.event) {
    case "pull_request":
    case "pull_request_review":
    case "pull_request_review_comment":
    case "issues":
    case "issue_comment":
      return detail.markers;
    default:
      return record.event.marker !== undefined ? [record.event.marker] : [];
  }
}

export function isWaitingDeploymentState(state: string): boolean {
  const lower = state.toLowerCase();
  return lower === "waiting" || lower === "pending_approval" || lower === "requested";
}

function shouldClearPending(
  pending: PendingDeploymentRecord,
  environment: string,
  deploymentId: number | undefined,
  headSha: string | undefined,
  incomingUpdatedAt: string,
): boolean {
  if (pending.environment.toLowerCase() !== environment.toLowerCase()) {
    return false;
  }
  if (compareIsoTimestamps(incomingUpdatedAt, pending.updatedAt) < 0) {
    return false;
  }
  if (deploymentId !== undefined && pending.deploymentId !== undefined) {
    return pending.deploymentId === deploymentId;
  }
  if (headSha !== undefined && pending.headSha !== undefined) {
    return pending.headSha === headSha;
  }
  return true;
}

function clearMatchingPendingDeployments(
  pendingDeployments: Readonly<Record<string, PendingDeploymentRecord>>,
  workflowRuns: Readonly<Record<string, WorkflowRunRecord>>,
  environment: string,
  deploymentId: number | undefined,
  headSha: string | undefined,
  incomingUpdatedAt: string,
): {
  readonly pendingDeployments: Readonly<Record<string, PendingDeploymentRecord>>;
  readonly workflowRuns: Readonly<Record<string, WorkflowRunRecord>>;
} {
  const nextPending: Record<string, PendingDeploymentRecord> = {};
  for (const [pdKey, pdVal] of Object.entries(pendingDeployments)) {
    if (!shouldClearPending(pdVal, environment, deploymentId, headSha, incomingUpdatedAt)) {
      setMutableKey(nextPending, pdKey, pdVal);
    }
  }

  let changedRuns = false;
  const nextRuns: Record<string, WorkflowRunRecord> = {};
  for (const [runKey, runVal] of Object.entries(workflowRuns)) {
    if (runVal.pendingDeployments.length === 0) {
      setMutableKey(nextRuns, runKey, runVal);
      continue;
    }
    const remaining = runVal.pendingDeployments.filter(
      (pdVal) => !shouldClearPending(pdVal, environment, deploymentId, headSha, incomingUpdatedAt),
    );
    if (remaining.length !== runVal.pendingDeployments.length) {
      changedRuns = true;
      setMutableKey(nextRuns, runKey, {
        ...runVal,
        pendingDeployments: remaining,
      });
    } else {
      setMutableKey(nextRuns, runKey, runVal);
    }
  }

  return {
    pendingDeployments: nextPending,
    workflowRuns: changedRuns ? nextRuns : workflowRuns,
  };
}

function hasNewerNonWaitingDeployment(
  deployments: Readonly<Record<string, DeploymentRecord>>,
  environment: string,
  deploymentId: number | undefined,
  headSha: string | undefined,
  incomingUpdatedAt: string,
): boolean {
  const envLower = environment.toLowerCase();
  for (const dep of Object.values(deployments)) {
    if (dep.environment.toLowerCase() !== envLower) {
      continue;
    }
    const matchesTarget =
      (deploymentId !== undefined && dep.id === deploymentId) ||
      (headSha !== undefined && dep.headSha !== undefined && dep.headSha === headSha) ||
      (deploymentId === undefined && headSha === undefined);
    if (!matchesTarget) {
      continue;
    }
    const matchesProtectionTarget =
      deploymentId !== undefined ? dep.id === deploymentId : matchesTarget;
    if (
      matchesProtectionTarget &&
      !dep.isPendingProtection &&
      dep.protectionResolvedAt !== undefined &&
      compareIsoTimestamps(dep.protectionResolvedAt, incomingUpdatedAt) >= 0
    ) {
      return true;
    }
    if (isWaitingDeploymentState(dep.state) || dep.isPendingProtection) {
      continue;
    }
    if (compareIsoTimestamps(dep.updatedAt, incomingUpdatedAt) > 0) {
      return true;
    }
  }
  return false;
}

function isSnapshotReviewComment(comment: {
  readonly commentKind?: "issue" | "review" | undefined;
}): boolean {
  return comment.commentKind === "review";
}

export function createRepoState(
  repo: string,
  snapshot?: RepoSnapshot,
  maxDeliveryIds: number = DEFAULT_MAX_DELIVERY_IDS,
): RepoState {
  if (!Number.isSafeInteger(maxDeliveryIds) || maxDeliveryIds <= 0) {
    throw new RangeError("maxDeliveryIds must be a positive safe integer");
  }

  const parsedSnapshot = snapshot !== undefined ? RepoSnapshotSchema.parse(snapshot) : undefined;

  const pullRequests: Record<string, PullRequestRecord> = {};
  const issues: Record<string, IssueRecord> = {};
  const checkRuns: Record<string, CheckRunRecord> = {};
  const checkSuites: Record<string, CheckSuiteRecord> = {};
  const workflowRuns: Record<string, WorkflowRunRecord> = {};
  const commitStatuses: Record<string, CommitStatusRecord> = {};
  const deployments: Record<string, DeploymentRecord> = {};
  const pendingDeployments: Record<string, PendingDeploymentRecord> = {};
  const releases: Record<string, ReleaseRecord> = {};
  const advisories: Record<string, AdvisoryRecord> = {};

  if (parsedSnapshot !== undefined) {
    for (const check of parsedSnapshot.checkRuns ?? []) {
      setMutableKey(checkRuns, `${check.headSha}:${check.id}`, {
        id: check.id,
        name: check.name,
        headSha: check.headSha,
        status: check.status,
        conclusion: check.conclusion,
        ...(check.startedAt !== undefined ? { startedAt: check.startedAt } : {}),
        ...(check.completedAt !== undefined ? { completedAt: check.completedAt } : {}),
        ...(check.runStartedAt !== undefined ? { runStartedAt: check.runStartedAt } : {}),
        ...(check.workflowRunId !== undefined ? { workflowRunId: check.workflowRunId } : {}),
        ...(check.checkSuiteId !== undefined ? { checkSuiteId: check.checkSuiteId } : {}),
        runAttempt: check.runAttempt ?? 1,
        ...(check.appSlug !== undefined ? { appSlug: check.appSlug } : {}),
        updatedAt: check.updatedAt,
        ...(check.url !== undefined ? { url: check.url } : {}),
        prNumbers: [],
      });
    }

    for (const run of parsedSnapshot.workflowRuns ?? []) {
      const pending = (run.pendingDeployments ?? []).map((entry) => {
        const key = makePendingKey({
          environment: entry.environment,
          ...(entry.deploymentId !== undefined ? { deploymentId: entry.deploymentId } : {}),
          headSha: run.headSha,
          workflowRunId: run.id,
        });
        return {
          key,
          environment: entry.environment,
          state: entry.state ?? "waiting",
          ...(entry.deploymentId !== undefined ? { deploymentId: entry.deploymentId } : {}),
          headSha: run.headSha,
          workflowRunId: run.id,
          updatedAt: run.updatedAt,
          seq: 0,
          ...(entry.url !== undefined ? { url: entry.url } : {}),
        };
      });
      for (const entry of pending) {
        setMutableKey(pendingDeployments, entry.key, entry);
      }
      setMutableKey(workflowRuns, String(run.id), {
        id: run.id,
        ...(run.workflowId !== undefined ? { workflowId: run.workflowId } : {}),
        workflowKey: makeWorkflowKey(run.workflowId, run.name),
        name: run.name,
        triggerEvent: run.triggerEvent,
        headSha: run.headSha,
        ...(run.branch !== undefined ? { branch: run.branch } : {}),
        status: run.status,
        conclusion: run.conclusion,
        createdAt: run.createdAt,
        updatedAt: run.updatedAt,
        ...(run.runStartedAt !== undefined ? { runStartedAt: run.runStartedAt } : {}),
        runAttempt: run.runAttempt,
        pendingDeployments: pending,
        ...(run.url !== undefined ? { url: run.url } : {}),
        prNumbers: [],
      });
    }

    for (const st of parsedSnapshot.statuses ?? []) {
      setMutableKey(commitStatuses, `${st.headSha}:${st.context}`, {
        context: st.context,
        state: st.state,
        headSha: st.headSha,
        ...(st.targetUrl !== undefined ? { targetUrl: st.targetUrl } : {}),
        updatedAt: st.updatedAt,
      });
    }

    for (const dep of parsedSnapshot.deployments ?? []) {
      setMutableKey(deployments, `${dep.environment.toLowerCase()}:${dep.id}`, {
        id: dep.id,
        environment: dep.environment,
        ...(dep.headSha !== undefined ? { headSha: dep.headSha } : {}),
        ...(dep.ref !== undefined ? { ref: dep.ref } : {}),
        state: dep.state,
        isPendingProtection: dep.isPendingProtection ?? isWaitingDeploymentState(dep.state),
        updatedAt: dep.updatedAt,
        seq: 0,
        ...(dep.url !== undefined ? { url: dep.url } : {}),
      });
    }

    for (const pd of parsedSnapshot.pendingDeployments ?? []) {
      const record = toPendingRecord(pd, 0);
      setMutableKey(pendingDeployments, record.key, record);
    }

    for (const rel of parsedSnapshot.releases ?? []) {
      setMutableKey(releases, String(rel.id), {
        id: rel.id,
        tagName: rel.tagName,
        draft: rel.draft,
        prerelease: rel.prerelease,
        ...(rel.publishedAt !== undefined ? { publishedAt: rel.publishedAt } : {}),
        updatedAt: rel.updatedAt,
        seq: 0,
        ...(rel.url !== undefined ? { url: rel.url } : {}),
      });
    }

    for (const adv of parsedSnapshot.advisories ?? []) {
      setMutableKey(advisories, adv.ghsaId, {
        ghsaId: adv.ghsaId,
        severity: adv.severity,
        state: adv.state,
        ...(adv.publishedAt !== undefined ? { publishedAt: adv.publishedAt } : {}),
        updatedAt: adv.updatedAt,
        ...(adv.url !== undefined ? { url: adv.url } : {}),
      });
    }

    for (const issue of parsedSnapshot.issues ?? []) {
      const comments: Record<string, CommentRecord> = {};
      for (const comment of issue.comments ?? []) {
        const key = `ic:${comment.id}`;
        setMutableKey(comments, key, {
          key,
          id: comment.id,
          ...(comment.author !== undefined ? { author: comment.author } : {}),
          actorIsBot: comment.actorIsBot,
          createdAt: comment.createdAt,
          updatedAt: comment.updatedAt,
          markers: [...comment.markers],
          isPrComment: false,
          commentKind: "issue",
          seq: 0,
          ...(comment.url !== undefined ? { url: comment.url } : {}),
        });
      }
      setMutableKey(issues, String(issue.number), {
        number: issue.number,
        state: issue.state,
        labels: [...issue.labels],
        assignees: [...(issue.assignees ?? [])],
        updatedAt: issue.updatedAt,
        ...(issue.url !== undefined ? { url: issue.url } : {}),
        comments: trimMutableRecord(comments, DEFAULT_MAX_NESTED_ENTITIES),
      });
    }

    for (const pr of parsedSnapshot.pullRequests ?? []) {
      const reviews: Record<string, ReviewRecord> = {};
      for (const rev of pr.reviews ?? []) {
        setMutableKey(reviews, String(rev.id), {
          id: rev.id,
          ...(rev.author !== undefined ? { author: rev.author } : {}),
          actorIsBot: rev.actorIsBot,
          state: rev.state,
          ...(rev.commitId !== undefined ? { commitId: rev.commitId } : {}),
          submittedAt: rev.submittedAt,
          markers: [...rev.markers],
          seq: 0,
          ...(rev.url !== undefined ? { url: rev.url } : {}),
        });
      }

      const threads: Record<string, ReviewThreadRecord> = {};
      for (const thread of pr.threads ?? []) {
        setMutableKey(threads, thread.id, {
          id: thread.id,
          isResolved: thread.isResolved,
          updatedAt: thread.updatedAt,
        });
      }

      const comments: Record<string, CommentRecord> = {};
      for (const comment of pr.comments ?? []) {
        const commentKind = isSnapshotReviewComment(comment) ? "review" : "issue";
        const key = commentKind === "review" ? `rc:${comment.id}` : `ic:${comment.id}`;
        setMutableKey(comments, key, {
          key,
          id: comment.id,
          ...(comment.author !== undefined ? { author: comment.author } : {}),
          actorIsBot: comment.actorIsBot,
          createdAt: comment.createdAt,
          updatedAt: comment.updatedAt,
          markers: [...comment.markers],
          isPrComment: comment.isPrComment,
          commentKind,
          seq: 0,
          ...(comment.url !== undefined ? { url: comment.url } : {}),
        });
      }

      for (const check of pr.checkRuns ?? []) {
        setMutableKey(checkRuns, `${check.headSha}:${check.id}`, {
          id: check.id,
          name: check.name,
          headSha: check.headSha,
          status: check.status,
          conclusion: check.conclusion,
          ...(check.startedAt !== undefined ? { startedAt: check.startedAt } : {}),
          ...(check.completedAt !== undefined ? { completedAt: check.completedAt } : {}),
          ...(check.runStartedAt !== undefined ? { runStartedAt: check.runStartedAt } : {}),
          ...(check.workflowRunId !== undefined ? { workflowRunId: check.workflowRunId } : {}),
          ...(check.checkSuiteId !== undefined ? { checkSuiteId: check.checkSuiteId } : {}),
          runAttempt: check.runAttempt ?? 1,
          ...(check.appSlug !== undefined ? { appSlug: check.appSlug } : {}),
          updatedAt: check.updatedAt,
          ...(check.url !== undefined ? { url: check.url } : {}),
          prNumbers: [pr.number],
        });
      }

      for (const run of pr.workflowRuns ?? []) {
        const pending = (run.pendingDeployments ?? []).map((entry) => {
          const key = makePendingKey({
            environment: entry.environment,
            ...(entry.deploymentId !== undefined ? { deploymentId: entry.deploymentId } : {}),
            headSha: run.headSha,
            workflowRunId: run.id,
          });
          return {
            key,
            environment: entry.environment,
            state: entry.state ?? "waiting",
            ...(entry.deploymentId !== undefined ? { deploymentId: entry.deploymentId } : {}),
            headSha: run.headSha,
            workflowRunId: run.id,
            updatedAt: run.updatedAt,
            seq: 0,
            ...(entry.url !== undefined ? { url: entry.url } : {}),
          };
        });
        for (const entry of pending) {
          setMutableKey(pendingDeployments, entry.key, entry);
        }
        setMutableKey(workflowRuns, String(run.id), {
          id: run.id,
          ...(run.workflowId !== undefined ? { workflowId: run.workflowId } : {}),
          workflowKey: makeWorkflowKey(run.workflowId, run.name),
          name: run.name,
          triggerEvent: run.triggerEvent,
          headSha: run.headSha,
          ...(run.branch !== undefined ? { branch: run.branch } : {}),
          status: run.status,
          conclusion: run.conclusion,
          createdAt: run.createdAt,
          updatedAt: run.updatedAt,
          ...(run.runStartedAt !== undefined ? { runStartedAt: run.runStartedAt } : {}),
          runAttempt: run.runAttempt,
          pendingDeployments: pending,
          ...(run.url !== undefined ? { url: run.url } : {}),
          prNumbers: [pr.number],
        });
      }

      for (const st of pr.statuses ?? []) {
        setMutableKey(commitStatuses, `${st.headSha}:${st.context}`, {
          context: st.context,
          state: st.state,
          headSha: st.headSha,
          ...(st.targetUrl !== undefined ? { targetUrl: st.targetUrl } : {}),
          updatedAt: st.updatedAt,
        });
      }

      for (const pd of pr.pendingDeployments ?? []) {
        const record = toPendingRecord(
          {
            ...pd,
            ...(pd.headSha !== undefined ? { headSha: pd.headSha } : { headSha: pr.headSha }),
          },
          0,
        );
        setMutableKey(pendingDeployments, record.key, record);
      }

      setMutableKey(pullRequests, String(pr.number), {
        number: pr.number,
        state: pr.state,
        draft: pr.draft,
        merged: pr.merged,
        mergeable: pr.mergeable,
        ...(pr.mergeableState !== undefined ? { mergeableState: pr.mergeableState } : {}),
        headSha: pr.headSha,
        ...(pr.baseRef !== undefined ? { baseRef: pr.baseRef } : {}),
        labels: [...pr.labels],
        ...(pr.lastPushAt !== undefined ? { lastPushAt: pr.lastPushAt } : {}),
        ...(pr.mergeQueueRemovalReason !== undefined
          ? { mergeQueueRemovalReason: pr.mergeQueueRemovalReason }
          : {}),
        ...(pr.mergeQueueRemovedAt !== undefined
          ? { mergeQueueRemovedAt: pr.mergeQueueRemovedAt }
          : {}),
        ...(pr.unresolvedThreads !== undefined
          ? { unresolvedThreadsCount: pr.unresolvedThreads }
          : {}),
        updatedAt: pr.updatedAt,
        isPlaceholder: false,
        ...(pr.url !== undefined ? { url: pr.url } : {}),
        reviews: trimMutableRecord(reviews, DEFAULT_MAX_NESTED_ENTITIES),
        threads: trimMutableRecord(threads, DEFAULT_MAX_NESTED_ENTITIES),
        comments: trimMutableRecord(comments, DEFAULT_MAX_NESTED_ENTITIES),
      });
    }
  }

  return {
    repo,
    lastSeq: 0,
    maxDeliveryIds,
    seenDeliveryIds: [],
    pullRequests: trimMutableRecord(pullRequests, DEFAULT_MAX_ENTITIES),
    issues: trimMutableRecord(issues, DEFAULT_MAX_ENTITIES),
    checkRuns: trimMutableRecord(checkRuns, DEFAULT_MAX_ENTITIES),
    checkSuites: trimMutableRecord(checkSuites, DEFAULT_MAX_ENTITIES),
    workflowRuns: trimMutableRecord(workflowRuns, DEFAULT_MAX_ENTITIES),
    commitStatuses: trimMutableRecord(commitStatuses, DEFAULT_MAX_ENTITIES),
    mergeGroupRemovals: {},
    deployments: trimMutableRecord(deployments, DEFAULT_MAX_ENTITIES),
    pendingDeployments: trimMutableRecord(pendingDeployments, DEFAULT_MAX_ENTITIES),
    releases: trimMutableRecord(releases, DEFAULT_MAX_ENTITIES),
    advisories: trimMutableRecord(advisories, DEFAULT_MAX_ENTITIES),
    events: [],
  };
}

function getOrCreatePrPlaceholder(
  pullRequests: Readonly<Record<string, PullRequestRecord>>,
  prNumber: number,
  headSha: string,
): PullRequestRecord {
  const existing = dictGet(pullRequests, String(prNumber));
  if (existing !== undefined) {
    return existing;
  }
  return {
    number: prNumber,
    state: "OPEN",
    draft: false,
    merged: false,
    mergeable: "UNKNOWN",
    headSha,
    labels: [],
    updatedAt: PLACEHOLDER_UPDATED_AT,
    isPlaceholder: true,
    reviews: {},
    threads: {},
    comments: {},
  };
}

function reviewTieRank(state: ReviewState): number {
  if (state === "DISMISSED") {
    return 3;
  }
  if (state !== "PENDING") {
    return 2;
  }
  return 1;
}

export interface ApplyWebhookEventOptions {
  readonly forcedSeq?: number;
}

export function applyWebhookEvent(
  state: RepoState,
  record: NormalizedWebhookRecord,
  options?: ApplyWebhookEventOptions,
): RepoState {
  if (record.event.repo.toLowerCase() !== state.repo.toLowerCase()) {
    return state;
  }
  if (state.seenDeliveryIds.includes(record.event.deliveryId)) {
    return state;
  }

  const nextSeq =
    options?.forcedSeq !== undefined &&
    Number.isSafeInteger(options.forcedSeq) &&
    options.forcedSeq > state.lastSeq
      ? options.forcedSeq
      : state.lastSeq + 1;
  const seenDeliveryIds = addBounded(
    state.seenDeliveryIds,
    record.event.deliveryId,
    state.maxDeliveryIds,
  );
  const detail = record.detail;
  const eventAppSlug =
    detail.event === "check_run" || detail.event === "check_suite"
      ? detail.appSlug
      : undefined;
  const recordedEvent: RecordedEventEntry = {
    seq: nextSeq,
    deliveryId: record.event.deliveryId,
    event: record.event.event,
    ...(record.event.action !== undefined ? { action: record.event.action } : {}),
    receivedAt: record.event.receivedAt,
    prNumbers: [...record.event.prNumbers],
    ...(record.event.headSha !== undefined ? { headSha: record.event.headSha } : {}),
    ...(record.event.actor !== undefined ? { actor: record.event.actor } : {}),
    ...(eventAppSlug !== undefined ? { appSlug: eventAppSlug } : {}),
    actorIsBot: record.event.actorIsBot,
    ...(record.event.label !== undefined ? { label: record.event.label } : {}),
    ...(record.event.marker !== undefined ? { marker: record.event.marker } : {}),
    markers: [...extractMarkersFromRecord(record)],
    ...(record.event.url !== undefined ? { url: record.event.url } : {}),
  };
  const events = addBounded(state.events, recordedEvent, DEFAULT_MAX_EVENTS);

  let pullRequests = state.pullRequests;
  let issues = state.issues;
  let checkRuns = state.checkRuns;
  let checkSuites = state.checkSuites;
  let workflowRuns = state.workflowRuns;
  let commitStatuses = state.commitStatuses;
  let mergeGroupRemovals = state.mergeGroupRemovals;
  let deployments = state.deployments;
  let pendingDeployments = state.pendingDeployments;
  let releases = state.releases;
  let advisories = state.advisories;

  switch (detail.event) {
    case "check_run": {
      const key = `${detail.headSha}:${detail.checkRunId}`;
      const existing = dictGet(checkRuns, key);
      const incomingAttempt = detail.runAttempt ?? existing?.runAttempt ?? 1;
      const shouldReplace = (() => {
        if (existing === undefined) {
          return true;
        }
        if (incomingAttempt < existing.runAttempt) {
          return false;
        }
        if (incomingAttempt > existing.runAttempt) {
          return true;
        }
        if (existing.status === "completed" && detail.status !== "completed") {
          return false;
        }
        return compareIsoTimestamps(detail.updatedAt, existing.updatedAt) >= 0;
      })();

      if (shouldReplace) {
        const mergedPrs = new Set<number>([
          ...(existing?.prNumbers ?? []),
          ...record.event.prNumbers,
        ]);
        const carryRunStartedAt =
          detail.runStartedAt !== undefined
            ? detail.runStartedAt
            : existing !== undefined && incomingAttempt === existing.runAttempt
              ? existing.runStartedAt
              : undefined;
        const nextCheck: CheckRunRecord = {
          id: detail.checkRunId,
          name: detail.name,
          headSha: detail.headSha,
          status: detail.status,
          conclusion: detail.conclusion,
          ...(detail.startedAt !== undefined ? { startedAt: detail.startedAt } : {}),
          ...(detail.completedAt !== undefined ? { completedAt: detail.completedAt } : {}),
          ...(carryRunStartedAt !== undefined ? { runStartedAt: carryRunStartedAt } : {}),
          ...(detail.workflowRunId !== undefined
            ? { workflowRunId: detail.workflowRunId }
            : existing?.workflowRunId !== undefined
              ? { workflowRunId: existing.workflowRunId }
              : {}),
          ...(detail.checkSuiteId !== undefined
            ? { checkSuiteId: detail.checkSuiteId }
            : existing?.checkSuiteId !== undefined
              ? { checkSuiteId: existing.checkSuiteId }
              : {}),
          runAttempt: incomingAttempt,
          ...(detail.appSlug !== undefined ? { appSlug: detail.appSlug } : {}),
          ...(record.event.actor !== undefined
            ? { actor: record.event.actor }
            : existing?.actor !== undefined
              ? { actor: existing.actor }
              : {}),
          updatedAt: detail.updatedAt,
          ...(detail.url !== undefined ? { url: detail.url } : {}),
          prNumbers: [...mergedPrs],
        };
        checkRuns = dictSet(checkRuns, key, nextCheck, DEFAULT_MAX_ENTITIES);
      }
      break;
    }

    case "check_suite": {
      const key = `${detail.headSha}:${detail.checkSuiteId}`;
      const existing = dictGet(checkSuites, key);
      const shouldReplace = (() => {
        if (existing === undefined) {
          return true;
        }
        if (existing.status === "completed" && detail.status !== "completed") {
          return false;
        }
        return compareIsoTimestamps(detail.updatedAt, existing.updatedAt) >= 0;
      })();
      if (shouldReplace) {
        const mergedPrs = new Set<number>([
          ...(existing?.prNumbers ?? []),
          ...record.event.prNumbers,
        ]);
        checkSuites = dictSet(
          checkSuites,
          key,
          {
            id: detail.checkSuiteId,
            headSha: detail.headSha,
            status: detail.status,
            conclusion: detail.conclusion,
            ...(detail.appSlug !== undefined ? { appSlug: detail.appSlug } : {}),
            updatedAt: detail.updatedAt,
            prNumbers: [...mergedPrs],
          },
          DEFAULT_MAX_ENTITIES,
        );
      }
      break;
    }

    case "workflow_run": {
      const key = String(detail.workflowRunId);
      const existing = dictGet(workflowRuns, key);
      const shouldReplace = (() => {
        if (existing === undefined) {
          return true;
        }
        if (detail.runAttempt < existing.runAttempt) {
          return false;
        }
        if (detail.runAttempt > existing.runAttempt) {
          return true;
        }
        if (existing.status === "completed" && detail.status !== "completed") {
          return false;
        }
        return compareIsoTimestamps(detail.updatedAt, existing.updatedAt) >= 0;
      })();

      if (shouldReplace) {
        const createdAt =
          existing !== undefined && compareIsoTimestamps(existing.createdAt, detail.createdAt) < 0
            ? existing.createdAt
            : detail.createdAt;
        const mergedPrs = new Set<number>([
          ...(existing?.prNumbers ?? []),
          ...record.event.prNumbers,
        ]);
        const incomingPending = detail.pendingDeployments;
        const hasExplicitPending = incomingPending !== undefined && incomingPending.length > 0;
        const shouldClearOnComplete = detail.status === "completed" && !hasExplicitPending;

        const nextPending: PendingDeploymentRecord[] = hasExplicitPending
          ? incomingPending.map((entry) => {
              const pdKey = makePendingKey({
                environment: entry.environment,
                ...(entry.deploymentId !== undefined ? { deploymentId: entry.deploymentId } : {}),
                headSha: detail.headSha,
                workflowRunId: detail.workflowRunId,
              });
              return {
                key: pdKey,
                environment: entry.environment,
                state: entry.state ?? "waiting",
                ...(entry.deploymentId !== undefined ? { deploymentId: entry.deploymentId } : {}),
                headSha: detail.headSha,
                workflowRunId: detail.workflowRunId,
                updatedAt: detail.updatedAt,
                seq: nextSeq,
                ...(entry.url !== undefined ? { url: entry.url } : {}),
              };
            })
          : shouldClearOnComplete || detail.pendingDeployments !== undefined
            ? []
            : [...(existing?.pendingDeployments ?? [])];

        if (hasExplicitPending || shouldClearOnComplete || detail.pendingDeployments !== undefined) {
          const mutablePending: Record<string, PendingDeploymentRecord> = {};
          for (const [pdKey, pdVal] of Object.entries(pendingDeployments)) {
            if (pdVal.workflowRunId !== detail.workflowRunId) {
              setMutableKey(mutablePending, pdKey, pdVal);
            }
          }
          for (const entry of nextPending) {
            setMutableKey(mutablePending, entry.key, entry);
          }
          pendingDeployments = trimMutableRecord(mutablePending, DEFAULT_MAX_ENTITIES);
        }

        const carryRunStartedAt =
          detail.runStartedAt !== undefined
            ? detail.runStartedAt
            : existing !== undefined && detail.runAttempt === existing.runAttempt
              ? existing.runStartedAt
              : undefined;

        workflowRuns = dictSet(
          workflowRuns,
          key,
          {
            id: detail.workflowRunId,
            ...(detail.workflowId !== undefined ? { workflowId: detail.workflowId } : {}),
            workflowKey: makeWorkflowKey(detail.workflowId, detail.name),
            name: detail.name,
            triggerEvent: detail.triggerEvent,
            headSha: detail.headSha,
            ...(detail.branch !== undefined ? { branch: detail.branch } : {}),
            status: detail.status,
            conclusion: detail.conclusion,
            createdAt,
            updatedAt: detail.updatedAt,
            ...(carryRunStartedAt !== undefined ? { runStartedAt: carryRunStartedAt } : {}),
            runAttempt: detail.runAttempt,
            ...(record.event.actor !== undefined
              ? { actor: record.event.actor }
              : existing?.actor !== undefined
                ? { actor: existing.actor }
                : {}),
            pendingDeployments: nextPending,
            ...(detail.url !== undefined ? { url: detail.url } : {}),
            prNumbers: [...mergedPrs],
          },
          DEFAULT_MAX_ENTITIES,
        );
      }
      break;
    }

    case "status": {
      const key = `${detail.headSha}:${detail.context}`;
      const existing = dictGet(commitStatuses, key);
      const shouldReplace = (() => {
        if (existing === undefined) {
          return true;
        }
        const cmp = compareIsoTimestamps(detail.updatedAt, existing.updatedAt);
        if (cmp < 0) {
          return false;
        }
        if (cmp === 0 && existing.state !== "pending" && detail.state === "pending") {
          return false;
        }
        return true;
      })();
      if (shouldReplace) {
        commitStatuses = dictSet(
          commitStatuses,
          key,
          {
            context: detail.context,
            state: detail.state,
            headSha: detail.headSha,
            ...(record.event.actor !== undefined
              ? { actor: record.event.actor }
              : existing?.actor !== undefined
                ? { actor: existing.actor }
                : {}),
            ...(detail.targetUrl !== undefined ? { targetUrl: detail.targetUrl } : {}),
            updatedAt: detail.updatedAt,
          },
          DEFAULT_MAX_ENTITIES,
        );
      }
      break;
    }

    case "pull_request": {
      const key = String(detail.prNumber);
      const existing = dictGet(pullRequests, key);
      const isExistingPlaceholder = existing?.isPlaceholder === true;
      const existingCmp =
        existing !== undefined && !isExistingPlaceholder
          ? compareIsoTimestamps(detail.updatedAt, existing.updatedAt)
          : 1;

      if (existing !== undefined && !isExistingPlaceholder && existingCmp < 0) {
        if (
          detail.mergeQueueRemovalReason !== undefined &&
          detail.headSha === existing.headSha &&
          (existing.mergeQueueRemovedAt === undefined ||
            compareIsoTimestamps(detail.updatedAt, existing.mergeQueueRemovedAt) >= 0)
        ) {
          pullRequests = dictSet(
            pullRequests,
            key,
            {
              ...existing,
              mergeQueueRemovalReason: detail.mergeQueueRemovalReason,
              mergeQueueRemovedAt: detail.updatedAt,
            },
            DEFAULT_MAX_ENTITIES,
          );
        }
        break;
      }

      const headChanged =
        existing !== undefined && !isExistingPlaceholder && detail.headSha !== existing.headSha;
      const baseChanged =
        existing !== undefined &&
        !isExistingPlaceholder &&
        detail.baseRef !== undefined &&
        existing.baseRef !== undefined &&
        detail.baseRef !== existing.baseRef;
      const isMerged = detail.merged || (existing !== undefined && existing.merged);
      const nextState: PullRequestState = isMerged ? "MERGED" : detail.state;
      const shouldClearQueueRemoval = detail.action === "enqueued" || isMerged;

      if (shouldClearQueueRemoval) {
        mergeGroupRemovals = dictDelete(mergeGroupRemovals, detail.headSha);
      }

      const knownRemoval = shouldClearQueueRemoval
        ? undefined
        : dictGet(mergeGroupRemovals, detail.headSha);

      const mergeQueueRemovalReason = shouldClearQueueRemoval
        ? undefined
        : (detail.mergeQueueRemovalReason ??
          (headChanged
            ? knownRemoval?.reason
            : (existing?.mergeQueueRemovalReason ?? knownRemoval?.reason)));

      const mergeQueueRemovedAt = shouldClearQueueRemoval
        ? undefined
        : detail.mergeQueueRemovalReason !== undefined
          ? detail.updatedAt
          : headChanged
            ? knownRemoval?.removedAt
            : (existing?.mergeQueueRemovedAt ?? knownRemoval?.removedAt);

      const lastPushAt =
        existing === undefined ||
        isExistingPlaceholder ||
        headChanged ||
        detail.action === "synchronize"
          ? detail.updatedAt
          : existing.lastPushAt;

      const nextMergeable: MergeableState =
        detail.mergeable === "UNKNOWN" &&
        existing !== undefined &&
        !isExistingPlaceholder &&
        !headChanged &&
        !baseChanged &&
        existing.mergeable !== "UNKNOWN"
          ? existing.mergeable
          : detail.mergeable;

      pullRequests = dictSet(
        pullRequests,
        key,
        {
          number: detail.prNumber,
          state: nextState,
          draft: detail.draft,
          merged: isMerged,
          mergeable: nextMergeable,
          ...(detail.mergeableState !== undefined ? { mergeableState: detail.mergeableState } : {}),
          headSha: detail.headSha,
          ...(detail.baseRef !== undefined
            ? { baseRef: detail.baseRef }
            : existing?.baseRef !== undefined
              ? { baseRef: existing.baseRef }
              : {}),
          labels: [...detail.labels],
          ...(lastPushAt !== undefined ? { lastPushAt } : {}),
          ...(mergeQueueRemovalReason !== undefined ? { mergeQueueRemovalReason } : {}),
          ...(mergeQueueRemovedAt !== undefined ? { mergeQueueRemovedAt } : {}),
          ...(existing?.unresolvedThreadsCount !== undefined
            ? { unresolvedThreadsCount: existing.unresolvedThreadsCount }
            : {}),
          updatedAt: detail.updatedAt,
          isPlaceholder: false,
          ...(detail.url !== undefined
            ? { url: detail.url }
            : existing?.url !== undefined
              ? { url: existing.url }
              : {}),
          reviews: existing?.reviews ?? {},
          threads: existing?.threads ?? {},
          comments: existing?.comments ?? {},
        },
        DEFAULT_MAX_ENTITIES,
      );
      break;
    }

    case "pull_request_review": {
      const prKey = String(detail.prNumber);
      const pr = getOrCreatePrPlaceholder(pullRequests, detail.prNumber, detail.commitId ?? "");
      const revKey = String(detail.reviewId);
      const existingRev = dictGet(pr.reviews, revKey);
      const shouldReplace = (() => {
        if (existingRev === undefined) {
          return true;
        }
        const cmp = compareIsoTimestamps(detail.submittedAt, existingRev.submittedAt);
        if (cmp < 0) {
          return false;
        }
        if (cmp === 0) {
          return reviewTieRank(detail.state) >= reviewTieRank(existingRev.state);
        }
        return true;
      })();
      if (shouldReplace) {
        pullRequests = dictSet(
          pullRequests,
          prKey,
          {
            ...pr,
            reviews: dictSet(
              pr.reviews,
              revKey,
              {
                id: detail.reviewId,
                ...(record.event.actor !== undefined ? { author: record.event.actor } : {}),
                actorIsBot: record.event.actorIsBot,
                state: detail.state,
                ...(detail.commitId !== undefined ? { commitId: detail.commitId } : {}),
                submittedAt: detail.submittedAt,
                markers: [...detail.markers],
                seq: nextSeq,
                ...(detail.url !== undefined ? { url: detail.url } : {}),
              },
              DEFAULT_MAX_NESTED_ENTITIES,
            ),
          },
          DEFAULT_MAX_ENTITIES,
        );
      }
      break;
    }

    case "pull_request_review_comment": {
      const prKey = String(detail.prNumber);
      const pr = dictGet(pullRequests, prKey);
      const commentKey = `rc:${detail.commentId}`;
      if (detail.action === "deleted") {
        if (pr !== undefined) {
          pullRequests = dictSet(
            pullRequests,
            prKey,
            { ...pr, comments: dictDelete(pr.comments, commentKey) },
            DEFAULT_MAX_ENTITIES,
          );
        }
        break;
      }
      const targetPr =
        pr ?? getOrCreatePrPlaceholder(pullRequests, detail.prNumber, record.event.headSha ?? "");
      const existing = dictGet(targetPr.comments, commentKey);
      const incomingActivity = getCommentActivityTimestamp(detail);
      if (
        existing === undefined ||
        compareIsoTimestamps(incomingActivity, getCommentActivityTimestamp(existing)) >= 0
      ) {
        pullRequests = dictSet(
          pullRequests,
          prKey,
          {
            ...targetPr,
            comments: dictSet(
              targetPr.comments,
              commentKey,
              {
                key: commentKey,
                id: detail.commentId,
                ...(record.event.actor !== undefined ? { author: record.event.actor } : {}),
                actorIsBot: record.event.actorIsBot,
                createdAt: detail.createdAt,
                updatedAt: detail.updatedAt,
                markers: [...detail.markers],
                isPrComment: true,
                commentKind: "review",
                seq: nextSeq,
                ...(detail.url !== undefined ? { url: detail.url } : {}),
              },
              DEFAULT_MAX_NESTED_ENTITIES,
            ),
          },
          DEFAULT_MAX_ENTITIES,
        );
      }
      break;
    }

    case "pull_request_review_thread": {
      const prKey = String(detail.prNumber);
      const pr = getOrCreatePrPlaceholder(
        pullRequests,
        detail.prNumber,
        record.event.headSha ?? "",
      );
      const existing = dictGet(pr.threads, detail.threadId);
      if (
        existing === undefined ||
        compareIsoTimestamps(detail.updatedAt, existing.updatedAt) >= 0
      ) {
        const nextThreads = dictSet(
          pr.threads,
          detail.threadId,
          {
            id: detail.threadId,
            isResolved: detail.isResolved,
            updatedAt: detail.updatedAt,
            ...(record.event.actor !== undefined ? { actor: record.event.actor } : {}),
          },
          DEFAULT_MAX_NESTED_ENTITIES,
        );
        const enumeratedUnresolved = Object.values(nextThreads).filter(
          (entry) => !entry.isResolved,
        ).length;
        let unresolvedCount = enumeratedUnresolved;
        if (pr.unresolvedThreadsCount !== undefined) {
          if (existing === undefined) {
            unresolvedCount = detail.isResolved
              ? Math.max(0, pr.unresolvedThreadsCount - 1)
              : pr.unresolvedThreadsCount + 1;
          } else if (existing.isResolved && !detail.isResolved) {
            unresolvedCount = pr.unresolvedThreadsCount + 1;
          } else if (!existing.isResolved && detail.isResolved) {
            unresolvedCount = Math.max(0, pr.unresolvedThreadsCount - 1);
          } else {
            unresolvedCount = pr.unresolvedThreadsCount;
          }
          unresolvedCount = Math.max(unresolvedCount, enumeratedUnresolved);
        }
        pullRequests = dictSet(
          pullRequests,
          prKey,
          {
            ...pr,
            threads: nextThreads,
            unresolvedThreadsCount: unresolvedCount,
          },
          DEFAULT_MAX_ENTITIES,
        );
      }
      break;
    }

    case "issues": {
      const issueKey = String(detail.issueNumber);
      const existing = dictGet(issues, issueKey);
      const isExistingPlaceholder = existing?.isPlaceholder === true;
      if (
        existing !== undefined &&
        !isExistingPlaceholder &&
        compareIsoTimestamps(detail.updatedAt, existing.updatedAt) < 0
      ) {
        break;
      }

      const isAssignmentEvent =
        detail.action === "assigned" ||
        (detail.assignees.length > 0 &&
          (existing === undefined || isExistingPlaceholder || existing.assignees.length === 0));

      const lastAssignedSeq = isAssignmentEvent ? nextSeq : existing?.lastAssignedSeq;
      const lastAssignedAt = isAssignmentEvent ? detail.updatedAt : existing?.lastAssignedAt;
      const lastAssignedActor = isAssignmentEvent
        ? (record.event.actor ?? existing?.lastAssignedActor)
        : existing?.lastAssignedActor;
      const lastAssignee = isAssignmentEvent
        ? (detail.eventAssignee ??
            detail.assignees[detail.assignees.length - 1] ??
            existing?.lastAssignee)
        : existing?.lastAssignee;

      issues = dictSet(
        issues,
        issueKey,
        {
          number: detail.issueNumber,
          state: detail.state,
          labels: [...detail.labels],
          assignees: [...detail.assignees],
          updatedAt: detail.updatedAt,
          isPlaceholder: false,
          ...(lastAssignedSeq !== undefined ? { lastAssignedSeq } : {}),
          ...(lastAssignedActor !== undefined ? { lastAssignedActor } : {}),
          ...(lastAssignedAt !== undefined ? { lastAssignedAt } : {}),
          ...(lastAssignee !== undefined ? { lastAssignee } : {}),
          ...(detail.url !== undefined
            ? { url: detail.url }
            : existing?.url !== undefined
              ? { url: existing.url }
              : {}),
          comments: existing?.comments ?? {},
        },
        DEFAULT_MAX_ENTITIES,
      );
      break;
    }

    case "issue_comment": {
      const commentKey = `ic:${detail.commentId}`;
      const issueKey = String(detail.issueNumber);

      if (detail.action === "deleted") {
        const existingIssue = dictGet(issues, issueKey);
        if (existingIssue !== undefined) {
          issues = dictSet(
            issues,
            issueKey,
            { ...existingIssue, comments: dictDelete(existingIssue.comments, commentKey) },
            DEFAULT_MAX_ENTITIES,
          );
        }
        if (detail.isPrComment) {
          const existingPr = dictGet(pullRequests, issueKey);
          if (existingPr !== undefined) {
            pullRequests = dictSet(
              pullRequests,
              issueKey,
              { ...existingPr, comments: dictDelete(existingPr.comments, commentKey) },
              DEFAULT_MAX_ENTITIES,
            );
          }
        }
        break;
      }

      const incomingActivity = getCommentActivityTimestamp(detail);
      const commentRecord: CommentRecord = {
        key: commentKey,
        id: detail.commentId,
        ...(record.event.actor !== undefined ? { author: record.event.actor } : {}),
        actorIsBot: record.event.actorIsBot,
        createdAt: detail.createdAt,
        updatedAt: detail.updatedAt,
        markers: [...detail.markers],
        isPrComment: detail.isPrComment,
        commentKind: "issue",
        seq: nextSeq,
        ...(detail.url !== undefined ? { url: detail.url } : {}),
      };

      const existingIssue = dictGet(issues, issueKey);
      const baseIssue: IssueRecord = existingIssue ?? {
        number: detail.issueNumber,
        state: "OPEN",
        labels: [],
        assignees: [],
        updatedAt: PLACEHOLDER_UPDATED_AT,
        isPlaceholder: true,
        comments: {},
      };
      const existingIssueComment = dictGet(baseIssue.comments, commentKey);
      if (
        existingIssueComment === undefined ||
        compareIsoTimestamps(incomingActivity, getCommentActivityTimestamp(existingIssueComment)) >= 0
      ) {
        issues = dictSet(
          issues,
          issueKey,
          {
            ...baseIssue,
            comments: dictSet(
              baseIssue.comments,
              commentKey,
              commentRecord,
              DEFAULT_MAX_NESTED_ENTITIES,
            ),
          },
          DEFAULT_MAX_ENTITIES,
        );
      }

      if (detail.isPrComment) {
        const pr = getOrCreatePrPlaceholder(pullRequests, detail.issueNumber, "");
        const existingPrComment = dictGet(pr.comments, commentKey);
        if (
          existingPrComment === undefined ||
          compareIsoTimestamps(incomingActivity, getCommentActivityTimestamp(existingPrComment)) >= 0
        ) {
          pullRequests = dictSet(
            pullRequests,
            issueKey,
            {
              ...pr,
              comments: dictSet(
                pr.comments,
                commentKey,
                commentRecord,
                DEFAULT_MAX_NESTED_ENTITIES,
              ),
            },
            DEFAULT_MAX_ENTITIES,
          );
        }
      }
      break;
    }

    case "merge_group": {
      if (detail.action === "destroyed" || detail.reason !== undefined) {
        const existingRemoval = dictGet(mergeGroupRemovals, detail.headSha);
        if (
          existingRemoval === undefined ||
          compareIsoTimestamps(detail.updatedAt, existingRemoval.removedAt) >= 0
        ) {
          const removalRecord: MergeGroupRemovalRecord = {
            headSha: detail.headSha,
            action: detail.action ?? "destroyed",
            ...(detail.reason !== undefined ? { reason: detail.reason } : {}),
            removedAt: detail.updatedAt,
          };
          mergeGroupRemovals = dictSet(
            mergeGroupRemovals,
            detail.headSha,
            removalRecord,
            DEFAULT_MAX_ENTITIES,
          );

          let updatedAnyPr = false;
          const nextPullRequests: Record<string, PullRequestRecord> = {};
          for (const [prKey, pr] of Object.entries(pullRequests)) {
            if (
              pr.headSha === detail.headSha &&
              !pr.merged &&
              (pr.mergeQueueRemovedAt === undefined ||
                compareIsoTimestamps(detail.updatedAt, pr.mergeQueueRemovedAt) >= 0)
            ) {
              setMutableKey(nextPullRequests, prKey, {
                ...pr,
                ...(detail.reason !== undefined ? { mergeQueueRemovalReason: detail.reason } : {}),
                mergeQueueRemovedAt: detail.updatedAt,
              });
              updatedAnyPr = true;
            } else {
              setMutableKey(nextPullRequests, prKey, pr);
            }
          }
          if (updatedAnyPr) {
            pullRequests = nextPullRequests;
          }
        }
      }
      break;
    }

    case "deployment_status": {
      const depKey = `${detail.environment.toLowerCase()}:${detail.deploymentId}`;
      const existing = dictGet(deployments, depKey);
      const waitingState = isWaitingDeploymentState(detail.state);
      const protectionResolvedAt = existing?.protectionResolvedAt;
      const suppressedByProtectionWatermark =
        waitingState &&
        protectionResolvedAt !== undefined &&
        compareIsoTimestamps(detail.updatedAt, protectionResolvedAt) <= 0;
      if (existing === undefined || compareIsoTimestamps(detail.updatedAt, existing.updatedAt) >= 0) {
        deployments = dictSet(
          deployments,
          depKey,
          {
            id: detail.deploymentId,
            environment: detail.environment,
            ...(detail.headSha !== undefined ? { headSha: detail.headSha } : {}),
            ...(detail.ref !== undefined ? { ref: detail.ref } : {}),
            state: detail.state,
            isPendingProtection: suppressedByProtectionWatermark ? false : waitingState,
            ...(protectionResolvedAt !== undefined ? { protectionResolvedAt } : {}),
            updatedAt: detail.updatedAt,
            seq: nextSeq,
            ...(detail.url !== undefined ? { url: detail.url } : {}),
          },
          DEFAULT_MAX_ENTITIES,
        );
      }

      if (detail.pendingDeployments !== undefined && detail.pendingDeployments.length > 0) {
        let nextPending = pendingDeployments;
        for (const entry of detail.pendingDeployments) {
          const pdKey = makePendingKey({
            environment: entry.environment,
            deploymentId: entry.deploymentId ?? detail.deploymentId,
            ...(detail.headSha !== undefined ? { headSha: detail.headSha } : {}),
          });
          nextPending = dictSet(
            nextPending,
            pdKey,
            {
              key: pdKey,
              environment: entry.environment,
              state: entry.state ?? "waiting",
              deploymentId: entry.deploymentId ?? detail.deploymentId,
              ...(detail.headSha !== undefined ? { headSha: detail.headSha } : {}),
              updatedAt: detail.updatedAt,
              seq: nextSeq,
              ...(entry.url !== undefined ? { url: entry.url } : {}),
            },
            DEFAULT_MAX_ENTITIES,
          );
        }
        pendingDeployments = nextPending;
      } else if (!waitingState) {
        const cleared = clearMatchingPendingDeployments(
          pendingDeployments,
          workflowRuns,
          detail.environment,
          detail.deploymentId,
          detail.headSha,
          detail.updatedAt,
        );
        pendingDeployments = cleared.pendingDeployments;
        workflowRuns = cleared.workflowRuns;
      }
      break;
    }

    case "deployment_protection_rule": {
      const actionLower = (detail.action ?? detail.state).toLowerCase();
      if (actionLower === "approved" || actionLower === "rejected") {
        const cleared = clearMatchingPendingDeployments(
          pendingDeployments,
          workflowRuns,
          detail.environment,
          detail.deploymentId,
          detail.headSha,
          detail.updatedAt,
        );
        pendingDeployments = cleared.pendingDeployments;
        workflowRuns = cleared.workflowRuns;

        let changedDeps = false;
        const nextDeployments: Record<string, DeploymentRecord> = {};
        for (const [depKey, depVal] of Object.entries(deployments)) {
          const matchesEnv =
            depVal.environment.toLowerCase() === detail.environment.toLowerCase();
          const notNewer = compareIsoTimestamps(detail.updatedAt, depVal.updatedAt) >= 0;
          const matchesTarget =
            detail.deploymentId !== undefined
              ? depVal.id === detail.deploymentId
              : detail.headSha !== undefined && depVal.headSha !== undefined
                ? depVal.headSha === detail.headSha
                : true;
          const shouldUpdateWatermark =
            depVal.isPendingProtection ||
            depVal.protectionResolvedAt === undefined ||
            compareIsoTimestamps(detail.updatedAt, depVal.protectionResolvedAt) > 0;
          if (shouldUpdateWatermark && matchesEnv && notNewer && matchesTarget) {
            changedDeps = true;
            const nextResolvedAt =
              depVal.protectionResolvedAt !== undefined &&
              compareIsoTimestamps(depVal.protectionResolvedAt, detail.updatedAt) >= 0
                ? depVal.protectionResolvedAt
                : detail.updatedAt;
            setMutableKey(nextDeployments, depKey, {
              ...depVal,
              isPendingProtection: false,
              protectionResolvedAt: nextResolvedAt,
            });
          } else {
            setMutableKey(nextDeployments, depKey, depVal);
          }
        }
        if (changedDeps) {
          deployments = nextDeployments;
        }
      } else if (
        !hasNewerNonWaitingDeployment(
          deployments,
          detail.environment,
          detail.deploymentId,
          detail.headSha,
          detail.updatedAt,
        )
      ) {
        const pdKey = makePendingKey({
          environment: detail.environment,
          ...(detail.deploymentId !== undefined ? { deploymentId: detail.deploymentId } : {}),
          ...(detail.headSha !== undefined ? { headSha: detail.headSha } : {}),
        });
        pendingDeployments = dictSet(
          pendingDeployments,
          pdKey,
          {
            key: pdKey,
            environment: detail.environment,
            state: detail.state,
            ...(detail.deploymentId !== undefined ? { deploymentId: detail.deploymentId } : {}),
            ...(detail.headSha !== undefined ? { headSha: detail.headSha } : {}),
            updatedAt: detail.updatedAt,
            seq: nextSeq,
            ...(detail.url !== undefined ? { url: detail.url } : {}),
          },
          DEFAULT_MAX_ENTITIES,
        );
      }
      break;
    }

    case "release": {
      const relKey = String(detail.releaseId);
      if (detail.action === "deleted") {
        releases = dictDelete(releases, relKey);
        break;
      }
      const existing = dictGet(releases, relKey);
      if (existing === undefined || compareIsoTimestamps(detail.updatedAt, existing.updatedAt) >= 0) {
        releases = dictSet(
          releases,
          relKey,
          {
            id: detail.releaseId,
            tagName: detail.tagName,
            draft: detail.draft,
            prerelease: detail.prerelease,
            ...(detail.publishedAt !== undefined ? { publishedAt: detail.publishedAt } : {}),
            updatedAt: detail.updatedAt,
            ...(detail.action !== undefined ? { action: detail.action } : {}),
            seq: nextSeq,
            ...(detail.url !== undefined ? { url: detail.url } : {}),
          },
          DEFAULT_MAX_ENTITIES,
        );
      }
      break;
    }

    case "repository_advisory": {
      const existing = dictGet(advisories, detail.ghsaId);
      if (existing === undefined || compareIsoTimestamps(detail.updatedAt, existing.updatedAt) >= 0) {
        advisories = dictSet(
          advisories,
          detail.ghsaId,
          {
            ghsaId: detail.ghsaId,
            severity: detail.severity,
            state: detail.state,
            ...(detail.publishedAt !== undefined ? { publishedAt: detail.publishedAt } : {}),
            updatedAt: detail.updatedAt,
            ...(detail.action !== undefined ? { action: detail.action } : {}),
            ...(detail.url !== undefined ? { url: detail.url } : {}),
          },
          DEFAULT_MAX_ENTITIES,
        );
      }
      break;
    }
  }

  return {
    repo: state.repo,
    lastSeq: nextSeq,
    maxDeliveryIds: state.maxDeliveryIds,
    seenDeliveryIds,
    pullRequests,
    issues,
    checkRuns,
    checkSuites,
    workflowRuns,
    commitStatuses,
    mergeGroupRemovals,
    deployments,
    pendingDeployments,
    releases,
    advisories,
    events,
  };
}

export function reduceRepoState(
  initialState: RepoState,
  events: readonly NormalizedWebhookRecord[],
): RepoState {
  let current = initialState;
  for (const event of events) {
    current = applyWebhookEvent(current, event);
  }
  return current;
}

function mergePrNumberList(
  existing: readonly number[],
  prNumber: number | undefined,
): readonly number[] {
  if (prNumber === undefined || existing.includes(prNumber)) {
    return existing;
  }
  return [...existing, prNumber];
}

function enrichExistingCheckRunMetadata(
  existing: CheckRunRecord,
  check: CheckRunSnapshot,
  prNumber: number | undefined,
): CheckRunRecord | null {
  const nextPrNumbers = mergePrNumberList(existing.prNumbers, prNumber);
  const nextWorkflowRunId = existing.workflowRunId ?? check.workflowRunId;
  const nextCheckSuiteId = existing.checkSuiteId ?? check.checkSuiteId;
  const nextAppSlug = existing.appSlug ?? check.appSlug;
  const nextUrl = existing.url ?? check.url;
  if (
    nextPrNumbers === existing.prNumbers &&
    nextWorkflowRunId === existing.workflowRunId &&
    nextCheckSuiteId === existing.checkSuiteId &&
    nextAppSlug === existing.appSlug &&
    nextUrl === existing.url
  ) {
    return null;
  }
  return {
    ...existing,
    ...(nextWorkflowRunId !== undefined ? { workflowRunId: nextWorkflowRunId } : {}),
    ...(nextCheckSuiteId !== undefined ? { checkSuiteId: nextCheckSuiteId } : {}),
    ...(nextAppSlug !== undefined ? { appSlug: nextAppSlug } : {}),
    ...(nextUrl !== undefined ? { url: nextUrl } : {}),
    prNumbers: nextPrNumbers,
  };
}

function mergeCheckRunSnapshot(
  checkRuns: Readonly<Record<string, CheckRunRecord>>,
  check: CheckRunSnapshot,
  prNumber?: number,
): Readonly<Record<string, CheckRunRecord>> {
  const key = `${check.headSha}:${check.id}`;
  const existing = dictGet(checkRuns, key);
  const incomingAttempt = check.runAttempt ?? existing?.runAttempt ?? 1;

  if (existing !== undefined) {
    if (incomingAttempt < existing.runAttempt) {
      const enriched = enrichExistingCheckRunMetadata(existing, check, prNumber);
      return enriched === null ? checkRuns : dictSet(checkRuns, key, enriched, DEFAULT_MAX_ENTITIES);
    }
    if (incomingAttempt === existing.runAttempt) {
      if (existing.status === "completed" && check.status !== "completed") {
        const enriched = enrichExistingCheckRunMetadata(existing, check, prNumber);
        return enriched === null
          ? checkRuns
          : dictSet(checkRuns, key, enriched, DEFAULT_MAX_ENTITIES);
      }
      const upgradingToCompleted = existing.status !== "completed" && check.status === "completed";
      const cmp = compareIsoTimestamps(check.updatedAt, existing.updatedAt);
      if ((!upgradingToCompleted && cmp <= 0) || (upgradingToCompleted && cmp < 0)) {
        const enriched = enrichExistingCheckRunMetadata(existing, check, prNumber);
        return enriched === null
          ? checkRuns
          : dictSet(checkRuns, key, enriched, DEFAULT_MAX_ENTITIES);
      }
    }
  }

  const prNumbers = mergePrNumberList(existing?.prNumbers ?? [], prNumber);
  const carryRunStartedAt =
    check.runStartedAt !== undefined
      ? check.runStartedAt
      : existing !== undefined && incomingAttempt === existing.runAttempt
        ? existing.runStartedAt
        : undefined;
  const workflowRunId = check.workflowRunId ?? existing?.workflowRunId;
  const checkSuiteId = check.checkSuiteId ?? existing?.checkSuiteId;
  const startedAt = check.startedAt ?? existing?.startedAt;
  const completedAt = check.completedAt ?? existing?.completedAt;
  const appSlug = check.appSlug ?? existing?.appSlug;
  const url = check.url ?? existing?.url;

  const nextRecord: CheckRunRecord = {
    id: check.id,
    name: check.name,
    headSha: check.headSha,
    status: check.status,
    conclusion: check.conclusion,
    ...(startedAt !== undefined ? { startedAt } : {}),
    ...(completedAt !== undefined ? { completedAt } : {}),
    ...(carryRunStartedAt !== undefined ? { runStartedAt: carryRunStartedAt } : {}),
    ...(workflowRunId !== undefined ? { workflowRunId } : {}),
    ...(checkSuiteId !== undefined ? { checkSuiteId } : {}),
    runAttempt: incomingAttempt,
    ...(appSlug !== undefined ? { appSlug } : {}),
    updatedAt: check.updatedAt,
    ...(url !== undefined ? { url } : {}),
    prNumbers,
  };
  return dictSet(checkRuns, key, nextRecord, DEFAULT_MAX_ENTITIES);
}

function mergePendingDeploymentRecord(
  pendingDeployments: Readonly<Record<string, PendingDeploymentRecord>>,
  deployments: Readonly<Record<string, DeploymentRecord>>,
  incoming: PendingDeploymentRecord,
): Readonly<Record<string, PendingDeploymentRecord>> {
  if (
    hasNewerNonWaitingDeployment(
      deployments,
      incoming.environment,
      incoming.deploymentId,
      incoming.headSha,
      incoming.updatedAt,
    )
  ) {
    return pendingDeployments;
  }
  const existing = dictGet(pendingDeployments, incoming.key);
  if (existing !== undefined && compareIsoTimestamps(incoming.updatedAt, existing.updatedAt) <= 0) {
    return pendingDeployments;
  }
  const merged: PendingDeploymentRecord = {
    ...incoming,
    seq: existing !== undefined ? existing.seq : incoming.seq,
    ...(incoming.url !== undefined
      ? { url: incoming.url }
      : existing?.url !== undefined
        ? { url: existing.url }
        : {}),
  };
  return dictSet(pendingDeployments, incoming.key, merged, DEFAULT_MAX_ENTITIES);
}

function mergePendingDeploymentList(
  existing: readonly PendingDeploymentRecord[],
  incoming: readonly PendingDeploymentRecord[],
  deployments: Readonly<Record<string, DeploymentRecord>>,
): readonly PendingDeploymentRecord[] {
  if (incoming.length === 0) {
    return existing;
  }
  let map: Readonly<Record<string, PendingDeploymentRecord>> = {};
  for (const item of existing) {
    map = dictSet(map, item.key, item, DEFAULT_MAX_NESTED_ENTITIES);
  }
  for (const item of incoming) {
    if (
      hasNewerNonWaitingDeployment(
        deployments,
        item.environment,
        item.deploymentId,
        item.headSha,
        item.updatedAt,
      )
    ) {
      continue;
    }
    const prev = dictGet(map, item.key);
    if (prev === undefined || compareIsoTimestamps(item.updatedAt, prev.updatedAt) > 0) {
      map = dictSet(
        map,
        item.key,
        { ...item, seq: prev !== undefined ? prev.seq : item.seq },
        DEFAULT_MAX_NESTED_ENTITIES,
      );
    }
  }
  return Object.values(map);
}

function mergeWorkflowRunSnapshot(
  workflowRuns: Readonly<Record<string, WorkflowRunRecord>>,
  pendingDeployments: Readonly<Record<string, PendingDeploymentRecord>>,
  deployments: Readonly<Record<string, DeploymentRecord>>,
  run: WorkflowRunSnapshot,
  prNumber?: number,
): {
  readonly workflowRuns: Readonly<Record<string, WorkflowRunRecord>>;
  readonly pendingDeployments: Readonly<Record<string, PendingDeploymentRecord>>;
} {
  const key = String(run.id);
  const existing = dictGet(workflowRuns, key);

  if (existing !== undefined) {
    if (run.runAttempt < existing.runAttempt) {
      const nextPrNumbers = mergePrNumberList(existing.prNumbers, prNumber);
      return {
        workflowRuns:
          nextPrNumbers === existing.prNumbers
            ? workflowRuns
            : dictSet(workflowRuns, key, { ...existing, prNumbers: nextPrNumbers }, DEFAULT_MAX_ENTITIES),
        pendingDeployments,
      };
    }
    if (run.runAttempt === existing.runAttempt) {
      if (existing.status === "completed" && run.status !== "completed") {
        const nextPrNumbers = mergePrNumberList(existing.prNumbers, prNumber);
        return {
          workflowRuns:
            nextPrNumbers === existing.prNumbers
              ? workflowRuns
              : dictSet(workflowRuns, key, { ...existing, prNumbers: nextPrNumbers }, DEFAULT_MAX_ENTITIES),
          pendingDeployments,
        };
      }
      const upgradingToCompleted = existing.status !== "completed" && run.status === "completed";
      const cmp = compareIsoTimestamps(run.updatedAt, existing.updatedAt);
      if ((!upgradingToCompleted && cmp <= 0) || (upgradingToCompleted && cmp < 0)) {
        const nextPrNumbers = mergePrNumberList(existing.prNumbers, prNumber);
        return {
          workflowRuns:
            nextPrNumbers === existing.prNumbers
              ? workflowRuns
              : dictSet(workflowRuns, key, { ...existing, prNumbers: nextPrNumbers }, DEFAULT_MAX_ENTITIES),
          pendingDeployments,
        };
      }
    }
  }

  const incomingPending: PendingDeploymentRecord[] = (run.pendingDeployments ?? [])
    .map((entry) => {
      const pdKey = makePendingKey({
        environment: entry.environment,
        ...(entry.deploymentId !== undefined ? { deploymentId: entry.deploymentId } : {}),
        headSha: run.headSha,
        workflowRunId: run.id,
      });
      return {
        key: pdKey,
        environment: entry.environment,
        state: entry.state ?? "waiting",
        ...(entry.deploymentId !== undefined ? { deploymentId: entry.deploymentId } : {}),
        headSha: run.headSha,
        workflowRunId: run.id,
        updatedAt: run.updatedAt,
        seq: 0,
        ...(entry.url !== undefined ? { url: entry.url } : {}),
      };
    })
    .filter(
      (entry) =>
        !hasNewerNonWaitingDeployment(
          deployments,
          entry.environment,
          entry.deploymentId,
          entry.headSha,
          entry.updatedAt,
        ),
    );

  const shouldClearOnComplete = run.status === "completed" && incomingPending.length === 0;
  let nextPendingDeployments = pendingDeployments;
  let mergedRunPending: readonly PendingDeploymentRecord[];
  if (shouldClearOnComplete) {
    const filtered: Record<string, PendingDeploymentRecord> = {};
    for (const [pdKey, pdVal] of Object.entries(pendingDeployments)) {
      if (pdVal.workflowRunId !== run.id) {
        setMutableKey(filtered, pdKey, pdVal);
      }
    }
    nextPendingDeployments = trimMutableRecord(filtered, DEFAULT_MAX_ENTITIES);
    mergedRunPending = [];
  } else {
    for (const entry of incomingPending) {
      nextPendingDeployments = mergePendingDeploymentRecord(
        nextPendingDeployments,
        deployments,
        entry,
      );
    }
    mergedRunPending = mergePendingDeploymentList(
      existing?.pendingDeployments ?? [],
      incomingPending,
      deployments,
    );
  }

  const createdAt =
    existing !== undefined && compareIsoTimestamps(existing.createdAt, run.createdAt) < 0
      ? existing.createdAt
      : run.createdAt;
  const carryRunStartedAt =
    run.runStartedAt !== undefined
      ? run.runStartedAt
      : existing !== undefined && run.runAttempt === existing.runAttempt
        ? existing.runStartedAt
        : undefined;
  const workflowId = run.workflowId ?? existing?.workflowId;
  const branch = run.branch ?? existing?.branch;
  const url = run.url ?? existing?.url;
  const prNumbers = mergePrNumberList(existing?.prNumbers ?? [], prNumber);

  const nextRun: WorkflowRunRecord = {
    id: run.id,
    ...(workflowId !== undefined ? { workflowId } : {}),
    workflowKey: makeWorkflowKey(workflowId, run.name),
    name: run.name,
    triggerEvent: run.triggerEvent,
    headSha: run.headSha,
    ...(branch !== undefined ? { branch } : {}),
    status: run.status,
    conclusion: run.conclusion,
    createdAt,
    updatedAt: run.updatedAt,
    ...(carryRunStartedAt !== undefined ? { runStartedAt: carryRunStartedAt } : {}),
    runAttempt: run.runAttempt,
    pendingDeployments: mergedRunPending,
    ...(url !== undefined ? { url } : {}),
    prNumbers,
  };
  return {
    workflowRuns: dictSet(workflowRuns, key, nextRun, DEFAULT_MAX_ENTITIES),
    pendingDeployments: nextPendingDeployments,
  };
}

function mergeCommitStatusSnapshot(
  commitStatuses: Readonly<Record<string, CommitStatusRecord>>,
  st: CommitStatusSnapshot,
): Readonly<Record<string, CommitStatusRecord>> {
  const key = `${st.headSha}:${st.context}`;
  const existing = dictGet(commitStatuses, key);
  if (existing !== undefined) {
    const cmp = compareIsoTimestamps(st.updatedAt, existing.updatedAt);
    if (cmp < 0) {
      return commitStatuses;
    }
    if (cmp === 0 && !(existing.state === "pending" && st.state !== "pending")) {
      return commitStatuses;
    }
  }
  const targetUrl = st.targetUrl ?? existing?.targetUrl;
  return dictSet(
    commitStatuses,
    key,
    {
      context: st.context,
      state: st.state,
      headSha: st.headSha,
      ...(targetUrl !== undefined ? { targetUrl } : {}),
      updatedAt: st.updatedAt,
    },
    DEFAULT_MAX_ENTITIES,
  );
}

function mergeCommentSnapshots(
  existingComments: Readonly<Record<string, CommentRecord>>,
  incomingComments: readonly CommentSnapshot[] | undefined,
  forceIssueKind: boolean,
): Readonly<Record<string, CommentRecord>> {
  if (incomingComments === undefined || incomingComments.length === 0) {
    return existingComments;
  }
  let merged = existingComments;
  for (const comment of incomingComments) {
    const commentKind = forceIssueKind
      ? "issue"
      : isSnapshotReviewComment(comment)
        ? "review"
        : "issue";
    const key = commentKind === "review" ? `rc:${comment.id}` : `ic:${comment.id}`;
    const existing = dictGet(merged, key);
    if (existing !== undefined) {
      const cmp = compareIsoTimestamps(
        getCommentActivityTimestamp(comment),
        getCommentActivityTimestamp(existing),
      );
      if (cmp <= 0) {
        continue;
      }
    }
    merged = dictSet(
      merged,
      key,
      {
        key,
        id: comment.id,
        ...(comment.author !== undefined ? { author: comment.author } : {}),
        actorIsBot: comment.actorIsBot,
        createdAt: comment.createdAt,
        updatedAt: comment.updatedAt,
        markers: [...comment.markers],
        isPrComment: forceIssueKind ? false : comment.isPrComment,
        commentKind,
        seq: existing !== undefined ? existing.seq : 0,
        ...(comment.url !== undefined
          ? { url: comment.url }
          : existing?.url !== undefined
            ? { url: existing.url }
            : {}),
      },
      DEFAULT_MAX_NESTED_ENTITIES,
    );
  }
  return merged;
}

export function mergeRepoSnapshot(prevState: RepoState, snapshot: RepoSnapshot): RepoState {
  const parsed = RepoSnapshotSchema.parse(snapshot);
  if (parsed.repo.toLowerCase() !== prevState.repo.toLowerCase()) {
    return prevState;
  }

  let pullRequests = prevState.pullRequests;
  let issues = prevState.issues;
  let checkRuns = prevState.checkRuns;
  let workflowRuns = prevState.workflowRuns;
  let commitStatuses = prevState.commitStatuses;
  let deployments = prevState.deployments;
  let pendingDeployments = prevState.pendingDeployments;
  let releases = prevState.releases;
  let advisories = prevState.advisories;

  for (const dep of parsed.deployments ?? []) {
    const key = `${dep.environment.toLowerCase()}:${dep.id}`;
    const existing = dictGet(deployments, key);
    if (existing !== undefined && compareIsoTimestamps(dep.updatedAt, existing.updatedAt) <= 0) {
      continue;
    }
    const protectionResolvedAt = existing?.protectionResolvedAt;
    const rawWaiting = dep.isPendingProtection ?? isWaitingDeploymentState(dep.state);
    const suppressedByProtectionWatermark =
      rawWaiting &&
      protectionResolvedAt !== undefined &&
      compareIsoTimestamps(dep.updatedAt, protectionResolvedAt) <= 0;
    deployments = dictSet(
      deployments,
      key,
      {
        id: dep.id,
        environment: dep.environment,
        ...(dep.headSha !== undefined
          ? { headSha: dep.headSha }
          : existing?.headSha !== undefined
            ? { headSha: existing.headSha }
            : {}),
        ...(dep.ref !== undefined
          ? { ref: dep.ref }
          : existing?.ref !== undefined
            ? { ref: existing.ref }
            : {}),
        state: dep.state,
        isPendingProtection: suppressedByProtectionWatermark ? false : rawWaiting,
        ...(protectionResolvedAt !== undefined ? { protectionResolvedAt } : {}),
        updatedAt: dep.updatedAt,
        seq: existing !== undefined ? existing.seq : 0,
        ...(dep.url !== undefined
          ? { url: dep.url }
          : existing?.url !== undefined
            ? { url: existing.url }
            : {}),
      },
      DEFAULT_MAX_ENTITIES,
    );
  }

  for (const check of parsed.checkRuns ?? []) {
    checkRuns = mergeCheckRunSnapshot(checkRuns, check);
  }

  for (const run of parsed.workflowRuns ?? []) {
    const mergedRun = mergeWorkflowRunSnapshot(workflowRuns, pendingDeployments, deployments, run);
    workflowRuns = mergedRun.workflowRuns;
    pendingDeployments = mergedRun.pendingDeployments;
  }

  for (const st of parsed.statuses ?? []) {
    commitStatuses = mergeCommitStatusSnapshot(commitStatuses, st);
  }

  for (const pd of parsed.pendingDeployments ?? []) {
    pendingDeployments = mergePendingDeploymentRecord(
      pendingDeployments,
      deployments,
      toPendingRecord(pd, 0),
    );
  }

  for (const rel of parsed.releases ?? []) {
    const key = String(rel.id);
    const existing = dictGet(releases, key);
    if (existing !== undefined && compareIsoTimestamps(rel.updatedAt, existing.updatedAt) <= 0) {
      continue;
    }
    releases = dictSet(
      releases,
      key,
      {
        id: rel.id,
        tagName: rel.tagName,
        draft: rel.draft,
        prerelease: rel.prerelease,
        ...(rel.publishedAt !== undefined
          ? { publishedAt: rel.publishedAt }
          : existing?.publishedAt !== undefined
            ? { publishedAt: existing.publishedAt }
            : {}),
        updatedAt: rel.updatedAt,
        ...(existing?.action !== undefined ? { action: existing.action } : {}),
        seq: existing !== undefined ? existing.seq : 0,
        ...(rel.url !== undefined
          ? { url: rel.url }
          : existing?.url !== undefined
            ? { url: existing.url }
            : {}),
      },
      DEFAULT_MAX_ENTITIES,
    );
  }

  for (const adv of parsed.advisories ?? []) {
    const existing = dictGet(advisories, adv.ghsaId);
    if (existing !== undefined && compareIsoTimestamps(adv.updatedAt, existing.updatedAt) <= 0) {
      continue;
    }
    advisories = dictSet(
      advisories,
      adv.ghsaId,
      {
        ghsaId: adv.ghsaId,
        severity: adv.severity,
        state: adv.state,
        ...(adv.publishedAt !== undefined
          ? { publishedAt: adv.publishedAt }
          : existing?.publishedAt !== undefined
            ? { publishedAt: existing.publishedAt }
            : {}),
        updatedAt: adv.updatedAt,
        ...(existing?.action !== undefined ? { action: existing.action } : {}),
        ...(adv.url !== undefined
          ? { url: adv.url }
          : existing?.url !== undefined
            ? { url: existing.url }
            : {}),
      },
      DEFAULT_MAX_ENTITIES,
    );
  }

  for (const issue of parsed.issues ?? []) {
    const key = String(issue.number);
    const existing = dictGet(issues, key);
    const mergedComments = mergeCommentSnapshots(existing?.comments ?? {}, issue.comments, true);
    const isExistingPlaceholder = existing?.isPlaceholder === true;
    if (
      existing !== undefined &&
      !isExistingPlaceholder &&
      compareIsoTimestamps(issue.updatedAt, existing.updatedAt) <= 0
    ) {
      const nextUrl = existing.url ?? issue.url;
      issues = dictSet(
        issues,
        key,
        {
          ...existing,
          ...(nextUrl !== undefined ? { url: nextUrl } : {}),
          comments: mergedComments,
        },
        DEFAULT_MAX_ENTITIES,
      );
      continue;
    }
    issues = dictSet(
      issues,
      key,
      {
        number: issue.number,
        state: issue.state,
        labels: [...issue.labels],
        assignees: [...(issue.assignees ?? [])],
        updatedAt: issue.updatedAt,
        isPlaceholder: false,
        ...(existing?.lastAssignedSeq !== undefined
          ? { lastAssignedSeq: existing.lastAssignedSeq }
          : {}),
        ...(existing?.lastAssignedActor !== undefined
          ? { lastAssignedActor: existing.lastAssignedActor }
          : {}),
        ...(existing?.lastAssignedAt !== undefined
          ? { lastAssignedAt: existing.lastAssignedAt }
          : {}),
        ...(existing?.lastAssignee !== undefined ? { lastAssignee: existing.lastAssignee } : {}),
        ...(issue.url !== undefined
          ? { url: issue.url }
          : existing?.url !== undefined
            ? { url: existing.url }
            : {}),
        comments: mergedComments,
      },
      DEFAULT_MAX_ENTITIES,
    );
  }

  for (const pr of parsed.pullRequests ?? []) {
    const prKey = String(pr.number);
    const existing = dictGet(pullRequests, prKey);

    for (const check of pr.checkRuns ?? []) {
      checkRuns = mergeCheckRunSnapshot(checkRuns, check, pr.number);
    }

    for (const run of pr.workflowRuns ?? []) {
      const mergedRun = mergeWorkflowRunSnapshot(
        workflowRuns,
        pendingDeployments,
        deployments,
        run,
        pr.number,
      );
      workflowRuns = mergedRun.workflowRuns;
      pendingDeployments = mergedRun.pendingDeployments;
    }

    for (const st of pr.statuses ?? []) {
      commitStatuses = mergeCommitStatusSnapshot(commitStatuses, st);
    }

    for (const pd of pr.pendingDeployments ?? []) {
      pendingDeployments = mergePendingDeploymentRecord(
        pendingDeployments,
        deployments,
        toPendingRecord(
          {
            ...pd,
            ...(pd.headSha !== undefined ? { headSha: pd.headSha } : { headSha: pr.headSha }),
          },
          0,
        ),
      );
    }

    let mergedReviews = existing?.reviews ?? {};
    for (const rev of pr.reviews ?? []) {
      const revKey = String(rev.id);
      const existingRev = dictGet(mergedReviews, revKey);
      if (existingRev !== undefined) {
        const cmp = compareIsoTimestamps(rev.submittedAt, existingRev.submittedAt);
        if (cmp < 0) {
          continue;
        }
        if (cmp === 0 && reviewTieRank(rev.state) <= reviewTieRank(existingRev.state)) {
          continue;
        }
      }
      mergedReviews = dictSet(
        mergedReviews,
        revKey,
        {
          id: rev.id,
          ...(rev.author !== undefined ? { author: rev.author } : {}),
          actorIsBot: rev.actorIsBot,
          state: rev.state,
          ...(rev.commitId !== undefined ? { commitId: rev.commitId } : {}),
          submittedAt: rev.submittedAt,
          markers: [...rev.markers],
          seq: existingRev !== undefined ? existingRev.seq : 0,
          ...(rev.url !== undefined
            ? { url: rev.url }
            : existingRev?.url !== undefined
              ? { url: existingRev.url }
              : {}),
        },
        DEFAULT_MAX_NESTED_ENTITIES,
      );
    }

    let mergedThreads = existing?.threads ?? {};
    for (const thread of pr.threads ?? []) {
      const existingThread = dictGet(mergedThreads, thread.id);
      if (
        existingThread !== undefined &&
        compareIsoTimestamps(thread.updatedAt, existingThread.updatedAt) <= 0
      ) {
        continue;
      }
      mergedThreads = dictSet(
        mergedThreads,
        thread.id,
        {
          id: thread.id,
          isResolved: thread.isResolved,
          updatedAt: thread.updatedAt,
        },
        DEFAULT_MAX_NESTED_ENTITIES,
      );
    }

    const mergedComments = mergeCommentSnapshots(existing?.comments ?? {}, pr.comments, false);

    const isExistingPlaceholder = existing?.isPlaceholder === true;
    const existingEffectiveUpdatedAt =
      existing !== undefined && !isExistingPlaceholder
        ? existing.lastPushAt !== undefined &&
          compareIsoTimestamps(existing.lastPushAt, existing.updatedAt) > 0
          ? existing.lastPushAt
          : existing.updatedAt
        : undefined;
    const prTimeCmp =
      existing !== undefined && !isExistingPlaceholder && existingEffectiveUpdatedAt !== undefined
        ? compareIsoTimestamps(pr.updatedAt, existingEffectiveUpdatedAt)
        : 1;
    const incomingOlderThanExisting = prTimeCmp < 0;
    const incomingSameSecond = prTimeCmp === 0;

    const enumeratedUnresolved = Object.values(mergedThreads).filter(
      (thread) => !thread.isResolved,
    ).length;
    const snapshotEnumeratedUnresolved = (pr.threads ?? []).filter(
      (thread) => !thread.isResolved,
    ).length;
    const snapshotExcess =
      pr.unresolvedThreads !== undefined
        ? Math.max(0, pr.unresolvedThreads - snapshotEnumeratedUnresolved)
        : 0;
    const existingExcess =
      existing !== undefined && existing.unresolvedThreadsCount !== undefined
        ? Math.max(
            0,
            existing.unresolvedThreadsCount -
              Object.values(existing.threads).filter((thread) => !thread.isResolved).length,
          )
        : 0;
    const hasUnresolvedCount =
      pr.unresolvedThreads !== undefined || existing?.unresolvedThreadsCount !== undefined;
    const effectiveExcess = incomingOlderThanExisting
      ? existing?.unresolvedThreadsCount !== undefined
        ? existingExcess
        : snapshotExcess
      : incomingSameSecond
        ? pr.unresolvedThreads !== undefined
          ? existing?.unresolvedThreadsCount !== undefined
            ? Math.max(existingExcess, snapshotExcess)
            : snapshotExcess
          : existingExcess
        : pr.unresolvedThreads !== undefined
          ? snapshotExcess
          : existingExcess;
    const unresolvedThreadsCount = hasUnresolvedCount
      ? enumeratedUnresolved + effectiveExcess
      : undefined;

    if ((incomingOlderThanExisting || incomingSameSecond) && existing !== undefined) {
      const sameHead = pr.headSha === existing.headSha;
      const tieMerged = incomingSameSecond && sameHead && (existing.merged || pr.merged);
      const tieState: PullRequestState = tieMerged ? "MERGED" : existing.state;
      const tieMergeable: MergeableState =
        incomingSameSecond && sameHead && existing.mergeable === "UNKNOWN" && pr.mergeable !== "UNKNOWN"
          ? pr.mergeable
          : existing.mergeable;
      const tieMergeableState =
        incomingSameSecond && sameHead
          ? (existing.mergeableState ?? pr.mergeableState)
          : existing.mergeableState;
      const tieBaseRef = existing.baseRef ?? pr.baseRef;
      const tieUrl = existing.url ?? pr.url;

      pullRequests = dictSet(
        pullRequests,
        prKey,
        {
          ...existing,
          state: tieState,
          merged: tieMerged || existing.merged,
          mergeable: tieMergeable,
          ...(tieMergeableState !== undefined ? { mergeableState: tieMergeableState } : {}),
          ...(tieBaseRef !== undefined ? { baseRef: tieBaseRef } : {}),
          ...(tieUrl !== undefined ? { url: tieUrl } : {}),
          ...(unresolvedThreadsCount !== undefined ? { unresolvedThreadsCount } : {}),
          reviews: mergedReviews,
          threads: mergedThreads,
          comments: mergedComments,
        },
        DEFAULT_MAX_ENTITIES,
      );
      continue;
    }

    const isMerged = pr.merged || (existing !== undefined && existing.merged);
    const nextState: PullRequestState = isMerged ? "MERGED" : pr.state;
    const headChanged =
      existing !== undefined && !isExistingPlaceholder && pr.headSha !== existing.headSha;
    const nextMergeable: MergeableState =
      pr.mergeable === "UNKNOWN" &&
      existing !== undefined &&
      !isExistingPlaceholder &&
      !headChanged &&
      existing.mergeable !== "UNKNOWN"
        ? existing.mergeable
        : pr.mergeable;
    const lastPushAt =
      existing === undefined || isExistingPlaceholder || headChanged
        ? (pr.lastPushAt ?? pr.updatedAt)
        : (existing.lastPushAt ?? pr.lastPushAt);
    const mergeQueueRemovalReason = isMerged
      ? undefined
      : (pr.mergeQueueRemovalReason ??
        (!headChanged ? existing?.mergeQueueRemovalReason : undefined));
    const mergeQueueRemovedAt = isMerged
      ? undefined
      : (pr.mergeQueueRemovedAt ?? (!headChanged ? existing?.mergeQueueRemovedAt : undefined));
    const baseRef = pr.baseRef ?? existing?.baseRef;
    const mergeableState =
      pr.mergeableState ?? (!headChanged ? existing?.mergeableState : undefined);
    const url = pr.url ?? existing?.url;

    pullRequests = dictSet(
      pullRequests,
      prKey,
      {
        number: pr.number,
        state: nextState,
        draft: pr.draft,
        merged: isMerged,
        mergeable: nextMergeable,
        ...(mergeableState !== undefined ? { mergeableState } : {}),
        headSha: pr.headSha,
        ...(baseRef !== undefined ? { baseRef } : {}),
        labels: [...pr.labels],
        ...(lastPushAt !== undefined ? { lastPushAt } : {}),
        ...(mergeQueueRemovalReason !== undefined ? { mergeQueueRemovalReason } : {}),
        ...(mergeQueueRemovedAt !== undefined ? { mergeQueueRemovedAt } : {}),
        ...(unresolvedThreadsCount !== undefined ? { unresolvedThreadsCount } : {}),
        updatedAt: pr.updatedAt,
        isPlaceholder: false,
        ...(url !== undefined ? { url } : {}),
        reviews: mergedReviews,
        threads: mergedThreads,
        comments: mergedComments,
      },
      DEFAULT_MAX_ENTITIES,
    );
  }

  return {
    repo: prevState.repo,
    lastSeq: prevState.lastSeq,
    maxDeliveryIds: prevState.maxDeliveryIds,
    seenDeliveryIds: prevState.seenDeliveryIds,
    pullRequests,
    issues,
    checkRuns,
    checkSuites: prevState.checkSuites,
    workflowRuns,
    commitStatuses,
    mergeGroupRemovals: prevState.mergeGroupRemovals,
    deployments,
    pendingDeployments,
    releases,
    advisories,
    events: prevState.events,
  };
}

const CheckRunRecordSchema: z.ZodType<CheckRunRecord> = z.object({
  id: z.number().int().positive(),
  name: z.string(),
  headSha: z.string(),
  status: CheckStatusSchema,
  conclusion: z.string().nullable(),
  startedAt: z.string().exactOptional(),
  completedAt: z.string().exactOptional(),
  runStartedAt: z.string().exactOptional(),
  workflowRunId: z.number().int().positive().exactOptional(),
  checkSuiteId: z.number().int().positive().exactOptional(),
  runAttempt: z.number().int().positive(),
  appSlug: z.string().exactOptional(),
  actor: z.string().exactOptional(),
  updatedAt: z.string(),
  url: z.string().exactOptional(),
  prNumbers: z.array(z.number().int().positive()).readonly(),
});

const CheckSuiteRecordSchema: z.ZodType<CheckSuiteRecord> = z.object({
  id: z.number().int().positive(),
  headSha: z.string(),
  status: CheckStatusSchema,
  conclusion: z.string().nullable(),
  appSlug: z.string().exactOptional(),
  updatedAt: z.string(),
  prNumbers: z.array(z.number().int().positive()).readonly(),
});

const PendingDeploymentRecordSchema: z.ZodType<PendingDeploymentRecord> = z.object({
  key: z.string(),
  environment: z.string(),
  state: z.string(),
  deploymentId: z.number().int().positive().exactOptional(),
  headSha: z.string().exactOptional(),
  workflowRunId: z.number().int().positive().exactOptional(),
  updatedAt: z.string(),
  seq: z.number().int().nonnegative(),
  url: z.string().exactOptional(),
});

const WorkflowRunRecordSchema: z.ZodType<WorkflowRunRecord> = z.object({
  id: z.number().int().positive(),
  workflowId: z.number().int().positive().exactOptional(),
  workflowKey: z.string(),
  name: z.string(),
  triggerEvent: z.string(),
  headSha: z.string(),
  branch: z.string().exactOptional(),
  status: CheckStatusSchema,
  conclusion: z.string().nullable(),
  createdAt: z.string(),
  updatedAt: z.string(),
  runStartedAt: z.string().exactOptional(),
  runAttempt: z.number().int().positive(),
  actor: z.string().exactOptional(),
  pendingDeployments: z.array(PendingDeploymentRecordSchema).readonly(),
  url: z.string().exactOptional(),
  prNumbers: z.array(z.number().int().positive()).readonly(),
});

const CommitStatusRecordSchema: z.ZodType<CommitStatusRecord> = z.object({
  context: z.string(),
  state: CommitStatusStateSchema,
  headSha: z.string(),
  actor: z.string().exactOptional(),
  targetUrl: z.string().exactOptional(),
  updatedAt: z.string(),
});

const ReviewRecordSchema: z.ZodType<ReviewRecord> = z.object({
  id: z.number().int().positive(),
  author: z.string().exactOptional(),
  actorIsBot: z.boolean(),
  state: ReviewStateSchema,
  commitId: z.string().exactOptional(),
  submittedAt: z.string(),
  markers: z.array(z.string()).readonly(),
  seq: z.number().int().nonnegative(),
  url: z.string().exactOptional(),
});

const ReviewThreadRecordSchema: z.ZodType<ReviewThreadRecord> = z.object({
  id: z.string(),
  isResolved: z.boolean(),
  updatedAt: z.string(),
  actor: z.string().exactOptional(),
});

const CommentRecordSchema: z.ZodType<CommentRecord> = z.object({
  key: z.string(),
  id: z.number().int().positive(),
  author: z.string().exactOptional(),
  actorIsBot: z.boolean(),
  createdAt: z.string(),
  updatedAt: z.string(),
  markers: z.array(z.string()).readonly(),
  isPrComment: z.boolean(),
  commentKind: z.enum(["issue", "review"]),
  seq: z.number().int().nonnegative(),
  url: z.string().exactOptional(),
});

const MergeGroupRemovalRecordSchema: z.ZodType<MergeGroupRemovalRecord> = z.object({
  headSha: z.string(),
  action: z.string(),
  reason: z.string().exactOptional(),
  removedAt: z.string(),
});

const DeploymentRecordSchema: z.ZodType<DeploymentRecord> = z.object({
  id: z.number().int().positive(),
  environment: z.string(),
  headSha: z.string().exactOptional(),
  ref: z.string().exactOptional(),
  state: z.string(),
  isPendingProtection: z.boolean(),
  protectionResolvedAt: z.string().exactOptional(),
  updatedAt: z.string(),
  seq: z.number().int().nonnegative(),
  url: z.string().exactOptional(),
});

const ReleaseRecordSchema: z.ZodType<ReleaseRecord> = z.object({
  id: z.number().int().positive(),
  tagName: z.string(),
  draft: z.boolean(),
  prerelease: z.boolean(),
  publishedAt: z.string().exactOptional(),
  updatedAt: z.string(),
  action: z.string().exactOptional(),
  seq: z.number().int().nonnegative(),
  url: z.string().exactOptional(),
});

const AdvisoryRecordSchema: z.ZodType<AdvisoryRecord> = z.object({
  ghsaId: z.string(),
  severity: z.string(),
  state: z.string(),
  publishedAt: z.string().exactOptional(),
  updatedAt: z.string(),
  action: z.string().exactOptional(),
  url: z.string().exactOptional(),
});

const PullRequestRecordSchema: z.ZodType<PullRequestRecord> = z.object({
  number: z.number().int().positive(),
  state: PullRequestStateSchema,
  draft: z.boolean(),
  merged: z.boolean(),
  mergeable: MergeableStateSchema,
  mergeableState: z.string().exactOptional(),
  headSha: z.string(),
  baseRef: z.string().exactOptional(),
  labels: z.array(z.string()).readonly(),
  lastPushAt: z.string().exactOptional(),
  mergeQueueRemovalReason: z.string().exactOptional(),
  mergeQueueRemovedAt: z.string().exactOptional(),
  unresolvedThreadsCount: z.number().int().nonnegative().exactOptional(),
  updatedAt: z.string(),
  isPlaceholder: z.boolean().exactOptional(),
  url: z.string().exactOptional(),
  reviews: z.record(z.string(), ReviewRecordSchema),
  threads: z.record(z.string(), ReviewThreadRecordSchema),
  comments: z.record(z.string(), CommentRecordSchema),
});

const IssueRecordSchema: z.ZodType<IssueRecord> = z.object({
  number: z.number().int().positive(),
  state: z.enum(["OPEN", "CLOSED"]),
  labels: z.array(z.string()).readonly(),
  assignees: z.array(z.string()).readonly().default([]),
  updatedAt: z.string(),
  isPlaceholder: z.boolean().exactOptional(),
  lastAssignedSeq: z.number().int().nonnegative().exactOptional(),
  lastAssignedActor: z.string().exactOptional(),
  lastAssignedAt: z.string().exactOptional(),
  lastAssignee: z.string().exactOptional(),
  url: z.string().exactOptional(),
  comments: z.record(z.string(), CommentRecordSchema),
});

const RecordedEventEntrySchema: z.ZodType<RecordedEventEntry> = z.object({
  seq: z.number().int().nonnegative(),
  deliveryId: z.string(),
  event: z.string(),
  action: z.string().exactOptional(),
  receivedAt: z.string(),
  prNumbers: z.array(z.number().int().positive()).readonly(),
  headSha: z.string().exactOptional(),
  actor: z.string().exactOptional(),
  appSlug: z.string().exactOptional(),
  actorIsBot: z.boolean(),
  label: z.string().exactOptional(),
  marker: z.string().exactOptional(),
  markers: z.array(z.string()).readonly(),
  url: z.string().exactOptional(),
});

export const RepoStateSchema: z.ZodType<RepoState> = z.object({
  repo: z.string().min(1),
  lastSeq: z.number().int().nonnegative(),
  maxDeliveryIds: z.number().int().positive(),
  seenDeliveryIds: z.array(z.string()).readonly(),
  pullRequests: z.record(z.string(), PullRequestRecordSchema),
  issues: z.record(z.string(), IssueRecordSchema),
  checkRuns: z.record(z.string(), CheckRunRecordSchema),
  checkSuites: z.record(z.string(), CheckSuiteRecordSchema),
  workflowRuns: z.record(z.string(), WorkflowRunRecordSchema),
  commitStatuses: z.record(z.string(), CommitStatusRecordSchema),
  mergeGroupRemovals: z.record(z.string(), MergeGroupRemovalRecordSchema),
  deployments: z.record(z.string(), DeploymentRecordSchema),
  pendingDeployments: z.record(z.string(), PendingDeploymentRecordSchema),
  releases: z.record(z.string(), ReleaseRecordSchema),
  advisories: z.record(z.string(), AdvisoryRecordSchema),
  events: z.array(RecordedEventEntrySchema).readonly(),
});

export function parseRepoState(raw: unknown): RepoState | null {
  const parsed = RepoStateSchema.safeParse(raw);
  return parsed.success ? parsed.data : null;
}

export const DEFAULT_MAX_REPO_STATE_BYTES = 1_500_000;
const utf8ByteEncoder = new TextEncoder();

function trimRecordNewest<V>(
  record: Readonly<Record<string, V>>,
  maxSize: number,
): Readonly<Record<string, V>> {
  const entries = Object.entries(record);
  if (entries.length <= maxSize) {
    return record;
  }
  const out: Record<string, V> = {};
  for (let i = entries.length - maxSize; i < entries.length; i += 1) {
    const entry = entries[i];
    if (entry !== undefined) {
      setMutableKey(out, entry[0], entry[1]);
    }
  }
  return out;
}

function dropClosedEntries<V extends { readonly state: string }>(
  record: Readonly<Record<string, V>>,
  maxClosedToKeep: number,
): Readonly<Record<string, V>> {
  const entries = Object.entries(record);
  const closedKeys: string[] = [];
  for (const [k, v] of entries) {
    if (v.state !== "OPEN") {
      closedKeys.push(k);
    }
  }
  const dropCount = closedKeys.length - maxClosedToKeep;
  if (dropCount <= 0) {
    return record;
  }
  const dropped = new Set(closedKeys.slice(0, dropCount));
  const out: Record<string, V> = {};
  for (const [k, v] of entries) {
    if (!dropped.has(k)) {
      setMutableKey(out, k, v);
    }
  }
  return out;
}

export function compactRepoStateForStorage(
  state: RepoState,
  maxBytes: number = DEFAULT_MAX_REPO_STATE_BYTES,
): { readonly state: RepoState; readonly json: string } {
  const byteLen = (json: string): number => utf8ByteEncoder.encode(json).byteLength;
  let current = state;
  let json = JSON.stringify(current);
  if (byteLen(json) <= maxBytes) {
    return { state: current, json };
  }

  const applyStep = (next: RepoState): boolean => {
    current = next;
    json = JSON.stringify(current);
    return byteLen(json) <= maxBytes;
  };

  for (const maxEvents of [250, 100, 25, 0]) {
    if (current.events.length > maxEvents) {
      const nextEvents = maxEvents === 0 ? [] : current.events.slice(-maxEvents);
      if (applyStep({ ...current, events: nextEvents })) {
        return { state: current, json };
      }
    }
  }

  for (const maxDeliveries of [2_000, 500, 100, 0]) {
    if (current.seenDeliveryIds.length > maxDeliveries) {
      const nextDeliveries =
        maxDeliveries === 0 ? [] : current.seenDeliveryIds.slice(-maxDeliveries);
      if (
        applyStep({
          ...current,
          seenDeliveryIds: nextDeliveries,
        })
      ) {
        return { state: current, json };
      }
    }
  }

  for (const maxMapSize of [250, 100, 25, 10, 0]) {
    if (
      applyStep({
        ...current,
        checkRuns: trimRecordNewest(current.checkRuns, maxMapSize),
        checkSuites: trimRecordNewest(current.checkSuites, maxMapSize),
        workflowRuns: trimRecordNewest(current.workflowRuns, maxMapSize),
        commitStatuses: trimRecordNewest(current.commitStatuses, maxMapSize),
        mergeGroupRemovals: trimRecordNewest(current.mergeGroupRemovals, maxMapSize),
        deployments: trimRecordNewest(current.deployments, maxMapSize),
        pendingDeployments: trimRecordNewest(current.pendingDeployments, maxMapSize),
        releases: trimRecordNewest(current.releases, maxMapSize),
        advisories: trimRecordNewest(current.advisories, maxMapSize),
      })
    ) {
      return { state: current, json };
    }
  }

  for (const maxClosed of [50, 10, 0]) {
    if (
      applyStep({
        ...current,
        pullRequests: dropClosedEntries(current.pullRequests, maxClosed),
        issues: dropClosedEntries(current.issues, maxClosed),
      })
    ) {
      return { state: current, json };
    }
  }

  for (const maxOpen of [50, 10, 0]) {
    if (
      applyStep({
        ...current,
        pullRequests: trimRecordNewest(current.pullRequests, maxOpen),
        issues: trimRecordNewest(current.issues, maxOpen),
      })
    ) {
      return { state: current, json };
    }
  }

  return { state: current, json };
}
