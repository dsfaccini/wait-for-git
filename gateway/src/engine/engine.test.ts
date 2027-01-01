import { describe, expect, it } from "vitest";
import { EXIT_CODE, type WaitTarget } from "@wfg/protocol";
import { normalizeGitHubWebhook } from "../webhooks/normalize.js";
import {
  applyWebhookEvent,
  createRepoState,
  evaluatePredicate,
  explainPullRequest,
  getTriggerFamily,
  matchGlob,
  normalizeCheckRun,
  reduceRepoState,
  type WorkflowRunRecord,
} from "./index.js";

const REPO = "acme/widgets";
const SHA_1 = "1111111111111111111111111111111111111111";
const SHA_2 = "2222222222222222222222222222222222222222";
const T0 = "2026-12-26T16:00:00.000Z";
const T0_MS = Date.parse(T0);

function mustNormalize(
  deliveryId: string,
  event: string,
  payload: Record<string, unknown>,
  receivedAt: string = T0,
) {
  const res = normalizeGitHubWebhook({
    deliveryId,
    event,
    payload,
    receivedAt,
  });
  if (!res.ok) {
    throw new Error(`Normalization failed for ${event}: ${res.message}`);
  }
  return res.record;
}

describe("matchGlob", () => {
  it("supports * and ? wildcards without ReDoS backtracking", () => {
    expect(matchGlob("ci/*", "ci/test")).toBe(true);
    expect(matchGlob("ci/?est", "ci/test")).toBe(true);
    expect(matchGlob("ci/?est", "ci/pytest")).toBe(false);
    expect(matchGlob("lint*", "lint-js")).toBe(true);
    expect(matchGlob("lint*", "build-js")).toBe(false);

    const adversarialPattern = `${"*".repeat(40)}x`;
    const boundedInput = "a".repeat(1_000);
    const start = Date.now();
    expect(matchGlob(adversarialPattern, boundedInput)).toBe(false);
    expect(Date.now() - start).toBeLessThan(200);

    expect(matchGlob("a".repeat(257), "a")).toBe(false);
    expect(matchGlob("*", "a".repeat(1_025))).toBe(false);
  });
});

describe("normalizeCheckRun (lazy rerun guard)", () => {
  it("normalizes stale completedAt < runStartedAt on runAttempt > 1 to queued/null", () => {
    const normalized = normalizeCheckRun({
      id: 1,
      name: "unit-tests",
      headSha: SHA_1,
      status: "completed",
      conclusion: "failure",
      completedAt: "2026-12-26T15:50:00.000Z",
      runStartedAt: "2026-12-26T16:00:00.000Z",
      runAttempt: 2,
      updatedAt: T0,
      prNumbers: [42],
    });
    expect(normalized.status).toBe("queued");
    expect(normalized.conclusion).toBeNull();
  });

  it("normalizes in_progress or queued checks with non-null conclusion to completed", () => {
    const normalized = normalizeCheckRun({
      id: 2,
      name: "lint",
      headSha: SHA_1,
      status: "in_progress",
      conclusion: "success",
      runAttempt: 1,
      updatedAt: T0,
      prNumbers: [42],
    });
    expect(normalized.status).toBe("completed");
    expect(normalized.conclusion).toBe("success");
  });
});

describe("state reducer deduplication and out-of-order protection", () => {
  it("deduplicates by deliveryId and refuses stale overwrites", () => {
    const prNew = mustNormalize("del-1", "pull_request", {
      action: "synchronize",
      repository: { full_name: REPO },
      pull_request: {
        number: 42,
        state: "open",
        draft: false,
        merged: false,
        mergeable: true,
        head: { sha: SHA_2 },
        labels: [{ name: "v2" }],
        updated_at: "2026-12-26T16:05:00.000Z",
      },
    });
    const prOld = mustNormalize("del-2", "pull_request", {
      action: "opened",
      repository: { full_name: REPO },
      pull_request: {
        number: 42,
        state: "open",
        draft: true,
        merged: false,
        mergeable: false,
        head: { sha: SHA_1 },
        labels: [{ name: "v1" }],
        updated_at: "2026-12-26T16:01:00.000Z",
      },
    });
    const checkDone = mustNormalize("del-3", "check_run", {
      action: "completed",
      repository: { full_name: REPO },
      check_run: {
        id: 100,
        name: "build",
        head_sha: SHA_2,
        status: "completed",
        conclusion: "success",
        updated_at: "2026-12-26T16:06:00.000Z",
      },
    });
    const checkRegressed = mustNormalize("del-4", "check_run", {
      action: "in_progress",
      repository: { full_name: REPO },
      check_run: {
        id: 100,
        name: "build",
        head_sha: SHA_2,
        status: "in_progress",
        conclusion: null,
        updated_at: "2026-12-26T16:06:00.000Z",
      },
    });

    const initial = createRepoState(REPO);
    const once = applyWebhookEvent(initial, prNew);
    const dup = applyWebhookEvent(once, prNew);
    expect(dup.lastSeq).toBe(1);

    const afterOutOfOrder = reduceRepoState(dup, [prOld, checkDone, checkRegressed]);
    expect(afterOutOfOrder.pullRequests["42"]?.headSha).toBe(SHA_2);
    expect(afterOutOfOrder.pullRequests["42"]?.draft).toBe(false);
    expect(afterOutOfOrder.pullRequests["42"]?.mergeable).toBe("MERGEABLE");
    expect(afterOutOfOrder.checkRuns[`${SHA_2}:100`]?.status).toBe("completed");
    expect(afterOutOfOrder.checkRuns[`${SHA_2}:100`]?.conclusion).toBe("success");
  });
});

describe("CI edge cases: Startup Gap, Cancellation Grace, Superseded Runs, Commit-Status Hold, Glob Filters", () => {
  it("holds NO_CHECKS during Startup Gap and resolves after grace expires", () => {
    const state = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          lastPushAt: T0,
          updatedAt: T0,
        },
      ],
    });

    const duringGap = evaluatePredicate(state, { kind: "pr_ci", prNumber: 42 }, T0_MS + 10_000);
    expect(duringGap.status).toBe("pending");
    if (duringGap.status === "pending") {
      expect(duringGap.reason).toBe("NO_CHECKS");
      expect(duringGap.nextCheckAtMs).toBe(T0_MS + 60_000);
    }

    const afterGap = evaluatePredicate(state, { kind: "pr_ci", prNumber: 42 }, T0_MS + 60_001);
    expect(afterGap.status).toBe("terminal");
    if (afterGap.status === "terminal") {
      expect(afterGap.output.verdict).toBe("GREEN");
      expect(afterGap.output.exitCode).toBe(EXIT_CODE.MATCH);
    }
  });

  it("holds cancelled runs during cancelGraceMs and fails after grace if no replacement registers", () => {
    const state = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          checkRuns: [
            {
              id: 1,
              name: "ci",
              headSha: SHA_1,
              status: "completed",
              conclusion: "cancelled",
              completedAt: T0,
              updatedAt: T0,
            },
          ],
        },
      ],
    });

    const duringGrace = evaluatePredicate(state, { kind: "pr_ci", prNumber: 42 }, T0_MS + 30_000);
    expect(duringGrace.status).toBe("pending");
    if (duringGrace.status === "pending") {
      expect(duringGrace.reason).toBe("CANCEL_GRACE");
      expect(duringGrace.nextCheckAtMs).toBe(T0_MS + 90_000);
    }

    const afterGrace = evaluatePredicate(state, { kind: "pr_ci", prNumber: 42 }, T0_MS + 90_001);
    expect(afterGrace.status).toBe("terminal");
    if (afterGrace.status === "terminal") {
      expect(afterGrace.output.verdict).toBe("CI_FAILED");
      expect(afterGrace.output.exitCode).toBe(EXIT_CODE.NEGATIVE_VERDICT);
    }
  });

  it("supersedes a cancelled workflow run when a replacement run registers during cancelGraceMs", () => {
    const initial = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          workflowRuns: [
            {
              id: 300,
              workflowId: 30,
              name: "Build",
              triggerEvent: "pull_request",
              headSha: SHA_1,
              status: "completed",
              conclusion: "cancelled",
              createdAt: "2026-12-26T16:00:00.000Z",
              updatedAt: "2026-12-26T16:00:10.000Z",
              runAttempt: 1,
            },
          ],
        },
      ],
    });

    const withReplacement = applyWebhookEvent(
      initial,
      mustNormalize("del-rep", "workflow_run", {
        action: "completed",
        repository: { full_name: REPO },
        workflow_run: {
          id: 301,
          workflow_id: 30,
          name: "Build",
          event: "pull_request",
          head_sha: SHA_1,
          status: "completed",
          conclusion: "success",
          created_at: "2026-12-26T16:00:20.000Z",
          updated_at: "2026-12-26T16:00:50.000Z",
          run_attempt: 1,
        },
      }),
    );

    const res = evaluatePredicate(withReplacement, { kind: "pr_ci", prNumber: 42 }, T0_MS + 120_000);
    expect(res.status).toBe("terminal");
    if (res.status === "terminal") {
      expect(res.output.verdict).toBe("GREEN");
    }
  });

  it("handles same-second tie-break, trigger families, skipped superseding nothing, and partial job reruns", () => {
    expect(getTriggerFamily("pull_request")).toBe("pull_request");
    expect(getTriggerFamily("pull_request_target")).toBe("pull_request");
    expect(getTriggerFamily("pull_request_review")).toBe("pull_request");
    expect(getTriggerFamily("pull_request_review_comment")).toBe("pull_request");
    expect(getTriggerFamily("push")).toBe("push");
    expect(getTriggerFamily("schedule")).toBe("schedule");

    const state = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          workflowRuns: [
            {
              id: 100,
              workflowId: 10,
              name: "CI",
              triggerEvent: "pull_request",
              headSha: SHA_1,
              status: "completed",
              conclusion: "cancelled",
              createdAt: "2026-12-26T16:00:00.800Z",
              updatedAt: "2026-12-26T16:00:10.000Z",
              runAttempt: 1,
            },
            {
              id: 99,
              workflowId: 10,
              name: "CI",
              triggerEvent: "pull_request_target",
              headSha: SHA_1,
              status: "completed",
              conclusion: "success",
              createdAt: "2026-12-26T16:00:00.100Z",
              updatedAt: "2026-12-26T16:00:20.000Z",
              runAttempt: 1,
            },
            {
              id: 101,
              workflowId: 10,
              name: "CI",
              triggerEvent: "pull_request",
              headSha: SHA_1,
              status: "completed",
              conclusion: "skipped",
              createdAt: "2026-12-26T16:01:00.000Z",
              updatedAt: "2026-12-26T16:01:05.000Z",
              runAttempt: 1,
            },
            {
              id: 200,
              workflowId: 20,
              name: "PushCI",
              triggerEvent: "push",
              headSha: SHA_1,
              status: "completed",
              conclusion: "failure",
              createdAt: "2026-12-26T16:00:00.000Z",
              updatedAt: "2026-12-26T16:00:30.000Z",
              runAttempt: 1,
            },
          ],
          checkRuns: [
            {
              id: 1,
              name: "lint",
              headSha: SHA_1,
              status: "completed",
              conclusion: "failure",
              workflowRunId: 200,
              updatedAt: T0,
            },
            {
              id: 2,
              name: "test",
              headSha: SHA_1,
              status: "completed",
              conclusion: "failure",
              workflowRunId: 200,
              updatedAt: T0,
            },
          ],
        },
      ],
    });

    const partialRerun = applyWebhookEvent(
      applyWebhookEvent(
        state,
        mustNormalize("del-r2", "workflow_run", {
          action: "completed",
          repository: { full_name: REPO },
          workflow_run: {
            id: 201,
            workflow_id: 20,
            name: "PushCI",
            event: "push",
            head_sha: SHA_1,
            status: "completed",
            conclusion: "success",
            created_at: "2026-12-26T16:02:00.000Z",
            updated_at: "2026-12-26T16:02:30.000Z",
            run_attempt: 1,
          },
        }),
      ),
      mustNormalize("del-c2", "check_run", {
        action: "completed",
        repository: { full_name: REPO },
        check_run: {
          id: 3,
          name: "test",
          head_sha: SHA_1,
          status: "completed",
          conclusion: "success",
          html_url: "https://github.com/acme/widgets/actions/runs/201/job/3",
          updated_at: "2026-12-26T16:02:29.000Z",
        },
      }),
    );

    const res = evaluatePredicate(partialRerun, { kind: "pr_ci", prNumber: 42 }, T0_MS + 300_000);
    expect(res.status).toBe("terminal");
    if (res.status === "terminal") {
      expect(res.output.verdict).toBe("CI_FAILED");
      expect(res.output.failingChecks).toEqual(["lint"]);
    }
  });

  it("does not allow skipped run to supersede a failing run", () => {
    const state = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          workflowRuns: [
            {
              id: 1,
              workflowId: 50,
              name: "Security",
              triggerEvent: "pull_request",
              headSha: SHA_1,
              status: "completed",
              conclusion: "failure",
              createdAt: "2026-12-26T16:00:00.000Z",
              updatedAt: "2026-12-26T16:00:10.000Z",
              runAttempt: 1,
            },
            {
              id: 2,
              workflowId: 50,
              name: "Security",
              triggerEvent: "pull_request",
              headSha: SHA_1,
              status: "completed",
              conclusion: "skipped",
              createdAt: "2026-12-26T16:01:00.000Z",
              updatedAt: "2026-12-26T16:01:02.000Z",
              runAttempt: 1,
            },
          ],
        },
      ],
    });
    const res = evaluatePredicate(state, { kind: "pr_ci", prNumber: 42 }, T0_MS + 200_000);
    expect(res.status).toBe("terminal");
    if (res.status === "terminal") {
      expect(res.output.verdict).toBe("CI_FAILED");
      expect(res.output.failingChecks).toEqual(["Security"]);
    }
  });

  it("holds failing commit status while checks remain active, then fails after settlement", () => {
    const baseState = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          checkRuns: [
            {
              id: 1,
              name: "unit-tests",
              headSha: SHA_1,
              status: "in_progress",
              conclusion: null,
              updatedAt: T0,
            },
          ],
          statuses: [
            {
              context: "external/scan",
              state: "failure",
              headSha: SHA_1,
              updatedAt: T0,
            },
          ],
        },
      ],
    });

    const held = evaluatePredicate(baseState, { kind: "pr_ci", prNumber: 42 }, T0_MS + 5_000);
    expect(held.status).toBe("pending");
    if (held.status === "pending") {
      expect(held.reason).toBe("COMMIT_STATUS_HOLD");
      expect(held.failingChecks).toEqual([]);
    }

    const settled = applyWebhookEvent(
      baseState,
      mustNormalize("del-finish", "check_run", {
        action: "completed",
        repository: { full_name: REPO },
        check_run: {
          id: 1,
          name: "unit-tests",
          head_sha: SHA_1,
          status: "completed",
          conclusion: "success",
          updated_at: "2026-12-26T16:02:00.000Z",
        },
      }),
    );

    const failed = evaluatePredicate(settled, { kind: "pr_ci", prNumber: 42 }, T0_MS + 120_000);
    expect(failed.status).toBe("terminal");
    if (failed.status === "terminal") {
      expect(failed.output.verdict).toBe("CI_FAILED");
      expect(failed.output.failingChecks).toEqual(["external/scan"]);
    }
  });

  it("supports ignore glob and returns USAGE_ERROR when awaitCheck matches 100% of registered checks", () => {
    const state = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          checkRuns: [
            {
              id: 1,
              name: "ci/build",
              headSha: SHA_1,
              status: "completed",
              conclusion: "success",
              updatedAt: T0,
            },
            {
              id: 2,
              name: "flaky/e2e",
              headSha: SHA_1,
              status: "completed",
              conclusion: "failure",
              updatedAt: T0,
            },
          ],
        },
      ],
    });

    const ignored = evaluatePredicate(
      state,
      { kind: "pr_ci", prNumber: 42, ignore: ["flaky/*"] },
      T0_MS + 10_000,
    );
    expect(ignored.status).toBe("terminal");
    if (ignored.status === "terminal") {
      expect(ignored.output.verdict).toBe("GREEN");
    }

    const usageErr = evaluatePredicate(
      state,
      { kind: "pr_ci", prNumber: 42, ignore: ["flaky/*"], awaitCheck: ["ci/*"] },
      T0_MS + 10_000,
    );
    expect(usageErr.status).toBe("terminal");
    if (usageErr.status === "terminal") {
      expect(usageErr.output.verdict).toBe("USAGE_ERROR");
      expect(usageErr.output.exitCode).toBe(EXIT_CODE.USAGE_ERROR);
    }

    const waiting = evaluatePredicate(
      state,
      { kind: "pr_ci", prNumber: 42, ignore: ["flaky/*"], awaitCheck: ["security/*"] },
      T0_MS + 10_000,
    );
    expect(waiting.status).toBe("pending");
    if (waiting.status === "pending") {
      expect(waiting.reason).toBe("AWAITING_CHECK");
    }
  });
});

describe("all 13 wait targets and PR/queue/review/comment/deployment/status edge cases", () => {
  it("handles pr_ready with UNKNOWN mergeable, CONFLICTING, THREADS_OPEN, PENDING_DEPLOYMENT, and READY", () => {
    const unknownMergeable = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "UNKNOWN",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          checkRuns: [
            {
              id: 1,
              name: "ci",
              headSha: SHA_1,
              status: "completed",
              conclusion: "success",
              updatedAt: T0,
            },
          ],
        },
      ],
    });
    const unknownRes = evaluatePredicate(unknownMergeable, { kind: "pr_ready", prNumber: 42 }, T0_MS);
    expect(unknownRes.status).toBe("pending");
    if (unknownRes.status === "pending") {
      expect(unknownRes.reason).toBe("MERGEABLE_UNKNOWN");
    }

    const conflicting = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "CONFLICTING",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
        },
      ],
    });
    const conflictRes = evaluatePredicate(conflicting, { kind: "pr_ready", prNumber: 42 }, T0_MS);
    expect(conflictRes.status === "terminal" ? conflictRes.output.verdict : "").toBe("CONFLICTING");
    expect(conflictRes.status === "terminal" ? conflictRes.output.exitCode : -1).toBe(3);

    const threadsOpen = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          checkRuns: [
            {
              id: 1,
              name: "ci",
              headSha: SHA_1,
              status: "completed",
              conclusion: "success",
              updatedAt: T0,
            },
          ],
          threads: [{ id: "t1", isResolved: false, updatedAt: T0 }],
        },
      ],
    });
    const threadRes = evaluatePredicate(threadsOpen, { kind: "pr_ready", prNumber: 42 }, T0_MS);
    expect(threadRes.status).toBe("terminal");
    if (threadRes.status === "terminal") {
      expect(threadRes.output.verdict).toBe("THREADS_OPEN");
      expect(threadRes.output.exitCode).toBe(EXIT_CODE.BLOCKED);
      expect(threadRes.output.unresolvedThreads).toBe(1);
    }

    const resolvedState = applyWebhookEvent(
      threadsOpen,
      mustNormalize("del-res", "pull_request_review_thread", {
        action: "resolved",
        repository: { full_name: REPO },
        pull_request: { number: 42, head: { sha: SHA_1 } },
        thread: { node_id: "t1", is_resolved: true, updated_at: "2026-12-26T16:01:00.000Z" },
      }),
    );
    const readyRes = evaluatePredicate(resolvedState, { kind: "pr_ready", prNumber: 42 }, T0_MS);
    expect(readyRes.status).toBe("terminal");
    if (readyRes.status === "terminal") {
      expect(readyRes.output.verdict).toBe("READY");
      expect(readyRes.output.exitCode).toBe(EXIT_CODE.MATCH);
    }
  });

  it("handles pr_queue MERGED while PR state lags OPEN and EJECTED with reason", () => {
    const base = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
        },
      ],
    });

    const mergedQueue = applyWebhookEvent(
      base,
      mustNormalize("del-mq-merged", "merge_group", {
        action: "destroyed",
        reason: "MERGED",
        repository: { full_name: REPO },
        merge_group: { head_sha: SHA_1 },
      }),
    );
    const mergedRes = evaluatePredicate(mergedQueue, { kind: "pr_queue", prNumber: 42 }, T0_MS);
    expect(mergedRes.status).toBe("terminal");
    if (mergedRes.status === "terminal") {
      expect(mergedRes.output.verdict).toBe("MERGED");
      expect(mergedRes.output.exitCode).toBe(EXIT_CODE.MATCH);
    }

    const closedRes = evaluatePredicate(mergedQueue, { kind: "pr_closed", prNumber: 42 }, T0_MS);
    expect(closedRes.status).toBe("terminal");
    if (closedRes.status === "terminal") {
      expect(closedRes.output.verdict).toBe("MERGED");
    }

    const ejectedQueue = applyWebhookEvent(
      base,
      mustNormalize("del-mq-ejected", "pull_request", {
        action: "dequeued",
        reason: "ci_failed",
        repository: { full_name: REPO },
        pull_request: {
          number: 42,
          state: "open",
          draft: false,
          merged: false,
          mergeable: true,
          head: { sha: SHA_1 },
          updated_at: "2026-12-26T16:01:00.000Z",
        },
      }),
    );
    const ejectedRes = evaluatePredicate(ejectedQueue, { kind: "pr_queue", prNumber: 42 }, T0_MS);
    expect(ejectedRes.status).toBe("terminal");
    if (ejectedRes.status === "terminal") {
      expect(ejectedRes.output.verdict).toBe("EJECTED");
      expect(ejectedRes.output.exitCode).toBe(EXIT_CODE.NEGATIVE_VERDICT);
      expect(ejectedRes.output.reason).toBe("ci_failed");
    }
  });

  it("excludes PENDING reviews, handles DISMISSED, and supports author/excludeAuthor/marker", () => {
    const state = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          reviews: [
            {
              id: 1,
              author: "alice",
              actorIsBot: false,
              state: "PENDING",
              submittedAt: "2026-12-26T16:01:00.000Z",
              markers: [],
            },
            {
              id: 2,
              author: "github-actions[bot]",
              actorIsBot: true,
              state: "CHANGES_REQUESTED",
              submittedAt: "2026-12-26T16:01:00.000Z",
              markers: ["linter-bot"],
            },
            {
              id: 3,
              author: "github-actions[bot]",
              actorIsBot: true,
              state: "APPROVED",
              submittedAt: "2026-12-26T16:02:00.000Z",
              markers: ["security-bot"],
            },
          ],
        },
      ],
    });

    const pendingOnly = evaluatePredicate(
      state,
      { kind: "pr_review", prNumber: 42, author: "alice" },
      T0_MS,
    );
    expect(pendingOnly.status).toBe("pending");

    const securityApproval = evaluatePredicate(
      state,
      { kind: "pr_review", prNumber: 42, marker: "security-bot", requireApproval: true },
      T0_MS,
    );
    expect(securityApproval.status).toBe("terminal");
    if (securityApproval.status === "terminal") {
      expect(securityApproval.output.verdict).toBe("REVIEWED");
    }

    const linterChanges = evaluatePredicate(
      state,
      { kind: "pr_review", prNumber: 42, marker: "linter-bot" },
      T0_MS,
    );
    expect(linterChanges.status).toBe("terminal");
    if (linterChanges.status === "terminal") {
      expect(linterChanges.output.verdict).toBe("CHANGES_REQUESTED");
      expect(linterChanges.output.exitCode).toBe(EXIT_CODE.NEGATIVE_VERDICT);
    }

    const commentedDoesNotClear = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          checkRuns: [
            {
              id: 1,
              name: "ci",
              headSha: SHA_1,
              status: "completed",
              conclusion: "success",
              updatedAt: T0,
            },
          ],
          reviews: [
            {
              id: 1,
              author: "bob",
              actorIsBot: false,
              state: "CHANGES_REQUESTED",
              submittedAt: "2026-12-26T16:00:00.000Z",
              markers: [],
            },
            {
              id: 2,
              author: "bob",
              actorIsBot: false,
              state: "COMMENTED",
              submittedAt: "2026-12-26T16:01:00.000Z",
              markers: [],
            },
          ],
        },
      ],
    });
    const stillBlocked = evaluatePredicate(commentedDoesNotClear, { kind: "pr_ready", prNumber: 42 }, T0_MS);
    expect(stillBlocked.status === "terminal" ? stillBlocked.output.verdict : "").toBe("CHANGES_REQUESTED");

    const dismissedClears = applyWebhookEvent(
      commentedDoesNotClear,
      mustNormalize("del-dismiss", "pull_request_review", {
        action: "dismissed",
        repository: { full_name: REPO },
        pull_request: { number: 42, head: { sha: SHA_1 } },
        review: {
          id: 3,
          state: "dismissed",
          user: { login: "bob", type: "User" },
          submitted_at: "2026-12-26T16:02:00.000Z",
        },
      }),
    );
    const unblocked = evaluatePredicate(dismissedClears, { kind: "pr_ready", prNumber: 42 }, T0_MS);
    expect(unblocked.status === "terminal" ? unblocked.output.verdict : "").toBe("READY");
  });

  it("matches edit-in-place comments via max(createdAt, updatedAt) with excludeAuthor and marker", () => {
    const state = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          comments: [
            {
              id: 10,
              author: "coverage-bot[bot]",
              actorIsBot: true,
              createdAt: "2026-12-26T15:00:00.000Z",
              updatedAt: "2026-12-26T16:05:00.000Z",
              markers: ["coverage"],
              isPrComment: true,
            },
          ],
        },
      ],
    });

    const excluded = evaluatePredicate(
      state,
      {
        kind: "pr_comment",
        prNumber: 42,
        excludeAuthor: ["COVERAGE-BOT[BOT]"],
        since: "2026-12-26T16:00:00.000Z",
      },
      T0_MS,
    );
    expect(excluded.status).toBe("pending");

    const matched = evaluatePredicate(
      state,
      {
        kind: "pr_comment",
        prNumber: 42,
        marker: "coverage",
        since: "2026-12-26T16:00:00.000Z",
      },
      T0_MS,
    );
    expect(matched.status).toBe("terminal");
    if (matched.status === "terminal") {
      expect(matched.output.verdict).toBe("COMMENTED");
    }
  });

  it("evaluates pr_label, run, status (missing stays pending), issue, release, deploy, and event targets", () => {
    const base = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: ["ship-it"],
          updatedAt: T0,
        },
      ],
      issues: [
        {
          number: 7,
          state: "OPEN",
          labels: ["bug"],
          updatedAt: T0,
          comments: [
            {
              id: 55,
              author: "triage-bot[bot]",
              actorIsBot: true,
              createdAt: T0,
              updatedAt: "2026-12-26T16:05:00.000Z",
              markers: ["triage"],
              isPrComment: false,
            },
          ],
        },
      ],
      workflowRuns: [
        {
          id: 500,
          workflowId: 12,
          name: "Deploy",
          triggerEvent: "push",
          headSha: SHA_1,
          status: "completed",
          conclusion: "success",
          createdAt: T0,
          updatedAt: T0,
          runAttempt: 1,
        },
      ],
      releases: [
        {
          id: 1,
          tagName: "v2.0.0-rc.1",
          draft: false,
          prerelease: true,
          publishedAt: T0,
          updatedAt: T0,
        },
        {
          id: 2,
          tagName: "v2.0.0",
          draft: false,
          prerelease: false,
          publishedAt: "2026-12-26T16:01:00.000Z",
          updatedAt: "2026-12-26T16:01:00.000Z",
        },
      ],
    });

    const labelRes = evaluatePredicate(base, { kind: "pr_label", prNumber: 42, label: "ship-it" }, T0_MS);
    expect(labelRes.status === "terminal" ? labelRes.output.verdict : "").toBe("LABEL_MATCHED");

    const runRes = evaluatePredicate(base, { kind: "run", runId: 500 }, T0_MS);
    expect(runRes.status === "terminal" ? runRes.output.verdict : "").toBe("COMPLETE");

    const missingStatus = evaluatePredicate(
      base,
      { kind: "status", ref: SHA_1, context: "deploy/preview" },
      T0_MS,
    );
    expect(missingStatus.status).toBe("pending");
    if (missingStatus.status === "pending") {
      expect(missingStatus.reason).toBe("STATUS_MISSING");
    }

    const withStatus = applyWebhookEvent(
      base,
      mustNormalize("del-st", "status", {
        repository: { full_name: REPO },
        sha: SHA_1,
        context: "deploy/preview",
        state: "success",
        updated_at: T0,
      }),
    );
    const statusRes = evaluatePredicate(
      withStatus,
      { kind: "status", ref: SHA_1, context: "deploy/preview" },
      T0_MS,
    );
    expect(statusRes.status === "terminal" ? statusRes.output.verdict : "").toBe("GREEN");

    const issueRes = evaluatePredicate(
      withStatus,
      { kind: "issue", issueNumber: 7, mode: "comment", marker: "triage" },
      T0_MS,
    );
    expect(issueRes.status === "terminal" ? issueRes.output.verdict : "").toBe("COMMENTED");

    const releaseRes = evaluatePredicate(
      withStatus,
      { kind: "release", tagPattern: "v2.*", includePrerelease: false },
      T0_MS,
    );
    expect(releaseRes.status).toBe("terminal");
    if (releaseRes.status === "terminal") {
      expect(releaseRes.output.verdict).toBe("COMPLETE");
      expect(releaseRes.output.reason).toBe("v2.0.0");
    }

    const withPendingDep = applyWebhookEvent(
      withStatus,
      mustNormalize("del-dpr", "deployment_protection_rule", {
        action: "requested",
        repository: { full_name: REPO },
        environment: "production",
        deployment: { id: 77, sha: SHA_1 },
      }, "2026-12-26T16:02:00.000Z"),
    );
    const pendingDepRes = evaluatePredicate(
      withPendingDep,
      { kind: "deploy", environment: "production", headSha: SHA_1 },
      T0_MS,
    );
    expect(pendingDepRes.status).toBe("terminal");
    if (pendingDepRes.status === "terminal") {
      expect(pendingDepRes.output.verdict).toBe("PENDING_DEPLOYMENT");
      expect(pendingDepRes.output.exitCode).toBe(EXIT_CODE.BLOCKED);
    }

    const prBlockedDep = evaluatePredicate(withPendingDep, { kind: "pr_ready", prNumber: 42 }, T0_MS);
    expect(prBlockedDep.status).toBe("terminal");
    if (prBlockedDep.status === "terminal") {
      expect(prBlockedDep.output.verdict).toBe("PENDING_DEPLOYMENT");
      expect(prBlockedDep.output.exitCode).toBe(EXIT_CODE.BLOCKED);
    }

    const deployed = applyWebhookEvent(
      withPendingDep,
      mustNormalize("del-ds", "deployment_status", {
        action: "created",
        repository: { full_name: REPO },
        deployment: { id: 77, environment: "production", sha: SHA_1 },
        deployment_status: {
          state: "success",
          environment: "production",
          updated_at: "2026-12-26T16:03:00.000Z",
        },
      }),
    );
    const deployedRes = evaluatePredicate(
      deployed,
      { kind: "deploy", environment: "production", headSha: SHA_1 },
      T0_MS,
    );
    expect(deployedRes.status === "terminal" ? deployedRes.output.verdict : "").toBe("DEPLOYED");

    const eventRes = evaluatePredicate(
      deployed,
      { kind: "event", eventType: "deployment_status", action: "created" },
      T0_MS,
    );
    expect(eventRes.status === "terminal" ? eventRes.output.verdict : "").toBe("EVENT_MATCHED");
  });
});

describe("review regression fixes", () => {
  it("defends against __proto__, constructor, and toString keys", () => {
    const base = createRepoState(REPO);
    const polluted = reduceRepoState(base, [
      mustNormalize("del-p1", "pull_request_review_thread", {
        action: "unresolved",
        repository: { full_name: REPO },
        pull_request: { number: 42, head: { sha: SHA_1 } },
        thread: { node_id: "__proto__", is_resolved: false, updated_at: T0 },
      }),
      mustNormalize("del-p2", "repository_advisory", {
        action: "published",
        repository: { full_name: REPO },
        repository_advisory: { ghsa_id: "constructor", severity: "high", state: "published", updated_at: T0 },
      }),
      mustNormalize("del-p3", "merge_group", {
        action: "destroyed",
        reason: "invalidated",
        repository: { full_name: REPO },
        merge_group: { head_sha: "toString" },
      }),
    ]);

    expect(Object.hasOwn(polluted.pullRequests["42"]?.threads ?? {}, "__proto__")).toBe(true);
    expect(Object.hasOwn(polluted.advisories, "constructor")).toBe(true);
    expect(Object.hasOwn(polluted.mergeGroupRemovals, "toString")).toBe(true);
    expect(Object.hasOwn({}, "polluted")).toBe(false);
    expect(Object.hasOwn(Object.prototype, "polluted")).toBe(false);
  });

  it("validates maxDeliveryIds and snapshot schema in createRepoState", () => {
    expect(() => createRepoState(REPO, undefined, 0)).toThrow(RangeError);
    expect(() => createRepoState(REPO, undefined, -5)).toThrow(RangeError);
    expect(() => createRepoState(REPO, undefined, 1.5)).toThrow(RangeError);
  });

  it("inherits parentRun attempt/runStartedAt and handles completedAt >= runStartedAt with non-null conclusion", () => {
    const parentRun: WorkflowRunRecord = {
      id: 90,
      workflowId: 10,
      workflowKey: "id:10",
      name: "CI",
      triggerEvent: "pull_request",
      headSha: SHA_1,
      status: "in_progress",
      conclusion: null,
      createdAt: T0,
      updatedAt: T0,
      runStartedAt: "2026-12-26T16:00:00.000Z",
      runAttempt: 2,
      pendingDeployments: [],
      prNumbers: [42],
    };
    const stale = normalizeCheckRun(
      {
        id: 1,
        name: "tests",
        headSha: SHA_1,
        status: "completed",
        conclusion: "failure",
        completedAt: "2026-12-26T15:59:00.000Z",
        runAttempt: 1,
        workflowRunId: 90,
        updatedAt: T0,
        prNumbers: [42],
      },
      parentRun,
    );
    expect(stale.status).toBe("queued");
    expect(stale.conclusion).toBeNull();
    expect(stale.runAttempt).toBe(2);

    const freshComplete = normalizeCheckRun(
      {
        id: 2,
        name: "tests",
        headSha: SHA_1,
        status: "in_progress",
        conclusion: "success",
        completedAt: "2026-12-26T16:01:00.000Z",
        runAttempt: 2,
        workflowRunId: 90,
        updatedAt: "2026-12-26T16:01:00.000Z",
        prNumbers: [42],
      },
      parentRun,
    );
    expect(freshComplete.status).toBe("completed");
    expect(freshComplete.conclusion).toBe("success");
  });

  it("preserves workflow_run pending gap and run-level failure when emitted jobs all passed", () => {
    const gapState = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          workflowRuns: [
            {
              id: 700,
              workflowId: 7,
              name: "Pipeline",
              triggerEvent: "pull_request",
              headSha: SHA_1,
              status: "in_progress",
              conclusion: null,
              createdAt: T0,
              updatedAt: T0,
              runAttempt: 1,
            },
          ],
          checkRuns: [
            {
              id: 1,
              name: "stage-1",
              headSha: SHA_1,
              status: "completed",
              conclusion: "success",
              workflowRunId: 700,
              updatedAt: T0,
            },
          ],
        },
      ],
    });
    const gapRes = evaluatePredicate(gapState, { kind: "pr_ci", prNumber: 42 }, T0_MS);
    expect(gapRes.status).toBe("pending");

    const failedRunState = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          workflowRuns: [
            {
              id: 701,
              workflowId: 8,
              name: "DeployGate",
              triggerEvent: "pull_request",
              headSha: SHA_1,
              status: "completed",
              conclusion: "failure",
              createdAt: T0,
              updatedAt: T0,
              runAttempt: 1,
            },
          ],
          checkRuns: [
            {
              id: 2,
              name: "prepare",
              headSha: SHA_1,
              status: "completed",
              conclusion: "success",
              workflowRunId: 701,
              updatedAt: T0,
            },
          ],
        },
      ],
    });
    const failRes = evaluatePredicate(failedRunState, { kind: "pr_ci", prNumber: 42 }, T0_MS);
    expect(failRes.status === "terminal" ? failRes.output.verdict : "").toBe("CI_FAILED");
  });

  it("clears pendingDeployments from both global map and workflowRuns and blocks stale resurrection", () => {
    const initial = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      workflowRuns: [
        {
          id: 800,
          workflowId: 80,
          name: "Release",
          triggerEvent: "push",
          headSha: SHA_1,
          status: "waiting",
          conclusion: null,
          createdAt: T0,
          updatedAt: T0,
          runAttempt: 1,
          pendingDeployments: [{ environment: "prod", state: "waiting", deploymentId: 50 }],
        },
      ],
    });

    const approved = applyWebhookEvent(
      initial,
      mustNormalize("del-app", "deployment_protection_rule", {
        action: "approved",
        repository: { full_name: REPO },
        environment: "prod",
        deployment: { id: 50, sha: SHA_1 },
      }, "2026-12-26T16:01:00.000Z"),
    );
    expect(Object.keys(approved.pendingDeployments)).toHaveLength(0);
    expect(approved.workflowRuns["800"]?.pendingDeployments).toHaveLength(0);

    const running = applyWebhookEvent(
      approved,
      mustNormalize("del-ip", "deployment_status", {
        action: "created",
        repository: { full_name: REPO },
        deployment: { id: 50, environment: "prod", sha: SHA_1 },
        deployment_status: {
          state: "in_progress",
          environment: "prod",
          updated_at: "2026-12-26T16:03:00.000Z",
        },
      }),
    );
    const staleReq = applyWebhookEvent(
      running,
      mustNormalize("del-stale-req", "deployment_protection_rule", {
        action: "requested",
        repository: { full_name: REPO },
        environment: "prod",
        deployment: { id: 50, sha: SHA_1 },
      }, "2026-12-26T16:02:00.000Z"),
    );
    expect(Object.keys(staleReq.pendingDeployments)).toHaveLength(0);
  });

  it("handles run SUPERSEDED before cancel grace, ignore-filtered COMPLETE, partial rerun dedupe, and selector skipping skipped", () => {
    const state = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      workflowRuns: [
        {
          id: 901,
          workflowId: 90,
          name: "Build",
          triggerEvent: "pull_request",
          headSha: SHA_1,
          branch: "main",
          status: "completed",
          conclusion: "cancelled",
          createdAt: "2026-12-26T16:00:00.000Z",
          updatedAt: "2026-12-26T16:00:10.000Z",
          runAttempt: 1,
        },
        {
          id: 902,
          workflowId: 90,
          name: "Build",
          triggerEvent: "pull_request",
          headSha: SHA_1,
          branch: "main",
          status: "completed",
          conclusion: "failure",
          createdAt: "2026-12-26T16:00:20.000Z",
          updatedAt: "2026-12-26T16:00:40.000Z",
          runAttempt: 2,
        },
        {
          id: 903,
          workflowId: 90,
          name: "Build",
          triggerEvent: "pull_request",
          headSha: SHA_1,
          branch: "main",
          status: "completed",
          conclusion: "skipped",
          createdAt: "2026-12-26T16:01:00.000Z",
          updatedAt: "2026-12-26T16:01:01.000Z",
          runAttempt: 1,
        },
      ],
      checkRuns: [
        {
          id: 11,
          name: "flaky",
          headSha: SHA_1,
          status: "completed",
          conclusion: "failure",
          workflowRunId: 902,
          runAttempt: 1,
          updatedAt: T0,
        },
        {
          id: 12,
          name: "test",
          headSha: SHA_1,
          status: "completed",
          conclusion: "failure",
          workflowRunId: 902,
          runAttempt: 1,
          updatedAt: T0,
        },
        {
          id: 13,
          name: "test",
          headSha: SHA_1,
          status: "completed",
          conclusion: "success",
          workflowRunId: 902,
          runAttempt: 2,
          updatedAt: "2026-12-26T16:00:39.000Z",
        },
      ],
    });

    const superseded = evaluatePredicate(state, { kind: "run", runId: 901 }, T0_MS + 15_000);
    expect(superseded.status).toBe("terminal");
    if (superseded.status === "terminal") {
      expect(superseded.output.verdict).toBe("SUPERSEDED");
      expect(superseded.output.exitCode).toBe(EXIT_CODE.SUPERSEDED);
    }

    const ignoredComplete = evaluatePredicate(
      state,
      { kind: "run", workflowName: "Build", branch: "main", ignore: ["flaky"] },
      T0_MS + 60_000,
    );
    expect(ignoredComplete.status).toBe("terminal");
    if (ignoredComplete.status === "terminal") {
      expect(ignoredComplete.output.verdict).toBe("COMPLETE");
    }

    const soloCancelled = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      workflowRuns: [
        {
          id: 950,
          workflowId: 95,
          name: "Solo",
          triggerEvent: "push",
          headSha: SHA_1,
          status: "completed",
          conclusion: "cancelled",
          createdAt: T0,
          updatedAt: T0,
          runAttempt: 1,
        },
      ],
    });
    const cancelGrace = evaluatePredicate(soloCancelled, { kind: "run", runId: 950 }, T0_MS + 10_000);
    expect(cancelGrace.status === "pending" ? cancelGrace.reason : "").toBe("CANCEL_GRACE");
    const cancelFail = evaluatePredicate(soloCancelled, { kind: "run", runId: 950 }, T0_MS + 90_001);
    expect(cancelFail.status === "terminal" ? cancelFail.output.verdict : "").toBe("CI_FAILED");
  });

  it("does not let PR placeholders poison updatedAt before first pull_request webhook", () => {
    const state = reduceRepoState(createRepoState(REPO), [
      mustNormalize("del-rev-first", "pull_request_review", {
        action: "submitted",
        repository: { full_name: REPO },
        pull_request: { number: 42, head: { sha: SHA_1 } },
        review: {
          id: 1,
          state: "approved",
          user: { login: "alice", type: "User" },
          submitted_at: "2026-12-26T16:10:00.000Z",
        },
      }),
      mustNormalize("del-pr-real", "pull_request", {
        action: "opened",
        repository: { full_name: REPO },
        pull_request: {
          number: 42,
          state: "open",
          draft: false,
          merged: false,
          mergeable: true,
          head: { sha: SHA_2 },
          updated_at: "2026-12-26T16:00:00.000Z",
        },
      }),
    ]);

    expect(state.pullRequests["42"]?.headSha).toBe(SHA_2);
    expect(state.pullRequests["42"]?.mergeable).toBe("MERGEABLE");
    expect(state.pullRequests["42"]?.isPlaceholder).toBe(false);
  });

  it("holds commit statuses and non-catch-all awaitCheck during Startup Gap while rejecting catch-all immediately", () => {
    const passingStatusOnly = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          lastPushAt: T0,
          updatedAt: T0,
          statuses: [{ context: "fast-status", state: "success", headSha: SHA_1, updatedAt: T0 }],
        },
      ],
    });
    expect(
      evaluatePredicate(passingStatusOnly, { kind: "pr_ci", prNumber: 42 }, T0_MS + 10_000).status,
    ).toBe("pending");

    const failingStatusOnly = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          lastPushAt: T0,
          updatedAt: T0,
          statuses: [{ context: "fast-status", state: "failure", headSha: SHA_1, updatedAt: T0 }],
        },
      ],
    });
    const heldStatus = evaluatePredicate(
      failingStatusOnly,
      { kind: "pr_ci", prNumber: 42 },
      T0_MS + 10_000,
    );
    expect(heldStatus.status === "pending" ? heldStatus.reason : "").toBe("COMMIT_STATUS_HOLD");

    const catchAll = evaluatePredicate(
      passingStatusOnly,
      { kind: "pr_ci", prNumber: 42, awaitCheck: ["**"] },
      T0_MS + 10_000,
    );
    expect(catchAll.status === "terminal" ? catchAll.output.verdict : "").toBe("USAGE_ERROR");

    const specificDuringGap = evaluatePredicate(
      passingStatusOnly,
      { kind: "pr_ci", prNumber: 42, awaitCheck: ["fast-*"] },
      T0_MS + 10_000,
    );
    expect(specificDuringGap.status === "pending" ? specificDuringGap.reason : "").toBe(
      "AWAIT_CHECK_STARTUP_GAP",
    );

    const specificAfterGap = evaluatePredicate(
      passingStatusOnly,
      { kind: "pr_ci", prNumber: 42, awaitCheck: ["fast-*"] },
      T0_MS + 61_000,
    );
    expect(specificAfterGap.status === "terminal" ? specificAfterGap.output.verdict : "").toBe(
      "USAGE_ERROR",
    );
  });

  it("preserves decisive pr_review across COMMENTED, supports sinceSeq, and tie-breaks equal timestamps", () => {
    const state = reduceRepoState(createRepoState(REPO), [
      mustNormalize("del-r-cr", "pull_request_review", {
        action: "submitted",
        repository: { full_name: REPO },
        pull_request: { number: 42, head: { sha: SHA_1 } },
        review: {
          id: 1,
          state: "changes_requested",
          user: { login: "alice", type: "User" },
          submitted_at: "2026-12-26T16:00:00.000Z",
        },
      }),
      mustNormalize("del-r-cmt", "pull_request_review", {
        action: "submitted",
        repository: { full_name: REPO },
        pull_request: { number: 42, head: { sha: SHA_1 } },
        review: {
          id: 2,
          state: "commented",
          user: { login: "alice", type: "User" },
          submitted_at: "2026-12-26T16:01:00.000Z",
        },
      }),
      mustNormalize("del-r-tie-p", "pull_request_review", {
        action: "submitted",
        repository: { full_name: REPO },
        pull_request: { number: 42, head: { sha: SHA_1 } },
        review: {
          id: 3,
          state: "pending",
          user: { login: "bob", type: "User" },
          submitted_at: "2026-12-26T16:02:00.000Z",
        },
      }),
      mustNormalize("del-r-tie-d", "pull_request_review", {
        action: "dismissed",
        repository: { full_name: REPO },
        pull_request: { number: 42, head: { sha: SHA_1 } },
        review: {
          id: 3,
          state: "dismissed",
          user: { login: "bob", type: "User" },
          submitted_at: "2026-12-26T16:02:00.000Z",
        },
      }),
    ]);

    const stillCr = evaluatePredicate(state, { kind: "pr_review", prNumber: 42 }, T0_MS);
    expect(stillCr.status === "terminal" ? stillCr.output.verdict : "").toBe("CHANGES_REQUESTED");

    const explicitCommented = evaluatePredicate(
      state,
      { kind: "pr_review", prNumber: 42, state: "COMMENTED" },
      T0_MS,
    );
    expect(explicitCommented.status === "terminal" ? explicitCommented.output.verdict : "").toBe(
      "REVIEWED",
    );

    expect(state.pullRequests["42"]?.reviews["3"]?.state).toBe("DISMISSED");

    const afterSeq = evaluatePredicate(
      state,
      { kind: "pr_review", prNumber: 42, sinceSeq: 4 },
      T0_MS,
    );
    expect(afterSeq.status).toBe("pending");
  });

  it("handles pr_queue merged precedence, re-enqueue clearing, deleted items, incremental threads, commentKind, and remaining branches", () => {
    const base = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: true,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          baseRef: "main",
          labels: ["wip"],
          unresolvedThreads: 3,
          updatedAt: T0,
          comments: [
            {
              id: 500,
              author: "alice",
              actorIsBot: false,
              createdAt: T0,
              updatedAt: T0,
              markers: ["inline"],
              isPrComment: true,
              commentKind: "review",
            },
          ],
          checkRuns: [
            {
              id: 1,
              name: "ci",
              headSha: SHA_1,
              status: "completed",
              conclusion: "success",
              updatedAt: T0,
            },
          ],
        },
      ],
      issues: [{ number: 9, state: "CLOSED", labels: ["done"], updatedAt: T0 }],
    });

    expect(Object.hasOwn(base.pullRequests["42"]?.comments ?? {}, "rc:500")).toBe(true);

    const draftPending = evaluatePredicate(base, { kind: "pr_ready", prNumber: 42 }, T0_MS);
    expect(draftPending.status === "pending" ? draftPending.reason : "").toBe("DRAFT");

    const allowDraftThreads = evaluatePredicate(
      base,
      { kind: "pr_ready", prNumber: 42, allowDraft: true },
      T0_MS,
    );
    expect(allowDraftThreads.status).toBe("terminal");
    if (allowDraftThreads.status === "terminal") {
      expect(allowDraftThreads.output.verdict).toBe("THREADS_OPEN");
      expect(allowDraftThreads.output.unresolvedThreads).toBe(3);
    }

    const withOneThreadResolved = reduceRepoState(base, [
      mustNormalize("del-t-open", "pull_request_review_thread", {
        action: "unresolved",
        repository: { full_name: REPO },
        pull_request: { number: 42, head: { sha: SHA_1 } },
        thread: { node_id: "t1", is_resolved: false, updated_at: T0 },
      }),
      mustNormalize("del-t-res", "pull_request_review_thread", {
        action: "resolved",
        repository: { full_name: REPO },
        pull_request: { number: 42, head: { sha: SHA_1 } },
        thread: { node_id: "t1", is_resolved: true, updated_at: "2026-12-26T16:01:00.000Z" },
      }),
    ]);
    expect(withOneThreadResolved.pullRequests["42"]?.unresolvedThreadsCount).toBe(3);

    const prUnknownKeepMergeable = applyWebhookEvent(
      withOneThreadResolved,
      mustNormalize("del-pr-unk", "pull_request", {
        action: "edited",
        repository: { full_name: REPO },
        pull_request: {
          number: 42,
          state: "open",
          draft: false,
          merged: false,
          mergeable: null,
          head: { sha: SHA_1 },
          base: { ref: "main" },
          labels: [{ name: "wip" }],
          updated_at: "2026-12-26T16:02:00.000Z",
        },
      }),
    );
    expect(prUnknownKeepMergeable.pullRequests["42"]?.mergeable).toBe("MERGEABLE");

    const dequeuedThenEnqueued = reduceRepoState(prUnknownKeepMergeable, [
      mustNormalize("del-deq", "pull_request", {
        action: "dequeued",
        reason: "conflict",
        repository: { full_name: REPO },
        pull_request: {
          number: 42,
          state: "open",
          draft: false,
          merged: false,
          mergeable: true,
          head: { sha: SHA_1 },
          updated_at: "2026-12-26T16:03:00.000Z",
        },
      }),
      mustNormalize("del-enq", "pull_request", {
        action: "enqueued",
        repository: { full_name: REPO },
        pull_request: {
          number: 42,
          state: "open",
          draft: false,
          merged: false,
          mergeable: true,
          head: { sha: SHA_1 },
          updated_at: "2026-12-26T16:04:00.000Z",
        },
      }),
    ]);
    expect(
      evaluatePredicate(dequeuedThenEnqueued, { kind: "pr_queue", prNumber: 42 }, T0_MS).status,
    ).toBe("pending");

    const mergedOverStaleEject = reduceRepoState(dequeuedThenEnqueued, [
      mustNormalize("del-mg-stale", "merge_group", {
        action: "destroyed",
        reason: "invalidated",
        repository: { full_name: REPO },
        merge_group: { head_sha: SHA_1 },
      }, "2026-12-26T16:05:00.000Z"),
      mustNormalize("del-merged", "pull_request", {
        action: "closed",
        repository: { full_name: REPO },
        pull_request: {
          number: 42,
          state: "closed",
          draft: false,
          merged: true,
          mergeable: true,
          head: { sha: SHA_1 },
          updated_at: "2026-12-26T16:06:00.000Z",
        },
      }),
    ]);
    expect(
      evaluatePredicate(mergedOverStaleEject, { kind: "pr_queue", prNumber: 42 }, T0_MS),
    ).toMatchObject({ status: "terminal", output: { verdict: "MERGED" } });

    const deletedCommentAndRelease = reduceRepoState(mergedOverStaleEject, [
      mustNormalize("del-rc-del", "pull_request_review_comment", {
        action: "deleted",
        repository: { full_name: REPO },
        pull_request: { number: 42, head: { sha: SHA_1 } },
        comment: { id: 500, created_at: T0, updated_at: "2026-12-26T16:07:00.000Z" },
      }),
      mustNormalize("del-rel-add", "release", {
        action: "published",
        repository: { full_name: REPO },
        release: { id: 77, tag_name: "v9.9.9", updated_at: T0, published_at: T0 },
      }),
      mustNormalize("del-rel-del", "release", {
        action: "deleted",
        repository: { full_name: REPO },
        release: { id: 77, tag_name: "v9.9.9", updated_at: "2026-12-26T16:07:00.000Z" },
      }),
    ]);
    expect(Object.hasOwn(deletedCommentAndRelease.pullRequests["42"]?.comments ?? {}, "rc:500")).toBe(false);
    expect(Object.hasOwn(deletedCommentAndRelease.releases, "77")).toBe(false);

    const statusTie = reduceRepoState(deletedCommentAndRelease, [
      mustNormalize("del-st-term", "status", {
        repository: { full_name: REPO },
        sha: SHA_1,
        context: "gate",
        state: "error",
        updated_at: T0,
      }),
      mustNormalize("del-st-pend", "status", {
        repository: { full_name: REPO },
        sha: SHA_1,
        context: "gate",
        state: "pending",
        updated_at: T0,
      }),
    ]);
    expect(evaluatePredicate(statusTie, { kind: "status", ref: SHA_1, context: "gate" }, T0_MS)).toMatchObject({
      status: "terminal",
      output: { verdict: "CI_FAILED" },
    });

    expect(evaluatePredicate(statusTie, { kind: "pr_label", prNumber: 42, label: "missing", mode: "absent" }, T0_MS)).toMatchObject({
      status: "terminal",
      output: { verdict: "LABEL_MATCHED" },
    });
    expect(evaluatePredicate(statusTie, { kind: "pr_label", prNumber: 42, label: "missing", mode: "present" }, T0_MS).status).toBe("pending");
    expect(evaluatePredicate(statusTie, { kind: "issue", issueNumber: 9, mode: "label", label: "done" }, T0_MS)).toMatchObject({
      status: "terminal",
      output: { verdict: "LABEL_MATCHED" },
    });
    expect(evaluatePredicate(statusTie, { kind: "issue", issueNumber: 9, mode: "closed" }, T0_MS)).toMatchObject({
      status: "terminal",
      output: { verdict: "EVENT_MATCHED", exitCode: EXIT_CODE.MATCH },
    });
    expect(evaluatePredicate(statusTie, { kind: "event", eventType: "nonexistent" }, T0_MS).status).toBe("pending");
    expect(evaluatePredicate(statusTie, { kind: "event", eventType: "release", sinceSeq: 999 }, T0_MS).status).toBe("pending");

    const deployMissingPr = evaluatePredicate(
      statusTie,
      { kind: "deploy", environment: "staging", prNumber: 999 },
      T0_MS,
    );
    expect(deployMissingPr.status === "pending" ? deployMissingPr.reason : "").toBe("PR_NOT_FOUND");

    const openPrState = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 55,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
        },
        {
          number: 56,
          state: "CLOSED",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_2,
          labels: [],
          updatedAt: T0,
        },
      ],
    });
    expect(evaluatePredicate(openPrState, { kind: "pr_closed", prNumber: 55 }, T0_MS).status).toBe("pending");
    expect(evaluatePredicate(openPrState, { kind: "pr_closed", prNumber: 56 }, T0_MS)).toMatchObject({
      status: "terminal",
      output: { verdict: "CLOSED_UNMERGED" },
    });

    const deployStates = reduceRepoState(openPrState, [
      mustNormalize("del-dep-fail", "deployment_status", {
        action: "created",
        repository: { full_name: REPO },
        deployment: { id: 10, environment: "staging", sha: SHA_1 },
        deployment_status: { state: "failure", environment: "staging", updated_at: T0 },
      }),
      mustNormalize("del-dep-prog", "deployment_status", {
        action: "created",
        repository: { full_name: REPO },
        deployment: { id: 11, environment: "qa", sha: SHA_1 },
        deployment_status: { state: "in_progress", environment: "qa", updated_at: T0 },
      }),
      mustNormalize("del-ic-add", "issue_comment", {
        action: "created",
        repository: { full_name: REPO },
        issue: { number: 8 },
        comment: { id: 1, created_at: T0, updated_at: T0, body: "<!-- m -->" },
      }),
      mustNormalize("del-ic-del", "issue_comment", {
        action: "deleted",
        repository: { full_name: REPO },
        issue: { number: 8 },
        comment: { id: 1, created_at: T0, updated_at: "2026-12-26T16:01:00.000Z" },
      }),
    ]);
    expect(evaluatePredicate(deployStates, { kind: "deploy", environment: "staging", prNumber: 55 }, T0_MS)).toMatchObject({
      status: "terminal",
      output: { verdict: "CI_FAILED" },
    });
    expect(evaluatePredicate(deployStates, { kind: "deploy", environment: "staging", prNumber: 55, sinceSeq: 99 }, T0_MS).status).toBe("pending");
    expect(evaluatePredicate(deployStates, { kind: "deploy", environment: "qa", headSha: SHA_1 }, T0_MS).status).toBe("pending");
    expect(Object.hasOwn(deployStates.issues["8"]?.comments ?? {}, "ic:1")).toBe(false);

    const checkNoRegress = reduceRepoState(createRepoState(REPO), [
      mustNormalize("del-cr-done", "check_run", {
        action: "completed",
        repository: { full_name: REPO },
        check_run: {
          id: 50,
          name: "job",
          head_sha: SHA_1,
          status: "completed",
          conclusion: "success",
          run_attempt: 1,
          updated_at: "2026-12-26T16:00:00.000Z",
        },
      }),
      mustNormalize("del-cr-late-ip", "check_run", {
        action: "in_progress",
        repository: { full_name: REPO },
        check_run: {
          id: 50,
          name: "job",
          head_sha: SHA_1,
          status: "in_progress",
          conclusion: null,
          run_attempt: 1,
          updated_at: "2026-12-26T16:05:00.000Z",
        },
      }),
    ]);
    expect(checkNoRegress.checkRuns[`${SHA_1}:50`]?.status).toBe("completed");
    expect(checkNoRegress.checkRuns[`${SHA_1}:50`]?.conclusion).toBe("success");

    const standaloneCancelledVsActive = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 60,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          checkRuns: [
            {
              id: 1,
              name: "lint",
              headSha: SHA_1,
              status: "completed",
              conclusion: "cancelled",
              startedAt: "2026-12-26T16:00:00.000Z",
              completedAt: "2026-12-26T15:00:00.000Z",
              updatedAt: "2026-12-26T15:00:00.000Z",
            },
            {
              id: 2,
              name: "lint",
              headSha: SHA_1,
              status: "completed",
              conclusion: "success",
              startedAt: "2026-12-26T16:00:01.000Z",
              completedAt: "2026-12-26T16:01:00.000Z",
              updatedAt: "2026-12-26T16:01:00.000Z",
            },
          ],
        },
      ],
    });
    expect(evaluatePredicate(standaloneCancelledVsActive, { kind: "pr_ci", prNumber: 60 }, T0_MS)).toMatchObject({
      status: "terminal",
      output: { verdict: "GREEN" },
    });
  });

  it("does not let passing partial job mask a cancelled or failed workflow_run without ignore", () => {
    const cancelledRun = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      workflowRuns: [
        {
          id: 100,
          workflowId: 10,
          name: "Pipeline",
          triggerEvent: "push",
          headSha: SHA_1,
          status: "completed",
          conclusion: "cancelled",
          createdAt: T0,
          updatedAt: T0,
          runAttempt: 1,
        },
      ],
      checkRuns: [
        {
          id: 1,
          name: "job-1",
          headSha: SHA_1,
          status: "completed",
          conclusion: "success",
          workflowRunId: 100,
          updatedAt: T0,
        },
      ],
    });
    expect(evaluatePredicate(cancelledRun, { kind: "run", runId: 100 }, T0_MS + 10_000)).toMatchObject({
      status: "pending",
      reason: "CANCEL_GRACE",
    });
    expect(evaluatePredicate(cancelledRun, { kind: "run", runId: 100 }, T0_MS + 90_001)).toMatchObject({
      status: "terminal",
      output: { verdict: "CI_FAILED" },
    });

    const failedRun = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      workflowRuns: [
        {
          id: 101,
          workflowId: 10,
          name: "Pipeline",
          triggerEvent: "push",
          headSha: SHA_1,
          status: "completed",
          conclusion: "failure",
          createdAt: T0,
          updatedAt: T0,
          runAttempt: 1,
        },
      ],
      checkRuns: [
        {
          id: 2,
          name: "job-1",
          headSha: SHA_1,
          status: "completed",
          conclusion: "success",
          workflowRunId: 101,
          updatedAt: T0,
        },
      ],
    });
    expect(evaluatePredicate(failedRun, { kind: "run", runId: 101 }, T0_MS + 10_000)).toMatchObject({
      status: "terminal",
      output: { verdict: "CI_FAILED" },
    });
  });

  it("decrements un-enumerated snapshot unresolvedThreadsCount when a thread resolves", () => {
    const seeded = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 77,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          unresolvedThreads: 1,
          updatedAt: T0,
          checkRuns: [
            {
              id: 1,
              name: "ci",
              headSha: SHA_1,
              status: "completed",
              conclusion: "success",
              updatedAt: T0,
            },
          ],
        },
      ],
    });
    expect(evaluatePredicate(seeded, { kind: "pr_ready", prNumber: 77 }, T0_MS)).toMatchObject({
      status: "terminal",
      output: { verdict: "THREADS_OPEN", unresolvedThreads: 1 },
    });

    const resolved = applyWebhookEvent(
      seeded,
      mustNormalize("del-unenum-res", "pull_request_review_thread", {
        action: "resolved",
        repository: { full_name: REPO },
        pull_request: { number: 77, head: { sha: SHA_1 } },
        thread: { node_id: "PRRT_unknown_in_snapshot", is_resolved: true, updated_at: T0 },
      }),
    );
    expect(evaluatePredicate(resolved, { kind: "pr_ready", prNumber: 77 }, T0_MS)).toMatchObject({
      status: "terminal",
      output: { verdict: "READY", unresolvedThreads: 0 },
    });
  });

  it("prefers newer startedAt before cancelled tie-breaker while keeping active over cancelled", () => {
    const newerCancelledWinsSecond = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 78,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          checkRuns: [
            {
              id: 1,
              name: "lint",
              headSha: SHA_1,
              status: "completed",
              conclusion: "success",
              startedAt: "2026-12-26T16:00:00.000Z",
              completedAt: "2026-12-26T16:00:10.000Z",
              updatedAt: "2026-12-26T16:00:10.000Z",
            },
            {
              id: 2,
              name: "lint",
              headSha: SHA_1,
              status: "completed",
              conclusion: "cancelled",
              startedAt: "2026-12-26T16:00:05.000Z",
              completedAt: "2026-12-26T16:00:15.000Z",
              updatedAt: "2026-12-26T16:00:15.000Z",
            },
          ],
        },
      ],
    });
    expect(
      evaluatePredicate(newerCancelledWinsSecond, { kind: "pr_ci", prNumber: 78 }, T0_MS + 120_000),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "CI_FAILED" },
    });

    const activeBeatsCancelled = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 79,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          updatedAt: T0,
          checkRuns: [
            {
              id: 1,
              name: "lint",
              headSha: SHA_1,
              status: "completed",
              conclusion: "cancelled",
              startedAt: "2026-12-26T16:00:05.000Z",
              completedAt: "2026-12-26T16:00:10.000Z",
              updatedAt: "2026-12-26T16:00:10.000Z",
            },
            {
              id: 2,
              name: "lint",
              headSha: SHA_1,
              status: "in_progress",
              conclusion: null,
              startedAt: "2026-12-26T16:00:00.000Z",
              updatedAt: "2026-12-26T16:00:15.000Z",
            },
          ],
        },
      ],
    });
    expect(
      evaluatePredicate(activeBeatsCancelled, { kind: "pr_ci", prNumber: 79 }, T0_MS + 120_000),
    ).toMatchObject({
      status: "pending",
      reason: "CHECKS_PENDING",
    });
  });
});

describe("PR 10 dogfood predicate parity", () => {
  it("normalizes issues webhooks, handles closed/assigned/multi-label predicates, markers, and omits empty headSha", () => {
    const baseState = createRepoState(REPO);
    const assigned = mustNormalize("iss-1", "issues", {
      action: "assigned",
      repository: { full_name: REPO },
      sender: { login: "alice", type: "User" },
      assignee: { login: "bob", type: "User" },
      issue: {
        number: 50,
        state: "open",
        labels: [{ name: "bug" }, { name: "p1" }],
        assignees: [{ login: "bob", type: "User" }],
        body: "<!-- deploy-ready --> details",
        updated_at: "2026-12-26T16:00:00Z",
        html_url: "https://github.com/owner/repo/issues/50",
      },
    });
    expect(assigned.event.prNumbers).toEqual([]);
    expect(assigned.event.marker).toBe("deploy-ready");
    const s1 = applyWebhookEvent(baseState, assigned);

    const assignedMatch = evaluatePredicate(
      s1,
      { kind: "issue", issueNumber: 50, mode: "assigned", assignee: "Bob", sinceSeq: 0 },
      T0_MS,
    );
    expect(assignedMatch).toMatchObject({
      status: "terminal",
      output: { verdict: "EVENT_MATCHED", exitCode: EXIT_CODE.MATCH, reason: "Bob" },
    });
    if (assignedMatch.status === "terminal") {
      expect(assignedMatch.output.headSha).toBeUndefined();
    }

    expect(
      evaluatePredicate(
        s1,
        { kind: "issue", issueNumber: 50, mode: "assigned", excludeAuthor: ["alice"] },
        T0_MS,
      ).status,
    ).toBe("pending");

    expect(
      evaluatePredicate(
        s1,
        { kind: "issue", issueNumber: 50, mode: "assigned", sinceSeq: 1 },
        T0_MS,
      ).status,
    ).toBe("pending");

    expect(
      evaluatePredicate(
        s1,
        { kind: "issue", issueNumber: 50, mode: "label", labels: ["bug", "p1"], labelMode: "present" },
        T0_MS,
      ),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "LABEL_MATCHED", exitCode: EXIT_CODE.MATCH },
    });
    expect(
      evaluatePredicate(
        s1,
        { kind: "issue", issueNumber: 50, mode: "label", labels: ["wontfix"], labelMode: "absent" },
        T0_MS,
      ),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "LABEL_MATCHED", exitCode: EXIT_CODE.MATCH },
    });

    const closed = mustNormalize("iss-2", "issues", {
      action: "closed",
      repository: { full_name: REPO },
      sender: { login: "alice", type: "User" },
      issue: {
        number: 50,
        state: "closed",
        labels: [{ name: "bug" }],
        assignees: [{ login: "bob", type: "User" }],
        updated_at: "2026-12-26T16:01:00Z",
        html_url: "https://github.com/owner/repo/issues/50",
      },
    });
    const s2 = applyWebhookEvent(s1, closed);
    expect(
      evaluatePredicate(s2, { kind: "issue", issueNumber: 50, mode: "closed" }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "EVENT_MATCHED", exitCode: EXIT_CODE.MATCH },
    });
    expect(
      evaluatePredicate(
        s2,
        { kind: "issue", issueNumber: 50, mode: "label", labels: ["p1"], labelMode: "absent" },
        T0_MS,
      ),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "LABEL_MATCHED", exitCode: EXIT_CODE.MATCH },
    });

    // Marker filter accepts both wrapped HTML comment and bare token.
    const commentState = applyWebhookEvent(
      s2,
      mustNormalize("ic-marker", "issue_comment", {
        action: "created",
        repository: { full_name: REPO },
        issue: { number: 50 },
        comment: {
          id: 901,
          user: { login: "reviewer", type: "User" },
          created_at: "2026-12-26T16:02:00Z",
          updated_at: "2026-12-26T16:02:00Z",
          body: "<!-- preview-ready --> ok",
        },
      }),
    );
    expect(
      evaluatePredicate(
        commentState,
        { kind: "issue", issueNumber: 50, mode: "comment", marker: "<!-- preview-ready -->" },
        T0_MS,
      ),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "COMMENTED", exitCode: EXIT_CODE.MATCH },
    });
    expect(
      evaluatePredicate(
        commentState,
        { kind: "issue", issueNumber: 50, mode: "comment", marker: "preview-ready" },
        T0_MS,
      ),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "COMMENTED", exitCode: EXIT_CODE.MATCH },
    });
  });

  it("supports multi-PR, allowThreads, headSha/followHead, failFast, until=complete, runAttempt, and env-less deploy", () => {
    const state = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 10,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_1,
          labels: [],
          unresolvedThreads: 2,
          updatedAt: T0,
          checkRuns: [
            {
              id: 1,
              name: "build",
              headSha: SHA_1,
              status: "completed",
              conclusion: "success",
              updatedAt: T0,
            },
          ],
        },
        {
          number: 11,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_2,
          labels: [],
          updatedAt: T0,
          checkRuns: [
            {
              id: 2,
              name: "lint",
              headSha: SHA_2,
              status: "completed",
              conclusion: "failure",
              updatedAt: T0,
            },
            {
              id: 3,
              name: "e2e",
              headSha: SHA_2,
              status: "in_progress",
              conclusion: null,
              updatedAt: T0,
            },
          ],
        },
      ],
      workflowRuns: [
        {
          id: 500,
          name: "CI",
          triggerEvent: "push",
          headSha: SHA_1,
          status: "completed",
          conclusion: "success",
          createdAt: T0,
          updatedAt: T0,
          runAttempt: 2,
        },
      ],
      deployments: [
        {
          id: 800,
          environment: "canary",
          headSha: SHA_1,
          state: "success",
          updatedAt: T0,
        },
      ],
    });

    // allowThreads permits READY while still reporting unresolvedThreads count.
    expect(
      evaluatePredicate(state, { kind: "pr_ready", prNumber: 10, allowThreads: true }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "READY", exitCode: EXIT_CODE.MATCH, unresolvedThreads: 2 },
    });
    expect(
      evaluatePredicate(state, { kind: "pr_ready", prNumber: 10 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "THREADS_OPEN", exitCode: EXIT_CODE.BLOCKED, unresolvedThreads: 2 },
    });

    // headSha pinning returns SUPERSEDED unless followHead is true.
    expect(
      evaluatePredicate(state, { kind: "pr_ci", prNumber: 10, headSha: SHA_2 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "SUPERSEDED", exitCode: EXIT_CODE.SUPERSEDED, headSha: SHA_1 },
    });
    expect(
      evaluatePredicate(
        state,
        { kind: "pr_ci", prNumber: 10, headSha: SHA_2, followHead: true },
        T0_MS,
      ),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "GREEN", exitCode: EXIT_CODE.MATCH, headSha: SHA_1 },
    });

    // failFast short-circuits on failure while e2e is still in_progress; until=complete waits.
    expect(
      evaluatePredicate(state, { kind: "pr_ci", prNumber: 11, failFast: true }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "CI_FAILED", exitCode: EXIT_CODE.NEGATIVE_VERDICT, failingChecks: ["lint"] },
    });
    expect(
      evaluatePredicate(state, { kind: "pr_ci", prNumber: 11, until: "complete" }, T0_MS),
    ).toMatchObject({
      status: "pending",
      reason: "CHECKS_PENDING",
    });

    // Multi-PR short-circuits immediately when one PR fails with failFast.
    expect(
      evaluatePredicate(
        state,
        { kind: "pr_ci", prNumber: 10, prNumbers: [11], failFast: true },
        T0_MS,
      ),
    ).toMatchObject({
      status: "terminal",
      output: {
        verdict: "CI_FAILED",
        exitCode: EXIT_CODE.NEGATIVE_VERDICT,
        target: "pr#11:ci",
      },
    });

    // Multi-PR returns positive only when all PRs succeed.
    const allGreenState = applyWebhookEvent(
      state,
      mustNormalize("cr-fixed-1", "check_run", {
        action: "completed",
        repository: { full_name: REPO },
        check_run: {
          id: 2,
          name: "lint",
          head_sha: SHA_2,
          status: "completed",
          conclusion: "success",
          updated_at: "2026-12-26T16:05:00Z",
        },
      }),
    );
    const allGreen2 = applyWebhookEvent(
      allGreenState,
      mustNormalize("cr-fixed-2", "check_run", {
        action: "completed",
        repository: { full_name: REPO },
        check_run: {
          id: 3,
          name: "e2e",
          head_sha: SHA_2,
          status: "completed",
          conclusion: "success",
          updated_at: "2026-12-26T16:05:00Z",
        },
      }),
    );
    expect(
      evaluatePredicate(
        allGreen2,
        { kind: "pr_ci", prNumber: 10, prNumbers: [11], until: "complete" },
        T0_MS,
      ),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "COMPLETE", exitCode: EXIT_CODE.MATCH, target: "pr#10,pr#11:ci" },
    });

    // runAttempt handling: < pending, == matches, > superseded.
    expect(
      evaluatePredicate(state, { kind: "run", runId: 500, runAttempt: 3 }, T0_MS),
    ).toMatchObject({ status: "pending", reason: "AWAITING_RUN_ATTEMPT" });
    expect(
      evaluatePredicate(state, { kind: "run", runId: 500, runAttempt: 2 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "COMPLETE", exitCode: EXIT_CODE.MATCH },
    });
    expect(
      evaluatePredicate(state, { kind: "run", runId: 500, runAttempt: 1 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "SUPERSEDED", exitCode: EXIT_CODE.SUPERSEDED },
    });

    // deploy without environment matches across all environments.
    expect(
      evaluatePredicate(state, { kind: "deploy", headSha: SHA_1 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "DEPLOYED", exitCode: EXIT_CODE.MATCH, target: "deploy" },
    });
  });

  it("keeps placeholder IssueRecord/PullRequestRecord pending, avoids updatedAt poisoning, and filters pendingDeployments by since", () => {
    // 1. issue_comment creates a placeholder IssueRecord (isPlaceholder: true, epoch updatedAt).
    const base = createRepoState(REPO);
    const withIssueComment = applyWebhookEvent(
      base,
      mustNormalize("ic-placeholder", "issue_comment", {
        action: "created",
        repository: { full_name: REPO },
        issue: { number: 301 },
        comment: {
          id: 1001,
          user: { login: "alice", type: "User" },
          created_at: "2026-12-26T18:00:00Z",
          updated_at: "2026-12-26T18:00:00Z",
          body: "hello",
        },
      }),
    );
    expect(withIssueComment.issues["301"]?.isPlaceholder).toBe(true);
    expect(
      evaluatePredicate(
        withIssueComment,
        { kind: "issue", issueNumber: 301, mode: "label", labels: ["bug"], labelMode: "absent" },
        T0_MS,
      ),
    ).toMatchObject({ status: "pending", reason: "AWAITING_ISSUE_STATE" });
    expect(
      evaluatePredicate(withIssueComment, { kind: "issue", issueNumber: 301, mode: "closed" }, T0_MS),
    ).toMatchObject({ status: "pending", reason: "AWAITING_ISSUE_STATE" });
    expect(
      evaluatePredicate(withIssueComment, { kind: "issue", issueNumber: 301, mode: "assigned" }, T0_MS),
    ).toMatchObject({ status: "pending", reason: "AWAITING_ISSUE_STATE" });
    expect(
      evaluatePredicate(withIssueComment, { kind: "issue", issueNumber: 301, mode: "state", state: "OPEN" }, T0_MS),
    ).toMatchObject({ status: "pending", reason: "AWAITING_ISSUE_STATE" });

    // An older issues webhook still replaces the placeholder unconditionally and clears isPlaceholder.
    const hydratedIssue = applyWebhookEvent(
      withIssueComment,
      mustNormalize("iss-hydrate", "issues", {
        action: "opened",
        repository: { full_name: REPO },
        issue: {
          number: 301,
          state: "open",
          labels: [],
          assignees: [],
          updated_at: "2026-12-26T17:00:00Z",
        },
      }),
    );
    expect(hydratedIssue.issues["301"]?.isPlaceholder).toBe(false);
    expect(hydratedIssue.issues["301"]?.updatedAt).toBe("2026-12-26T17:00:00.000Z");

    // A subsequent issue_comment must NOT overwrite existing IssueRecord.updatedAt.
    const afterSecondComment = applyWebhookEvent(
      hydratedIssue,
      mustNormalize("ic-no-poison", "issue_comment", {
        action: "created",
        repository: { full_name: REPO },
        issue: { number: 301 },
        comment: {
          id: 1002,
          user: { login: "bob", type: "User" },
          created_at: "2026-12-26T19:00:00Z",
          updated_at: "2026-12-26T19:00:00Z",
          body: "later comment",
        },
      }),
    );
    expect(afterSecondComment.issues["301"]?.updatedAt).toBe("2026-12-26T17:00:00.000Z");
    expect(
      evaluatePredicate(
        afterSecondComment,
        { kind: "issue", issueNumber: 301, mode: "label", labels: ["bug"], labelMode: "absent" },
        T0_MS,
      ),
    ).toMatchObject({ status: "terminal", output: { verdict: "LABEL_MATCHED" } });

    // 2. Placeholder PullRequestRecord with pr_label mode: "absent" returns pending.
    const withPrPlaceholder = applyWebhookEvent(
      base,
      mustNormalize("ic-pr-placeholder", "issue_comment", {
        action: "created",
        repository: { full_name: REPO },
        issue: { number: 404, pull_request: { url: "https://github.com/owner/repo/pull/404" } },
        comment: {
          id: 2001,
          user: { login: "alice", type: "User" },
          created_at: "2026-12-26T18:00:00Z",
          updated_at: "2026-12-26T18:00:00Z",
          body: "pr comment",
        },
      }),
    );
    expect(withPrPlaceholder.pullRequests["404"]?.isPlaceholder).toBe(true);
    expect(
      evaluatePredicate(
        withPrPlaceholder,
        { kind: "pr_label", prNumber: 404, label: "blocked", mode: "absent" },
        T0_MS,
      ),
    ).toMatchObject({ status: "pending", reason: "AWAITING_PR_STATE" });

    // 3. deploy pendingDeployments honors target.since timestamp filter.
    const depState = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pendingDeployments: [
        {
          environment: "prod",
          state: "waiting",
          headSha: SHA_1,
          updatedAt: "2026-12-26T15:00:00.000Z",
        },
      ],
    });
    expect(
      evaluatePredicate(
        depState,
        { kind: "deploy", environment: "prod", headSha: SHA_1, since: "2026-12-26T16:00:00.000Z" },
        T0_MS,
      ),
    ).toMatchObject({ status: "pending", reason: "AWAITING_DEPLOYMENT" });
    expect(
      evaluatePredicate(
        depState,
        { kind: "deploy", environment: "prod", headSha: SHA_1, since: "2026-12-26T14:00:00.000Z" },
        T0_MS,
      ),
    ).toMatchObject({ status: "terminal", output: { verdict: "PENDING_DEPLOYMENT" } });
  });

  it("supports glob patterns on status --context", () => {
    const base = createRepoState(REPO);
    expect(
      evaluatePredicate(base, { kind: "status", ref: SHA_1, context: "deploy/*" }, T0_MS),
    ).toMatchObject({ status: "pending", reason: "STATUS_MISSING", pendingChecks: ["deploy/*"] });

    const withPending = reduceRepoState(base, [
      mustNormalize("glob-st-1", "status", {
        repository: { full_name: REPO },
        sha: SHA_1,
        context: "deploy/preview-a",
        state: "success",
        target_url: "https://example.com/a",
        updated_at: "2026-12-26T12:00:00.000Z",
      }),
      mustNormalize("glob-st-2", "status", {
        repository: { full_name: REPO },
        sha: SHA_1,
        context: "deploy/preview-b",
        state: "pending",
        updated_at: "2026-12-26T12:01:00.000Z",
      }),
    ]);
    expect(
      evaluatePredicate(withPending, { kind: "status", ref: SHA_1, context: "deploy/preview-?" }, T0_MS),
    ).toMatchObject({
      status: "pending",
      reason: "STATUS_PENDING",
      pendingChecks: ["deploy/preview-b"],
    });

    const allGreen = applyWebhookEvent(
      withPending,
      mustNormalize("glob-st-3", "status", {
        repository: { full_name: REPO },
        sha: SHA_1,
        context: "deploy/preview-b",
        state: "success",
        target_url: "https://example.com/b",
        updated_at: "2026-12-26T12:02:00.000Z",
      }),
    );
    expect(
      evaluatePredicate(allGreen, { kind: "status", ref: SHA_1, context: "deploy/preview-?" }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: {
        verdict: "GREEN",
        exitCode: 0,
        headSha: SHA_1,
        reason: "success",
        url: "https://example.com/b",
      },
    });

    const withFailures = reduceRepoState(allGreen, [
      mustNormalize("glob-st-4", "status", {
        repository: { full_name: REPO },
        sha: SHA_1,
        context: "deploy/preview-a",
        state: "failure",
        target_url: "https://example.com/fail-a",
        updated_at: "2026-12-26T12:03:00.000Z",
      }),
      mustNormalize("glob-st-5", "status", {
        repository: { full_name: REPO },
        sha: SHA_1,
        context: "deploy/preview-c",
        state: "error",
        target_url: "https://example.com/err-c",
        updated_at: "2026-12-26T12:04:00.000Z",
      }),
      mustNormalize("glob-st-6", "status", {
        repository: { full_name: REPO },
        sha: SHA_1,
        context: "lint/check",
        state: "success",
        updated_at: "2026-12-26T12:05:00.000Z",
      }),
    ]);
    const failRes = evaluatePredicate(
      withFailures,
      { kind: "status", ref: SHA_1, context: "deploy/*" },
      T0_MS,
    );
    expect(failRes.status).toBe("terminal");
    if (failRes.status === "terminal") {
      expect(failRes.output.verdict).toBe("CI_FAILED");
      expect(failRes.output.exitCode).toBe(1);
      expect(failRes.output.headSha).toBe(SHA_1);
      expect(failRes.output.reason).toBe("error");
      expect(failRes.output.url).toBe("https://example.com/err-c");
      expect([...failRes.output.failingChecks].sort()).toEqual([
        "deploy/preview-a",
        "deploy/preview-c",
      ]);
    }
  });

  it("returns PENDING_DEPLOYMENT on deployment_status waiting and pull_request.mergeable_state waiting", () => {
    const readyBase = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 88,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          mergeableState: "clean",
          headSha: SHA_1,
          labels: [],
          unresolvedThreads: 0,
          updatedAt: "2026-12-26T12:00:00.000Z",
          checkRuns: [
            {
              id: 8801,
              name: "ci",
              headSha: SHA_1,
              status: "completed",
              conclusion: "success",
              updatedAt: "2026-12-26T12:00:00.000Z",
            },
          ],
        },
      ],
    });

    // 1. deployment_status waiting -> PENDING_DEPLOYMENT (3), then success -> READY (0).
    const depWaiting = applyWebhookEvent(
      readyBase,
      mustNormalize("dep-wait-1", "deployment_status", {
        repository: { full_name: REPO },
        deployment: { id: 901, sha: SHA_1, environment: "production" },
        deployment_status: {
          state: "waiting",
          environment: "production",
          updated_at: "2026-12-26T12:01:00.000Z",
        },
      }),
    );
    expect(
      evaluatePredicate(depWaiting, { kind: "pr_ready", prNumber: 88 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: {
        verdict: "PENDING_DEPLOYMENT",
        exitCode: 3,
        pendingChecks: ["production"],
      },
    });

    const depSucceeded = applyWebhookEvent(
      depWaiting,
      mustNormalize("dep-ok-1", "deployment_status", {
        repository: { full_name: REPO },
        deployment: { id: 901, sha: SHA_1, environment: "production" },
        deployment_status: {
          state: "success",
          environment: "production",
          updated_at: "2026-12-26T12:02:00.000Z",
        },
      }),
    );
    expect(
      evaluatePredicate(depSucceeded, { kind: "pr_ready", prNumber: 88 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "READY", exitCode: 0 },
    });

    // deployment_status waiting cleared by deployment_protection_rule approved.
    const depApproved = applyWebhookEvent(
      depWaiting,
      mustNormalize("dep-rule-ok", "deployment_protection_rule", {
        action: "approved",
        repository: { full_name: REPO },
        environment: "production",
        deployment: { id: 901, sha: SHA_1 },
        updated_at: "2026-12-26T12:02:00.000Z",
      }),
    );
    expect(
      evaluatePredicate(depApproved, { kind: "pr_ready", prNumber: 88 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "READY", exitCode: 0 },
    });

    // 2. pull_request.mergeable_state === "waiting" -> PENDING_DEPLOYMENT (3).
    const prWaiting = applyWebhookEvent(
      readyBase,
      mustNormalize("pr-ms-wait", "pull_request", {
        action: "synchronize",
        number: 88,
        repository: { full_name: REPO },
        pull_request: {
          number: 88,
          state: "open",
          draft: false,
          merged: false,
          mergeable: true,
          mergeable_state: "waiting",
          head: { sha: SHA_1 },
          base: { ref: "main" },
          labels: [],
          updated_at: "2026-12-26T12:05:00.000Z",
        },
      }),
    );
    expect(
      evaluatePredicate(prWaiting, { kind: "pr_ready", prNumber: 88 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "PENDING_DEPLOYMENT", exitCode: 3 },
    });

    // Cleared by pull_request.mergeable_state === "clean".
    const prClean = applyWebhookEvent(
      prWaiting,
      mustNormalize("pr-ms-clean", "pull_request", {
        action: "edited",
        number: 88,
        repository: { full_name: REPO },
        pull_request: {
          number: 88,
          state: "open",
          draft: false,
          merged: false,
          mergeable: true,
          mergeable_state: "clean",
          head: { sha: SHA_1 },
          base: { ref: "main" },
          labels: [],
          updated_at: "2026-12-26T12:06:00.000Z",
        },
      }),
    );
    expect(
      evaluatePredicate(prClean, { kind: "pr_ready", prNumber: 88 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "READY", exitCode: 0 },
    });

    // Separately cleared by a newer deployment_status success on pr.headSha (updatedAt >= pr.updatedAt).
    const prClearedByDep = applyWebhookEvent(
      prWaiting,
      mustNormalize("dep-clears-ms", "deployment_status", {
        repository: { full_name: REPO },
        deployment: { id: 902, sha: SHA_1, environment: "production" },
        deployment_status: {
          state: "success",
          environment: "production",
          updated_at: "2026-12-26T12:05:00.000Z",
        },
      }),
    );
    expect(
      evaluatePredicate(prClearedByDep, { kind: "pr_ready", prNumber: 88 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "READY", exitCode: 0 },
    });

    // Non-progressed states (inactive, pending, queued) do NOT clear mergeableState === "waiting".
    const nonProgressedStates: readonly string[] = ["inactive", "pending", "queued"];
    for (const nonProgressed of nonProgressedStates) {
      const stillWaiting = applyWebhookEvent(
        prWaiting,
        mustNormalize(`dep-nonprog-${nonProgressed}`, "deployment_status", {
          repository: { full_name: REPO },
          deployment: { id: 910, sha: SHA_1, environment: "production" },
          deployment_status: {
            state: nonProgressed,
            environment: "production",
            updated_at: "2026-12-26T12:06:00.000Z",
          },
        }),
      );
      expect(
        evaluatePredicate(stillWaiting, { kind: "pr_ready", prNumber: 88 }, T0_MS),
      ).toMatchObject({
        status: "terminal",
        output: { verdict: "PENDING_DEPLOYMENT", exitCode: 3 },
      });
    }

    // in_progress DOES clear mergeableState === "waiting".
    const prClearedByInProgress = applyWebhookEvent(
      prWaiting,
      mustNormalize("dep-inprog-clears-ms", "deployment_status", {
        repository: { full_name: REPO },
        deployment: { id: 911, sha: SHA_1, environment: "production" },
        deployment_status: {
          state: "in_progress",
          environment: "production",
          updated_at: "2026-12-26T12:06:00.000Z",
        },
      }),
    );
    expect(
      evaluatePredicate(prClearedByInProgress, { kind: "pr_ready", prNumber: 88 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "READY", exitCode: 0 },
    });

    // Snapshot-seeded deployment with state: "waiting" and omitted isPendingProtection
    // defaults to isPendingProtection: true and triggers PENDING_DEPLOYMENT on pr_ready and deploy.
    const snapshotWaiting = createRepoState(REPO, {
      repo: REPO,
      capturedAt: T0,
      pullRequests: [
        {
          number: 89,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          mergeableState: "clean",
          headSha: SHA_1,
          labels: [],
          unresolvedThreads: 0,
          updatedAt: "2026-12-26T12:00:00.000Z",
        },
      ],
      deployments: [
        {
          id: 920,
          environment: "production",
          headSha: SHA_1,
          state: "waiting",
          updatedAt: "2026-12-26T12:01:00.000Z",
        },
      ],
    });
    expect(snapshotWaiting.deployments["production:920"]?.isPendingProtection).toBe(true);
    expect(
      evaluatePredicate(snapshotWaiting, { kind: "pr_ready", prNumber: 89 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "PENDING_DEPLOYMENT", exitCode: 3, pendingChecks: ["production"] },
    });
    expect(
      evaluatePredicate(
        snapshotWaiting,
        { kind: "deploy", environment: "production", headSha: SHA_1 },
        T0_MS,
      ),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "PENDING_DEPLOYMENT", exitCode: 3, pendingChecks: ["production"] },
    });

    // Out-of-order deployment_status waiting older than deployment_protection_rule approved
    // must NOT re-arm PENDING_DEPLOYMENT.
    const outOfOrderWaiting = applyWebhookEvent(
      depApproved,
      mustNormalize("dep-wait-stale", "deployment_status", {
        repository: { full_name: REPO },
        deployment: { id: 901, sha: SHA_1, environment: "production" },
        deployment_status: {
          state: "waiting",
          environment: "production",
          updated_at: "2026-12-26T12:01:30.000Z",
        },
      }),
    );
    expect(outOfOrderWaiting.deployments["production:901"]?.isPendingProtection).toBe(false);
    expect(outOfOrderWaiting.deployments["production:901"]?.protectionResolvedAt).toBe(
      depApproved.deployments["production:901"]?.protectionResolvedAt,
    );
    expect(
      evaluatePredicate(outOfOrderWaiting, { kind: "pr_ready", prNumber: 88 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "READY", exitCode: 0 },
    });

    // A late deployment_protection_rule approval/rejection for an older waiting deployment
    // (id: 901, T1) at T3 > T2 must NOT overtake a newer success deployment (id: 902, T2).
    const olderWaitingThenNewerSuccess = reduceRepoState(readyBase, [
      mustNormalize("dep-old-wait", "deployment_status", {
        repository: { full_name: REPO },
        deployment: { id: 901, sha: SHA_1, environment: "production" },
        deployment_status: {
          state: "waiting",
          environment: "production",
          updated_at: "2026-12-26T12:01:00.000Z",
        },
      }),
      mustNormalize("dep-new-success", "deployment_status", {
        repository: { full_name: REPO },
        deployment: { id: 902, sha: SHA_1, environment: "production" },
        deployment_status: {
          state: "success",
          environment: "production",
          updated_at: "2026-12-26T12:05:00.000Z",
        },
      }),
    ]);
    const lateRuleRes = normalizeGitHubWebhook({
      deliveryId: "dep-late-reject",
      event: "deployment_protection_rule",
      receivedAt: "2026-12-26T12:10:00.000Z",
      payload: {
        action: "rejected",
        repository: { full_name: REPO },
        environment: "production",
        deployment: { id: 901, sha: SHA_1 },
      },
    });
    if (!lateRuleRes.ok) {
      throw new Error("expected normalized late deployment_protection_rule");
    }
    const afterLateRule = applyWebhookEvent(olderWaitingThenNewerSuccess, lateRuleRes.record);
    expect(afterLateRule.deployments["production:901"]?.updatedAt).toBe(
      "2026-12-26T12:01:00.000Z",
    );
    expect(afterLateRule.deployments["production:901"]?.protectionResolvedAt).toBe(
      "2026-12-26T12:10:00.000Z",
    );
    expect(
      evaluatePredicate(
        afterLateRule,
        { kind: "deploy", environment: "production", headSha: SHA_1 },
        T0_MS,
      ),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "DEPLOYED", exitCode: 0 },
    });
    expect(
      evaluatePredicate(afterLateRule, { kind: "pr_ready", prNumber: 88 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "READY", exitCode: 0 },
    });

    // Same-second out-of-order deployment_protection_rule(requested) for the SAME id: 901
    // at T == protectionResolvedAt MUST be suppressed.
    const sameSecondReq901 = normalizeGitHubWebhook({
      deliveryId: "dep-same-sec-req-901",
      event: "deployment_protection_rule",
      receivedAt: "2026-12-26T12:10:00.000Z",
      payload: {
        action: "requested",
        repository: { full_name: REPO },
        environment: "production",
        deployment: { id: 901, sha: SHA_1 },
      },
    });
    if (!sameSecondReq901.ok) {
      throw new Error("expected normalized same-second requested 901");
    }
    const afterSameSecReq901 = applyWebhookEvent(afterLateRule, sameSecondReq901.record);
    expect(Object.keys(afterSameSecReq901.pendingDeployments)).toEqual([]);
    expect(
      evaluatePredicate(afterSameSecReq901, { kind: "pr_ready", prNumber: 88 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "READY", exitCode: 0 },
    });

    // A late protectionResolvedAt on id: 901 at T3 MUST NOT suppress a genuine
    // deployment_protection_rule(requested) for a different deployment id: 902 at T2 < T3.
    const lateRuleOnly901Res = normalizeGitHubWebhook({
      deliveryId: "dep-late-reject-only-901",
      event: "deployment_protection_rule",
      receivedAt: "2026-12-26T12:10:00.000Z",
      payload: {
        action: "rejected",
        repository: { full_name: REPO },
        environment: "production",
        deployment: { id: 901, sha: SHA_1 },
      },
    });
    const req902Res = normalizeGitHubWebhook({
      deliveryId: "dep-req-902",
      event: "deployment_protection_rule",
      receivedAt: "2026-12-26T12:04:00.000Z",
      payload: {
        action: "requested",
        repository: { full_name: REPO },
        environment: "production",
        deployment: { id: 902, sha: SHA_1 },
      },
    });
    if (!lateRuleOnly901Res.ok || !req902Res.ok) {
      throw new Error("expected normalized deployment_protection_rule events");
    }
    const only901Waiting = applyWebhookEvent(
      readyBase,
      mustNormalize("dep-only-901-wait", "deployment_status", {
        repository: { full_name: REPO },
        deployment: { id: 901, sha: SHA_1, environment: "production" },
        deployment_status: {
          state: "waiting",
          environment: "production",
          updated_at: "2026-12-26T12:01:00.000Z",
        },
      }),
    );
    const after901RejectedThen902Requested = applyWebhookEvent(
      applyWebhookEvent(only901Waiting, lateRuleOnly901Res.record),
      req902Res.record,
    );
    expect(Object.keys(after901RejectedThen902Requested.pendingDeployments)).toContain(
      "dep:902:production",
    );
    expect(
      evaluatePredicate(
        after901RejectedThen902Requested,
        { kind: "pr_ready", prNumber: 88 },
        T0_MS,
      ),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "PENDING_DEPLOYMENT", exitCode: 3, pendingChecks: ["production"] },
    });

    // Same-second waiting (id: 900, seq: 1) + success (id: 901, seq: 2) tie-breaks identically
    // across deploy (DEPLOYED) and pr_ready (READY).
    const sameSecondDeps = reduceRepoState(readyBase, [
      mustNormalize("dep-tie-wait", "deployment_status", {
        repository: { full_name: REPO },
        deployment: { id: 900, sha: SHA_1, environment: "production" },
        deployment_status: {
          state: "waiting",
          environment: "production",
          updated_at: "2026-12-26T12:10:00.000Z",
        },
      }),
      mustNormalize("dep-tie-ok", "deployment_status", {
        repository: { full_name: REPO },
        deployment: { id: 901, sha: SHA_1, environment: "production" },
        deployment_status: {
          state: "success",
          environment: "production",
          updated_at: "2026-12-26T12:10:00.000Z",
        },
      }),
    ]);
    expect(
      evaluatePredicate(
        sameSecondDeps,
        { kind: "deploy", environment: "production", headSha: SHA_1 },
        T0_MS,
      ),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "DEPLOYED", exitCode: 0 },
    });
    expect(
      evaluatePredicate(sameSecondDeps, { kind: "pr_ready", prNumber: 88 }, T0_MS),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "READY", exitCode: 0 },
    });
  });

  it("enforces quiet silence windows with armedAtMs baseline, activity resets, excludeAuthor, and multi-stream requirements", () => {
    const oldCommentIso = new Date(T0_MS - 7 * 24 * 60 * 60 * 1000).toISOString();
    const armedAtMs = T0_MS;
    const base = reduceRepoState(createRepoState(REPO), [
      mustNormalize("q-pr", "pull_request", {
        action: "opened",
        repository: { full_name: REPO },
        pull_request: {
          number: 91,
          state: "open",
          draft: false,
          merged: false,
          mergeable: true,
          head: { sha: SHA_1, ref: "feat/quiet" },
          base: { ref: "main" },
          labels: [],
          updated_at: oldCommentIso,
          html_url: "https://github.com/acme/widgets/pull/91",
        },
      }, oldCommentIso),
      mustNormalize("q-old-comment", "issue_comment", {
        action: "created",
        repository: { full_name: REPO },
        sender: { login: "alice", type: "User" },
        issue: {
          number: 91,
          pull_request: { url: "https://api.github.com/repos/acme/widgets/pulls/91" },
        },
        comment: {
          id: 5001,
          user: { login: "alice", type: "User" },
          created_at: oldCommentIso,
          updated_at: oldCommentIso,
          body: "old comment",
        },
      }, oldCommentIso),
      mustNormalize("q-check-ok", "check_run", {
        action: "completed",
        repository: { full_name: REPO },
        check_run: {
          id: 9101,
          name: "ci/build",
          head_sha: SHA_1,
          status: "completed",
          conclusion: "success",
          updated_at: oldCommentIso,
          completed_at: oldCommentIso,
          pull_requests: [{ number: 91 }],
        },
      }, oldCommentIso),
    ]);

    // Armed baseline: even with week-old comment, quiet 120s must wait until armedAtMs + 120s.
    expect(
      evaluatePredicate(
        base,
        { kind: "pr_quiet", prNumber: 91, quiet: [{ stream: "comments", seconds: 120 }] },
        armedAtMs + 30_000,
        { armedAtMs },
      ),
    ).toMatchObject({
      status: "pending",
      reason: "QUIET_WINDOW_PENDING",
      nextCheckAtMs: armedAtMs + 120_000,
    });

    // Once armedAtMs + 120s elapses with no new activity, emits QUIET exit 0.
    expect(
      evaluatePredicate(
        base,
        { kind: "pr_quiet", prNumber: 91, quiet: [{ stream: "comments", seconds: 120 }] },
        armedAtMs + 120_000,
        { armedAtMs },
      ),
    ).toMatchObject({
      status: "terminal",
      output: {
        verdict: "QUIET",
        exitCode: 0,
        target: "pr#91:quiet",
        reason: "QUIET_WINDOW_ELAPSED",
      },
    });

    // Excluded bot comment does not reset the clock; human review resets review stream.
    const botIso = new Date(armedAtMs + 100_000).toISOString();
    const withBotComment = applyWebhookEvent(
      base,
      mustNormalize("q-bot-comment", "issue_comment", {
        action: "created",
        repository: { full_name: REPO },
        sender: { login: "dependabot[bot]", type: "Bot" },
        issue: {
          number: 91,
          pull_request: { url: "https://api.github.com/repos/acme/widgets/pulls/91" },
        },
        comment: {
          id: 5002,
          user: { login: "dependabot[bot]", type: "Bot" },
          created_at: botIso,
          updated_at: botIso,
          body: "bot bump",
        },
      }, botIso),
    );
    expect(
      evaluatePredicate(
        withBotComment,
        {
          kind: "pr_quiet",
          prNumber: 91,
          quiet: [{ stream: "comments", seconds: 120 }],
          excludeAuthor: ["dependabot[bot]"],
        },
        armedAtMs + 120_000,
        { armedAtMs },
      ),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "QUIET", exitCode: 0 },
    });

    const revIso = new Date(armedAtMs + 60_000).toISOString();
    const withReview = applyWebhookEvent(
      withBotComment,
      mustNormalize("q-review", "pull_request_review", {
        action: "submitted",
        repository: { full_name: REPO },
        sender: { login: "bob", type: "User" },
        pull_request: { number: 91, head: { sha: SHA_1 } },
        review: {
          id: 7701,
          user: { login: "bob", type: "User" },
          state: "commented",
          submitted_at: revIso,
          commit_id: SHA_1,
        },
      }, revIso),
    );

    // Multi-stream: review stream resets deadline to revIso + 120s even though comments stream is quiet.
    expect(
      evaluatePredicate(
        withReview,
        {
          kind: "pr_ready",
          prNumber: 91,
          quiet: [
            { stream: "comments", seconds: 120 },
            { stream: "review", seconds: 120 },
          ],
          excludeAuthor: ["dependabot[bot]"],
        },
        armedAtMs + 150_000,
        { armedAtMs },
      ),
    ).toMatchObject({
      status: "pending",
      reason: "QUIET_WINDOW_PENDING",
      nextCheckAtMs: armedAtMs + 180_000,
    });

    // All quiet after review deadline -> pr_ready returns READY.
    expect(
      evaluatePredicate(
        withReview,
        {
          kind: "pr_ready",
          prNumber: 91,
          quiet: [
            { stream: "comments", seconds: 120 },
            { stream: "review", seconds: 120 },
          ],
          excludeAuthor: ["dependabot[bot]"],
        },
        armedAtMs + 180_000,
        { armedAtMs },
      ),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "READY", exitCode: 0 },
    });

    // Stateless evaluation (no armedAtMs) uses latest check activity for checks stream.
    const checkIso = new Date(armedAtMs + 200_000).toISOString();
    const withCheckEvent = applyWebhookEvent(
      withReview,
      mustNormalize("q-check-new", "check_run", {
        action: "completed",
        repository: { full_name: REPO },
        check_run: {
          id: 9102,
          name: "ci/lint",
          head_sha: SHA_1,
          status: "completed",
          conclusion: "success",
          app: { slug: "github-actions" },
          started_at: checkIso,
          completed_at: checkIso,
          updated_at: checkIso,
          pull_requests: [{ number: 91 }],
        },
      }, checkIso),
    );
    expect(
      evaluatePredicate(
        withCheckEvent,
        { kind: "pr_quiet", prNumber: 91, quiet: [{ stream: "checks", seconds: 60 }] },
        armedAtMs + 230_000,
      ),
    ).toMatchObject({
      status: "pending",
      reason: "QUIET_WINDOW_PENDING",
      nextCheckAtMs: armedAtMs + 260_000,
    });
    expect(
      evaluatePredicate(
        withCheckEvent,
        { kind: "pr_quiet", prNumber: 91, quiet: [{ stream: "all", seconds: 60 }] },
        armedAtMs + 260_000,
      ),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "QUIET", exitCode: 0 },
    });
  });

  it("emits attempt-aware failureHints and nextHint, and populates explainPullRequest even when blocked by conflicts", () => {
    const attempt1Iso = "2026-12-26T16:00:00.000Z";
    const attempt2Iso = "2026-12-26T16:05:00.000Z";
    const state = reduceRepoState(createRepoState(REPO), [
      mustNormalize("fh-pr", "pull_request", {
        action: "opened",
        repository: { full_name: REPO },
        pull_request: {
          number: 92,
          state: "open",
          draft: false,
          merged: false,
          mergeable: true,
          head: { sha: SHA_1, ref: "feat/hints" },
          base: { ref: "main" },
          labels: [],
          updated_at: attempt1Iso,
          html_url: "https://github.com/acme/widgets/pull/92",
        },
      }, attempt1Iso),
      mustNormalize("fh-wf-1", "workflow_run", {
        action: "completed",
        repository: { full_name: REPO },
        workflow_run: {
          id: 2002,
          workflow_id: 10,
          name: "CI",
          event: "pull_request",
          head_sha: SHA_1,
          head_branch: "feat/hints",
          status: "completed",
          conclusion: "failure",
          run_attempt: 1,
          created_at: attempt1Iso,
          updated_at: attempt1Iso,
          run_started_at: attempt1Iso,
          html_url: "https://github.com/acme/widgets/actions/runs/2002",
        },
      }, attempt1Iso),
      mustNormalize("fh-wf-2", "workflow_run", {
        action: "completed",
        repository: { full_name: REPO },
        workflow_run: {
          id: 2002,
          workflow_id: 10,
          name: "CI",
          event: "pull_request",
          head_sha: SHA_1,
          head_branch: "feat/hints",
          status: "completed",
          conclusion: "failure",
          run_attempt: 2,
          created_at: attempt1Iso,
          updated_at: attempt2Iso,
          run_started_at: attempt2Iso,
          html_url: "https://github.com/acme/widgets/actions/runs/2002",
        },
      }, attempt2Iso),
      mustNormalize("fh-job-a1", "check_run", {
        action: "completed",
        repository: { full_name: REPO },
        check_run: {
          id: 3001,
          name: "unit-tests",
          head_sha: SHA_1,
          status: "completed",
          conclusion: "failure",
          app: { slug: "github-actions" },
          started_at: attempt1Iso,
          completed_at: attempt1Iso,
          updated_at: attempt1Iso,
          html_url: "https://github.com/acme/widgets/actions/runs/2002/job/3001",
          check_suite: { id: 50 },
          pull_requests: [{ number: 92 }],
        },
      }, attempt1Iso),
      mustNormalize("fh-job-a2", "check_run", {
        action: "completed",
        repository: { full_name: REPO },
        check_run: {
          id: 3002,
          name: "unit-tests",
          head_sha: SHA_1,
          status: "completed",
          conclusion: "failure",
          app: { slug: "github-actions" },
          started_at: attempt2Iso,
          completed_at: attempt2Iso,
          updated_at: attempt2Iso,
          html_url: "https://github.com/acme/widgets/actions/runs/2002/job/3002",
          check_suite: { id: 50 },
          pull_requests: [{ number: 92 }],
        },
      }, attempt2Iso),
      mustNormalize("fh-standalone", "check_run", {
        action: "completed",
        repository: { full_name: REPO },
        check_run: {
          id: 4001,
          name: "external-lint",
          head_sha: SHA_1,
          status: "completed",
          conclusion: "failure",
          app: { slug: "lint-bot" },
          started_at: attempt2Iso,
          completed_at: attempt2Iso,
          updated_at: attempt2Iso,
          html_url: "https://github.com/acme/widgets/runs/4001",
          pull_requests: [{ number: 92 }],
        },
      }, attempt2Iso),
      mustNormalize("fh-status", "status", {
        repository: { full_name: REPO },
        sha: SHA_1,
        context: "deploy/preview",
        state: "error",
        target_url: "https://preview.example.com/build/92",
        updated_at: attempt2Iso,
      }, attempt2Iso),
    ]);

    const ciFail = evaluatePredicate(state, { kind: "pr_ci", prNumber: 92 }, T0_MS + 600_000);
    expect(ciFail.status).toBe("terminal");
    if (ciFail.status === "terminal") {
      expect(ciFail.output.verdict).toBe("CI_FAILED");
      expect(ciFail.output.failureHints).toBeDefined();
      const hints = ciFail.output.failureHints ?? [];
      const jobHint = hints.find((h) => h.name === "unit-tests");
      expect(jobHint).toMatchObject({
        kind: "check_run",
        runId: 2002,
        runAttempt: 2,
        checkRunId: 3002,
        appSlug: "github-actions",
        logCommand: `gh run view 2002 --repo ${REPO} --attempt 2 --log-failed`,
      });
      expect(hints.some((h) => h.checkRunId === 3001)).toBe(false);
      const standaloneHint = hints.find((h) => h.name === "external-lint");
      expect(standaloneHint).toMatchObject({
        kind: "check_run",
        checkRunId: 4001,
        appSlug: "lint-bot",
        logCommand: `gh api repos/${REPO}/check-runs/4001`,
      });
      const statusHint = hints.find((h) => h.name === "deploy/preview");
      expect(statusHint).toMatchObject({
        kind: "commit_status",
        conclusion: "error",
        url: "https://preview.example.com/build/92",
      });
      expect(ciFail.output.nextHint).toBe(
        `gh run view 2002 --repo ${REPO} --attempt 2 --log-failed`,
      );
    }

    // Attempt 2 workflow run failure emits --attempt 2 logCommand for the winning check_run.
    const runFail = evaluatePredicate(state, { kind: "run", runId: 2002 }, T0_MS + 600_000);
    expect(runFail).toMatchObject({
      status: "terminal",
      output: {
        verdict: "CI_FAILED",
        nextHint: `gh run view 2002 --repo ${REPO} --attempt 2 --log-failed`,
        failureHints: [
          expect.objectContaining({
            name: "unit-tests",
            kind: "check_run",
            runId: 2002,
            runAttempt: 2,
            checkRunId: 3002,
            logCommand: `gh run view 2002 --repo ${REPO} --attempt 2 --log-failed`,
          }),
        ],
      },
    });

    // Status failure emits commit_status hint.
    const statusFail = evaluatePredicate(
      state,
      { kind: "status", ref: SHA_1, context: "deploy/preview" },
      T0_MS + 600_000,
    );
    expect(statusFail).toMatchObject({
      status: "terminal",
      output: {
        verdict: "CI_FAILED",
        failureHints: [
          {
            name: "deploy/preview",
            kind: "commit_status",
            conclusion: "error",
            url: "https://preview.example.com/build/92",
          },
        ],
      },
    });

    // explainPullRequest surfaces CI failures even when pr_ready short-circuits on CONFLICTING.
    const conflictingState = applyWebhookEvent(
      state,
      mustNormalize("fh-conflict", "pull_request", {
        action: "edited",
        repository: { full_name: REPO },
        pull_request: {
          number: 92,
          state: "open",
          draft: false,
          merged: false,
          mergeable: false,
          head: { sha: SHA_1, ref: "feat/hints" },
          base: { ref: "main" },
          labels: [],
          updated_at: attempt2Iso,
        },
      }, attempt2Iso),
    );
    const explained = explainPullRequest(conflictingState, 92, {}, T0_MS + 600_000);
    expect(explained.evaluatedVerdict).toBe("CONFLICTING");
    expect(explained.failingChecks).toContain("external-lint");
    expect(explained.failingChecks).toContain("deploy/preview");
    expect(explained.failureHints.some((h) => h.name === "external-lint")).toBe(true);
    expect(explained.latestActivityAt).toBe(attempt2Iso);
  });

  it("ignores stale-SHA check events and consistently filters excludeAuthor on checks quiet stream", () => {
    const armedAtMs = T0_MS + 10_000;
    const oldShaCheckIso = new Date(armedAtMs + 5_000).toISOString();
    const excludedAppCheckIso = new Date(armedAtMs + 15_000).toISOString();
    const baseState = createRepoState(REPO, {
      repo: REPO,
      capturedAt: new Date(T0_MS).toISOString(),
      pullRequests: [
        {
          number: 95,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_2,
          labels: [],
          updatedAt: new Date(T0_MS).toISOString(),
        },
      ],
    });

    // Delayed check_run webhook for older superseded SHA_1 carrying PR 95 must NOT reset SHA_2 quiet clock.
    const withStaleShaCheck = applyWebhookEvent(
      baseState,
      mustNormalize(
        "quiet-stale-sha",
        "check_run",
        {
          action: "completed",
          repository: { full_name: REPO },
          sender: { login: "alice", type: "User" },
          check_run: {
            id: 9501,
            name: "old-build",
            head_sha: SHA_1,
            status: "completed",
            conclusion: "cancelled",
            updated_at: oldShaCheckIso,
            pull_requests: [{ number: 95 }],
          },
        },
        oldShaCheckIso,
      ),
    );

    const quietCheckTarget: WaitTarget = {
      kind: "pr_quiet",
      prNumber: 95,
      quiet: [{ stream: "checks", seconds: 60 }],
      excludeAuthor: ["noisy-app"],
    };

    // At armedAtMs + 60s, the stale SHA_1 check_run did NOT push dueAtMs forward.
    expect(
      evaluatePredicate(withStaleShaCheck, quietCheckTarget, armedAtMs + 60_000, { armedAtMs }),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "QUIET", exitCode: 0 },
    });

    // A check_run from excluded appSlug on current SHA_2 (even with a non-excluded sender) must NOT reset quiet clock.
    const withExcludedAppCheck = applyWebhookEvent(
      withStaleShaCheck,
      mustNormalize(
        "quiet-excluded-app",
        "check_run",
        {
          action: "completed",
          repository: { full_name: REPO },
          sender: { login: "alice", type: "User" },
          check_run: {
            id: 9502,
            name: "noisy-check",
            head_sha: SHA_2,
            status: "completed",
            conclusion: "success",
            app: { slug: "noisy-app" },
            updated_at: excludedAppCheckIso,
            pull_requests: [{ number: 95 }],
          },
        },
        excludedAppCheckIso,
      ),
    );

    expect(
      evaluatePredicate(withExcludedAppCheck, quietCheckTarget, armedAtMs + 60_000, { armedAtMs }),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "QUIET", exitCode: 0 },
    });

    // Excluding by sender login also excludes workflow_run activity on SHA_2.
    const quietExcludeAlice: WaitTarget = {
      kind: "pr_quiet",
      prNumber: 95,
      quiet: [{ stream: "checks", seconds: 60 }],
      excludeAuthor: ["alice"],
    };
    const withExcludedSenderWorkflow = applyWebhookEvent(
      baseState,
      mustNormalize(
        "quiet-excluded-sender-wf",
        "workflow_run",
        {
          action: "completed",
          repository: { full_name: REPO },
          sender: { login: "alice", type: "User" },
          workflow_run: {
            id: 9503,
            name: "CI",
            event: "pull_request",
            head_sha: SHA_2,
            status: "completed",
            conclusion: "success",
            created_at: excludedAppCheckIso,
            updated_at: excludedAppCheckIso,
            run_attempt: 1,
            pull_requests: [{ number: 95 }],
          },
        },
        excludedAppCheckIso,
      ),
    );
    expect(
      evaluatePredicate(withExcludedSenderWorkflow, quietExcludeAlice, armedAtMs + 60_000, {
        armedAtMs,
      }),
    ).toMatchObject({
      status: "terminal",
      output: { verdict: "QUIET", exitCode: 0 },
    });
  });
});
