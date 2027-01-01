import { EXIT_CODE, type CompositeTarget } from "@wfg/protocol";
import { describe, expect, it } from "vitest";
import { InMemoryRepoHubSqlAdapter, RepoHubCore, type HibernatableSocketLike, type SocketAttachment } from "../do/index.js";
import { normalizeGitHubWebhook } from "../webhooks/index.js";
import { applyWebhookEvent, createRepoState, evaluatePredicate, type RepoState } from "./index.js";

const SHA_1 = "1111111111111111111111111111111111111111";
const SHA_2 = "2222222222222222222222222222222222222222";
const BASE_MS = Date.parse("2026-07-01T12:00:00.000Z");

function isoAt(offsetMs: number): string {
  return new Date(BASE_MS + offsetMs).toISOString();
}

function makeSeededState(
  prs: readonly {
    readonly number: number;
    readonly state?: "OPEN" | "CLOSED" | "MERGED";
    readonly draft?: boolean;
    readonly merged?: boolean;
    readonly mergeable?: "MERGEABLE" | "CONFLICTING" | "UNKNOWN";
    readonly headSha?: string;
    readonly labels?: readonly string[];
    readonly unresolvedThreadsCount?: number;
  }[],
): RepoState {
  return createRepoState("acme/app", {
    repo: "acme/app",
    capturedAt: isoAt(0),
    pullRequests: prs.map((pr) => ({
      number: pr.number,
      state: pr.state ?? "OPEN",
      draft: pr.draft ?? false,
      merged: pr.merged ?? false,
      mergeable: pr.mergeable ?? "MERGEABLE",
      headSha: pr.headSha ?? SHA_1,
      labels: [...(pr.labels ?? [])],
      unresolvedThreads: pr.unresolvedThreadsCount ?? 0,
      updatedAt: isoAt(0),
      reviews: [],
      threads: [],
      comments: [],
    })),
  });
}

function applyNormalized(
  state: RepoState,
  event: string,
  deliveryId: string,
  payload: unknown,
  receivedAt: string,
): RepoState {
  const norm = normalizeGitHubWebhook({ event, deliveryId, payload, receivedAt });
  if (!norm.ok) {
    throw new Error(`failed to normalize ${event}/${deliveryId}: ${norm.message}`);
  }
  return applyWebhookEvent(state, norm.record);
}

describe("evaluateCompositePredicate", () => {
  it("preserves unknown under negate for unseeded/placeholder PRs", () => {
    const emptyState = createRepoState("acme/app");
    const target: CompositeTarget = {
      kind: "composite",
      version: 1,
      expr: {
        op: "negate",
        child: {
          op: "leaf",
          id: "pr42_draft",
          prNumber: 42,
          spec: { predicate: "draft" },
        },
      },
    };
    const res = evaluatePredicate(emptyState, target, BASE_MS);
    expect(res.status).toBe("pending");
    if (res.status === "pending") {
      expect(res.reason).toBe("PR_NOT_SEEDED");
    }
  });

  it("enforces head pin supersession even under either and negate", () => {
    const state = makeSeededState([{ number: 42, headSha: SHA_2, draft: false }]);
    const target: CompositeTarget = {
      kind: "composite",
      version: 1,
      headSha: SHA_1,
      expr: {
        op: "either",
        children: [
          {
            op: "negate",
            child: { op: "leaf", id: "pr42_draft", prNumber: 42, spec: { predicate: "draft" } },
          },
          { op: "leaf", id: "pr42_merged", prNumber: 42, spec: { predicate: "merged" } },
        ],
      },
    };
    const res = evaluatePredicate(state, target, BASE_MS);
    expect(res.status).toBe("terminal");
    if (res.status === "terminal") {
      expect(res.output.verdict).toBe("SUPERSEDED");
      expect(res.output.exitCode).toBe(EXIT_CODE.SUPERSEDED);
      expect(res.output.reason).toBe("HEAD_SHA_MOVED");
    }
  });

  it("evaluates allOf and either with accurate decidedBy clauses", () => {
    let state = makeSeededState([
      { number: 42, headSha: SHA_1, unresolvedThreadsCount: 1 },
    ]);
    state = applyNormalized(
      state,
      "check_run",
      "del-fail-1",
      {
        action: "completed",
        repository: { full_name: "acme/app" },
        sender: { login: "github-actions[bot]", type: "Bot" },
        check_run: {
          id: 101,
          name: "unit",
          head_sha: SHA_1,
          status: "completed",
          conclusion: "failure",
          started_at: isoAt(-10_000),
          completed_at: isoAt(-5_000),
          pull_requests: [{ number: 42 }],
        },
      },
      isoAt(-5_000),
    );
    const target: CompositeTarget = {
      kind: "composite",
      version: 1,
      expr: {
        op: "either",
        children: [
          {
            op: "leaf",
            id: "pr42_threads_resolved",
            prNumber: 42,
            spec: { predicate: "threads_resolved" },
          },
          {
            op: "leaf",
            id: "pr42_ci_failed",
            prNumber: 42,
            spec: { predicate: "ci_failed" },
          },
        ],
      },
    };
    const res = evaluatePredicate(state, target, BASE_MS);
    expect(res.status).toBe("terminal");
    if (res.status === "terminal") {
      expect(res.output.verdict).toBe("READY");
      expect(res.output.decidedBy).toEqual(["pr42_ci_failed"]);
      expect(res.output.clauses?.length).toBe(2);
    }
  });

  it("advances sequence stage cursor in the same turn and requires post-stage occurrences", () => {
    let state = makeSeededState([{ number: 42, headSha: SHA_1, draft: false }]);
    // Pre-existing comment before arming stage 1.
    state = applyNormalized(
      state,
      "issue_comment",
      "del-c-old",
      {
        action: "created",
        repository: { full_name: "acme/app" },
        sender: { login: "alice", type: "User" },
        issue: {
          number: 42,
          pull_request: { url: "https://api.github.com/repos/acme/app/pulls/42" },
        },
        comment: {
          id: 1,
          user: { login: "alice", type: "User" },
          created_at: isoAt(-1_000),
          updated_at: isoAt(-1_000),
          body: "old comment",
        },
      },
      isoAt(-1_000),
    );
    const target: CompositeTarget = {
      kind: "composite",
      version: 1,
      expr: {
        op: "sequence",
        stages: [
          {
            op: "negate",
            child: { op: "leaf", id: "pr42_draft", prNumber: 42, spec: { predicate: "draft" } },
          },
          {
            op: "leaf",
            id: "pr42_comment_new",
            prNumber: 42,
            spec: { predicate: "comment_new" },
          },
        ],
      },
    };
    let persisted = "";
    const first = evaluatePredicate(state, target, BASE_MS, {
      armedAtMs: BASE_MS,
      onCompositeStateChange: (next) => {
        persisted = next;
      },
    });
    expect(first.status).toBe("pending");
    expect(persisted.length).toBeGreaterThan(0);

    // Add post-stage comment.
    state = applyNormalized(
      state,
      "issue_comment",
      "del-c-new",
      {
        action: "created",
        repository: { full_name: "acme/app" },
        sender: { login: "bob", type: "User" },
        issue: {
          number: 42,
          pull_request: { url: "https://api.github.com/repos/acme/app/pulls/42" },
        },
        comment: {
          id: 2,
          user: { login: "bob", type: "User" },
          created_at: isoAt(2_000),
          updated_at: isoAt(2_000),
          body: "new comment",
        },
      },
      isoAt(2_000),
    );
    const second = evaluatePredicate(state, target, BASE_MS + 2_000, {
      armedAtMs: BASE_MS,
      compositeStateJson: persisted,
      onCompositeStateChange: (next) => {
        persisted = next;
      },
    });
    expect(second.status).toBe("terminal");
    if (second.status === "terminal") {
      expect(second.output.verdict).toBe("READY");
      expect(second.output.decidedBy).toEqual(["pr42_comment_new"]);
    }
  });

  it("tracks label_added occurrence strictly after arming seq", () => {
    let state = makeSeededState([{ number: 42, headSha: SHA_1, labels: ["ship"] }]);
    state = applyNormalized(
      state,
      "pull_request",
      "del-lbl-1",
      {
        action: "labeled",
        repository: { full_name: "acme/app" },
        sender: { login: "alice", type: "User" },
        label: { name: "ship" },
        pull_request: {
          number: 42,
          state: "open",
          draft: false,
          merged: false,
          head: { sha: SHA_1 },
          labels: [{ name: "ship" }],
          updated_at: isoAt(0),
        },
      },
      isoAt(0),
    );
    const target: CompositeTarget = {
      kind: "composite",
      version: 1,
      expr: {
        op: "leaf",
        id: "pr42_label_added",
        prNumber: 42,
        spec: { predicate: "label_added", label: "ship" },
      },
    };
    let persisted = "";
    const first = evaluatePredicate(state, target, BASE_MS, {
      armedAtMs: BASE_MS,
      onCompositeStateChange: (next) => {
        persisted = next;
      },
    });
    expect(first.status).toBe("pending");

    state = applyNormalized(
      state,
      "pull_request",
      "del-lbl-2",
      {
        action: "labeled",
        repository: { full_name: "acme/app" },
        sender: { login: "alice", type: "User" },
        label: { name: "ship" },
        pull_request: {
          number: 42,
          state: "open",
          draft: false,
          merged: false,
          head: { sha: SHA_1 },
          labels: [{ name: "ship" }],
          updated_at: isoAt(5_000),
        },
      },
      isoAt(5_000),
    );
    const second = evaluatePredicate(state, target, BASE_MS + 5_000, {
      armedAtMs: BASE_MS,
      compositeStateJson: persisted,
    });
    expect(second.status).toBe("terminal");
    if (second.status === "terminal") {
      expect(second.output.verdict).toBe("READY");
    }
  });

  it("handles holdFor reset and firing via DO alarms with persisted composite_state_json", async () => {
    let now = BASE_MS;
    let state = makeSeededState([{ number: 42, headSha: SHA_1, draft: true }]);
    const sql = new InMemoryRepoHubSqlAdapter();
    const sentFrames: string[] = [];
    let attachment: unknown = null;
    const sock: HibernatableSocketLike = {
      send: (msg) => {
        sentFrames.push(msg);
      },
      close: () => undefined,
      serializeAttachment: (att: SocketAttachment) => {
        attachment = att;
      },
      deserializeAttachment: () => attachment,
    };
    let scheduledAlarm: number | null = null;
    const core = new RepoHubCore(
      sql,
      { getWebSockets: () => [sock] },
      {
        setAlarm: async (ts) => {
          scheduledAlarm = ts;
        },
        getAlarm: async () => scheduledAlarm,
        deleteAlarm: async () => {
          scheduledAlarm = null;
        },
      },
      {
        nowMs: () => now,
        evaluateWaitTarget: (_repo, target, evalNowMs, context) =>
          evaluatePredicate(state, target, evalNowMs, context),
      },
    );
    await core.attachSocket(sock, "s1", now);

    const holdTarget: CompositeTarget = {
      kind: "composite",
      version: 1,
      expr: {
        op: "holdFor",
        id: "hold_1",
        durationMs: 10_000,
        child: {
          op: "leaf",
          id: "pr42_draft",
          prNumber: 42,
          spec: { predicate: "draft" },
        },
      },
    };
    await core.handleClientMessage(
      sock,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "w-hold",
            repo: "acme/app",
            mode: "realtime",
            waitTarget: holdTarget,
          },
        ],
      }),
      now,
    );
    expect(scheduledAlarm).toBe(now + 10_000);

    // Drop condition at +5s -> timer resets.
    now += 5_000;
    state = makeSeededState([{ number: 42, headSha: SHA_1, draft: false }]);
    await core.reevaluateRepo("acme/app", now);

    // Re-enable condition at +6s -> new due time is +16s.
    now += 1_000;
    state = makeSeededState([{ number: 42, headSha: SHA_1, draft: true }]);
    await core.reevaluateRepo("acme/app", now);
    expect(scheduledAlarm).toBe(BASE_MS + 16_000);

    // At +10s (old due time), still pending.
    now = BASE_MS + 10_000;
    expect(core.evaluatePendingWaitTargets(now)).toBe(0);

    // At +16s (new due time), fires READY.
    now = BASE_MS + 16_000;
    expect(core.evaluatePendingWaitTargets(now)).toBe(1);
    const verdictFrame = sentFrames.find((frame) => frame.includes('"type":"verdict"'));
    expect(verdictFrame).toBeDefined();
    expect(verdictFrame).toContain('"verdict":"READY"');
    expect(verdictFrame).toContain('"hold_1"');
  });

  it("supports deadline otherwise wake and otherwise fail", () => {
    const state = makeSeededState([{ number: 42, headSha: SHA_1, draft: false }]);
    const wakeTarget: CompositeTarget = {
      kind: "composite",
      version: 1,
      expr: {
        op: "deadline",
        id: "deadline_wake",
        withinMs: 10_000,
        otherwise: "wake",
        child: {
          op: "leaf",
          id: "pr42_merged",
          prNumber: 42,
          spec: { predicate: "merged" },
        },
      },
    };
    const wakeBefore = evaluatePredicate(state, wakeTarget, BASE_MS + 5_000, {
      armedAtMs: BASE_MS,
    });
    expect(wakeBefore.status).toBe("pending");
    const wakeAfter = evaluatePredicate(state, wakeTarget, BASE_MS + 10_000, {
      armedAtMs: BASE_MS,
    });
    expect(wakeAfter.status).toBe("terminal");
    if (wakeAfter.status === "terminal") {
      expect(wakeAfter.output.verdict).toBe("READY");
      expect(wakeAfter.output.exitCode).toBe(EXIT_CODE.MATCH);
      expect(wakeAfter.output.reason).toBe("STAGE_DEADLINE_WAKE");
      expect(wakeAfter.output.decidedBy).toEqual(["deadline_wake"]);
    }

    const failTarget: CompositeTarget = {
      kind: "composite",
      version: 1,
      expr: {
        op: "deadline",
        id: "deadline_fail",
        withinMs: 10_000,
        otherwise: "fail",
        child: {
          op: "leaf",
          id: "pr42_merged",
          prNumber: 42,
          spec: { predicate: "merged" },
        },
      },
    };
    const failAfter = evaluatePredicate(state, failTarget, BASE_MS + 10_000, {
      armedAtMs: BASE_MS,
    });
    expect(failAfter.status).toBe("terminal");
    if (failAfter.status === "terminal") {
      expect(failAfter.output.verdict).toBe("TIMEOUT");
      expect(failAfter.output.exitCode).toBe(EXIT_CODE.TIMEOUT);
      expect(failAfter.output.reason).toBe("STAGE_DEADLINE_EXCEEDED");
    }
  });

  it("keeps unknown dominant in either and across pending/empty CI leaves", () => {
    // not (draft or mergeable) with draft=false, mergeable=UNKNOWN -> unknown (pending)
    const unknownMergeState = makeSeededState([
      { number: 42, headSha: SHA_1, draft: false, mergeable: "UNKNOWN" },
    ]);
    const resUnknownOr = evaluatePredicate(
      unknownMergeState,
      {
        kind: "composite",
        version: 1,
        expr: {
          op: "negate",
          child: {
            op: "either",
            children: [
              { op: "leaf", id: "l_draft", prNumber: 42, spec: { predicate: "draft" } },
              { op: "leaf", id: "l_mergeable", prNumber: 42, spec: { predicate: "mergeable" } },
            ],
          },
        },
      },
      BASE_MS,
    );
    expect(resUnknownOr.status).toBe("pending");

    // not ci failed on 0-check PR -> unknown (pending)
    const noChecksState = makeSeededState([{ number: 42, headSha: SHA_1 }]);
    const resNoChecks = evaluatePredicate(
      noChecksState,
      {
        kind: "composite",
        version: 1,
        expr: {
          op: "negate",
          child: { op: "leaf", id: "l_ci_failed", prNumber: 42, spec: { predicate: "ci_failed" } },
        },
      },
      BASE_MS,
    );
    expect(resNoChecks.status).toBe("pending");

    // not ci failed and not ci green on pending check PR -> unknown (pending)
    const pendingCiState = applyNormalized(
      noChecksState,
      "check_run",
      "del-pend-1",
      {
        action: "queued",
        repository: { full_name: "acme/app" },
        sender: { login: "github-actions[bot]", type: "Bot" },
        check_run: {
          id: 202,
          name: "build",
          head_sha: SHA_1,
          status: "in_progress",
          conclusion: null,
          started_at: isoAt(-2_000),
          pull_requests: [{ number: 42 }],
        },
      },
      isoAt(-2_000),
    );
    expect(
      evaluatePredicate(
        pendingCiState,
        {
          kind: "composite",
          version: 1,
          expr: {
            op: "negate",
            child: { op: "leaf", id: "l_ci_failed", prNumber: 42, spec: { predicate: "ci_failed" } },
          },
        },
        BASE_MS,
      ).status,
    ).toBe("pending");
    expect(
      evaluatePredicate(
        pendingCiState,
        {
          kind: "composite",
          version: 1,
          expr: {
            op: "negate",
            child: { op: "leaf", id: "l_ci_green", prNumber: 42, spec: { predicate: "ci_green" } },
          },
        },
        BASE_MS,
      ).status,
    ).toBe("pending");
  });

  it("handles not merged on closed-unmerged PR and closed/not closed on merged PR", () => {
    const closedUnmerged = makeSeededState([
      { number: 42, headSha: SHA_1, state: "CLOSED", merged: false },
    ]);
    const notMergedRes = evaluatePredicate(
      closedUnmerged,
      {
        kind: "composite",
        version: 1,
        expr: {
          op: "negate",
          child: { op: "leaf", id: "l_merged", prNumber: 42, spec: { predicate: "merged" } },
        },
      },
      BASE_MS,
    );
    expect(notMergedRes.status).toBe("terminal");
    if (notMergedRes.status === "terminal") {
      expect(notMergedRes.output.verdict).toBe("READY");
      expect(notMergedRes.output.exitCode).toBe(EXIT_CODE.MATCH);
      expect(notMergedRes.output.reason).toBe("NOT_MERGED");
    }

    const mergedPr = makeSeededState([
      { number: 42, headSha: SHA_1, state: "MERGED", merged: true },
    ]);
    const closedTrue = evaluatePredicate(
      mergedPr,
      {
        kind: "composite",
        version: 1,
        expr: { op: "leaf", id: "l_closed", prNumber: 42, spec: { predicate: "closed" } },
      },
      BASE_MS,
    );
    expect(closedTrue.status).toBe("terminal");
    if (closedTrue.status === "terminal") {
      expect(closedTrue.output.verdict).toBe("READY");
      expect(closedTrue.output.reason).toBe("MERGED");
    }
    const notClosedFalse = evaluatePredicate(
      mergedPr,
      {
        kind: "composite",
        version: 1,
        expr: {
          op: "negate",
          child: { op: "leaf", id: "l_closed", prNumber: 42, spec: { predicate: "closed" } },
        },
      },
      BASE_MS,
    );
    expect(notClosedFalse.status).toBe("pending");
  });

  it("preserves holdFor state across simulated WebSocket rotation", async () => {
    let now = BASE_MS;
    const state = makeSeededState([{ number: 42, headSha: SHA_1, draft: true }]);
    const sql = new InMemoryRepoHubSqlAdapter();
    const sentNew: string[] = [];
    let attOld: unknown = null;
    let attNew: unknown = null;
    const sockOld: HibernatableSocketLike = {
      send: () => undefined,
      close: () => undefined,
      serializeAttachment: (att: SocketAttachment) => {
        attOld = att;
      },
      deserializeAttachment: () => attOld,
    };
    const sockNew: HibernatableSocketLike = {
      send: (msg) => {
        sentNew.push(msg);
      },
      close: () => undefined,
      serializeAttachment: (att: SocketAttachment) => {
        attNew = att;
      },
      deserializeAttachment: () => attNew,
    };
    let liveSockets: HibernatableSocketLike[] = [sockOld];
    let alarm: number | null = null;
    const core = new RepoHubCore(
      sql,
      { getWebSockets: () => liveSockets },
      {
        setAlarm: async (ts) => {
          alarm = ts;
        },
        getAlarm: async () => alarm,
        deleteAlarm: async () => {
          alarm = null;
        },
      },
      {
        nowMs: () => now,
        evaluateWaitTarget: (_repo, target, evalNowMs, context) =>
          evaluatePredicate(state, target, evalNowMs, context),
      },
    );

    const holdTarget: CompositeTarget = {
      kind: "composite",
      version: 1,
      expr: {
        op: "holdFor",
        id: "hold_rot",
        durationMs: 20_000,
        child: { op: "leaf", id: "l_draft", prNumber: 42, spec: { predicate: "draft" } },
      },
    };
    const syncFrame = JSON.stringify({
      type: "interest.sync",
      interests: [
        { id: "w-rot", repo: "acme/app", mode: "realtime", waitTarget: holdTarget },
      ],
    });

    await core.attachSocket(sockOld, { socketId: "old-sock", principalId: "user-1", nowMs: now });
    await core.handleClientMessage(sockOld, syncFrame, now);
    expect(alarm).toBe(BASE_MS + 20_000);

    // Sibling waiter sync on same socket with updated `since` cursor must not reset holdFor.
    now = BASE_MS + 5_000;
    const siblingSyncFrame = JSON.stringify({
      type: "interest.sync",
      interests: [
        {
          id: "w-rot",
          repo: "acme/app",
          since: "seq_5",
          mode: "realtime",
          waitTarget: holdTarget,
        },
        {
          id: "w-sibling",
          repo: "acme/app",
          mode: "realtime",
          waitTarget: { kind: "pr_closed", prNumber: 99 },
        },
      ],
    });
    await core.handleClientMessage(sockOld, siblingSyncFrame, now);
    expect(alarm).toBe(BASE_MS + 20_000);

    // Simulate WebSocket rotation at +12s with advanced `since` cursor from wfg-mux.
    now = BASE_MS + 12_000;
    core.detachSocket("old-sock", now);
    liveSockets = [sockNew];
    await core.attachSocket(sockNew, { socketId: "new-sock", principalId: "user-1", nowMs: now });
    const rotatedSyncFrame = JSON.stringify({
      type: "interest.sync",
      interests: [
        {
          id: "w-rot",
          repo: "acme/app",
          since: "seq_12",
          mode: "realtime",
          waitTarget: holdTarget,
        },
      ],
    });
    await core.handleClientMessage(sockNew, rotatedSyncFrame, now);

    // Must preserve original armed due time (+20s), not reset to +32s.
    expect(alarm).toBe(BASE_MS + 20_000);
    now = BASE_MS + 20_000;
    expect(core.evaluatePendingWaitTargets(now)).toBe(1);
    expect(sentNew.some((f) => f.includes('"verdict":"READY"'))).toBe(true);
  });
});
