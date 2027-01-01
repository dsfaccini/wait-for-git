import type { WfgEvent } from "@wfg/protocol";
import { describe, expect, it, vi } from "vitest";
import {
  DEFAULT_MAX_INTERESTS_PER_SOCKET,
  DEFAULT_RING_BUFFER_TTL_MS,
  EventRingBuffer,
  InMemoryRepoHubSqlAdapter,
  MAX_CLIENT_FRAME_BYTES,
  RepoHubCore,
  ServerFrameSchema,
  SnapshotSeedCoalescer,
  WS_CLOSE_ROTATE,
  WS_MAX_AGE_MS,
  WakeBudgetTracker,
  coalesceDigestEvents,
  formatSequenceCursor,
  isWithinQuietHours,
  matchGlob,
  matchUrgentTriggers,
  nextActiveAt,
  nextQuietHoursTransition,
  parseQuietHours,
  parseSequenceCursor,
  parseSocketAttachment,
  serializeSocketAttachment,
  type AlarmScheduler,
  type HibernatableSocketLike,
  type RepoSnapshot,
  type ServerFrame,
  type SocketAttachment,
} from "./index.js";

function makeIncomingEvent(
  overrides: Partial<Omit<WfgEvent, "seq">> & { deliveryId: string; receivedAt: string },
): Omit<WfgEvent, "seq"> {
  return {
    repo: "acme/widget",
    event: "check_run",
    action: "completed",
    prNumbers: [42],
    headSha: "aaa1111",
    actor: "octocat",
    actorIsBot: false,
    state: "completed",
    conclusion: "success",
    context: "ci/test",
    ...overrides,
  };
}

function makeStoredEvent(
  seq: number,
  overrides: Partial<Omit<WfgEvent, "seq">> = {},
): WfgEvent {
  const eventType = overrides.event ?? "check_run";
  const isComment =
    eventType === "issue_comment" ||
    eventType === "pull_request_review_comment" ||
    eventType === "pull_request_review" ||
    eventType === "discussion_comment";
  const headSha =
    overrides.headSha !== undefined
      ? overrides.headSha
      : isComment
        ? undefined
        : "sha-1";

  return {
    seq,
    deliveryId: overrides.deliveryId ?? `del-${seq}`,
    repo: overrides.repo ?? "acme/widget",
    event: eventType,
    action: overrides.action ?? "completed",
    receivedAt:
      overrides.receivedAt ?? new Date(Date.UTC(2026, 5, 1, 12, 0, seq)).toISOString(),
    prNumbers: overrides.prNumbers ?? [42],
    actorIsBot: overrides.actorIsBot ?? false,
    ...(headSha !== undefined ? { headSha } : {}),
    ...(overrides.actor !== undefined ? { actor: overrides.actor } : {}),
    ...(overrides.state !== undefined ? { state: overrides.state } : {}),
    ...(overrides.conclusion !== undefined ? { conclusion: overrides.conclusion } : {}),
    ...(overrides.context !== undefined ? { context: overrides.context } : {}),
    ...(overrides.label !== undefined ? { label: overrides.label } : {}),
    ...(overrides.marker !== undefined ? { marker: overrides.marker } : {}),
    ...(overrides.url !== undefined ? { url: overrides.url } : {}),
    ...(overrides.runId !== undefined ? { runId: overrides.runId } : {}),
    ...(overrides.runAttempt !== undefined ? { runAttempt: overrides.runAttempt } : {}),
  };
}

class FakeSocket implements HibernatableSocketLike {
  public readonly sent: string[] = [];
  public readonly closed: { code?: number; reason?: string }[] = [];
  public throwOnSend = false;
  private attachment: unknown = null;

  public send(message: string): void {
    if (this.throwOnSend) {
      throw new Error("socket send failed");
    }
    this.sent.push(message);
  }

  public close(code?: number, reason?: string): void {
    this.closed.push({
      ...(code !== undefined ? { code } : {}),
      ...(reason !== undefined ? { reason } : {}),
    });
  }

  public serializeAttachment(attachment: SocketAttachment): void {
    this.attachment = JSON.parse(JSON.stringify(attachment));
  }

  public deserializeAttachment(): unknown {
    return this.attachment;
  }

  public parsedFrames(): ServerFrame[] {
    return this.sent.map((raw) => ServerFrameSchema.parse(JSON.parse(raw)));
  }

  public rawAttachmentBytes(): number {
    return new TextEncoder().encode(JSON.stringify(this.attachment)).byteLength;
  }
}

class FakeAlarmScheduler implements AlarmScheduler {
  public scheduledAt: number | null = null;
  public deletedCount = 0;

  public async setAlarm(timestampMs: number): Promise<void> {
    this.scheduledAt = timestampMs;
  }

  public async getAlarm(): Promise<number | null> {
    return this.scheduledAt;
  }

  public async deleteAlarm(): Promise<void> {
    this.scheduledAt = null;
    this.deletedCount += 1;
  }
}

describe("EventRingBuffer", () => {
  it("formats and parses monotonic Sequence Cursors strictly", () => {
    expect(formatSequenceCursor(0)).toBe("seq_0");
    expect(formatSequenceCursor(42)).toBe("seq_42");
    expect(parseSequenceCursor("seq_0")).toBe(0);
    expect(parseSequenceCursor("seq_123")).toBe(123);
    expect(parseSequenceCursor("bad_1")).toBeNull();
    expect(parseSequenceCursor("seq_-1")).toBeNull();
    expect(parseSequenceCursor("seq_")).toBeNull();
    expect(() => formatSequenceCursor(-1)).toThrow();
  });

  it("enforces deliveryId idempotency without advancing sequence counter", () => {
    const baseMs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const sql = new InMemoryRepoHubSqlAdapter();
    const ring = new EventRingBuffer(sql, { nowMs: () => baseMs });

    const first = ring.append(
      makeIncomingEvent({
        deliveryId: "dup-1",
        receivedAt: new Date(baseMs).toISOString(),
      }),
      baseMs,
    );
    const redelivery = ring.append(
      makeIncomingEvent({
        deliveryId: "dup-1",
        receivedAt: new Date(baseMs + 1000).toISOString(),
      }),
      baseMs + 1000,
    );
    const second = ring.append(
      makeIncomingEvent({
        deliveryId: "dup-2",
        receivedAt: new Date(baseMs + 2000).toISOString(),
      }),
      baseMs + 2000,
    );

    expect(first.deduplicated).toBe(false);
    expect(first.cursor).toBe("seq_1");
    expect(redelivery.deduplicated).toBe(true);
    expect(redelivery.cursor).toBe("seq_1");
    expect(redelivery.event.seq).toBe(1);
    expect(second.cursor).toBe("seq_2");
    expect(ring.getCount()).toBe(2);
  });

  it("evicts on 24h TTL and maxEvents while preserving monotonic cursors across restart", () => {
    const baseMs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const sql = new InMemoryRepoHubSqlAdapter();
    const ring1 = new EventRingBuffer(sql, {
      ttlMs: DEFAULT_RING_BUFFER_TTL_MS,
      maxEvents: 3,
      nowMs: () => baseMs,
    });

    for (let i = 1; i <= 5; i += 1) {
      ring1.append(
        makeIncomingEvent({
          deliveryId: `ev-${i}`,
          receivedAt: new Date(baseMs + i * 1000).toISOString(),
        }),
        baseMs + i * 1000,
      );
    }
    expect(ring1.getCount()).toBe(3);
    expect(ring1.getOldestSeq()).toBe(3);
    expect(ring1.getLatestSeq()).toBe(5);

    const gapReplay = ring1.replaySince("seq_1", baseMs + 5000);
    expect(gapReplay.gapDetected).toBe(true);
    expect(gapReplay.events.map((ev) => ev.seq)).toEqual([3, 4, 5]);

    const cleanReplay = ring1.replaySince("seq_2", baseMs + 5000);
    expect(cleanReplay.gapDetected).toBe(false);
    expect(cleanReplay.events.map((ev) => ev.seq)).toEqual([3, 4, 5]);

    const futureReplay = ring1.replaySince("seq_99", baseMs + 5000);
    expect(futureReplay.gapDetected).toBe(true);
    expect(futureReplay.events).toEqual([]);

    const afterTtlMs = baseMs + DEFAULT_RING_BUFFER_TTL_MS + 60_000;
    // Simulate Durable Object crash/restart with fresh instance over same SQLite state.
    const ring2 = new EventRingBuffer(sql, {
      ttlMs: DEFAULT_RING_BUFFER_TTL_MS,
      maxEvents: 3,
      nowMs: () => afterTtlMs,
    });
    const emptyReplay = ring2.replaySince("seq_2", afterTtlMs);
    expect(emptyReplay.events).toEqual([]);
    expect(emptyReplay.gapDetected).toBe(true);
    expect(emptyReplay.latestSeq).toBe(5);
    expect(ring2.getCount()).toBe(0);

    const postEviction = ring2.append(
      makeIncomingEvent({
        deliveryId: "ev-after-restart",
        receivedAt: new Date(afterTtlMs).toISOString(),
      }),
      afterTtlMs,
    );
    expect(postEviction.event.seq).toBe(6);
    expect(postEviction.cursor).toBe("seq_6");
  });

  it("uses monotonic ingest timestamps for TTL so stale receivedAt cannot escape retention or create holes", () => {
    const baseMs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const sql = new InMemoryRepoHubSqlAdapter();
    const ring = new EventRingBuffer(sql, { ttlMs: 60_000, nowMs: () => baseMs });

    const stale = ring.append(
      makeIncomingEvent({
        deliveryId: "stale-ts",
        receivedAt: new Date(baseMs - 10 * 60_000).toISOString(),
      }),
      baseMs,
    );
    expect(stale.cursor).toBe("seq_1");
    expect(ring.getCount()).toBe(1);
    expect(ring.replaySince("seq_0", baseMs + 30_000).events).toHaveLength(1);
    expect(ring.replaySince("seq_0", baseMs + 61_000).events).toHaveLength(0);
  });

  it("rejects forbidden nested fields, snake_case keys, secret tokens, percent-encoded tokens, CRLF, and non-https URLs", () => {
    const baseMs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const sql = new InMemoryRepoHubSqlAdapter();
    const ring = new EventRingBuffer(sql, { nowMs: () => baseMs });

    expect(() =>
      ring.append(
        {
          ...makeIncomingEvent({
            deliveryId: "bad-diff",
            receivedAt: new Date(baseMs).toISOString(),
          }),
          diff: "diff --git a/file.ts b/file.ts",
        },
        baseMs,
      ),
    ).toThrow(/Forbidden/);

    expect(() =>
      ring.append(
        {
          ...makeIncomingEvent({
            deliveryId: "bad-nested",
            receivedAt: new Date(baseMs).toISOString(),
          }),
          meta: { raw_payload: "x" },
        },
        baseMs,
      ),
    ).toThrow(/Forbidden/);

    for (const secretSample of [
      "ghu_1234567890abcdef",
      "prefix-ghp_1234567890abcdef",
      "gho_1234567890abcdef",
      "ghs_1234567890abcdef",
      "ghr_1234567890abcdef",
      "github_pat_1234567890abcdef",
      "wfg_1234567890abcdef",
      "https://example.test/?t=ghu_%31%32%33%34%35%36%37%38",
    ]) {
      expect(() =>
        ring.append(
          makeIncomingEvent({
            deliveryId: "bad-token",
            receivedAt: new Date(baseMs).toISOString(),
            marker: secretSample,
          }),
          baseMs,
        ),
      ).toThrow(/token/i);
    }

    expect(() =>
      ring.append(
        makeIncomingEvent({
          deliveryId: "bad\r\nid",
          receivedAt: new Date(baseMs).toISOString(),
        }),
        baseMs,
      ),
    ).toThrow();

    expect(() =>
      ring.append(
        makeIncomingEvent({
          deliveryId: "bad-scheme",
          receivedAt: new Date(baseMs).toISOString(),
          url: "http://example.test/check",
        }),
        baseMs,
      ),
    ).toThrow();

    expect(() =>
      ring.append(
        {
          ...makeIncomingEvent({
            deliveryId: "bad-unknown",
            receivedAt: new Date(baseMs).toISOString(),
          }),
          extraUnexpectedField: "nope",
        },
        baseMs,
      ),
    ).toThrow();
  });
});

describe("Quiet Hours & DST transitions", () => {
  it("parses valid schedules and rejects invalid formats or identical bounds", () => {
    const ok = parseQuietHours("22:00-07:00 America/New_York");
    expect(ok.ok).toBe(true);
    expect(parseQuietHours("13:00-15:00 Europe/Berlin").ok).toBe(true);
    expect(parseQuietHours("09:00-09:00 UTC").ok).toBe(false);
    expect(parseQuietHours("25:00-07:00 UTC").ok).toBe(false);
    expect(parseQuietHours("22:00-07:00 Mars/Olympus").ok).toBe(false);
    expect(parseQuietHours("invalid").ok).toBe(false);
  });

  it("handles same-day, short, and overnight quiet hours", () => {
    const sameDay = parseQuietHours("13:00-15:00 UTC");
    expect(sameDay.ok).toBe(true);
    if (sameDay.ok) {
      expect(isWithinQuietHours(sameDay.spec, Date.UTC(2026, 5, 1, 12, 59))).toBe(false);
      expect(isWithinQuietHours(sameDay.spec, Date.UTC(2026, 5, 1, 13, 0))).toBe(true);
      expect(isWithinQuietHours(sameDay.spec, Date.UTC(2026, 5, 1, 14, 59))).toBe(true);
      expect(isWithinQuietHours(sameDay.spec, Date.UTC(2026, 5, 1, 15, 0))).toBe(false);
    }

    const shortWindow = parseQuietHours("13:00-13:05 UTC");
    expect(shortWindow.ok).toBe(true);
    if (shortWindow.ok) {
      const start = nextQuietHoursTransition(shortWindow.spec, Date.UTC(2026, 5, 1, 12, 0));
      expect(start).toBe(Date.UTC(2026, 5, 1, 13, 0));
      const end = nextQuietHoursTransition(shortWindow.spec, start);
      expect(end).toBe(Date.UTC(2026, 5, 1, 13, 5));
    }

    const overnight = parseQuietHours("22:00-07:00 UTC");
    expect(overnight.ok).toBe(true);
    if (overnight.ok) {
      expect(isWithinQuietHours(overnight.spec, Date.UTC(2026, 5, 1, 21, 59))).toBe(false);
      expect(isWithinQuietHours(overnight.spec, Date.UTC(2026, 5, 1, 22, 0))).toBe(true);
      expect(isWithinQuietHours(overnight.spec, Date.UTC(2026, 5, 2, 6, 59))).toBe(true);
      expect(isWithinQuietHours(overnight.spec, Date.UTC(2026, 5, 2, 7, 0))).toBe(false);
    }
  });

  it("computes exact DST spring-forward, fall-back, and skipped-hour transitions for America/New_York", () => {
    // 2026-03-08: spring forward 02:00 EST -> 03:00 EDT (07:00 UTC).
    const springSpec = parseQuietHours("22:00-02:30 America/New_York");
    expect(springSpec.ok).toBe(true);
    if (springSpec.ok) {
      const beforeJump = Date.UTC(2026, 2, 8, 6, 50, 0); // 01:50 EST
      expect(isWithinQuietHours(springSpec.spec, beforeJump)).toBe(true);
      const next = nextActiveAt(springSpec.spec, beforeJump);
      expect(next).toBe(Date.UTC(2026, 2, 8, 7, 0, 0)); // 03:00 EDT
    }

    // Window fully inside skipped spring-forward hour resolves cleanly to next day.
    const skippedSpec = parseQuietHours("02:15-02:45 America/New_York");
    expect(skippedSpec.ok).toBe(true);
    if (skippedSpec.ok) {
      const beforeJump = Date.UTC(2026, 2, 8, 6, 0, 0); // 01:00 EST
      const next = nextQuietHoursTransition(skippedSpec.spec, beforeJump);
      expect(next).toBe(Date.UTC(2026, 2, 9, 6, 15, 0)); // 02:15 EDT next day
    }

    // 2026-11-01: fall back 02:00 EDT -> 01:00 EST (06:00 UTC); 02:00 EST is 07:00 UTC.
    const fallSpec = parseQuietHours("22:00-02:00 America/New_York");
    expect(fallSpec.ok).toBe(true);
    if (fallSpec.ok) {
      const beforeRepeat = Date.UTC(2026, 10, 1, 5, 30, 0); // 01:30 EDT
      expect(isWithinQuietHours(fallSpec.spec, beforeRepeat)).toBe(true);
      const transition = nextQuietHoursTransition(fallSpec.spec, beforeRepeat);
      expect(transition).toBe(Date.UTC(2026, 10, 1, 7, 0, 0)); // 02:00 EST
    }
  });
});

describe("DigestCoalescer & WakeBudgetTracker", () => {
  it("returns null (zero wakes) for empty or fully ignored batches", () => {
    expect(coalesceDigestEvents([])).toBeNull();
    const ignored = [
      makeStoredEvent(1, { actor: "alice", actorIsBot: false }),
      makeStoredEvent(2, { actor: "dependabot[bot]", actorIsBot: true }),
    ];
    expect(
      coalesceDigestEvents(ignored, {
        selfActor: "Alice",
        ignoreBots: true,
      }),
    ).toBeNull();
  });

  it("matches glob patterns iteratively without ReDoS", () => {
    expect(matchGlob("*[bot]", "renovate[bot]")).toBe(true);
    expect(matchGlob("ci-?", "ci-1")).toBe(true);
    expect(matchGlob("ci-?", "ci-12")).toBe(false);
    expect(matchGlob("a*a*a*a*b", `${"a".repeat(200)}c`)).toBe(false);
  });

  it("collapses 40 matrix check_run transitions into per-check terminal states", () => {
    const events: WfgEvent[] = [];
    let seq = 1;
    for (let i = 1; i <= 10; i += 1) {
      const name = `matrix/job-${i}`;
      events.push(
        makeStoredEvent(seq++, {
          context: name,
          state: "queued",
          conclusion: null,
        }),
      );
      events.push(
        makeStoredEvent(seq++, {
          context: name,
          state: "in_progress",
          conclusion: null,
        }),
      );
      events.push(
        makeStoredEvent(seq++, {
          context: name,
          state: "completed",
          conclusion: i === 7 ? "failure" : "success",
        }),
      );
      events.push(
        makeStoredEvent(seq++, {
          context: name,
          state: "completed",
          conclusion: i === 7 ? "failure" : "success",
        }),
      );
    }

    const batch = coalesceDigestEvents(events);
    expect(batch).not.toBeNull();
    expect(batch?.checksSummary.checks).toHaveLength(10);
    expect(batch?.checksSummary.passedCount).toBe(9);
    expect(batch?.checksSummary.failedChecks).toEqual(["matrix/job-7"]);
    expect(batch?.checksSummary.pendingCount).toBe(0);
    expect(batch?.droppedCount).toBe(30);
    expect(batch?.windowStartCursor).toBe("seq_1");
    expect(batch?.windowEndCursor).toBe("seq_40");
  });

  it("scopes comment coalescing and superseded SHAs per PR", () => {
    const events = [
      makeStoredEvent(1, {
        event: "issue_comment",
        action: "created",
        marker: "summary-bot",
        prNumbers: [1],
        url: "https://example.test/pr/1/comment/1",
      }),
      makeStoredEvent(2, {
        event: "issue_comment",
        action: "edited",
        marker: "summary-bot",
        prNumbers: [1],
        url: "https://example.test/pr/1/comment/1",
      }),
      makeStoredEvent(3, {
        event: "issue_comment",
        action: "created",
        marker: "summary-bot",
        prNumbers: [2],
        url: "https://example.test/pr/2/comment/1",
      }),
      makeStoredEvent(4, {
        event: "status",
        context: "ci/legacy",
        state: "failure",
        headSha: "pr2-sha",
        prNumbers: [2],
      }),
      makeStoredEvent(5, {
        event: "pull_request",
        action: "synchronize",
        headSha: "pr1-new-sha",
        prNumbers: [1],
      }),
      makeStoredEvent(6, {
        event: "push",
        headSha: "branch-sha",
        prNumbers: [],
      }),
    ];

    const morning = coalesceDigestEvents(events, { morningDigest: true });
    expect(morning).not.toBeNull();
    expect(morning?.commentSummaries).toHaveLength(2);
    expect(
      morning?.events.some(
        (ev) => ev.event === "status" && ev.headSha === "pr2-sha" && ev.state === "failure",
      ),
    ).toBe(true);
  });

  it("drops superseded SHA chatter for the same PR when a newer head push arrives", () => {
    const events = [
      makeStoredEvent(1, { headSha: "old-sha", context: "ci/lint", state: "queued", conclusion: null }),
      makeStoredEvent(2, { headSha: "old-sha", context: "ci/lint", state: "completed", conclusion: "success" }),
      makeStoredEvent(3, { headSha: "old-sha", context: "ci/unit", state: "completed", conclusion: "failure" }),
      makeStoredEvent(4, { event: "pull_request", action: "synchronize", headSha: "new-sha" }),
      makeStoredEvent(5, { headSha: "new-sha", context: "ci/lint", state: "completed", conclusion: "success" }),
    ];

    const normal = coalesceDigestEvents(events);
    expect(normal).not.toBeNull();
    expect(normal?.latestHeadSha).toBe("new-sha");
    expect(normal?.supersededShas).toEqual(["old-sha"]);
    expect(normal?.checksSummary.checks.map((c) => `${c.headSha}:${c.name}`)).toEqual([
      "old-sha:ci/unit",
      "new-sha:ci/lint",
    ]);

    const morning = coalesceDigestEvents(events, { morningDigest: true });
    expect(morning).not.toBeNull();
    expect(morning?.morningDigest).toBe(true);
    expect(morning?.checksSummary.failedChecks).toEqual([]);
    expect(morning?.checksSummary.passedCount).toBe(1);
  });

  it("omits resolved overnight failures and resolved conflicts in Morning Digest", () => {
    const events = [
      makeStoredEvent(1, {
        event: "check_run",
        context: "ci/flaky",
        headSha: "sha-a",
        state: "completed",
        conclusion: "failure",
      }),
      makeStoredEvent(2, {
        event: "check_run",
        context: "ci/flaky",
        headSha: "sha-a",
        state: "completed",
        conclusion: "success",
      }),
      makeStoredEvent(3, {
        event: "check_run",
        context: "ci/broken",
        headSha: "sha-a",
        state: "completed",
        conclusion: "failure",
      }),
      makeStoredEvent(4, {
        event: "pull_request",
        action: "conflicting",
        state: "conflicting",
        headSha: "sha-a",
        prNumbers: [7],
      }),
      makeStoredEvent(5, {
        event: "pull_request",
        action: "rebased",
        state: "clean",
        headSha: "sha-a",
        prNumbers: [7],
      }),
    ];

    const morning = coalesceDigestEvents(events, { morningDigest: true });
    expect(morning).not.toBeNull();
    expect(morning?.checksSummary.passedCount).toBe(1);
    expect(morning?.checksSummary.failedChecks).toEqual(["ci/broken"]);
    expect(
      morning?.events.some((ev) => ev.event === "pull_request" && ev.state === "conflicting"),
    ).toBe(false);
  });

  it("flags --urgent-on predicates and excludes normal merge_group merges from queue.ejected", () => {
    const normalMerge = makeStoredEvent(1, {
      event: "merge_group",
      action: "destroyed",
      state: "merged",
      conclusion: "merged",
    });
    expect(matchUrgentTriggers(normalMerge, ["queue.ejected"])).toEqual([]);

    const urgent = [
      makeStoredEvent(1, {
        event: "merge_group",
        action: "destroyed",
        state: "ejected",
      }),
      makeStoredEvent(2, {
        event: "pull_request",
        action: "conflicting",
        state: "conflicting",
      }),
      makeStoredEvent(3, {
        event: "deployment_review",
        action: "requested",
        state: "pending",
      }),
    ];

    const batch = coalesceDigestEvents(urgent, {
      urgentOn: ["queue.ejected", "pr.conflicting", "deploy.approval_needed"],
    });
    expect(batch?.urgent).toBe(true);
    expect(batch?.urgentTriggers).toEqual([
      "queue.ejected",
      "pr.conflicting",
      "deploy.approval_needed",
    ]);
  });

  it("keeps steady-state default 5m/12wph stable and widens cleanly under storm pressure", () => {
    const baseMs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const steady = new WakeBudgetTracker();
    steady.recordWake(baseMs);
    // 11 remaining => 60m / (11 + 1) = 5m (no oscillation to 15m).
    expect(steady.effectiveWindowMs("5m", 12, baseMs + 1)).toBe(5 * 60_000);

    const tracker = new WakeBudgetTracker();
    expect(tracker.effectiveWindowMs("1m", 6, baseMs)).toBe(60_000);

    tracker.recordWake(baseMs);
    tracker.recordWake(baseMs + 10_000);
    tracker.recordWake(baseMs + 20_000);
    // 3 remaining => ~60m / (3 + 1) = 15m step.
    expect(tracker.effectiveWindowMs("1m", 6, baseMs + 30_000)).toBe(15 * 60_000);

    tracker.recordWake(baseMs + 40_000);
    tracker.recordWake(baseMs + 50_000);
    tracker.recordWake(baseMs + 55_000);
    expect(tracker.remainingBudget(6, baseMs + 60_000)).toBe(0);
    expect(tracker.effectiveWindowMs("1m", 6, baseMs + 60_000)).toBe(59 * 60_000);
  });
});

describe("SnapshotSeedCoalescer", () => {
  it("coalesces 10 concurrent subscribers into 1 seed call, resets on error, and guards invalidation race", async () => {
    let calls = 0;
    let shouldFail = true;
    const seeder = {
      async seed(repo: string): Promise<RepoSnapshot> {
        calls += 1;
        await Promise.resolve();
        if (shouldFail) {
          throw new Error("transient upstream error");
        }
        return {
          repo,
          seededAtMs: 1000,
          headSha: "abc123",
          openPrNumbers: [42],
        };
      },
    };

    const coalescer = new SnapshotSeedCoalescer(seeder, { nowMs: () => 1000 });
    const failedResults = await Promise.allSettled(
      Array.from({ length: 10 }, () => coalescer.seedOnce("acme/widget")),
    );
    expect(calls).toBe(1);
    expect(failedResults.every((res) => res.status === "rejected")).toBe(true);

    shouldFail = false;
    const okResults = await Promise.all(
      Array.from({ length: 10 }, () => coalescer.seedOnce("acme/widget")),
    );
    expect(calls).toBe(2);
    expect(okResults.every((snap) => snap.headSha === "abc123")).toBe(true);

    let resolveSlow: ((snap: RepoSnapshot) => void) | undefined;
    const slowSeeder = {
      seed(): Promise<RepoSnapshot> {
        return new Promise<RepoSnapshot>((resolve) => {
          resolveSlow = resolve;
        });
      },
    };
    const raceCoalescer = new SnapshotSeedCoalescer(slowSeeder, { nowMs: () => 1000 });
    const inFlight = raceCoalescer.seedOnce("acme/widget");
    raceCoalescer.invalidate("acme/widget");
    resolveSlow?.({ repo: "acme/widget", seededAtMs: 1000, headSha: "stale", openPrNumbers: [] });
    await inFlight;
    expect(raceCoalescer.getCached("acme/widget")).toBeNull();
  });
});

describe("RepoHubCore hibernatable WebSocket protocol, isolation & alarms", () => {
  it("keeps socket attachments well under 2 KiB, enforces frame byte cap, deduplicates IDs, and closes past 60m with 4001", async () => {
    const baseMs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const sql = new InMemoryRepoHubSqlAdapter();
    const socket = new FakeSocket();
    const alarms = new FakeAlarmScheduler();
    const hub = new RepoHubCore(
      sql,
      { getWebSockets: () => [socket] },
      alarms,
      { maxInterestsPerSocket: 2, nowMs: () => baseMs },
    );

    const attachment = await hub.attachSocket(
      socket,
      { socketId: "sock-1", principalId: "user-1", nowMs: baseMs },
    );
    expect(parseSocketAttachment(serializeSocketAttachment(attachment))?.principalId).toBe("user-1");
    expect(socket.rawAttachmentBytes()).toBeLessThan(256);
    expect(alarms.scheduledAt).toBe(baseMs + WS_MAX_AGE_MS);

    // Reject oversized raw frame before JSON.parse.
    await hub.handleClientMessage(socket, "x".repeat(MAX_CLIENT_FRAME_BYTES + 1), baseMs);
    expect(socket.parsedFrames().at(-1)).toMatchObject({
      type: "error",
      code: "frame_too_large",
    });

    // Duplicate IDs deduplicate before cap enforcement.
    await hub.handleClientMessage(
      socket,
      JSON.stringify({
        type: "interest.add",
        interests: [
          { id: "i1", repo: "acme/widget", mode: "digest", window: "5m" },
          { id: "i1", repo: "acme/widget", mode: "digest", window: "1m" },
          { id: "i2", repo: "acme/widget", mode: "realtime" },
        ],
      }),
      baseMs,
    );
    expect(socket.parsedFrames().at(-1)).toMatchObject({
      type: "armed",
      interestIds: ["i1", "i2"],
    });

    await hub.handleClientMessage(
      socket,
      JSON.stringify({
        type: "interest.add",
        interests: [{ id: "i3", repo: "acme/widget", mode: "realtime" }],
      }),
      baseMs,
    );
    expect(socket.parsedFrames().at(-1)).toMatchObject({
      type: "error",
      code: "interest_limit_exceeded",
    });

    await hub.handleClientMessage(
      socket,
      JSON.stringify({ type: "interest.remove", interestIds: ["i2"] }),
      baseMs,
    );
    expect(socket.parsedFrames().at(-1)).toMatchObject({
      type: "armed",
      interestIds: ["i1"],
    });
    expect(socket.rawAttachmentBytes()).toBeLessThan(256);

    const alarmOutcome = await hub.onAlarm(baseMs + WS_MAX_AGE_MS);
    expect(alarmOutcome.closedRotatedSockets).toBe(1);
    expect(socket.closed).toEqual([{ code: WS_CLOSE_ROTATE, reason: "max_age_reached" }]);
    expect(alarms.deletedCount).toBeGreaterThanOrEqual(1);
  });

  it("isolates principals using identical interest IDs and survives a throwing socket during alarm flush", async () => {
    const baseMs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const sql = new InMemoryRepoHubSqlAdapter();
    const sockA = new FakeSocket();
    const sockB = new FakeSocket();
    const alarms = new FakeAlarmScheduler();

    const hub = new RepoHubCore(sql, { getWebSockets: () => [sockA, sockB] }, alarms, {
      nowMs: () => baseMs,
    });
    await hub.attachSocket(sockA, { socketId: "sa", principalId: "principal-a", nowMs: baseMs });
    await hub.attachSocket(sockB, { socketId: "sb", principalId: "principal-b", nowMs: baseMs });

    await hub.handleClientMessage(
      sockA,
      JSON.stringify({
        type: "interest.sync",
        interests: [{ id: "shared", repo: "acme/widget", prNumbers: [1], mode: "digest", window: "5m" }],
      }),
      baseMs,
    );
    await hub.handleClientMessage(
      sockB,
      JSON.stringify({
        type: "interest.sync",
        interests: [{ id: "shared", repo: "acme/widget", prNumbers: [2], mode: "digest", window: "5m" }],
      }),
      baseMs,
    );

    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "pr1-ev",
        receivedAt: new Date(baseMs + 1000).toISOString(),
        prNumbers: [1],
      }),
      baseMs + 1000,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "pr2-ev",
        receivedAt: new Date(baseMs + 2000).toISOString(),
        prNumbers: [2],
      }),
      baseMs + 2000,
    );

    // Force sockA to throw on send; sockB must still receive its own digest.
    sockA.throwOnSend = true;
    const outcome = await hub.onAlarm(baseMs + 6 * 60_000);
    expect(outcome.flushedDigests).toHaveLength(2);
    const sockBFrames = sockB.parsedFrames().filter((f) => f.type === "digest");
    expect(sockBFrames).toHaveLength(1);
    if (sockBFrames[0]?.type === "digest") {
      expect(sockBFrames[0].digest.events.every((ev) => ev.prNumbers.includes(2))).toBe(true);
    }
  });

  it("flushes urgent events during digest-mode --since replay and handles Digest Window straddling Quiet Hours", async () => {
    const beforeQuietMs = Date.UTC(2026, 5, 1, 21, 58, 0); // 2m before 22:00-07:00 UTC quiet hours
    const activeOpenMs = Date.UTC(2026, 5, 2, 7, 0, 0);
    const sql = new InMemoryRepoHubSqlAdapter();
    const socket = new FakeSocket();
    const alarms = new FakeAlarmScheduler();

    const hub = new RepoHubCore(sql, { getWebSockets: () => [socket] }, alarms, {
      nowMs: () => beforeQuietMs,
    });

    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "missed-urgent",
        receivedAt: new Date(beforeQuietMs - 10_000).toISOString(),
        event: "merge_group",
        action: "destroyed",
        state: "ejected",
        conclusion: "ejected",
      }),
      beforeQuietMs - 10_000,
    );

    await hub.attachSocket(socket, { socketId: "sock-straddle", principalId: "user-s", nowMs: beforeQuietMs });
    await hub.handleClientMessage(
      socket,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "watch-s",
            repo: "acme/widget",
            mode: "digest",
            window: "5m",
            since: "seq_0",
            quietHours: "22:00-07:00 UTC",
            urgentOn: ["queue.ejected"],
          },
        ],
      }),
      beforeQuietMs,
    );

    const urgentReplay = socket.parsedFrames().find((f) => f.type === "digest");
    expect(urgentReplay?.type).toBe("digest");
    if (urgentReplay?.type === "digest") {
      expect(urgentReplay.digest.urgent).toBe(true);
      expect(urgentReplay.digest.urgentTriggers).toEqual(["queue.ejected"]);
    }

    // Normal event at 21:58 with 5m window would expire at 22:03 (inside quiet hours) -> deferred to 07:00.
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "straddle-ev",
        receivedAt: new Date(beforeQuietMs).toISOString(),
        context: "ci/straddle",
        conclusion: "success",
      }),
      beforeQuietMs,
    );
    const alarmAtStraddle = await hub.onAlarm(beforeQuietMs + 5 * 60_000);
    expect(alarmAtStraddle.flushedDigests).toHaveLength(0);

    // Reconnect after 4001 rotation carrying same principalId receives deferred Morning Digest.
    const rotated = new FakeSocket();
    const liveSockets: FakeSocket[] = [rotated];
    const hub2 = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, alarms, {
      nowMs: () => activeOpenMs - 60_000,
    });
    await hub2.attachSocket(rotated, { socketId: "sock-straddle-2", principalId: "user-s", nowMs: activeOpenMs - 60_000 });
    await hub2.handleClientMessage(
      rotated,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "watch-s",
            repo: "acme/widget",
            mode: "digest",
            window: "5m",
            quietHours: "22:00-07:00 UTC",
            urgentOn: ["queue.ejected"],
          },
        ],
      }),
      activeOpenMs - 60_000,
    );
    const morning = await hub2.onAlarm(activeOpenMs);
    expect(morning.flushedDigests).toHaveLength(1);
    expect(morning.flushedDigests[0]?.batch.morningDigest).toBe(true);
  });

  it("persists pending digests across DO hibernation reload and flushes urgent events immediately without duplicates", async () => {
    const baseMs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const sql = new InMemoryRepoHubSqlAdapter();
    const socket = new FakeSocket();
    const alarms = new FakeAlarmScheduler();

    const hub1 = new RepoHubCore(sql, { getWebSockets: () => [socket] }, alarms, {
      nowMs: () => baseMs,
    });
    await hub1.attachSocket(socket, "sock-digest", baseMs);
    await hub1.handleClientMessage(
      socket,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "watch-main",
            repo: "acme/widget",
            mode: "digest",
            window: "5m",
            urgentOn: ["queue.ejected"],
          },
        ],
      }),
      baseMs,
    );

    const normalIngest = await hub1.ingestEvent(
      makeIncomingEvent({
        deliveryId: "d-1",
        receivedAt: new Date(baseMs + 1000).toISOString(),
        context: "ci/build",
        conclusion: "success",
      }),
      baseMs + 1000,
    );
    expect(normalIngest.bufferedDigestCount).toBe(1);
    expect(normalIngest.deliveredUrgentCount).toBe(0);
    expect(alarms.scheduledAt).toBe(baseMs + 1000 + 5 * 60_000);

    const hub2 = new RepoHubCore(sql, { getWebSockets: () => [socket] }, alarms, {
      nowMs: () => baseMs + 5 * 60_000 + 2000,
    });
    const flush = await hub2.onAlarm(baseMs + 5 * 60_000 + 2000);
    expect(flush.flushedDigests).toHaveLength(1);
    expect(flush.flushedDigests[0]?.interestId).toBe("watch-main");
    expect(flush.flushedDigests[0]?.batch.checksSummary.passedCount).toBe(1);

    const urgentIngest = await hub2.ingestEvent(
      makeIncomingEvent({
        deliveryId: "d-urgent",
        receivedAt: new Date(baseMs + 6 * 60_000).toISOString(),
        event: "merge_group",
        action: "destroyed",
        state: "ejected",
        conclusion: "ejected",
      }),
      baseMs + 6 * 60_000,
    );
    expect(urgentIngest.deliveredUrgentCount).toBe(1);
    const lastFrame = socket.parsedFrames().at(-1);
    expect(lastFrame?.type).toBe("digest");
    if (lastFrame?.type === "digest") {
      expect(lastFrame.digest.urgent).toBe(true);
      expect(lastFrame.digest.urgentTriggers).toEqual(["queue.ejected"]);
      expect(lastFrame.digest.events).toHaveLength(1);
    }
  });

  it("buffers non-urgent events during Quiet Hours and retains Morning Digest across 4001 rotation", async () => {
    const quietStartMs = Date.UTC(2026, 5, 1, 23, 0, 0);
    const activeOpenMs = Date.UTC(2026, 5, 2, 7, 0, 0);
    const sql = new InMemoryRepoHubSqlAdapter();
    const socket = new FakeSocket();
    const alarms = new FakeAlarmScheduler();
    const spy = vi.spyOn(socket, "send");

    const liveSockets: FakeSocket[] = [socket];
    const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, alarms, {
      nowMs: () => quietStartMs,
    });
    await hub.attachSocket(socket, { socketId: "sock-qh", principalId: "user-qh", nowMs: quietStartMs });
    await hub.handleClientMessage(
      socket,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "night-watch",
            repo: "acme/widget",
            mode: "digest",
            window: "5m",
            quietHours: "22:00-07:00 UTC",
          },
        ],
      }),
      quietStartMs,
    );
    const sendsAfterArm = spy.mock.calls.length;

    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "qh-1",
        receivedAt: new Date(quietStartMs + 1000).toISOString(),
        context: "ci/nightly",
        conclusion: "failure",
      }),
      quietStartMs + 1000,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "qh-2",
        receivedAt: new Date(quietStartMs + 2000).toISOString(),
        context: "ci/nightly",
        conclusion: "success",
      }),
      quietStartMs + 2000,
    );
    expect(spy.mock.calls.length).toBe(sendsAfterArm);
    const socketMaxAgeMs = quietStartMs + WS_MAX_AGE_MS;
    expect(alarms.scheduledAt).toBe(socketMaxAgeMs);

    const rotateAlarm = await hub.onAlarm(socketMaxAgeMs);
    expect(rotateAlarm.closedRotatedSockets).toBe(1);
    expect(rotateAlarm.flushedDigests).toHaveLength(0);
    expect(alarms.scheduledAt).toBe(activeOpenMs);

    // If active opening fires while zero sockets are connected, digest is retained for reconnect.
    liveSockets.splice(0, liveSockets.length);
    const missedAlarm = await hub.onAlarm(activeOpenMs);
    expect(missedAlarm.flushedDigests).toHaveLength(0);

    const rotatedSocket = new FakeSocket();
    liveSockets.splice(0, liveSockets.length, rotatedSocket);
    await hub.attachSocket(rotatedSocket, { socketId: "sock-qh-2", principalId: "user-qh", nowMs: activeOpenMs + 10_000 });
    await hub.handleClientMessage(
      rotatedSocket,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "night-watch",
            repo: "acme/widget",
            mode: "digest",
            window: "5m",
            quietHours: "22:00-07:00 UTC",
          },
        ],
      }),
      activeOpenMs + 10_000,
    );

    const morningFlush = await hub.onAlarm(activeOpenMs + 60_000);
    expect(morningFlush.flushedDigests).toHaveLength(1);
    const batch = morningFlush.flushedDigests[0]?.batch;
    expect(batch?.morningDigest).toBe(true);
    expect(batch?.checksSummary.failedChecks).toEqual([]);
    expect(batch?.checksSummary.passedCount).toBe(1);
    expect(rotatedSocket.parsedFrames().at(-1)?.type).toBe("digest");
  });

  it("flushes overdue --since digest immediately, resolves __self__, honors quietHours in realtime, isolates plain issues, and tracks suppressed droppedCount", async () => {
    const sql = new InMemoryRepoHubSqlAdapter();
    const liveSockets: FakeSocket[] = [];
    const alarms = new FakeAlarmScheduler();
    const baseMs = Date.parse("2026-12-26T12:00:00.000Z");
    const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, alarms);

    // Seed an older event (6m before reconnect) and an ignored bot event + plain issue event.
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "del-old-1",
        receivedAt: new Date(baseMs - 6 * 60_000).toISOString(),
        prNumbers: [42],
        actor: "teammate",
      }),
      baseMs - 6 * 60_000,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "del-bot-ignored",
        receivedAt: new Date(baseMs - 4 * 60_000).toISOString(),
        prNumbers: [42],
        actor: "renovate[bot]",
        actorIsBot: true,
      }),
      baseMs - 4 * 60_000,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "del-self-ignored",
        receivedAt: new Date(baseMs - 3 * 60_000).toISOString(),
        prNumbers: [42],
        actor: "alice",
      }),
      baseMs - 3 * 60_000,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "del-plain-issue",
        event: "issues",
        action: "opened",
        receivedAt: new Date(baseMs - 2 * 60_000).toISOString(),
        prNumbers: [],
        actor: "teammate",
      }),
      baseMs - 2 * 60_000,
    );

    const sock = new FakeSocket();
    liveSockets.push(sock);
    await hub.attachSocket(sock, {
      socketId: "sock-p10",
      principalId: "user-alice",
      ownerLogin: "alice",
      nowMs: baseMs,
    });
    await hub.handleClientMessage(
      sock,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "pr42-digest",
            repo: "acme/widget",
            prNumbers: [42],
            since: "seq_0",
            mode: "digest",
            window: "5m",
            ignoreBots: true,
            ignoreSelf: "__self__",
          },
        ],
      }),
      baseMs,
    );

    const frames = sock.parsedFrames();
    const digestFrame = frames.find((f) => f.type === "digest");
    expect(digestFrame).toBeDefined();
    if (digestFrame?.type === "digest") {
      expect(digestFrame.digest.events.map((e) => e.deliveryId)).toEqual(["del-old-1"]);
      expect(digestFrame.digest.droppedCount).toBe(2);
    }

    // Live suppressed events do not schedule a digest wake, and accumulate into next digest droppedCount.
    const scheduleBefore = alarms.scheduledAt;
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "del-live-self",
        receivedAt: new Date(baseMs + 10_000).toISOString(),
        prNumbers: [42],
        actor: "alice",
      }),
      baseMs + 10_000,
    );
    expect(alarms.scheduledAt).toBe(scheduleBefore);

    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "del-live-real",
        receivedAt: new Date(baseMs + 20_000).toISOString(),
        prNumbers: [42],
        actor: "bob",
      }),
      baseMs + 20_000,
    );
    const liveFlush = await hub.onAlarm(baseMs + 20_000 + 5 * 60_000);
    expect(liveFlush.flushedDigests[0]?.batch.droppedCount).toBe(1);
    expect(liveFlush.flushedDigests[0]?.batch.events.map((e) => e.deliveryId)).toEqual([
      "del-live-real",
    ]);

    // Realtime mode during quietHours buffers non-urgent events for Morning Digest, emits urgent bypass immediately.
    const quietMs = Date.parse("2026-12-26T23:00:00.000Z");
    const activeMs = Date.parse("2026-12-27T07:00:00.000Z");
    const rtSock = new FakeSocket();
    liveSockets.splice(0, liveSockets.length, rtSock);
    await hub.attachSocket(rtSock, {
      socketId: "sock-rt-qh",
      principalId: "user-rt",
      ownerLogin: "alice",
      nowMs: quietMs,
    });
    await hub.handleClientMessage(
      rtSock,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "rt-qh",
            repo: "acme/widget",
            mode: "realtime",
            quietHours: "22:00-07:00 UTC",
            urgentOn: ["pr.conflicting"],
            urgentBypassQuietHours: true,
            ignoreSelf: "__self__",
          },
        ],
      }),
      quietMs,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "del-rt-quiet",
        receivedAt: new Date(quietMs + 1000).toISOString(),
        actor: "bob",
      }),
      quietMs + 1000,
    );
    expect(rtSock.parsedFrames().some((f) => f.type === "event")).toBe(false);

    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "del-rt-urgent",
        event: "pull_request",
        state: "conflicting",
        receivedAt: new Date(quietMs + 2000).toISOString(),
        actor: "bob",
      }),
      quietMs + 2000,
    );
    // Earlier buffered Quiet Hours event is combined with the urgent event into an urgent digest frame.
    const urgentDigests = rtSock.parsedFrames().filter((f) => f.type === "digest");
    expect(urgentDigests).toHaveLength(1);
    const urgentFrame = urgentDigests[0];
    if (urgentFrame?.type === "digest") {
      expect(urgentFrame.digest.urgent).toBe(true);
      expect(urgentFrame.digest.events.map((e) => e.deliveryId)).toEqual([
        "del-rt-quiet",
        "del-rt-urgent",
      ]);
    }
    expect(rtSock.parsedFrames().some((f) => f.type === "event")).toBe(false);

    // No stranded events remain for the morning alarm.
    const morning = await hub.onAlarm(activeMs);
    expect(morning.flushedDigests).toHaveLength(0);
  });

  it("avoids re-replaying unchanged interests on interest.sync, advances cursor past suppressed tail, and resets suppressedCount on empty alarm", async () => {
    const sql = new InMemoryRepoHubSqlAdapter();
    const liveSockets: FakeSocket[] = [];
    const alarms = new FakeAlarmScheduler();
    const baseMs = Date.parse("2026-12-26T12:00:00.000Z");
    const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, alarms);

    // seq_1: real old event (6m ago -> overdue for 5m window)
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "del-keep-1",
        receivedAt: new Date(baseMs - 6 * 60_000).toISOString(),
        prNumbers: [7],
        actor: "teammate",
      }),
      baseMs - 6 * 60_000,
    );
    // seq_2: suppressed tail event
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "del-tail-bot",
        receivedAt: new Date(baseMs - 2 * 60_000).toISOString(),
        prNumbers: [7],
        actor: "dependabot[bot]",
        actorIsBot: true,
      }),
      baseMs - 2 * 60_000,
    );

    const sock = new FakeSocket();
    liveSockets.push(sock);
    await hub.attachSocket(sock, {
      socketId: "sock-sync",
      principalId: "user-sync",
      ownerLogin: "alice",
      nowMs: baseMs,
    });
    const syncPayload = JSON.stringify({
      type: "interest.sync",
      interests: [
        {
          id: "pr7",
          repo: "acme/widget",
          prNumbers: [7],
          since: "seq_0",
          mode: "digest",
          window: "5m",
          ignoreBots: true,
        },
      ],
    });
    await hub.handleClientMessage(sock, syncPayload, baseMs);

    const firstDigests = sock.parsedFrames().filter((f) => f.type === "digest");
    expect(firstDigests).toHaveLength(1);
    if (firstDigests[0]?.type === "digest") {
      // Cursor advances past suppressed tail seq_2 so re-arming with windowEndCursor won't re-count seq_2.
      expect(firstDigests[0].cursor).toBe("seq_2");
      expect(firstDigests[0].digest.windowEndCursor).toBe("seq_2");
      expect(firstDigests[0].digest.droppedCount).toBe(1);
    }

    // Re-syncing the exact same unchanged interest does NOT re-replay or re-emit digests.
    await hub.handleClientMessage(sock, syncPayload, baseMs + 1000);
    expect(sock.parsedFrames().filter((f) => f.type === "digest")).toHaveLength(1);

    // Attachment lastCursor stays monotonic at seq_2.
    expect(parseSocketAttachment(sock.deserializeAttachment())?.lastCursor).toBe("seq_2");

    // Suppressed-only events followed by empty schedule alarm clear suppressedCount cleanly.
    const subKey = `${encodeURIComponent("user-sync")}::${encodeURIComponent("acme/widget")}::${encodeURIComponent("pr7")}`;
    sql.exec(
      "INSERT INTO repo_hub_suppressed_counts (subscription_key, count) VALUES (?, ?) ON CONFLICT(subscription_key) DO UPDATE SET count = COUNT + excluded.count",
      subKey,
      3,
    );
    sql.exec(
      "INSERT INTO repo_hub_schedules (subscription_key, due_at_ms, morning_digest, interest_json) VALUES (?, ?, ?, ?) ON CONFLICT(subscription_key) DO UPDATE SET due_at_ms = excluded.due_at_ms, morning_digest = excluded.morning_digest, interest_json = excluded.interest_json",
      subKey,
      baseMs + 2000,
      0,
      JSON.stringify({
        id: "pr7",
        repo: "acme/widget",
        prNumbers: [7],
        mode: "digest",
        window: "5m",
        ignoreBots: true,
      }),
    );
    await hub.onAlarm(baseMs + 5000);
    expect(
      sql.exec("SELECT count FROM repo_hub_suppressed_counts WHERE subscription_key = ?", subKey),
    ).toEqual([]);
  });

  it("forwards suppressedCount on realtime live events across rotated sockets and once on --since replay", async () => {
    const sql = new InMemoryRepoHubSqlAdapter();
    const liveSockets: FakeSocket[] = [];
    const alarms = new FakeAlarmScheduler();
    const baseMs = Date.parse("2026-12-26T12:00:00.000Z");
    const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, alarms, {
      nowMs: () => baseMs,
    });

    // Live ingest: two rotated sockets sharing the same principalId/interestId/repo.
    const sock1 = new FakeSocket();
    const sock2 = new FakeSocket();
    liveSockets.push(sock1, sock2);
    await hub.attachSocket(sock1, {
      socketId: "rt-1",
      principalId: "user-rt-live",
      ownerLogin: "alice",
      nowMs: baseMs,
    });
    await hub.attachSocket(sock2, {
      socketId: "rt-2",
      principalId: "user-rt-live",
      ownerLogin: "alice",
      nowMs: baseMs,
    });
    const rtSync = JSON.stringify({
      type: "interest.sync",
      interests: [
        {
          id: "rt-watch",
          repo: "acme/widget",
          prNumbers: [42],
          mode: "realtime",
          ignoreSelf: "__self__",
          ignoreBots: true,
        },
      ],
    });
    await hub.handleClientMessage(sock1, rtSync, baseMs);
    await hub.handleClientMessage(sock2, rtSync, baseMs);

    // One self event and one bot event -> suppressed count reaches 2 (not 4 across two sockets).
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "rt-sup-self",
        receivedAt: new Date(baseMs + 1000).toISOString(),
        actor: "alice",
      }),
      baseMs + 1000,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "rt-sup-bot",
        receivedAt: new Date(baseMs + 2000).toISOString(),
        actor: "renovate[bot]",
        actorIsBot: true,
      }),
      baseMs + 2000,
    );
    expect(sock1.parsedFrames().filter((f) => f.type === "event")).toHaveLength(0);
    expect(sock2.parsedFrames().filter((f) => f.type === "event")).toHaveLength(0);

    // Next non-suppressed event delivers suppressedCount: 2 to BOTH rotated sockets, then resets.
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "rt-live-1",
        receivedAt: new Date(baseMs + 3000).toISOString(),
        actor: "bob",
      }),
      baseMs + 3000,
    );
    for (const s of [sock1, sock2]) {
      const events = s.parsedFrames().filter((f) => f.type === "event");
      expect(events).toHaveLength(1);
      if (events[0]?.type === "event") {
        expect(events[0].suppressedCount).toBe(2);
      }
    }

    // Subsequent live event omits suppressedCount after reset.
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "rt-live-2",
        receivedAt: new Date(baseMs + 4000).toISOString(),
        actor: "bob",
      }),
      baseMs + 4000,
    );
    for (const s of [sock1, sock2]) {
      const events = s.parsedFrames().filter((f) => f.type === "event");
      expect(events).toHaveLength(2);
      if (events[1]?.type === "event") {
        expect(events[1].suppressedCount).toBeUndefined();
      }
    }

    // --since replay: reports suppressedCount only on the first replayed event and resets.
    const replaySock = new FakeSocket();
    liveSockets.splice(0, liveSockets.length, replaySock);
    await hub.attachSocket(replaySock, {
      socketId: "rt-replay",
      principalId: "user-rt-replay",
      ownerLogin: "alice",
      nowMs: baseMs + 5000,
    });
    await hub.handleClientMessage(
      replaySock,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "rt-watch-replay",
            repo: "acme/widget",
            prNumbers: [42],
            since: "seq_0",
            mode: "realtime",
            ignoreSelf: "__self__",
            ignoreBots: true,
          },
        ],
      }),
      baseMs + 5000,
    );
    const replayed = replaySock.parsedFrames().filter((f) => f.type === "event");
    expect(replayed).toHaveLength(2);
    if (replayed[0]?.type === "event" && replayed[1]?.type === "event") {
      expect(replayed[0].event.deliveryId).toBe("rt-live-1");
      expect(replayed[0].suppressedCount).toBe(2);
      expect(replayed[1].event.deliveryId).toBe("rt-live-2");
      expect(replayed[1].suppressedCount).toBeUndefined();
    }
  });

  it("does not double-count suppressed events across rotation --since replay for an existing subKey", async () => {
    const sql = new InMemoryRepoHubSqlAdapter();
    const liveSockets: FakeSocket[] = [];
    const alarms = new FakeAlarmScheduler();
    const baseMs = Date.parse("2026-12-26T12:00:00.000Z");
    const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, alarms, {
      nowMs: () => baseMs,
    });

    const sock1 = new FakeSocket();
    liveSockets.push(sock1);
    await hub.attachSocket(sock1, {
      socketId: "rot-1",
      principalId: "user-rot",
      ownerLogin: "alice",
      nowMs: baseMs,
    });
    await hub.handleClientMessage(
      sock1,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "rt-rot",
            repo: "acme/widget",
            prNumbers: [42],
            mode: "realtime",
            ignoreSelf: "__self__",
            ignoreBots: true,
          },
        ],
      }),
      baseMs,
    );

    // Live suppressed events seq_1 and seq_2 on sock1.
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "rot-sup-1",
        receivedAt: new Date(baseMs + 1000).toISOString(),
        actor: "alice",
      }),
      baseMs + 1000,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "rot-sup-2",
        receivedAt: new Date(baseMs + 2000).toISOString(),
        actor: "renovate[bot]",
        actorIsBot: true,
      }),
      baseMs + 2000,
    );

    // Rotation socket sock2 joins same subKey and replays from seq_0.
    const sock2 = new FakeSocket();
    liveSockets.push(sock2);
    await hub.attachSocket(sock2, {
      socketId: "rot-2",
      principalId: "user-rot",
      ownerLogin: "alice",
      nowMs: baseMs + 2500,
    });
    await hub.handleClientMessage(
      sock2,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "rt-rot",
            repo: "acme/widget",
            prNumbers: [42],
            since: "seq_0",
            mode: "realtime",
            ignoreSelf: "__self__",
            ignoreBots: true,
          },
        ],
      }),
      baseMs + 2500,
    );

    // Live non-suppressed seq_3 must report suppressedCount: 2 (not 4) on both sockets.
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "rot-live-3",
        receivedAt: new Date(baseMs + 3000).toISOString(),
        actor: "bob",
      }),
      baseMs + 3000,
    );
    for (const s of [sock1, sock2]) {
      const events = s.parsedFrames().filter((f) => f.type === "event");
      expect(events).toHaveLength(1);
      if (events[0]?.type === "event") {
        expect(events[0].event.deliveryId).toBe("rot-live-3");
        expect(events[0].suppressedCount).toBe(2);
      }
    }

    // Subsequent live seq_4 omits suppressedCount.
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "rot-live-4",
        receivedAt: new Date(baseMs + 4000).toISOString(),
        actor: "bob",
      }),
      baseMs + 4000,
    );
    for (const s of [sock1, sock2]) {
      const events = s.parsedFrames().filter((f) => f.type === "event");
      expect(events).toHaveLength(2);
      if (events[1]?.type === "event") {
        expect(events[1].suppressedCount).toBeUndefined();
      }
    }
  });

  it("attributes interleaved and trailing suppressed events in seq order during realtime --since replay", async () => {
    const sql = new InMemoryRepoHubSqlAdapter();
    const liveSockets: FakeSocket[] = [];
    const alarms = new FakeAlarmScheduler();
    const baseMs = Date.parse("2026-12-26T12:00:00.000Z");
    const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, alarms, {
      nowMs: () => baseMs,
    });

    // seq_1: suppressed, seq_2: matching, seq_3: suppressed tail.
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "seq1-sup",
        receivedAt: new Date(baseMs + 1000).toISOString(),
        actor: "alice",
      }),
      baseMs + 1000,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "seq2-match",
        receivedAt: new Date(baseMs + 2000).toISOString(),
        actor: "bob",
      }),
      baseMs + 2000,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "seq3-sup-tail",
        receivedAt: new Date(baseMs + 3000).toISOString(),
        actor: "renovate[bot]",
        actorIsBot: true,
      }),
      baseMs + 3000,
    );

    const sock = new FakeSocket();
    liveSockets.push(sock);
    await hub.attachSocket(sock, {
      socketId: "seq-replay-1",
      principalId: "user-seq",
      ownerLogin: "alice",
      nowMs: baseMs + 4000,
    });
    await hub.handleClientMessage(
      sock,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "rt-seq",
            repo: "acme/widget",
            prNumbers: [42],
            since: "seq_0",
            mode: "realtime",
            ignoreSelf: "__self__",
            ignoreBots: true,
          },
        ],
      }),
      baseMs + 4000,
    );

    const replayed = sock.parsedFrames().filter((f) => f.type === "event");
    expect(replayed).toHaveLength(1);
    if (replayed[0]?.type === "event") {
      expect(replayed[0].event.deliveryId).toBe("seq2-match");
      expect(replayed[0].suppressedCount).toBe(1);
    }

    // Live continuation delivering seq_4 reports suppressedCount: 1 for trailing seq_3.
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "seq4-live",
        receivedAt: new Date(baseMs + 5000).toISOString(),
        actor: "bob",
      }),
      baseMs + 5000,
    );
    const afterLive = sock.parsedFrames().filter((f) => f.type === "event");
    expect(afterLive).toHaveLength(2);
    if (afterLive[1]?.type === "event") {
      expect(afterLive[1].event.deliveryId).toBe("seq4-live");
      expect(afterLive[1].suppressedCount).toBe(1);
    }

    // Fresh subscription (after removing previous interest) with --since seq_2 counts seq_3 once on seq_4.
    await hub.handleClientMessage(
      sock,
      JSON.stringify({ type: "interest.remove", interestIds: ["rt-seq"] }),
      baseMs + 6000,
    );
    const freshSock = new FakeSocket();
    liveSockets.splice(0, liveSockets.length, freshSock);
    await hub.attachSocket(freshSock, {
      socketId: "seq-replay-2",
      principalId: "user-seq",
      ownerLogin: "alice",
      nowMs: baseMs + 6000,
    });
    await hub.handleClientMessage(
      freshSock,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "rt-seq",
            repo: "acme/widget",
            prNumbers: [42],
            since: "seq_2",
            mode: "realtime",
            ignoreSelf: "__self__",
            ignoreBots: true,
          },
        ],
      }),
      baseMs + 6000,
    );
    const freshEvents = freshSock.parsedFrames().filter((f) => f.type === "event");
    expect(freshEvents).toHaveLength(1);
    if (freshEvents[0]?.type === "event") {
      expect(freshEvents[0].event.deliveryId).toBe("seq4-live");
      expect(freshEvents[0].suppressedCount).toBe(1);
    }
  });

  it("cleans up suppressed counts and watermarks on detach, empty alarm, and repo revocation while retaining active ones", async () => {
    const sql = new InMemoryRepoHubSqlAdapter();
    const liveSockets: FakeSocket[] = [];
    const alarms = new FakeAlarmScheduler();
    const baseMs = Date.parse("2026-12-26T12:00:00.000Z");
    let authorized = true;
    const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, alarms, {
      nowMs: () => baseMs,
      authorizeRepo: () => authorized,
    });

    const subKeyFor = (principalId: string, interestId: string, repo = "acme/widget") =>
      `${encodeURIComponent(principalId)}::${encodeURIComponent(repo.toLowerCase())}::${encodeURIComponent(interestId)}`;
    const readCount = (subKey: string) =>
      sql.exec("SELECT count FROM repo_hub_suppressed_counts WHERE subscription_key = ?", subKey);
    const readWatermark = (subKey: string) =>
      sql.exec(
        "SELECT last_seq FROM repo_hub_suppressed_watermarks WHERE subscription_key = ?",
        subKey,
      );

    // 1. detachSocket clears count and watermark for a realtime subscription with no other live socket or schedule.
    const rtSock1 = new FakeSocket();
    liveSockets.push(rtSock1);
    await hub.attachSocket(rtSock1, {
      socketId: "clean-rt-1",
      principalId: "user-clean-rt",
      ownerLogin: "alice",
      nowMs: baseMs,
    });
    await hub.handleClientMessage(
      rtSock1,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "rt-clean",
            repo: "acme/widget",
            prNumbers: [42],
            mode: "realtime",
            ignoreSelf: "__self__",
          },
        ],
      }),
      baseMs,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "clean-rt-sup-1",
        receivedAt: new Date(baseMs + 1000).toISOString(),
        actor: "alice",
      }),
      baseMs + 1000,
    );
    const rtSubKey = subKeyFor("user-clean-rt", "rt-clean");
    expect(readCount(rtSubKey)).toEqual([{ count: 1 }]);
    expect(readWatermark(rtSubKey)).toEqual([{ last_seq: 1 }]);

    // Detaching rtSock1 while rotated rtSock2 is still live preserves count & watermark.
    const rtSock2 = new FakeSocket();
    liveSockets.push(rtSock2);
    await hub.attachSocket(rtSock2, {
      socketId: "clean-rt-2",
      principalId: "user-clean-rt",
      ownerLogin: "alice",
      nowMs: baseMs + 1500,
    });
    await hub.handleClientMessage(
      rtSock2,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "rt-clean",
            repo: "acme/widget",
            prNumbers: [42],
            mode: "realtime",
            ignoreSelf: "__self__",
          },
        ],
      }),
      baseMs + 1500,
    );
    hub.detachSocket("clean-rt-1", baseMs + 2000);
    expect(readCount(rtSubKey)).toEqual([{ count: 1 }]);
    expect(readWatermark(rtSubKey)).toEqual([{ last_seq: 1 }]);

    // Detaching the last live socket with no pending schedule clears both rows.
    hub.detachSocket("clean-rt-2", baseMs + 2500);
    expect(readCount(rtSubKey)).toEqual([]);
    expect(readWatermark(rtSubKey)).toEqual([]);

    // 2. detachSocket preserves count & watermark when a digest schedule is pending (4001 rotation / Morning Digest).
    const digSock = new FakeSocket();
    liveSockets.splice(0, liveSockets.length, digSock);
    await hub.attachSocket(digSock, {
      socketId: "clean-dig-1",
      principalId: "user-clean-dig",
      ownerLogin: "alice",
      nowMs: baseMs + 3000,
    });
    await hub.handleClientMessage(
      digSock,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "dig-clean",
            repo: "acme/widget",
            prNumbers: [42],
            mode: "digest",
            window: "5m",
            ignoreSelf: "__self__",
          },
        ],
      }),
      baseMs + 3000,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "clean-dig-sup",
        receivedAt: new Date(baseMs + 3100).toISOString(),
        actor: "alice",
      }),
      baseMs + 3100,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "clean-dig-match",
        receivedAt: new Date(baseMs + 3200).toISOString(),
        actor: "bob",
      }),
      baseMs + 3200,
    );
    const digSubKey = subKeyFor("user-clean-dig", "dig-clean");
    expect(readCount(digSubKey)).toEqual([{ count: 1 }]);
    expect(readWatermark(digSubKey)).toEqual([{ last_seq: 2 }]);
    hub.detachSocket("clean-dig-1", baseMs + 3500);
    expect(readCount(digSubKey)).toEqual([{ count: 1 }]);
    expect(readWatermark(digSubKey)).toEqual([{ last_seq: 2 }]);

    // 3. onAlarm clears both count & watermark when an expired schedule has no pending events and no live socket.
    sql.exec("DELETE FROM repo_hub_pending_digests WHERE interest_id = ?", digSubKey);
    await hub.onAlarm(baseMs + 10 * 60_000);
    expect(readCount(digSubKey)).toEqual([]);
    expect(readWatermark(digSubKey)).toEqual([]);

    // 4. ingestEvent repo revocation clears count & watermark when no live socket remains.
    const revSock = new FakeSocket();
    liveSockets.splice(0, liveSockets.length, revSock);
    await hub.attachSocket(revSock, {
      socketId: "clean-rev-1",
      principalId: "user-clean-rev",
      ownerLogin: "alice",
      nowMs: baseMs + 11 * 60_000,
    });
    await hub.handleClientMessage(
      revSock,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "rev-clean",
            repo: "acme/widget",
            prNumbers: [42],
            mode: "realtime",
            ignoreSelf: "__self__",
          },
        ],
      }),
      baseMs + 11 * 60_000,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "clean-rev-sup",
        receivedAt: new Date(baseMs + 11 * 60_000 + 1000).toISOString(),
        actor: "alice",
      }),
      baseMs + 11 * 60_000 + 1000,
    );
    const revSubKey = subKeyFor("user-clean-rev", "rev-clean");
    expect(readCount(revSubKey)).toEqual([{ count: 1 }]);
    expect(readWatermark(revSubKey)).toEqual([{ last_seq: 4 }]);

    authorized = false;
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "clean-rev-trigger",
        receivedAt: new Date(baseMs + 11 * 60_000 + 2000).toISOString(),
        actor: "bob",
      }),
      baseMs + 11 * 60_000 + 2000,
    );
    expect(readCount(revSubKey)).toEqual([]);
    expect(readWatermark(revSubKey)).toEqual([]);
  });

  it("cleans up suppressed counts and watermarks when a watch interest is replaced with a waitTarget via interest.add or interest.sync", async () => {
    const baseMs = Date.parse("2026-12-26T12:00:00.000Z");
    const subKeyFor = (principalId: string, interestId: string, repo = "acme/widget") =>
      `${encodeURIComponent(principalId)}::${encodeURIComponent(repo.toLowerCase())}::${encodeURIComponent(interestId)}`;

    const replaceFrameTypes: readonly ("interest.add" | "interest.sync")[] = [
      "interest.add",
      "interest.sync",
    ];
    for (const replaceFrameType of replaceFrameTypes) {
      const sql = new InMemoryRepoHubSqlAdapter();
      const liveSockets: FakeSocket[] = [];
      const alarms = new FakeAlarmScheduler();
      const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, alarms, {
        nowMs: () => baseMs,
        evaluateWaitTarget: (repo) => ({
          status: "terminal",
          output: {
            verdict: "READY",
            exitCode: 0,
            repo,
            target: "pr#42",
            failingChecks: [],
            pendingChecks: [],
          },
        }),
      });

      const sock = new FakeSocket();
      liveSockets.push(sock);
      await hub.attachSocket(sock, {
        socketId: `wt-replace-${replaceFrameType}`,
        principalId: "user-wt-replace",
        ownerLogin: "alice",
        nowMs: baseMs,
      });
      await hub.handleClientMessage(
        sock,
        JSON.stringify({
          type: "interest.sync",
          interests: [
            {
              id: "shared-id",
              repo: "acme/widget",
              prNumbers: [42],
              mode: "realtime",
              ignoreSelf: "__self__",
            },
          ],
        }),
        baseMs,
      );
      await hub.ingestEvent(
        makeIncomingEvent({
          deliveryId: `wt-sup-${replaceFrameType}`,
          receivedAt: new Date(baseMs + 1000).toISOString(),
          actor: "alice",
        }),
        baseMs + 1000,
      );

      const subKey = subKeyFor("user-wt-replace", "shared-id");
      expect(
        sql.exec("SELECT count FROM repo_hub_suppressed_counts WHERE subscription_key = ?", subKey),
      ).toEqual([{ count: 1 }]);
      expect(
        sql.exec(
          "SELECT last_seq FROM repo_hub_suppressed_watermarks WHERE subscription_key = ?",
          subKey,
        ),
      ).toEqual([{ last_seq: 1 }]);

      await hub.handleClientMessage(
        sock,
        JSON.stringify({
          type: replaceFrameType,
          interests: [
            {
              id: "shared-id",
              repo: "acme/widget",
              waitTarget: { kind: "pr_ready", prNumber: 42 },
            },
          ],
        }),
        baseMs + 2000,
      );

      expect(sock.parsedFrames().some((f) => f.type === "verdict")).toBe(true);
      expect(
        sql.exec("SELECT count FROM repo_hub_suppressed_counts WHERE subscription_key = ?", subKey),
      ).toEqual([]);
      expect(
        sql.exec(
          "SELECT last_seq FROM repo_hub_suppressed_watermarks WHERE subscription_key = ?",
          subKey,
        ),
      ).toEqual([]);
    }
  });

  it("reclaims wake history on orphan detach/alarm, clears stale wait checks on waitTarget-to-watch replace, and skips waitTarget sockets in broadcastDigest", async () => {
    const sql = new InMemoryRepoHubSqlAdapter();
    const liveSockets: FakeSocket[] = [];
    const alarms = new FakeAlarmScheduler();
    const baseMs = Date.parse("2026-12-26T12:00:00.000Z");
    const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, alarms, {
      nowMs: () => baseMs,
      evaluateWaitTarget: () => ({
        status: "pending",
        reason: "waiting for checks",
        pendingChecks: ["ci/test"],
        failingChecks: [],
        nextCheckAtMs: baseMs + 30_000,
      }),
    });

    const subKeyFor = (principalId: string, interestId: string, repo = "acme/widget") =>
      `${encodeURIComponent(principalId)}::${encodeURIComponent(repo.toLowerCase())}::${encodeURIComponent(interestId)}`;
    const readWakeHistory = (subKey: string) =>
      sql.exec(
        "SELECT timestamps_json FROM repo_hub_wake_history WHERE subscription_key = ?",
        subKey,
      );

    // 1. wake_history reclaimed on unscheduled detachSocket and empty orphan onAlarm, preserved while scheduled.
    const rtSock = new FakeSocket();
    liveSockets.push(rtSock);
    await hub.attachSocket(rtSock, {
      socketId: "wh-rt",
      principalId: "user-wh-rt",
      ownerLogin: "alice",
      nowMs: baseMs,
    });
    await hub.handleClientMessage(
      rtSock,
      JSON.stringify({
        type: "interest.sync",
        interests: [{ id: "wh-id", repo: "acme/widget", mode: "realtime" }],
      }),
      baseMs,
    );
    const rtSubKey = subKeyFor("user-wh-rt", "wh-id");
    sql.exec(
      "INSERT INTO repo_hub_wake_history (subscription_key, timestamps_json) VALUES (?, ?) ON CONFLICT(subscription_key) DO UPDATE SET timestamps_json = excluded.timestamps_json",
      rtSubKey,
      JSON.stringify([baseMs]),
    );
    hub.detachSocket("wh-rt", baseMs + 1000);
    expect(readWakeHistory(rtSubKey)).toEqual([]);

    const digSock = new FakeSocket();
    liveSockets.splice(0, liveSockets.length, digSock);
    await hub.attachSocket(digSock, {
      socketId: "wh-dig",
      principalId: "user-wh-dig",
      ownerLogin: "alice",
      nowMs: baseMs + 2000,
    });
    await hub.handleClientMessage(
      digSock,
      JSON.stringify({
        type: "interest.sync",
        interests: [{ id: "wh-d", repo: "acme/widget", mode: "digest", window: "5m" }],
      }),
      baseMs + 2000,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "wh-dig-ev",
        receivedAt: new Date(baseMs + 2100).toISOString(),
        actor: "bob",
      }),
      baseMs + 2100,
    );
    const digSubKey = subKeyFor("user-wh-dig", "wh-d");
    sql.exec(
      "INSERT INTO repo_hub_wake_history (subscription_key, timestamps_json) VALUES (?, ?) ON CONFLICT(subscription_key) DO UPDATE SET timestamps_json = excluded.timestamps_json",
      digSubKey,
      JSON.stringify([baseMs + 2000]),
    );
    // Still scheduled -> detach keeps wake_history.
    hub.detachSocket("wh-dig", baseMs + 2500);
    expect(readWakeHistory(digSubKey)).toHaveLength(1);
    // Empty expired schedule with no live socket -> onAlarm clears wake_history.
    sql.exec("DELETE FROM repo_hub_pending_digests WHERE interest_id = ?", digSubKey);
    await hub.onAlarm(baseMs + 10 * 60_000);
    expect(readWakeHistory(digSubKey)).toEqual([]);

    // 2. Replacing a pending waitTarget interest with a watch interest clears repo_hub_wait_checks.
    const replaceSock = new FakeSocket();
    liveSockets.splice(0, liveSockets.length, replaceSock);
    await hub.attachSocket(replaceSock, {
      socketId: "wt-to-watch",
      principalId: "user-wt-watch",
      ownerLogin: "alice",
      nowMs: baseMs + 11 * 60_000,
    });
    await hub.handleClientMessage(
      replaceSock,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "flip-id",
            repo: "acme/widget",
            waitTarget: { kind: "pr_ready", prNumber: 42 },
          },
        ],
      }),
      baseMs + 11 * 60_000,
    );
    expect(sql.exec("SELECT socket_id, interest_id, check_at_ms FROM repo_hub_wait_checks")).toEqual(
      [{ socket_id: "wt-to-watch", interest_id: "flip-id", check_at_ms: baseMs + 30_000 }],
    );
    await hub.handleClientMessage(
      replaceSock,
      JSON.stringify({
        type: "interest.add",
        interests: [{ id: "flip-id", repo: "acme/widget", mode: "digest", window: "5m" }],
      }),
      baseMs + 11 * 60_000 + 1000,
    );
    expect(sql.exec("SELECT socket_id, interest_id, check_at_ms FROM repo_hub_wait_checks")).toEqual(
      [],
    );

    // 3. broadcastDigest does not send digest frames to a socket holding a waitTarget with the same id & repo.
    const watchSock = new FakeSocket();
    const waitSock = new FakeSocket();
    liveSockets.splice(0, liveSockets.length, watchSock, waitSock);
    const t0 = baseMs + 20 * 60_000;
    await hub.attachSocket(watchSock, {
      socketId: "bd-watch",
      principalId: "user-bd",
      ownerLogin: "alice",
      nowMs: t0,
    });
    await hub.attachSocket(waitSock, {
      socketId: "bd-wait",
      principalId: "user-bd",
      ownerLogin: "alice",
      nowMs: t0,
    });
    await hub.handleClientMessage(
      watchSock,
      JSON.stringify({
        type: "interest.sync",
        interests: [{ id: "same-id", repo: "acme/widget", mode: "digest", window: "5m" }],
      }),
      t0,
    );
    await hub.handleClientMessage(
      waitSock,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "same-id",
            repo: "acme/widget",
            waitTarget: { kind: "pr_ready", prNumber: 42 },
          },
        ],
      }),
      t0,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "bd-ev-1",
        receivedAt: new Date(t0 + 1000).toISOString(),
        actor: "bob",
      }),
      t0 + 1000,
    );
    await hub.onAlarm(t0 + 6 * 60_000);
    expect(watchSock.parsedFrames().filter((f) => f.type === "digest")).toHaveLength(1);
    expect(waitSock.parsedFrames().filter((f) => f.type === "digest")).toHaveLength(0);
  });

  it("waitTarget termination, removal, and detach do not wipe an offline watch subscription's preserved state", async () => {
    const sql = new InMemoryRepoHubSqlAdapter();
    const liveSockets: FakeSocket[] = [];
    const alarms = new FakeAlarmScheduler();
    const baseMs = Date.parse("2026-12-26T12:00:00.000Z");
    let evalStatus: "pending" | "terminal" = "pending";
    const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, alarms, {
      nowMs: () => baseMs,
      evaluateWaitTarget: (repo) =>
        evalStatus === "terminal"
          ? {
              status: "terminal",
              output: {
                verdict: "READY",
                exitCode: 0,
                repo,
                target: "pr#42",
                failingChecks: [],
                pendingChecks: [],
              },
            }
          : {
              status: "pending",
              reason: "waiting for checks",
              pendingChecks: ["ci/test"],
              failingChecks: [],
              nextCheckAtMs: baseMs + 30_000,
            },
    });

    const subKey = `${encodeURIComponent("user-iso")}::${encodeURIComponent("acme/widget")}::${encodeURIComponent("shared-id")}`;

    // Watch socket buffers a digest + suppressed count + watermark + wake history, then goes offline (4001 rotation).
    const watchSock = new FakeSocket();
    liveSockets.push(watchSock);
    await hub.attachSocket(watchSock, {
      socketId: "iso-watch",
      principalId: "user-iso",
      ownerLogin: "alice",
      nowMs: baseMs,
    });
    await hub.handleClientMessage(
      watchSock,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "shared-id",
            repo: "acme/widget",
            prNumbers: [42],
            mode: "digest",
            window: "5m",
            ignoreSelf: "__self__",
          },
        ],
      }),
      baseMs,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "iso-sup",
        receivedAt: new Date(baseMs + 1000).toISOString(),
        actor: "alice",
      }),
      baseMs + 1000,
    );
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "iso-match",
        receivedAt: new Date(baseMs + 2000).toISOString(),
        actor: "bob",
      }),
      baseMs + 2000,
    );
    sql.exec(
      "INSERT INTO repo_hub_wake_history (subscription_key, timestamps_json) VALUES (?, ?) ON CONFLICT(subscription_key) DO UPDATE SET timestamps_json = excluded.timestamps_json",
      subKey,
      JSON.stringify([baseMs]),
    );
    hub.detachSocket("iso-watch", baseMs + 3000);
    liveSockets.splice(0, liveSockets.length);

    const assertAllWatchTablesPreserved = () => {
      expect(
        sql.exec(
          "SELECT payload_json FROM repo_hub_pending_digests WHERE interest_id = ? ORDER BY seq ASC",
          subKey,
        ),
      ).toHaveLength(1);
      expect(
        sql.exec(
          "SELECT subscription_key, due_at_ms, morning_digest, interest_json FROM repo_hub_schedules WHERE subscription_key = ?",
          subKey,
        ),
      ).toHaveLength(1);
      expect(
        sql.exec(
          "SELECT timestamps_json FROM repo_hub_wake_history WHERE subscription_key = ?",
          subKey,
        ),
      ).toHaveLength(1);
      expect(
        sql.exec("SELECT count FROM repo_hub_suppressed_counts WHERE subscription_key = ?", subKey),
      ).toEqual([{ count: 1 }]);
      expect(
        sql.exec(
          "SELECT last_seq FROM repo_hub_suppressed_watermarks WHERE subscription_key = ?",
          subKey,
        ),
      ).toEqual([{ last_seq: 1 }]);
    };
    assertAllWatchTablesPreserved();

    // Another socket for the same (principalId, id, repo) removes a waitTarget, detaches a waitTarget,
    // and terminates a waitTarget -> none of the offline watch's 5 tables may be wiped.
    const waitSock = new FakeSocket();
    liveSockets.push(waitSock);
    await hub.attachSocket(waitSock, {
      socketId: "iso-wait",
      principalId: "user-iso",
      ownerLogin: "alice",
      nowMs: baseMs + 4000,
    });
    const waitSync = JSON.stringify({
      type: "interest.sync",
      interests: [
        {
          id: "shared-id",
          repo: "acme/widget",
          waitTarget: { kind: "pr_ready", prNumber: 42 },
        },
      ],
    });
    await hub.handleClientMessage(waitSock, waitSync, baseMs + 4000);
    await hub.handleClientMessage(
      waitSock,
      JSON.stringify({ type: "interest.remove", interestIds: ["shared-id"] }),
      baseMs + 4500,
    );
    assertAllWatchTablesPreserved();

    await hub.handleClientMessage(waitSock, waitSync, baseMs + 5000);
    hub.detachSocket("iso-wait", baseMs + 5500);
    assertAllWatchTablesPreserved();

    evalStatus = "terminal";
    await hub.handleClientMessage(waitSock, waitSync, baseMs + 6000);
    expect(waitSock.parsedFrames().some((f) => f.type === "verdict")).toBe(true);
    assertAllWatchTablesPreserved();
  });

  it("enforces 32 interests cap, socket limits, frame-flood 1008 close, bounded 500 replay, and 500 pending digest cap", async () => {
    expect(DEFAULT_MAX_INTERESTS_PER_SOCKET).toBe(32);

    const baseMs = Date.UTC(2026, 11, 28, 3, 0, 0);
    const sql = new InMemoryRepoHubSqlAdapter();
    const ring = new EventRingBuffer(sql, { maxEvents: 1_000, nowMs: () => baseMs });
    for (let i = 1; i <= 502; i += 1) {
      ring.append(
        makeIncomingEvent({
          deliveryId: `replay-${String(i)}`,
          receivedAt: new Date(baseMs + i * 10).toISOString(),
        }),
        baseMs + i * 10,
      );
    }

    const truncatedReplay = ring.replaySince("seq_0", baseMs + 10_000);
    expect(truncatedReplay.events.length).toBe(500);
    expect(truncatedReplay.events[0]?.seq).toBe(3);
    expect(truncatedReplay.events[499]?.seq).toBe(502);
    expect(truncatedReplay.gapDetected).toBe(true);

    const exactFitReplay = ring.replaySince("seq_2", baseMs + 10_000);
    expect(exactFitReplay.events.length).toBe(500);
    expect(exactFitReplay.events[0]?.seq).toBe(3);
    expect(exactFitReplay.gapDetected).toBe(false);

    // Frame-flood and interest-sync rate limits close socket with 1008 and preserve counters across cursor updates.
    const liveSockets: FakeSocket[] = [];
    const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, new FakeAlarmScheduler(), {
      maxClientFramesPerMinute: 5,
      maxInterestSyncsPerMinute: 3,
      maxPendingDigestEventsPerSubscription: 500,
      maxConcurrentSocketsPerOwner: 32,
      maxConcurrentSocketsPerKey: 8,
      nowMs: () => baseMs,
    });

    const floodSock = new FakeSocket();
    liveSockets.push(floodSock);
    await hub.attachSocket(floodSock, { socketId: "sock-flood", principalId: "user-f", keyId: "mk-1", nowMs: baseMs });

    for (let i = 0; i < 3; i += 1) {
      await hub.handleClientMessage(
        floodSock,
        JSON.stringify({ type: "heartbeat", clientTimeMs: baseMs + i }),
        baseMs + i * 100,
      );
    }
    await hub.handleClientMessage(
      floodSock,
      JSON.stringify({
        type: "interest.sync",
        interests: [{ id: "sync-1", repo: "acme/widget", since: "seq_500", mode: "realtime" }],
      }),
      baseMs + 500,
    );
    const afterSyncAttachment = parseSocketAttachment(floodSock.deserializeAttachment());
    expect(afterSyncAttachment?.framesInWindow).toBe(4);
    expect(afterSyncAttachment?.syncsInWindow).toBe(1);
    expect(afterSyncAttachment?.lastCursor).toBe("seq_502");

    await hub.handleClientMessage(
      floodSock,
      JSON.stringify({ type: "heartbeat", clientTimeMs: baseMs + 600 }),
      baseMs + 600,
    );
    // 6th frame within the same minute exceeds limit of 5 -> error + detach + close(1008).
    await hub.handleClientMessage(
      floodSock,
      JSON.stringify({ type: "heartbeat", clientTimeMs: baseMs + 700 }),
      baseMs + 700,
    );
    expect(floodSock.closed.some((c) => c.code === 1008 && c.reason === "rate_limited")).toBe(true);
    expect(floodSock.parsedFrames().some((f) => f.type === "error" && f.code === "rate_limited")).toBe(true);

    // Sync rate limit (3/min) triggers close(1008).
    const syncFloodSock = new FakeSocket();
    liveSockets.length = 0;
    liveSockets.push(syncFloodSock);
    await hub.attachSocket(syncFloodSock, { socketId: "sock-sync-flood", principalId: "user-sf", keyId: "mk-2", nowMs: baseMs });
    const syncPayload = JSON.stringify({
      type: "interest.sync",
      interests: [{ id: "sf-1", repo: "acme/widget", mode: "digest", window: "5m" }],
    });
    for (let i = 0; i < 4; i += 1) {
      await hub.handleClientMessage(syncFloodSock, syncPayload, baseMs + i * 100);
    }
    expect(syncFloodSock.closed.some((c) => c.code === 1008 && c.reason === "rate_limited")).toBe(true);

    // Concurrent socket capacity checks (32 owner, 8 key) after expired socket cleanup.
    liveSockets.length = 0;
    for (let i = 0; i < 8; i += 1) {
      const s = new FakeSocket();
      liveSockets.push(s);
      await hub.attachSocket(s, { socketId: `k-${String(i)}`, principalId: "p", keyId: "mk-cap", nowMs: baseMs });
    }
    expect(hub.checkSocketCapacity("mk-cap", baseMs)).toEqual({ allowed: false, scope: "key" });
    expect(hub.checkSocketCapacity("mk-other", baseMs)).toEqual({ allowed: true });
    for (let i = 8; i < 32; i += 1) {
      const s = new FakeSocket();
      liveSockets.push(s);
      await hub.attachSocket(s, {
        socketId: `k-${String(i)}`,
        principalId: "p",
        keyId: `mk-group-${String(Math.floor(i / 4))}`,
        nowMs: baseMs,
      });
    }
    expect(hub.checkSocketCapacity("mk-fresh", baseMs)).toEqual({ allowed: false, scope: "owner" });

    // Quiet Hours pending digest cap (500): overflow drops oldest rows and reports droppedCount.
    const qhBaseMs = Date.UTC(2026, 11, 28, 22, 50, 0);
    const qhSql = new InMemoryRepoHubSqlAdapter();
    const qhSockets: FakeSocket[] = [];
    const qhHub = new RepoHubCore(qhSql, { getWebSockets: () => qhSockets }, new FakeAlarmScheduler(), {
      maxPendingDigestEventsPerSubscription: 500,
      nowMs: () => qhBaseMs,
    });
    const qhSock = new FakeSocket();
    qhSockets.push(qhSock);
    await qhHub.attachSocket(qhSock, { socketId: "sock-qh-cap", principalId: "user-qh-cap", nowMs: qhBaseMs });
    await qhHub.handleClientMessage(
      qhSock,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "qh-cap-1",
            repo: "acme/widget",
            mode: "digest",
            window: "5m",
            quietHours: "00:00-23:00 UTC",
          },
        ],
      }),
      qhBaseMs,
    );
    for (let i = 1; i <= 505; i += 1) {
      await qhHub.ingestEvent(
        makeIncomingEvent({
          deliveryId: `qh-ev-${String(i)}`,
          context: `ci/test-${String(i)}`,
          receivedAt: new Date(qhBaseMs + i * 100).toISOString(),
        }),
        qhBaseMs + i * 100,
      );
    }
    const alarmTime = Date.UTC(2026, 11, 28, 23, 5, 0);
    const alarmRes = await qhHub.onAlarm(alarmTime);
    expect(alarmRes.flushedDigests.length).toBe(1);
    expect(alarmRes.flushedDigests[0]?.batch.morningDigest).toBe(true);
    expect(alarmRes.flushedDigests[0]?.batch.droppedCount).toBe(5);
    expect(alarmRes.flushedDigests[0]?.batch.windowStartCursor).toBe("seq_6");
    expect(alarmRes.flushedDigests[0]?.batch.windowEndCursor).toBe("seq_505");
  });

  it("persists per-principal WebSocket frame and sync rate limits across reconnects", async () => {
    const baseMs = Date.UTC(2026, 11, 28, 12, 0, 0);
    const sql = new InMemoryRepoHubSqlAdapter();
    const liveSockets: FakeSocket[] = [];
    const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, new FakeAlarmScheduler(), {
      maxClientFramesPerMinute: 4,
      maxInterestSyncsPerMinute: 2,
      nowMs: () => baseMs,
    });

    const sock1 = new FakeSocket();
    liveSockets.push(sock1);
    await hub.attachSocket(sock1, { socketId: "s-1", principalId: "key:mk-reconn", nowMs: baseMs });
    const syncFrame = JSON.stringify({
      type: "interest.sync",
      interests: [{ id: "i-1", repo: "acme/widget", mode: "digest", window: "5m" }],
    });
    await hub.handleClientMessage(sock1, syncFrame, baseMs);
    await hub.handleClientMessage(sock1, syncFrame, baseMs + 100);
    hub.detachSocket("s-1", baseMs + 200);
    liveSockets.length = 0;

    // Reconnect with same principalId within the same 60s window: 3rd sync hits rate_limited.
    const sock2 = new FakeSocket();
    liveSockets.push(sock2);
    await hub.attachSocket(sock2, { socketId: "s-2", principalId: "key:mk-reconn", nowMs: baseMs + 300 });
    await hub.handleClientMessage(sock2, syncFrame, baseMs + 300);
    expect(sock2.closed.some((c) => c.code === 1008 && c.reason === "rate_limited")).toBe(true);

    // Frame limit also persists across reconnects.
    const sock3 = new FakeSocket();
    liveSockets.length = 0;
    liveSockets.push(sock3);
    await hub.attachSocket(sock3, { socketId: "s-3", principalId: "key:mk-frame", nowMs: baseMs });
    for (let i = 0; i < 3; i += 1) {
      await hub.handleClientMessage(
        sock3,
        JSON.stringify({ type: "heartbeat", clientTimeMs: baseMs + i }),
        baseMs + i * 10,
      );
    }
    hub.detachSocket("s-3", baseMs + 50);

    const sock4 = new FakeSocket();
    liveSockets.length = 0;
    liveSockets.push(sock4);
    await hub.attachSocket(sock4, { socketId: "s-4", principalId: "key:mk-frame", nowMs: baseMs + 60 });
    await hub.handleClientMessage(
      sock4,
      JSON.stringify({ type: "heartbeat", clientTimeMs: baseMs + 60 }),
      baseMs + 60,
    );
    expect(sock4.closed).toEqual([]);
    await hub.handleClientMessage(
      sock4,
      JSON.stringify({ type: "heartbeat", clientTimeMs: baseMs + 70 }),
      baseMs + 70,
    );
    expect(sock4.closed.some((c) => c.code === 1008 && c.reason === "rate_limited")).toBe(true);

    // After 60s elapses, the expired row is pruned and frames succeed again.
    const sock5 = new FakeSocket();
    liveSockets.length = 0;
    liveSockets.push(sock5);
    await hub.attachSocket(sock5, { socketId: "s-5", principalId: "key:mk-frame", nowMs: baseMs + 60_000 });
    await hub.handleClientMessage(
      sock5,
      JSON.stringify({ type: "heartbeat", clientTimeMs: baseMs + 60_000 }),
      baseMs + 60_000,
    );
    expect(sock5.closed).toEqual([]);
  });

  it("caps total outbound realtime replay frames across multiple interests in one sync", async () => {
    const baseMs = Date.UTC(2026, 11, 28, 12, 0, 0);
    const sql = new InMemoryRepoHubSqlAdapter();
    const liveSockets: FakeSocket[] = [];
    const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, new FakeAlarmScheduler(), {
      maxReplayEventsPerSync: 3,
      nowMs: () => baseMs,
    });

    for (let i = 1; i <= 2; i += 1) {
      await hub.ingestEvent(
        makeIncomingEvent({
          deliveryId: `multi-replay-${String(i)}`,
          context: `ci/m-${String(i)}`,
          receivedAt: new Date(baseMs + i * 100).toISOString(),
        }),
        baseMs + i * 100,
      );
    }

    const sock = new FakeSocket();
    liveSockets.push(sock);
    await hub.attachSocket(sock, { socketId: "s-multi", principalId: "p-multi", nowMs: baseMs + 1000 });
    await hub.handleClientMessage(
      sock,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          { id: "m-1", repo: "acme/widget", since: "seq_0", mode: "realtime" },
          { id: "m-2", repo: "acme/widget", since: "seq_0", mode: "realtime" },
        ],
      }),
      baseMs + 1000,
    );
    const frames = sock.parsedFrames();
    const eventFrames = frames.filter((f) => f.type === "event");
    const armedFrame = frames.find((f) => f.type === "armed");
    expect(eventFrames.length).toBe(3);
    expect(armedFrame?.type === "armed" ? armedFrame.gapDetected : undefined).toBe(true);
  });

  it("detaches expired sockets before closing so a throwing close never skips cleanup", async () => {
    const baseMs = Date.UTC(2026, 11, 28, 12, 0, 0);
    const sql = new InMemoryRepoHubSqlAdapter();
    const detached: string[] = [];
    const liveSockets: FakeSocket[] = [];
    const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, new FakeAlarmScheduler(), {
      onSocketDetached: (socketId) => {
        detached.push(socketId);
      },
      nowMs: () => baseMs,
    });

    const throwingSock = new FakeSocket();
    const origClose = throwingSock.close.bind(throwingSock);
    throwingSock.close = () => {
      throw new Error("socket already destroyed");
    };
    const healthySock = new FakeSocket();
    liveSockets.push(throwingSock, healthySock);

    await hub.attachSocket(throwingSock, { socketId: "s-throw", principalId: "p-1", nowMs: baseMs });
    await hub.attachSocket(healthySock, { socketId: "s-ok", principalId: "p-2", nowMs: baseMs });
    await hub.handleClientMessage(
      throwingSock,
      JSON.stringify({
        type: "interest.sync",
        interests: [{ id: "i-t", repo: "acme/widget", mode: "realtime" }],
      }),
      baseMs,
    );
    await hub.handleClientMessage(
      healthySock,
      JSON.stringify({
        type: "interest.sync",
        interests: [{ id: "i-o", repo: "acme/widget", mode: "realtime" }],
      }),
      baseMs,
    );

    const expireMs = baseMs + 2 * 60 * 60 * 1000;
    const outcome = await hub.onAlarm(expireMs);
    expect(outcome.closedRotatedSockets).toBe(2);
    expect(detached).toEqual(["s-throw", "s-ok"]);
    expect(healthySock.closed.length).toBe(1);
    expect(sql.exec("SELECT interest_json FROM repo_hub_socket_interests WHERE socket_id = ?", "s-throw")).toEqual([]);
    expect(sql.exec("SELECT interest_json FROM repo_hub_socket_interests WHERE socket_id = ?", "s-ok")).toEqual([]);
    expect(origClose).toBeDefined();
  });

  it("tracks pending digest overflow in its own table with watermark protection", async () => {
    const qhBaseMs = Date.UTC(2026, 11, 28, 22, 50, 0);
    const sql = new InMemoryRepoHubSqlAdapter();
    const liveSockets: FakeSocket[] = [];
    const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, new FakeAlarmScheduler(), {
      maxPendingDigestEventsPerSubscription: 3,
      nowMs: () => qhBaseMs,
    });

    const sock = new FakeSocket();
    liveSockets.push(sock);
    await hub.attachSocket(sock, { socketId: "s-ov", principalId: "user-ov", nowMs: qhBaseMs });
    await hub.handleClientMessage(
      sock,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "ov-1",
            repo: "acme/widget",
            mode: "realtime",
            quietHours: "00:00-23:00 UTC",
          },
        ],
      }),
      qhBaseMs,
    );

    for (let i = 1; i <= 5; i += 1) {
      await hub.ingestEvent(
        makeIncomingEvent({
          deliveryId: `ov-ev-${String(i)}`,
          context: `ci/ov-${String(i)}`,
          receivedAt: new Date(qhBaseMs + i * 100).toISOString(),
        }),
        qhBaseMs + i * 100,
      );
    }

    // Reconnect and replay since seq_0 during Quiet Hours: evicted seq_1 and seq_2 must not double-count.
    await hub.handleClientMessage(
      sock,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "ov-1",
            repo: "acme/widget",
            since: "seq_0",
            mode: "realtime",
            quietHours: "00:00-23:00 UTC",
          },
        ],
      }),
      qhBaseMs + 1000,
    );

    // Post-Quiet-Hours realtime event arrives before onAlarm: must not steal or erase pending overflow count.
    const postQhMs = Date.UTC(2026, 11, 28, 23, 1, 0);
    await hub.ingestEvent(
      makeIncomingEvent({
        deliveryId: "ov-ev-post",
        context: "ci/ov-post",
        receivedAt: new Date(postQhMs).toISOString(),
      }),
      postQhMs,
    );
    const rtFrame = sock.parsedFrames().find((f) => f.type === "event");
    expect(rtFrame?.type === "event" ? rtFrame.suppressedCount : undefined).toBeUndefined();

    // Scheduled Morning Digest flush reports exact droppedCount (2) and clears overflow row.
    const alarmRes = await hub.onAlarm(Date.UTC(2026, 11, 28, 23, 5, 0));
    expect(alarmRes.flushedDigests.length).toBe(1);
    expect(alarmRes.flushedDigests[0]?.batch.morningDigest).toBe(true);
    expect(alarmRes.flushedDigests[0]?.batch.droppedCount).toBe(2);
    expect(
      sql.exec(
        "SELECT dropped_count, last_evicted_seq FROM repo_hub_digest_overflows WHERE subscription_key = ?",
        "user-ov::acme%2Fwidget::ov-1",
      ),
    ).toEqual([]);
  });

  it("persists armedAtMs across interest.sync and fires quiet DO alarm deterministically with no further webhooks", async () => {
    const sql = new InMemoryRepoHubSqlAdapter();
    const liveSockets: FakeSocket[] = [];
    const alarms = new FakeAlarmScheduler();
    const baseMs = Date.parse("2026-12-26T12:00:00.000Z");
    const observedArmedAt: (number | undefined)[] = [];
    const hub = new RepoHubCore(sql, { getWebSockets: () => liveSockets }, alarms, {
      nowMs: () => baseMs,
      evaluateWaitTarget: (repo, target, nowMs, context) => {
        observedArmedAt.push(context?.armedAtMs);
        const armedAtMs = context?.armedAtMs ?? nowMs;
        if (target.kind === "pr_quiet") {
          const quietMs = (target.quiet[0]?.seconds ?? 60) * 1000;
          const dueAtMs = armedAtMs + quietMs;
          if (nowMs < dueAtMs) {
            return {
              status: "pending",
              reason: "QUIET_WINDOW_PENDING",
              pendingChecks: [],
              failingChecks: [],
              nextCheckAtMs: dueAtMs,
            };
          }
          return {
            status: "terminal",
            output: {
              verdict: "QUIET",
              exitCode: 0,
              repo,
              target: `pr#${target.prNumber}:quiet`,
              failingChecks: [],
              pendingChecks: [],
              reason: "QUIET_WINDOW_ELAPSED",
            },
          };
        }
        return {
          status: "pending",
          reason: "UNEXPECTED",
          pendingChecks: [],
          failingChecks: [],
        };
      },
    });

    const sock = new FakeSocket();
    liveSockets.push(sock);
    await hub.attachSocket(sock, {
      socketId: "quiet-sock",
      principalId: "user-quiet",
      nowMs: baseMs,
    });
    const syncFrame = JSON.stringify({
      type: "interest.sync",
      interests: [
        {
          id: "q-wait-1",
          repo: "acme/widget",
          waitTarget: {
            kind: "pr_quiet",
            prNumber: 42,
            quiet: [{ stream: "review", seconds: 120 }],
          },
        },
      ],
    });
    await hub.handleClientMessage(sock, syncFrame, baseMs);
    expect(observedArmedAt[0]).toBe(baseMs);
    expect(await alarms.getAlarm()).toBe(baseMs + 120_000);

    // Re-sync unchanged interest at baseMs + 40s: created_at_ms must stay baseMs.
    await hub.handleClientMessage(sock, syncFrame, baseMs + 40_000);
    const stored = sql.exec(
      "SELECT interest_json, created_at_ms FROM repo_hub_socket_interests WHERE socket_id = ?",
      "quiet-sock",
    );
    expect(stored[0]?.["created_at_ms"]).toBe(baseMs);

    // Alarm fires at baseMs + 120s with zero subsequent webhooks and delivers QUIET exit 0.
    await hub.onAlarm(baseMs + 120_000);
    const verdictFrames = sock.parsedFrames().filter((f) => f.type === "verdict");
    expect(verdictFrames).toHaveLength(1);
    const first = verdictFrames[0];
    expect(first?.type === "verdict" ? first.verdict.verdict : undefined).toBe("QUIET");
    expect(first?.type === "verdict" ? first.verdict.exitCode : undefined).toBe(0);
    expect(observedArmedAt[observedArmedAt.length - 1]).toBe(baseMs);
  });
});
