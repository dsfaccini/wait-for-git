import { describe, expect, it } from "vitest";
import {
  CreateDetachedWaitRequestSchema,
  DetachedWaitRecordSchema,
  InboxActionRequestSchema,
  InboxItemRecordSchema,
  WakeupDestinationRecordSchema,
  WakeupPayloadSchema,
} from "./detached.js";

describe("detached wait, inbox, and wakeup schemas", () => {
  it("accepts valid CreateDetachedWaitRequest including composite target", () => {
    const parsed = CreateDetachedWaitRequestSchema.safeParse({
      repo: "octo/widget",
      target: {
        kind: "composite",
        version: 1,
        defaultPrNumber: 42,
        expr: {
          op: "allOf",
          children: [
            {
              op: "leaf",
              id: "pr42_ci_green",
              prNumber: 42,
              spec: { predicate: "ci_green" },
            },
            {
              op: "holdFor",
              id: "hold_1",
              durationMs: 60_000,
              child: {
                op: "leaf",
                id: "pr42_ready",
                prNumber: 42,
                spec: { predicate: "review_approved" },
              },
            },
          ],
        },
      },
      timeoutSeconds: 3600,
      clientIntentId: "intent-42",
      label: "wait for widget #42",
      destinationId: "dst_123",
    });
    expect(parsed.success).toBe(true);
  });

  it("rejects out-of-range timeouts, extra fields, and credential tokens", () => {
    expect(
      CreateDetachedWaitRequestSchema.safeParse({
        repo: "octo/widget",
        target: { kind: "pr_ci", prNumber: 1 },
        timeoutSeconds: 259_201,
      }).success,
    ).toBe(false);

    expect(
      CreateDetachedWaitRequestSchema.safeParse({
        repo: "octo/widget",
        target: { kind: "pr_ci", prNumber: 1 },
        timeoutSeconds: 60,
        extra: true,
      }).success,
    ).toBe(false);

    expect(
      CreateDetachedWaitRequestSchema.safeParse({
        repo: "octo/widget",
        target: { kind: "pr_ci", prNumber: 1 },
        timeoutSeconds: 60,
        label: "using wfg_secret123456",
      }).success,
    ).toBe(false);

    expect(
      CreateDetachedWaitRequestSchema.safeParse({
        repo: "octo/widget",
        target: { kind: "pr_ci", prNumber: 1 },
        timeoutSeconds: 60,
        clientIntentId: "ghu_leakedtoken",
      }).success,
    ).toBe(false);
  });

  it("validates DetachedWaitRecord and InboxItemRecord strictly", () => {
    const wait = DetachedWaitRecordSchema.safeParse({
      waitId: "dw_01",
      ownerUserId: 7,
      keyId: "mk_01",
      repo: "octo/widget",
      target: { kind: "pr_ci", prNumber: 42 },
      status: "completed",
      createdAtMs: 1000,
      timeoutAtMs: 5000,
      completedAtMs: 2000,
      inboxId: "inb_01",
    });
    expect(wait.success).toBe(true);

    const item = InboxItemRecordSchema.safeParse({
      inboxId: "inb_01",
      waitId: "dw_01",
      ownerUserId: 7,
      keyId: "mk_01",
      repo: "octo/widget",
      verdict: {
        verdict: "GREEN",
        exitCode: 0,
        repo: "octo/widget",
        target: "pr_ci:42",
        headSha: "abc123",
        cursor: "seq_5",
        failingChecks: [],
        pendingChecks: [],
        reason: "CI_GREEN",
      },
      createdAtMs: 2000,
      expiresAtMs: 88_400,
      leaseHolder: null,
      leaseGeneration: 0,
      leaseExpiresAtMs: null,
      ackedAtMs: null,
      destinationId: null,
      deliveryStatus: "none",
      deliveryAttempts: 0,
      nextDeliveryAtMs: null,
    });
    expect(item.success).toBe(true);
  });

  it("validates InboxActionRequest discriminated union with defaults", () => {
    const claim = InboxActionRequestSchema.parse({
      action: "claim",
      repo: "octo/widget",
      consumerId: "agent-1",
    });
    expect(claim.action).toBe("claim");
    if (claim.action === "claim") {
      expect(claim.leaseSeconds).toBe(60);
      expect(claim.maxItems).toBe(1);
    }

    expect(
      InboxActionRequestSchema.safeParse({
        action: "claim",
        repo: "octo/widget",
        consumerId: "agent-1",
        leaseSeconds: 5,
      }).success,
    ).toBe(false);

    expect(
      InboxActionRequestSchema.safeParse({
        action: "ack",
        repo: "octo/widget",
        inboxId: "inb_01",
        leaseGeneration: 2,
      }).success,
    ).toBe(true);

    expect(
      InboxActionRequestSchema.safeParse({
        action: "ack",
        repo: "octo/widget",
        inboxId: "inb_01",
        leaseGeneration: 0,
      }).success,
    ).toBe(false);
  });

  it("never permits signingSecret or challengeToken on WakeupDestinationRecord", () => {
    const ok = WakeupDestinationRecordSchema.safeParse({
      destinationId: "dst_1",
      ownerUserId: 7,
      url: "https://hooks.example.org/wakeup",
      host: "hooks.example.org",
      label: "CI wakeup",
      status: "verified",
      createdAt: "2027-01-01T00:00:00.000Z",
      verifiedAt: "2027-01-01T00:01:00.000Z",
      disabledAt: null,
    });
    expect(ok.success).toBe(true);

    const leaked = WakeupDestinationRecordSchema.safeParse({
      destinationId: "dst_1",
      ownerUserId: 7,
      url: "https://hooks.example.org/wakeup",
      host: "hooks.example.org",
      label: "CI wakeup",
      status: "verified",
      createdAt: "2027-01-01T00:00:00.000Z",
      verifiedAt: "2027-01-01T00:01:00.000Z",
      disabledAt: null,
      signingSecret: "deadbeef",
    });
    expect(leaked.success).toBe(false);
  });

  it("keeps WakeupPayload strictly metadata-only and rejects tokens/extra fields", () => {
    const ok = WakeupPayloadSchema.safeParse({
      version: 1,
      inboxId: "inb_1",
      waitId: "dw_1",
      clientIntentId: "ci-1",
      repo: "octo/widget",
      verdict: "GREEN",
      exitCode: 0,
      headSha: "deadbeef",
      cursor: "seq_12",
      reason: "CI_GREEN",
      decidedBy: ["pr_ci"],
      observedAt: "2027-01-01T00:02:00.000Z",
    });
    expect(ok.success).toBe(true);

    expect(
      WakeupPayloadSchema.safeParse({
        version: 1,
        inboxId: "inb_1",
        waitId: "dw_1",
        repo: "octo/widget",
        verdict: "GREEN",
        exitCode: 0,
        cursor: "seq_12",
        reason: "CI_GREEN",
        observedAt: "2027-01-01T00:02:00.000Z",
        body: "secret comment body",
      }).success,
    ).toBe(false);

    expect(
      WakeupPayloadSchema.safeParse({
        version: 1,
        inboxId: "inb_1",
        waitId: "dw_1",
        repo: "octo/widget",
        verdict: "GREEN",
        exitCode: 0,
        cursor: "seq_12",
        reason: "leaked ghp_1234567890",
        observedAt: "2027-01-01T00:02:00.000Z",
      }).success,
    ).toBe(false);
  });
});
