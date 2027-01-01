import { describe, expect, it } from "vitest";
import {
  PLATFORM_LIMITS,
  computeUtcWindow,
  resolvePlatformLimits,
} from "./platform-limits.js";

describe("platform-limits policy", () => {
  it("exposes exact Day-1 platform default caps", () => {
    expect(PLATFORM_LIMITS).toEqual({
      maxGlobalWebhooksPerDay: 250_000,
      maxGlobalAuthExchangesPerDay: 1_000,
      maxGlobalRelayDeliveriesPerDay: 25_000,
      maxGlobalRegisteredOwners: 5_000,
      globalTripCacheTtlMs: 10_000,
      maxWebhooksPerOwnerPerDay: 10_000,
      maxWebhookBurstPerOwnerPerMinute: 300,
      maxWebhookPayloadBytes: 1_048_576,
      machineKeyTouchMinIntervalMs: 900_000,
      revokedMachineKeyRetentionMs: 2_592_000_000,
      maxConcurrentSocketsPerOwner: 32,
      maxConcurrentSocketsPerKey: 8,
      maxInterestsPerSocket: 32,
      maxClientFramesPerMinute: 60,
      maxInterestSyncsPerMinute: 12,
      maxReplayEventsPerSync: 500,
      maxPendingDigestEventsPerSubscription: 500,
      maxInstallationsPerExchange: 15,
      maxPagesPerGitHubList: 3,
      maxAuthExchangesPerOwnerPerDay: 20,
      maxKeyMutationsPerOwnerPerDay: 50,
      maxActiveKeysPerOwner: 64,
      maxRelayVerifyProbesPerOwnerPerHour: 15,
      maxRelayVerifyProbesPerOwnerPerDay: 50,
      maxPendingRelayChallengesPerOwner: 16,
      defaultRelayMonthlyLimitPerOwner: 2_500,
      maxRelayTargetsPerOwner: 4,
      maxRelayTargetsPerScope: 2,
      maxRelayTargetsPerEvent: 2,
      relayFetchTimeoutMs: 2_000,
      maxActiveDetachedWaitsPerOwner: 5,
      inboxRetentionHours: 24,
      maxWakeupDeliveriesPerOwnerPerDay: 100,
      maxGlobalWakeupDeliveriesPerDay: 10_000,
      maxWakeupDestinationsPerOwner: 8,
      wakeupFetchTimeoutMs: 5_000,
    });
  });

  it("clamps operator overrides to platform caps and rejects malformed values", () => {
    const defaults = resolvePlatformLimits();
    expect(defaults.ingestPaused).toBe(false);
    expect(defaults.defaultRelayMonthlyLimitPerOwner).toBe(2_500);

    const lowered = resolvePlatformLimits({
      WFG_GLOBAL_INGEST_PAUSED: "true",
      RELAY_DEFAULT_MONTHLY_LIMIT: "100",
      WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY: "500",
      WFG_MAX_WEBHOOKS_PER_OWNER_PER_DAY: "50",
      WFG_MAX_GLOBAL_AUTH_EXCHANGES_PER_DAY: "25",
      WFG_MAX_GLOBAL_RELAY_DELIVERIES_PER_DAY: "75",
    });
    expect(lowered.ingestPaused).toBe(true);
    expect(lowered.defaultRelayMonthlyLimitPerOwner).toBe(100);
    expect(lowered.maxGlobalWebhooksPerDay).toBe(500);
    expect(lowered.maxWebhooksPerOwnerPerDay).toBe(50);
    expect(lowered.maxGlobalAuthExchangesPerDay).toBe(25);
    expect(lowered.maxGlobalRelayDeliveriesPerDay).toBe(75);

    const raised = resolvePlatformLimits({
      WFG_GLOBAL_INGEST_PAUSED: "false",
      RELAY_DEFAULT_MONTHLY_LIMIT: "999999",
      WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY: "9999999",
      WFG_MAX_WEBHOOKS_PER_OWNER_PER_DAY: "999999",
      WFG_MAX_GLOBAL_AUTH_EXCHANGES_PER_DAY: "50000",
      WFG_MAX_GLOBAL_RELAY_DELIVERIES_PER_DAY: "500000",
    });
    expect(raised.ingestPaused).toBe(false);
    expect(raised.defaultRelayMonthlyLimitPerOwner).toBe(2_500);
    expect(raised.maxGlobalWebhooksPerDay).toBe(250_000);
    expect(raised.maxWebhooksPerOwnerPerDay).toBe(10_000);
    expect(raised.maxGlobalAuthExchangesPerDay).toBe(1_000);
    expect(raised.maxGlobalRelayDeliveriesPerDay).toBe(25_000);

    for (const bad of ["", "0", "-10", "12.5", "abc", "Infinity"]) {
      const resolved = resolvePlatformLimits({
        RELAY_DEFAULT_MONTHLY_LIMIT: bad,
        WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY: bad,
        WFG_MAX_WEBHOOKS_PER_OWNER_PER_DAY: bad,
        WFG_MAX_GLOBAL_AUTH_EXCHANGES_PER_DAY: bad,
        WFG_MAX_GLOBAL_RELAY_DELIVERIES_PER_DAY: bad,
      });
      expect(resolved.defaultRelayMonthlyLimitPerOwner).toBe(2_500);
      expect(resolved.maxGlobalWebhooksPerDay).toBe(250_000);
      expect(resolved.maxWebhooksPerOwnerPerDay).toBe(10_000);
      expect(resolved.maxGlobalAuthExchangesPerDay).toBe(1_000);
      expect(resolved.maxGlobalRelayDeliveriesPerDay).toBe(25_000);
    }

    const detachedConfigured = resolvePlatformLimits({
      WFG_MAX_ACTIVE_DETACHED_WAITS_PER_OWNER: "25",
      WFG_INBOX_RETENTION_HOURS: "72",
      WFG_MAX_WAKEUP_DELIVERIES_PER_OWNER_PER_DAY: "500",
      WFG_MAX_GLOBAL_WAKEUP_DELIVERIES_PER_DAY: "50000",
    });
    expect(detachedConfigured.maxActiveDetachedWaitsPerOwner).toBe(25);
    expect(detachedConfigured.inboxRetentionHours).toBe(72);
    expect(detachedConfigured.maxWakeupDeliveriesPerOwnerPerDay).toBe(500);
    expect(detachedConfigured.maxGlobalWakeupDeliveriesPerDay).toBe(50_000);

    const detachedCapped = resolvePlatformLimits({
      WFG_MAX_ACTIVE_DETACHED_WAITS_PER_OWNER: "5000",
      WFG_INBOX_RETENTION_HOURS: "500",
      WFG_MAX_WAKEUP_DELIVERIES_PER_OWNER_PER_DAY: "50000",
      WFG_MAX_GLOBAL_WAKEUP_DELIVERIES_PER_DAY: "999999",
    });
    expect(detachedCapped.maxActiveDetachedWaitsPerOwner).toBe(1_000);
    expect(detachedCapped.inboxRetentionHours).toBe(168);
    expect(detachedCapped.maxWakeupDeliveriesPerOwnerPerDay).toBe(10_000);
    expect(detachedCapped.maxGlobalWakeupDeliveriesPerDay).toBe(250_000);

    for (const bad of ["", "0", "-5", "1.5", "nope"]) {
      const resolved = resolvePlatformLimits({
        WFG_MAX_ACTIVE_DETACHED_WAITS_PER_OWNER: bad,
        WFG_INBOX_RETENTION_HOURS: bad,
        WFG_MAX_WAKEUP_DELIVERIES_PER_OWNER_PER_DAY: bad,
        WFG_MAX_GLOBAL_WAKEUP_DELIVERIES_PER_DAY: bad,
      });
      expect(resolved.maxActiveDetachedWaitsPerOwner).toBe(5);
      expect(resolved.inboxRetentionHours).toBe(24);
      expect(resolved.maxWakeupDeliveriesPerOwnerPerDay).toBe(100);
      expect(resolved.maxGlobalWakeupDeliveriesPerDay).toBe(10_000);
    }
  });

  it("computes UTC day, hour, and minute windows with positive retryAfterSeconds", () => {
    const nowMs = Date.UTC(2026, 11, 28, 14, 23, 45, 500);
    const day = computeUtcWindow("utc_day", nowMs);
    expect(day.windowId).toBe("2026-12-28");
    expect(day.resetAt).toBe("2026-12-29T00:00:00.000Z");
    expect(day.retryAfterSeconds).toBe(Math.ceil((Date.UTC(2026, 11, 29) - nowMs) / 1000));

    const hour = computeUtcWindow("utc_hour", nowMs);
    expect(hour.windowId).toBe("2026-12-28T14");
    expect(hour.resetAt).toBe("2026-12-28T15:00:00.000Z");
    expect(hour.retryAfterSeconds).toBe(Math.ceil((Date.UTC(2026, 11, 28, 15) - nowMs) / 1000));

    const minute = computeUtcWindow("utc_minute", nowMs);
    expect(minute.windowId).toBe("2026-12-28T14:23");
    expect(minute.resetAt).toBe("2026-12-28T14:24:00.000Z");
    expect(minute.retryAfterSeconds).toBe(15);
  });
});
