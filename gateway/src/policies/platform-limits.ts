import { z } from "zod";

export const RateBudgetWindowKindSchema = z.enum([
  "utc_day",
  "utc_hour",
  "utc_minute",
]);
export type RateBudgetWindowKind = z.infer<typeof RateBudgetWindowKindSchema>;

export interface PlatformLimits {
  readonly maxGlobalWebhooksPerDay: number;
  readonly maxGlobalAuthExchangesPerDay: number;
  readonly maxGlobalRelayDeliveriesPerDay: number;
  readonly maxGlobalRegisteredOwners: number;
  readonly globalTripCacheTtlMs: number;
  readonly maxWebhooksPerOwnerPerDay: number;
  readonly maxWebhookBurstPerOwnerPerMinute: number;
  readonly maxWebhookPayloadBytes: number;
  readonly machineKeyTouchMinIntervalMs: number;
  readonly revokedMachineKeyRetentionMs: number;
  readonly maxConcurrentSocketsPerOwner: number;
  readonly maxConcurrentSocketsPerKey: number;
  readonly maxInterestsPerSocket: number;
  readonly maxClientFramesPerMinute: number;
  readonly maxInterestSyncsPerMinute: number;
  readonly maxReplayEventsPerSync: number;
  readonly maxPendingDigestEventsPerSubscription: number;
  readonly maxInstallationsPerExchange: number;
  readonly maxPagesPerGitHubList: number;
  readonly maxAuthExchangesPerOwnerPerDay: number;
  readonly maxKeyMutationsPerOwnerPerDay: number;
  readonly maxActiveKeysPerOwner: number;
  readonly maxRelayVerifyProbesPerOwnerPerHour: number;
  readonly maxRelayVerifyProbesPerOwnerPerDay: number;
  readonly maxPendingRelayChallengesPerOwner: number;
  readonly defaultRelayMonthlyLimitPerOwner: number;
  readonly maxRelayTargetsPerOwner: number;
  readonly maxRelayTargetsPerScope: number;
  readonly maxRelayTargetsPerEvent: number;
  readonly relayFetchTimeoutMs: number;
  readonly maxActiveDetachedWaitsPerOwner: number;
  readonly inboxRetentionHours: number;
  readonly maxWakeupDeliveriesPerOwnerPerDay: number;
  readonly maxGlobalWakeupDeliveriesPerDay: number;
  readonly maxWakeupDestinationsPerOwner: number;
  readonly wakeupFetchTimeoutMs: number;
}

export const PLATFORM_LIMIT_CEILINGS = Object.freeze({
  maxActiveDetachedWaitsPerOwner: 1_000,
  minInboxRetentionHours: 1,
  maxInboxRetentionHours: 168,
  maxWakeupDeliveriesPerOwnerPerDay: 10_000,
  maxGlobalWakeupDeliveriesPerDay: 250_000,
});

export const PLATFORM_LIMITS: PlatformLimits = Object.freeze({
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

export interface ResolvedPlatformLimits extends PlatformLimits {
  readonly ingestPaused: boolean;
}

function parseClampedPositiveInt(raw: string | undefined, cap: number): number {
  if (raw === undefined) {
    return cap;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return cap;
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    return cap;
  }
  return Math.min(parsed, cap);
}

function parseClampedIntInRange(
  raw: string | undefined,
  defaultValue: number,
  min: number,
  max: number,
): number {
  if (raw === undefined) {
    return defaultValue;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return defaultValue;
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    return defaultValue;
  }
  return Math.min(max, Math.max(min, parsed));
}

export function resolvePlatformLimits(
  env?: Readonly<Record<string, string | undefined>>,
): ResolvedPlatformLimits {
  return Object.freeze({
    ...PLATFORM_LIMITS,
    ingestPaused: env?.["WFG_GLOBAL_INGEST_PAUSED"] === "true",
    defaultRelayMonthlyLimitPerOwner: parseClampedPositiveInt(
      env?.["RELAY_DEFAULT_MONTHLY_LIMIT"],
      PLATFORM_LIMITS.defaultRelayMonthlyLimitPerOwner,
    ),
    maxGlobalWebhooksPerDay: parseClampedPositiveInt(
      env?.["WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY"],
      PLATFORM_LIMITS.maxGlobalWebhooksPerDay,
    ),
    maxWebhooksPerOwnerPerDay: parseClampedPositiveInt(
      env?.["WFG_MAX_WEBHOOKS_PER_OWNER_PER_DAY"],
      PLATFORM_LIMITS.maxWebhooksPerOwnerPerDay,
    ),
    maxGlobalAuthExchangesPerDay: parseClampedPositiveInt(
      env?.["WFG_MAX_GLOBAL_AUTH_EXCHANGES_PER_DAY"],
      PLATFORM_LIMITS.maxGlobalAuthExchangesPerDay,
    ),
    maxGlobalRelayDeliveriesPerDay: parseClampedPositiveInt(
      env?.["WFG_MAX_GLOBAL_RELAY_DELIVERIES_PER_DAY"],
      PLATFORM_LIMITS.maxGlobalRelayDeliveriesPerDay,
    ),
    maxActiveDetachedWaitsPerOwner: parseClampedIntInRange(
      env?.["WFG_MAX_ACTIVE_DETACHED_WAITS_PER_OWNER"],
      PLATFORM_LIMITS.maxActiveDetachedWaitsPerOwner,
      1,
      PLATFORM_LIMIT_CEILINGS.maxActiveDetachedWaitsPerOwner,
    ),
    inboxRetentionHours: parseClampedIntInRange(
      env?.["WFG_INBOX_RETENTION_HOURS"],
      PLATFORM_LIMITS.inboxRetentionHours,
      PLATFORM_LIMIT_CEILINGS.minInboxRetentionHours,
      PLATFORM_LIMIT_CEILINGS.maxInboxRetentionHours,
    ),
    maxWakeupDeliveriesPerOwnerPerDay: parseClampedIntInRange(
      env?.["WFG_MAX_WAKEUP_DELIVERIES_PER_OWNER_PER_DAY"],
      PLATFORM_LIMITS.maxWakeupDeliveriesPerOwnerPerDay,
      1,
      PLATFORM_LIMIT_CEILINGS.maxWakeupDeliveriesPerOwnerPerDay,
    ),
    maxGlobalWakeupDeliveriesPerDay: parseClampedIntInRange(
      env?.["WFG_MAX_GLOBAL_WAKEUP_DELIVERIES_PER_DAY"],
      PLATFORM_LIMITS.maxGlobalWakeupDeliveriesPerDay,
      1,
      PLATFORM_LIMIT_CEILINGS.maxGlobalWakeupDeliveriesPerDay,
    ),
  });
}

export interface UtcWindowInfo {
  readonly windowId: string;
  readonly resetAtMs: number;
  readonly resetAt: string;
  readonly retryAfterSeconds: number;
}

export function computeUtcWindow(
  kind: RateBudgetWindowKind,
  nowMs: number,
): UtcWindowInfo {
  const date = new Date(nowMs);
  const year = date.getUTCFullYear();
  const month = date.getUTCMonth();
  const day = date.getUTCDate();
  const hour = date.getUTCHours();
  const minute = date.getUTCMinutes();

  const yearStr = String(year).padStart(4, "0");
  const monthStr = String(month + 1).padStart(2, "0");
  const dayStr = String(day).padStart(2, "0");

  let windowId: string;
  let resetAtMs: number;

  if (kind === "utc_day") {
    windowId = `${yearStr}-${monthStr}-${dayStr}`;
    resetAtMs = Date.UTC(year, month, day + 1, 0, 0, 0, 0);
  } else if (kind === "utc_hour") {
    const hourStr = String(hour).padStart(2, "0");
    windowId = `${yearStr}-${monthStr}-${dayStr}T${hourStr}`;
    resetAtMs = Date.UTC(year, month, day, hour + 1, 0, 0, 0);
  } else {
    const hourStr = String(hour).padStart(2, "0");
    const minuteStr = String(minute).padStart(2, "0");
    windowId = `${yearStr}-${monthStr}-${dayStr}T${hourStr}:${minuteStr}`;
    resetAtMs = Date.UTC(year, month, day, hour, minute + 1, 0, 0);
  }

  return {
    windowId,
    resetAtMs,
    resetAt: new Date(resetAtMs).toISOString(),
    retryAfterSeconds: Math.max(1, Math.ceil((resetAtMs - nowMs) / 1000)),
  };
}
