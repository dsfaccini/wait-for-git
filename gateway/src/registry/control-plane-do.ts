import {
  WakeupDestinationRecordSchema,
  type WakeupDestinationRecord,
} from "@wfg/protocol";
import { z } from "zod";
import {
  MachineKeyRecordSchema,
  OAuthLoginChallengeSchema,
  normalizeRepoSlug,
  type MachineKeyRecord,
  type MachineKeyStore,
  type OAuthLoginChallenge,
} from "../auth/index.js";
import type { SqlParam, SqlRow, SqlStorageAdapter } from "../do/index.js";
import type {
  AsyncRepoInstallationStore,
  OAuthChallengeStore,
  RelayChallengeStore,
  StoredRelayChallenge,
} from "../hub-runtime.js";
import type { RepoHubStub } from "../index.js";
import {
  RelayCircuitBreaker,
  forwardWebhookRelay,
  validateRelayUrl,
  type CircuitState,
  type RelayForwardResult,
  type RelayQuotaResult,
  type RelayQuotaUsage,
  type SsrfGuardOptions,
} from "../relay/index.js";
import {
  PLATFORM_LIMITS,
  RateBudgetWindowKindSchema,
  computeUtcWindow,
  type RateBudgetWindowKind,
} from "../policies/platform-limits.js";
import {
  CustodyViolationError,
  DEFAULT_MAX_ACTIVE_KEYS_PER_OWNER,
  DEFAULT_MAX_ACTIVE_OAUTH_CHALLENGES,
  DEFAULT_MAX_GLOBAL_REGISTERED_OWNERS,
  DEFAULT_MAX_PENDING_RELAY_CHALLENGES_PER_OWNER,
  DEFAULT_MAX_RELAY_TARGETS_PER_OWNER,
  DEFAULT_MAX_RELAY_TARGETS_PER_SCOPE,
  DEFAULT_MAX_WAKEUP_DESTINATIONS_PER_OWNER,
  GlobalOwnerLimitError,
  MachineKeyLimitError,
  OAuthChallengeLimitError,
  RelayChallengeLimitError,
  RelayTargetBindingSchema,
  RelayTargetLimitError,
  SqlActiveDetachedWaitStore,
  SqlMachineKeyStore,
  SqlOAuthChallengeStore,
  SqlRateBudgetStore,
  SqlRelayChallengeStore,
  SqlRelayRegistry,
  SqlRepoInstallationStore,
  SqlWakeupDestinationStore,
  UpsertRelayTargetInputSchema,
  WakeupDestinationLimitError,
  isCustodyViolationError,
  isGlobalOwnerLimitError,
  isMachineKeyLimitError,
  isOAuthChallengeLimitError,
  isRelayChallengeLimitError,
  isRelayTargetLimitError,
  isWakeupDestinationLimitError,
  type CreateWakeupChallengeInput,
  type RateBudgetResult,
  type RelayTargetBinding,
  type ReserveActiveWaitInput,
  type ReserveActiveWaitResult,
  type UpsertRelayTargetInput,
  type WakeupDestinationChallengeResult,
  type WakeupDestinationMarkVerifiedResult,
  type WakeupDestinationPendingChallenge,
  type WakeupDestinationStore,
  type WakeupDestinationVerifiedInternal,
} from "./sql-stores.js";

export const MAX_CONTROL_PLANE_BODY_BYTES = 256 * 1024;
export const MAX_RELAY_TARGETS_PER_EVENT = PLATFORM_LIMITS.maxRelayTargetsPerEvent;
const REMOTE_INSTALL_BATCH_CHUNK_SIZE = 500;

export interface ControlPlaneSqlLike {
  exec(query: string, ...bindings: readonly SqlParam[]): { toArray(): SqlRow[] };
}

export interface ControlPlaneStorageLike {
  readonly sql: ControlPlaneSqlLike;
  transactionSync<T>(fn: () => T): T;
}

export interface ControlPlaneContextLike {
  readonly storage: ControlPlaneStorageLike;
}

function adaptControlPlaneSql(
  sqlLike: ControlPlaneSqlLike,
  transactionSync: <T>(fn: () => T) => T,
): SqlStorageAdapter {
  return {
    exec(query: string, ...bindings: readonly SqlParam[]): readonly SqlRow[] {
      return sqlLike.exec(query, ...bindings).toArray();
    },
    transactionSync,
  };
}

function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.+$/, "");
}

const StoredRelayChallengeSchema = z
  .object({
    token: z.string().min(1),
    host: z.string().min(1),
    expiresAtMs: z.number().int().positive(),
  })
  .strict();

const CircuitStateSchema = z.enum(["closed", "open", "half_open"]);

const CircuitCheckResultSchema = z.union([
  z.object({ allowed: z.literal(true) }).strict(),
  z
    .object({
      allowed: z.literal(false),
      retryAfterMs: z.number().nonnegative(),
    })
    .strict(),
]);

const RelayQuotaUsageSchema = z
  .object({
    month: z.string().min(7).max(7),
    used: z.number().int().nonnegative(),
    resetAt: z.string().datetime(),
  })
  .strict();

const RelayQuotaResultSchema = z.union([
  z
    .object({
      allowed: z.literal(true),
      used: z.number().int().nonnegative(),
      limit: z.number().int().positive(),
      remaining: z.number().int().nonnegative(),
      month: z.string().min(7).max(7),
      resetAt: z.string().datetime(),
    })
    .strict(),
  z
    .object({
      allowed: z.literal(false),
      status: z.literal("quota_exceeded"),
      used: z.number().int().nonnegative(),
      limit: z.number().int().nonnegative(),
      remaining: z.literal(0),
      month: z.string().min(7).max(7),
      resetAt: z.string().datetime(),
    })
    .strict(),
]);

const OkResponseSchema = z.object({ ok: z.literal(true) }).strict();
const RecordResponseSchema = z
  .object({ record: MachineKeyRecordSchema.nullable() })
  .strict();
const KeysListResponseSchema = z
  .object({ keys: z.array(MachineKeyRecordSchema) })
  .strict();
const OAuthChallengeResponseSchema = z
  .object({ challenge: OAuthLoginChallengeSchema.nullable() })
  .strict();
const RelayChallengeResponseSchema = z
  .object({ challenge: StoredRelayChallengeSchema.nullable() })
  .strict();
const ConsumedResponseSchema = z.object({ consumed: z.boolean() }).strict();
const TargetResponseSchema = z
  .object({ target: RelayTargetBindingSchema })
  .strict();
const NullableTargetResponseSchema = z
  .object({ target: RelayTargetBindingSchema.nullable() })
  .strict();
const TargetsListResponseSchema = z
  .object({ targets: z.array(RelayTargetBindingSchema) })
  .strict();
const CircuitStateResponseSchema = z
  .object({ state: CircuitStateSchema })
  .strict();
const InstallationIdResponseSchema = z
  .object({ installationId: z.number().int().positive().nullable() })
  .strict();
const InstallationsBatchResponseSchema = z
  .object({
    installations: z.record(z.string(), z.array(z.number().int().positive())),
  })
  .strict();

const KeysPutRequestSchema = z
  .object({ record: MachineKeyRecordSchema })
  .strict();
const KeysFindByHashRequestSchema = z
  .object({ tokenHash: z.string().min(1).max(256) })
  .strict();
const OwnerRequestSchema = z
  .object({ ownerUserId: z.number().int().positive() })
  .strict();
const KeysRevokeRequestSchema = z
  .object({
    id: z.string().min(1).max(128),
    ownerUserId: z.number().int().positive(),
    revokedAt: z.string().datetime(),
  })
  .strict();
const KeysTouchRequestSchema = z
  .object({
    id: z.string().min(1).max(128),
    lastUsedAt: z.string().datetime(),
  })
  .strict();

const OAuthSetRequestSchema = z
  .object({
    sessionId: z.string().min(1).max(256),
    challenge: OAuthLoginChallengeSchema,
    nowMs: z.number().int().nonnegative().optional(),
  })
  .strict();
const OAuthSessionRequestSchema = z
  .object({
    sessionId: z.string().min(1).max(256),
    nowMs: z.number().int().nonnegative().optional(),
  })
  .strict();

const RelayChallengeSetRequestSchema = z
  .object({
    ownerUserId: z.number().int().positive(),
    host: z.string().min(1).max(255),
    challenge: StoredRelayChallengeSchema,
    nowMs: z.number().int().nonnegative().optional(),
  })
  .strict();
const RelayChallengeLookupRequestSchema = z
  .object({
    ownerUserId: z.number().int().positive(),
    host: z.string().min(1).max(255),
    nowMs: z.number().int().nonnegative(),
  })
  .strict();
const RelayChallengeConsumeMatchingRequestSchema = z
  .object({
    ownerUserId: z.number().int().positive(),
    host: z.string().min(1).max(255),
    expectedToken: z.string().min(1).max(256),
    nowMs: z.number().int().nonnegative(),
  })
  .strict();
const RelayChallengeDeleteRequestSchema = z
  .object({
    ownerUserId: z.number().int().positive(),
    host: z.string().min(1).max(255),
  })
  .strict();

const RelayTargetsLookupRequestSchema = z
  .object({
    repo: z.string().min(1).max(200).optional(),
    installationId: z.number().int().positive().optional(),
  })
  .strict();
const RelayTargetsDisableRequestSchema = z
  .object({
    targetId: z.string().min(1).max(256),
    ownerUserId: z.number().int().positive(),
    nowIso: z.string().datetime(),
  })
  .strict();

const RelayQuotaConsumeRequestSchema = z
  .object({
    targetId: z.string().min(1).max(256),
    limit: z.number().int().positive(),
    nowMs: z.number().int().nonnegative().optional(),
  })
  .strict();
const RelayQuotaUsageRequestSchema = z
  .object({
    targetId: z.string().min(1).max(256),
    nowMs: z.number().int().nonnegative().optional(),
  })
  .strict();

const RelayQuotaAdmitRequestSchema = z
  .object({
    quotaKey: z.string().min(1).max(256),
    monthlyLimit: z.number().int().positive(),
    globalDailyLimit: z.number().int().positive(),
    nowMs: z.number().int().nonnegative(),
  })
  .strict();

const RelayQuotaAdmitResponseSchema = z.union([
  z
    .object({
      allowed: z.literal(true),
      quota: z
        .object({
          allowed: z.literal(true),
          used: z.number().int().nonnegative(),
          limit: z.number().int().positive(),
          remaining: z.number().int().nonnegative(),
          month: z.string().min(7).max(7),
          resetAt: z.string().datetime(),
        })
        .strict(),
    })
    .strict(),
  z
    .object({
      allowed: z.literal(false),
      reason: z.literal("owner_quota_exceeded"),
      quota: z
        .object({
          allowed: z.literal(false),
          status: z.literal("quota_exceeded"),
          used: z.number().int().nonnegative(),
          limit: z.number().int().nonnegative(),
          remaining: z.literal(0),
          month: z.string().min(7).max(7),
          resetAt: z.string().datetime(),
        })
        .strict(),
    })
    .strict(),
  z
    .object({
      allowed: z.literal(false),
      reason: z.literal("global_budget_exceeded"),
      retryAfterSeconds: z.number().int().positive(),
      resetAt: z.string().datetime(),
    })
    .strict(),
]);

export type RelayQuotaAdmitResult = z.infer<typeof RelayQuotaAdmitResponseSchema>;

const RelayCircuitTargetRequestSchema = z
  .object({
    targetId: z.string().min(1).max(256),
    nowMs: z.number().int().nonnegative().optional(),
  })
  .strict();
const RelayCircuitIdOnlyRequestSchema = z
  .object({
    targetId: z.string().min(1).max(256),
  })
  .strict();

const InstallationRecordRequestSchema = z
  .object({
    repo: z.string().min(1).max(200),
    installationId: z.number().int().positive(),
    nowMs: z.number().int().nonnegative().optional(),
  })
  .strict();
const InstallationGetRequestSchema = z
  .object({
    repo: z.string().min(1).max(200),
  })
  .strict();
const InstallationBatchRequestSchema = z
  .object({
    repos: z.array(z.string().min(1).max(200)).max(500),
  })
  .strict();
const InstallationByInstallationsRequestSchema = z
  .object({
    installationIds: z.array(z.number().int().positive()).max(500),
  })
  .strict();

const BudgetConsumeRequestSchema = z
  .object({
    bucketKey: z.string().min(1).max(256),
    windowKind: RateBudgetWindowKindSchema,
    limit: z.number().int().positive(),
    nowMs: z.number().int().nonnegative().optional(),
  })
  .strict();

const RateBudgetResultSchema = z.union([
  z
    .object({
      allowed: z.literal(true),
      used: z.number().int().nonnegative(),
      limit: z.number().int().positive(),
      remaining: z.number().int().nonnegative(),
      retryAfterSeconds: z.number().int().positive(),
      resetAt: z.string().datetime(),
    })
    .strict(),
  z
    .object({
      allowed: z.literal(false),
      used: z.number().int().nonnegative(),
      limit: z.number().int().nonnegative(),
      remaining: z.literal(0),
      retryAfterSeconds: z.number().int().positive(),
      resetAt: z.string().datetime(),
    })
    .strict(),
]);

const AuthAdmitRequestSchema = z
  .object({
    ownerUserId: z.number().int().positive(),
    ownerDailyLimit: z.number().int().positive(),
    globalDailyLimit: z.number().int().positive(),
    nowMs: z.number().int().nonnegative(),
  })
  .strict();

const AuthAdmitResponseSchema = z.union([
  z
    .object({
      allowed: z.literal(true),
      retryAfterSeconds: z.number().int().positive(),
      resetAt: z.string().datetime(),
    })
    .strict(),
  z
    .object({
      allowed: z.literal(false),
      reason: z.enum(["owner_quota_exceeded", "global_budget_exceeded"]),
      retryAfterSeconds: z.number().int().positive(),
      resetAt: z.string().datetime(),
    })
    .strict(),
]);

export type AuthAdmitResult = z.infer<typeof AuthAdmitResponseSchema>;

const WebhookAdmitRequestSchema = z
  .object({
    owner: z.string().min(1).max(100),
    repo: z.string().min(1).max(200),
    installationId: z.number().int().positive().optional(),
    includeRelayTargets: z.boolean().default(false),
    ownerMinuteLimit: z.number().int().positive(),
    ownerDailyLimit: z.number().int().positive(),
    globalDailyLimit: z.number().int().positive(),
    nowMs: z.number().int().nonnegative(),
  })
  .strict();

const WebhookAdmitResponseSchema = z.union([
  z
    .object({
      allowed: z.literal(false),
      reason: z.literal("owner_quota_exceeded"),
      scope: z.enum(["minute", "day"]),
      retryAfterSeconds: z.number().int().positive(),
      resetAt: z.string().datetime(),
    })
    .strict(),
  z
    .object({
      allowed: z.literal(false),
      reason: z.literal("global_budget_exceeded"),
      retryAfterSeconds: z.number().int().positive(),
      resetAt: z.string().datetime(),
    })
    .strict(),
  z
    .object({
      allowed: z.literal(true),
      retryAfterSeconds: z.number().int().positive(),
      resetAt: z.string().datetime(),
      relayTargets: z.array(RelayTargetBindingSchema),
    })
    .strict(),
]);

export type WebhookAdmitResult = z.infer<typeof WebhookAdmitResponseSchema>;

export const DailyPlatformStatsSchema = z
  .object({
    utcDay: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
    webhooksToday: z.number().int().nonnegative(),
    authExchangesToday: z.number().int().nonnegative(),
    relayDeliveriesToday: z.number().int().nonnegative(),
    registeredOwners: z.number().int().nonnegative(),
  })
  .strict();

export type DailyPlatformStats = z.infer<typeof DailyPlatformStatsSchema>;

const StatsDailyRequestSchema = z
  .object({
    nowMs: z.number().int().nonnegative().optional(),
  })
  .strict();

const WakeupDestinationChallengeRequestSchema = z
  .object({
    destinationId: z.string().min(1).max(128),
    ownerUserId: z.number().int().positive(),
    url: z.string().min(1).max(2048),
    host: z.string().min(1).max(255),
    label: z.string().min(1).max(200),
    challengeToken: z.string().min(1).max(256),
    challengeExpiresAtMs: z.number().int().positive(),
    nowIso: z.string().datetime(),
    nowMs: z.number().int().nonnegative().optional(),
  })
  .strict();

const WakeupDestinationIdRequestSchema = z
  .object({
    ownerUserId: z.number().int().positive(),
    destinationId: z.string().min(1).max(128),
    nowMs: z.number().int().nonnegative().optional(),
  })
  .strict();

const WakeupDestinationMarkVerifiedRequestSchema = z
  .object({
    ownerUserId: z.number().int().positive(),
    destinationId: z.string().min(1).max(128),
    verifiedAtIso: z.string().datetime(),
  })
  .strict();

const WakeupDestinationDisableRequestSchema = z
  .object({
    ownerUserId: z.number().int().positive(),
    destinationId: z.string().min(1).max(128),
    disabledAtIso: z.string().datetime(),
  })
  .strict();

const WakeupDestinationChallengeResponseSchema = z
  .object({
    destination: WakeupDestinationRecordSchema,
    challengeToken: z.string().min(1),
    challengeExpiresAtMs: z.number().int().positive(),
  })
  .strict();

const NullableWakeupDestinationResponseSchema = z
  .object({
    destination: WakeupDestinationRecordSchema.nullable(),
  })
  .strict();

const WakeupDestinationsListResponseSchema = z
  .object({
    destinations: z.array(WakeupDestinationRecordSchema),
  })
  .strict();

const WakeupDestinationPendingResponseSchema = z
  .object({
    pending: z
      .object({
        destination: WakeupDestinationRecordSchema,
        challengeToken: z.string().min(1),
        challengeExpiresAtMs: z.number().int().positive(),
      })
      .strict()
      .nullable(),
  })
  .strict();

const WakeupDestinationVerifiedResponseSchema = z
  .object({
    verified: z
      .object({
        destination: WakeupDestinationRecordSchema,
        signingSecret: z.string().regex(/^[0-9a-f]{64}$/),
      })
      .strict()
      .nullable(),
  })
  .strict();

const ReserveActiveWaitRequestSchema = z
  .object({
    waitId: z.string().min(1).max(128),
    ownerUserId: z.number().int().positive(),
    repo: z.string().min(3).max(200),
    clientIntentId: z.string().min(1).max(128).optional(),
    timeoutAtMs: z.number().int().nonnegative(),
    maxActive: z.number().int().positive(),
    nowMs: z.number().int().nonnegative(),
  })
  .strict();

const ReserveActiveWaitResponseSchema = z.union([
  z
    .object({
      reserved: z.literal(true),
      existingWaitId: z.string().min(1).max(128).optional(),
    })
    .strict(),
  z
    .object({
      reserved: z.literal(false),
      activeCount: z.number().int().nonnegative(),
      limit: z.number().int().positive(),
    })
    .strict(),
]);

const ReleaseActiveWaitRequestSchema = z
  .object({
    waitId: z.string().min(1).max(128),
  })
  .strict();

const WakeupAdmitRequestSchema = z
  .object({
    ownerUserId: z.number().int().positive(),
    ownerDailyLimit: z.number().int().positive(),
    globalDailyLimit: z.number().int().positive(),
    nowMs: z.number().int().nonnegative(),
  })
  .strict();

const WakeupAdmitResponseSchema = z.union([
  z
    .object({
      allowed: z.literal(true),
      retryAfterSeconds: z.number().int().positive(),
      resetAt: z.string().datetime(),
    })
    .strict(),
  z
    .object({
      allowed: z.literal(false),
      reason: z.enum(["owner_quota_exceeded", "global_budget_exceeded"]),
      retryAfterSeconds: z.number().int().positive(),
      resetAt: z.string().datetime(),
    })
    .strict(),
]);

export type WakeupAdmitResult = z.infer<typeof WakeupAdmitResponseSchema>;

async function parseJsonRequest(
  request: Request,
): Promise<
  | { readonly ok: true; readonly data: unknown }
  | { readonly ok: false; readonly reason: "too_large" | "invalid_json" }
> {
  const declared = request.headers.get("Content-Length");
  if (declared !== null) {
    const parsedLength = Number(declared);
    if (Number.isFinite(parsedLength) && parsedLength > MAX_CONTROL_PLANE_BODY_BYTES) {
      return { ok: false, reason: "too_large" };
    }
  }
  if (request.body === null) {
    return { ok: false, reason: "invalid_json" };
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) {
        break;
      }
      total += next.value.byteLength;
      if (total > MAX_CONTROL_PLANE_BODY_BYTES) {
        await reader.cancel();
        return { ok: false, reason: "too_large" };
      }
      chunks.push(next.value);
    }
  } catch {
    return { ok: false, reason: "invalid_json" };
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    const data: unknown = JSON.parse(new TextDecoder("utf-8").decode(merged));
    return { ok: true, data };
  } catch {
    return { ok: false, reason: "invalid_json" };
  }
}

export class ControlPlaneDO implements DurableObject {
  private readonly sql: SqlStorageAdapter;
  public readonly keys: SqlMachineKeyStore;
  public readonly oauthChallenges: SqlOAuthChallengeStore;
  public readonly relayChallenges: SqlRelayChallengeStore;
  public readonly relayRegistry: SqlRelayRegistry;
  public readonly installations: SqlRepoInstallationStore;
  public readonly rateBudgets: SqlRateBudgetStore;
  public readonly wakeupDestinations: SqlWakeupDestinationStore;
  public readonly activeDetachedWaits: SqlActiveDetachedWaitStore;

  public constructor(ctx: ControlPlaneContextLike, _env: unknown) {
    const sql = adaptControlPlaneSql(ctx.storage.sql, (fn) =>
      ctx.storage.transactionSync(fn),
    );
    this.sql = sql;
    this.keys = new SqlMachineKeyStore(sql);
    this.oauthChallenges = new SqlOAuthChallengeStore(sql);
    this.relayChallenges = new SqlRelayChallengeStore(sql);
    this.relayRegistry = new SqlRelayRegistry(sql);
    this.installations = new SqlRepoInstallationStore(sql);
    this.rateBudgets = new SqlRateBudgetStore(sql);
    this.wakeupDestinations = new SqlWakeupDestinationStore(sql);
    this.activeDetachedWaits = new SqlActiveDetachedWaitStore(sql);
  }

  public async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== "POST") {
      return Response.json({ error: "not_found" }, { status: 404 });
    }

    const bodyRead = await parseJsonRequest(request);
    if (!bodyRead.ok) {
      if (bodyRead.reason === "too_large") {
        return Response.json({ error: "payload_too_large" }, { status: 413 });
      }
      return Response.json({ error: "invalid_json" }, { status: 400 });
    }
    const raw = bodyRead.data;

    try {
      switch (url.pathname) {
        case "/internal/keys/put": {
          const parsed = KeysPutRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          await this.keys.put(parsed.data.record);
          return Response.json({ ok: true }, { status: 200 });
        }
        case "/internal/keys/find-by-hash": {
          const parsed = KeysFindByHashRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const record = await this.keys.findByHash(parsed.data.tokenHash);
          return Response.json({ record }, { status: 200 });
        }
        case "/internal/keys/list-by-owner": {
          const parsed = OwnerRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const keys = await this.keys.listByOwner(parsed.data.ownerUserId);
          return Response.json({ keys }, { status: 200 });
        }
        case "/internal/keys/revoke": {
          const parsed = KeysRevokeRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const record = await this.keys.revoke(
            parsed.data.id,
            parsed.data.ownerUserId,
            parsed.data.revokedAt,
          );
          return Response.json({ record }, { status: 200 });
        }
        case "/internal/keys/touch-last-used": {
          const parsed = KeysTouchRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          await this.keys.touchLastUsed(parsed.data.id, parsed.data.lastUsedAt);
          return Response.json({ ok: true }, { status: 200 });
        }

        case "/internal/oauth/set": {
          const parsed = OAuthSetRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          await this.oauthChallenges.set(
            parsed.data.sessionId,
            parsed.data.challenge,
            parsed.data.nowMs,
          );
          return Response.json({ ok: true }, { status: 200 });
        }
        case "/internal/oauth/get": {
          const parsed = OAuthSessionRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const challenge = await this.oauthChallenges.get(
            parsed.data.sessionId,
            parsed.data.nowMs,
          );
          return Response.json({ challenge }, { status: 200 });
        }
        case "/internal/oauth/consume": {
          const parsed = OAuthSessionRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const challenge = await this.oauthChallenges.consume(
            parsed.data.sessionId,
            parsed.data.nowMs,
          );
          return Response.json({ challenge }, { status: 200 });
        }
        case "/internal/oauth/delete": {
          const parsed = OAuthSessionRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          await this.oauthChallenges.delete(parsed.data.sessionId);
          return Response.json({ ok: true }, { status: 200 });
        }

        case "/internal/relay/challenge/set": {
          const parsed = RelayChallengeSetRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          await this.relayChallenges.set(
            parsed.data.ownerUserId,
            parsed.data.host,
            parsed.data.challenge,
            parsed.data.nowMs,
          );
          return Response.json({ ok: true }, { status: 200 });
        }
        case "/internal/relay/challenge/get": {
          const parsed = RelayChallengeLookupRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const challenge = await this.relayChallenges.get(
            parsed.data.ownerUserId,
            parsed.data.host,
            parsed.data.nowMs,
          );
          return Response.json({ challenge }, { status: 200 });
        }
        case "/internal/relay/challenge/consume": {
          const parsed = RelayChallengeLookupRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const challenge = await this.relayChallenges.consume(
            parsed.data.ownerUserId,
            parsed.data.host,
            parsed.data.nowMs,
          );
          return Response.json({ challenge }, { status: 200 });
        }
        case "/internal/relay/challenge/consume-matching": {
          const parsed = RelayChallengeConsumeMatchingRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const consumed = await this.relayChallenges.consumeMatching(
            parsed.data.ownerUserId,
            parsed.data.host,
            parsed.data.expectedToken,
            parsed.data.nowMs,
          );
          return Response.json({ consumed }, { status: 200 });
        }
        case "/internal/relay/challenge/delete": {
          const parsed = RelayChallengeDeleteRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          await this.relayChallenges.delete(parsed.data.ownerUserId, parsed.data.host);
          return Response.json({ ok: true }, { status: 200 });
        }

        case "/internal/relay/targets/upsert": {
          const parsed = UpsertRelayTargetInputSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const target = this.relayRegistry.upsertTarget(parsed.data);
          return Response.json({ target }, { status: 200 });
        }
        case "/internal/relay/targets/lookup": {
          const parsed = RelayTargetsLookupRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const targets = this.relayRegistry.findTargetsForEvent({
            ...(parsed.data.repo !== undefined ? { repo: parsed.data.repo } : {}),
            ...(parsed.data.installationId !== undefined
              ? { installationId: parsed.data.installationId }
              : {}),
          });
          return Response.json({ targets }, { status: 200 });
        }
        case "/internal/relay/targets/list-by-owner": {
          const parsed = OwnerRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const targets = this.relayRegistry.listByOwner(parsed.data.ownerUserId);
          return Response.json({ targets }, { status: 200 });
        }
        case "/internal/relay/targets/disable": {
          const parsed = RelayTargetsDisableRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const target = this.relayRegistry.disableTarget(
            parsed.data.targetId,
            parsed.data.ownerUserId,
            parsed.data.nowIso,
          );
          return Response.json({ target }, { status: 200 });
        }

        case "/internal/relay/quota/consume": {
          const parsed = RelayQuotaConsumeRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const quota = this.relayRegistry.consumeQuota(
            parsed.data.targetId,
            parsed.data.limit,
            parsed.data.nowMs,
          );
          return Response.json(quota, { status: 200 });
        }
        case "/internal/relay/quota/admit": {
          const parsed = RelayQuotaAdmitRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const admitFn = (): RelayQuotaAdmitResult => {
            const ownerUsage = this.relayRegistry.getQuotaUsage(
              parsed.data.quotaKey,
              parsed.data.nowMs,
            );
            if (ownerUsage.used >= parsed.data.monthlyLimit) {
              return {
                allowed: false,
                reason: "owner_quota_exceeded",
                quota: {
                  allowed: false,
                  status: "quota_exceeded",
                  used: ownerUsage.used,
                  limit: parsed.data.monthlyLimit,
                  remaining: 0,
                  month: ownerUsage.month,
                  resetAt: ownerUsage.resetAt,
                },
              };
            }
            const globalBudget = this.rateBudgets.consume(
              "global:relay_deliveries",
              "utc_day",
              parsed.data.globalDailyLimit,
              parsed.data.nowMs,
            );
            if (!globalBudget.allowed) {
              return {
                allowed: false,
                reason: "global_budget_exceeded",
                retryAfterSeconds: globalBudget.retryAfterSeconds,
                resetAt: globalBudget.resetAt,
              };
            }
            const quota = this.relayRegistry.consumeQuota(
              parsed.data.quotaKey,
              parsed.data.monthlyLimit,
              parsed.data.nowMs,
            );
            if (!quota.allowed) {
              return {
                allowed: false,
                reason: "owner_quota_exceeded",
                quota,
              };
            }
            return { allowed: true, quota };
          };
          const outcome = this.sql.transactionSync
            ? this.sql.transactionSync(admitFn)
            : admitFn();
          return Response.json(outcome, { status: 200 });
        }
        case "/internal/relay/quota/usage": {
          const parsed = RelayQuotaUsageRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const usage = this.relayRegistry.getQuotaUsage(
            parsed.data.targetId,
            parsed.data.nowMs,
          );
          return Response.json(usage, { status: 200 });
        }

        case "/internal/relay/circuit/check": {
          const parsed = RelayCircuitTargetRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const result = this.relayRegistry.checkCircuit(
            parsed.data.targetId,
            parsed.data.nowMs,
          );
          return Response.json(result, { status: 200 });
        }
        case "/internal/relay/circuit/success": {
          const parsed = RelayCircuitIdOnlyRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          this.relayRegistry.recordCircuitSuccess(parsed.data.targetId);
          return Response.json({ ok: true }, { status: 200 });
        }
        case "/internal/relay/circuit/probe-settled": {
          const parsed = RelayCircuitIdOnlyRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          this.relayRegistry.recordCircuitProbeSettled(parsed.data.targetId);
          return Response.json({ ok: true }, { status: 200 });
        }
        case "/internal/relay/circuit/failure": {
          const parsed = RelayCircuitTargetRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const state = this.relayRegistry.recordCircuitFailure(
            parsed.data.targetId,
            parsed.data.nowMs,
          );
          return Response.json({ state }, { status: 200 });
        }
        case "/internal/relay/circuit/state": {
          const parsed = RelayCircuitTargetRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const state = this.relayRegistry.getCircuitState(
            parsed.data.targetId,
            parsed.data.nowMs,
          );
          return Response.json({ state }, { status: 200 });
        }

        case "/internal/installations/record": {
          const parsed = InstallationRecordRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          this.installations.record(
            parsed.data.repo,
            parsed.data.installationId,
            parsed.data.nowMs,
          );
          return Response.json({ ok: true }, { status: 200 });
        }
        case "/internal/installations/get": {
          const parsed = InstallationGetRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const installationId = this.installations.get(parsed.data.repo) ?? null;
          return Response.json({ installationId }, { status: 200 });
        }
        case "/internal/installations/batch": {
          const parsed = InstallationBatchRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const installations = this.installations.getBatch(parsed.data.repos);
          return Response.json({ installations }, { status: 200 });
        }
        case "/internal/installations/by-installations": {
          const parsed = InstallationByInstallationsRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const installations = this.installations.getByInstallations(
            parsed.data.installationIds,
          );
          return Response.json({ installations }, { status: 200 });
        }

        case "/internal/budgets/consume": {
          const parsed = BudgetConsumeRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const result = this.rateBudgets.consume(
            parsed.data.bucketKey,
            parsed.data.windowKind,
            parsed.data.limit,
            parsed.data.nowMs,
          );
          return Response.json(result, { status: 200 });
        }

        case "/internal/auth/admit": {
          const parsed = AuthAdmitRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const admitFn = (): AuthAdmitResult => {
            const ownerKey = `owner:${String(parsed.data.ownerUserId)}:auth_exchanges`;
            const ownerCheck = this.rateBudgets.peek(
              ownerKey,
              "utc_day",
              parsed.data.ownerDailyLimit,
              parsed.data.nowMs,
            );
            if (!ownerCheck.allowed) {
              return {
                allowed: false,
                reason: "owner_quota_exceeded",
                retryAfterSeconds: ownerCheck.retryAfterSeconds,
                resetAt: ownerCheck.resetAt,
              };
            }
            const globalCheck = this.rateBudgets.peek(
              "global:auth_exchanges",
              "utc_day",
              parsed.data.globalDailyLimit,
              parsed.data.nowMs,
            );
            if (!globalCheck.allowed) {
              return {
                allowed: false,
                reason: "global_budget_exceeded",
                retryAfterSeconds: globalCheck.retryAfterSeconds,
                resetAt: globalCheck.resetAt,
              };
            }
            this.rateBudgets.consume(
              ownerKey,
              "utc_day",
              parsed.data.ownerDailyLimit,
              parsed.data.nowMs,
            );
            const globalConsumed = this.rateBudgets.consume(
              "global:auth_exchanges",
              "utc_day",
              parsed.data.globalDailyLimit,
              parsed.data.nowMs,
            );
            return {
              allowed: true,
              retryAfterSeconds: globalConsumed.retryAfterSeconds,
              resetAt: globalConsumed.resetAt,
            };
          };
          const outcome = this.sql.transactionSync
            ? this.sql.transactionSync(admitFn)
            : admitFn();
          return Response.json(outcome, { status: 200 });
        }

        case "/internal/webhooks/admit": {
          const parsed = WebhookAdmitRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const ownerSlug = parsed.data.owner.trim().toLowerCase();
          if (ownerSlug.length === 0) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const admitFn = (): WebhookAdmitResult => {
            const minBucket = `owner:${ownerSlug}:webhooks_min`;
            const dayBucket = `owner:${ownerSlug}:webhooks_day`;
            const globalBucket = "global:webhooks";

            const minCheck = this.rateBudgets.peek(
              minBucket,
              "utc_minute",
              parsed.data.ownerMinuteLimit,
              parsed.data.nowMs,
            );
            if (!minCheck.allowed) {
              return {
                allowed: false,
                reason: "owner_quota_exceeded",
                scope: "minute",
                retryAfterSeconds: minCheck.retryAfterSeconds,
                resetAt: minCheck.resetAt,
              };
            }
            const dayCheck = this.rateBudgets.peek(
              dayBucket,
              "utc_day",
              parsed.data.ownerDailyLimit,
              parsed.data.nowMs,
            );
            if (!dayCheck.allowed) {
              return {
                allowed: false,
                reason: "owner_quota_exceeded",
                scope: "day",
                retryAfterSeconds: dayCheck.retryAfterSeconds,
                resetAt: dayCheck.resetAt,
              };
            }
            const globalCheck = this.rateBudgets.peek(
              globalBucket,
              "utc_day",
              parsed.data.globalDailyLimit,
              parsed.data.nowMs,
            );
            if (!globalCheck.allowed) {
              return {
                allowed: false,
                reason: "global_budget_exceeded",
                retryAfterSeconds: globalCheck.retryAfterSeconds,
                resetAt: globalCheck.resetAt,
              };
            }

            this.rateBudgets.consume(
              minBucket,
              "utc_minute",
              parsed.data.ownerMinuteLimit,
              parsed.data.nowMs,
            );
            this.rateBudgets.consume(
              dayBucket,
              "utc_day",
              parsed.data.ownerDailyLimit,
              parsed.data.nowMs,
            );
            const globalConsumed = this.rateBudgets.consume(
              globalBucket,
              "utc_day",
              parsed.data.globalDailyLimit,
              parsed.data.nowMs,
            );
            if (parsed.data.installationId !== undefined) {
              this.installations.recordIfChanged(
                parsed.data.repo,
                parsed.data.installationId,
                parsed.data.nowMs,
              );
            }
            const relayTargets = parsed.data.includeRelayTargets
              ? this.relayRegistry.findTargetsForEvent({
                  repo: parsed.data.repo,
                  ...(parsed.data.installationId !== undefined
                    ? { installationId: parsed.data.installationId }
                    : {}),
                })
              : [];
            return {
              allowed: true,
              retryAfterSeconds: globalConsumed.retryAfterSeconds,
              resetAt: globalConsumed.resetAt,
              relayTargets: [...relayTargets],
            };
          };
          const outcome = this.sql.transactionSync
            ? this.sql.transactionSync(admitFn)
            : admitFn();
          return Response.json(outcome, { status: 200 });
        }

        case "/internal/stats/daily": {
          const parsed = StatsDailyRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const effectiveNowMs = parsed.data.nowMs ?? Date.now();
          const stats: DailyPlatformStats = {
            utcDay: computeUtcWindow("utc_day", effectiveNowMs).windowId,
            webhooksToday: this.rateBudgets.readCount(
              "global:webhooks",
              "utc_day",
              effectiveNowMs,
            ),
            authExchangesToday: this.rateBudgets.readCount(
              "global:auth_exchanges",
              "utc_day",
              effectiveNowMs,
            ),
            relayDeliveriesToday: this.rateBudgets.readCount(
              "global:relay_deliveries",
              "utc_day",
              effectiveNowMs,
            ),
            registeredOwners: this.keys.countActiveOwners(),
          };
          return Response.json(stats, { status: 200 });
        }

        case "/internal/wakeup/destinations/challenge": {
          const parsed = WakeupDestinationChallengeRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const result = await this.wakeupDestinations.createOrResetChallenge(
            {
              destinationId: parsed.data.destinationId,
              ownerUserId: parsed.data.ownerUserId,
              url: parsed.data.url,
              host: parsed.data.host,
              label: parsed.data.label,
              challengeToken: parsed.data.challengeToken,
              challengeExpiresAtMs: parsed.data.challengeExpiresAtMs,
              nowIso: parsed.data.nowIso,
            },
            parsed.data.nowMs,
          );
          return Response.json(result, { status: 200 });
        }
        case "/internal/wakeup/destinations/get": {
          const parsed = WakeupDestinationIdRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const destination = await this.wakeupDestinations.getForOwner(
            parsed.data.ownerUserId,
            parsed.data.destinationId,
          );
          return Response.json({ destination }, { status: 200 });
        }
        case "/internal/wakeup/destinations/get-pending": {
          const parsed = WakeupDestinationIdRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const pending = await this.wakeupDestinations.getPendingChallenge(
            parsed.data.ownerUserId,
            parsed.data.destinationId,
            parsed.data.nowMs,
          );
          return Response.json({ pending }, { status: 200 });
        }
        case "/internal/wakeup/destinations/get-verified": {
          const parsed = WakeupDestinationIdRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const verified = await this.wakeupDestinations.getInternalVerified(
            parsed.data.ownerUserId,
            parsed.data.destinationId,
          );
          return Response.json({ verified }, { status: 200 });
        }
        case "/internal/wakeup/destinations/mark-verified": {
          const parsed = WakeupDestinationMarkVerifiedRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const verified = await this.wakeupDestinations.markVerified(
            parsed.data.ownerUserId,
            parsed.data.destinationId,
            parsed.data.verifiedAtIso,
          );
          return Response.json({ verified }, { status: 200 });
        }
        case "/internal/wakeup/destinations/list-by-owner": {
          const parsed = OwnerRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const destinations = await this.wakeupDestinations.listByOwner(
            parsed.data.ownerUserId,
          );
          return Response.json({ destinations }, { status: 200 });
        }
        case "/internal/wakeup/destinations/disable": {
          const parsed = WakeupDestinationDisableRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const destination = await this.wakeupDestinations.disable(
            parsed.data.ownerUserId,
            parsed.data.destinationId,
            parsed.data.disabledAtIso,
          );
          return Response.json({ destination }, { status: 200 });
        }

        case "/internal/waits/reserve": {
          const parsed = ReserveActiveWaitRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const result = this.activeDetachedWaits.reserveActiveWait({
            waitId: parsed.data.waitId,
            ownerUserId: parsed.data.ownerUserId,
            repo: parsed.data.repo,
            ...(parsed.data.clientIntentId !== undefined
              ? { clientIntentId: parsed.data.clientIntentId }
              : {}),
            timeoutAtMs: parsed.data.timeoutAtMs,
            maxActive: parsed.data.maxActive,
            nowMs: parsed.data.nowMs,
          });
          return Response.json(result, { status: 200 });
        }
        case "/internal/waits/release": {
          const parsed = ReleaseActiveWaitRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          this.activeDetachedWaits.releaseActiveWait(parsed.data.waitId);
          return Response.json({ ok: true }, { status: 200 });
        }

        case "/internal/wakeup/admit": {
          const parsed = WakeupAdmitRequestSchema.safeParse(raw);
          if (!parsed.success) {
            return Response.json({ error: "invalid_request" }, { status: 400 });
          }
          const admitFn = (): WakeupAdmitResult => {
            const ownerKey = `owner:${String(parsed.data.ownerUserId)}:wakeup_deliveries_day`;
            const ownerCheck = this.rateBudgets.peek(
              ownerKey,
              "utc_day",
              parsed.data.ownerDailyLimit,
              parsed.data.nowMs,
            );
            if (!ownerCheck.allowed) {
              return {
                allowed: false,
                reason: "owner_quota_exceeded",
                retryAfterSeconds: ownerCheck.retryAfterSeconds,
                resetAt: ownerCheck.resetAt,
              };
            }
            const globalCheck = this.rateBudgets.peek(
              "global:wakeup_deliveries",
              "utc_day",
              parsed.data.globalDailyLimit,
              parsed.data.nowMs,
            );
            if (!globalCheck.allowed) {
              return {
                allowed: false,
                reason: "global_budget_exceeded",
                retryAfterSeconds: globalCheck.retryAfterSeconds,
                resetAt: globalCheck.resetAt,
              };
            }
            this.rateBudgets.consume(
              ownerKey,
              "utc_day",
              parsed.data.ownerDailyLimit,
              parsed.data.nowMs,
            );
            const globalConsumed = this.rateBudgets.consume(
              "global:wakeup_deliveries",
              "utc_day",
              parsed.data.globalDailyLimit,
              parsed.data.nowMs,
            );
            return {
              allowed: true,
              retryAfterSeconds: globalConsumed.retryAfterSeconds,
              resetAt: globalConsumed.resetAt,
            };
          };
          const outcome = this.sql.transactionSync
            ? this.sql.transactionSync(admitFn)
            : admitFn();
          return Response.json(outcome, { status: 200 });
        }

        default: {
          return Response.json({ error: "not_found" }, { status: 404 });
        }
      }
    } catch (error: unknown) {
      if (isGlobalOwnerLimitError(error)) {
        return Response.json(
          { error: "global_daily_budget_exceeded" },
          {
            status: 429,
            headers: {
              "Retry-After": "300",
              "Cache-Control": "no-store",
            },
          },
        );
      }
      if (isMachineKeyLimitError(error)) {
        return Response.json({ error: "key_limit_exceeded" }, { status: 429 });
      }
      if (isOAuthChallengeLimitError(error)) {
        return Response.json(
          { error: "oauth_challenge_limit_exceeded" },
          { status: 429 },
        );
      }
      if (isRelayTargetLimitError(error)) {
        return Response.json(
          { error: "relay_target_limit_exceeded", scope: error.scope },
          { status: 429 },
        );
      }
      if (isRelayChallengeLimitError(error)) {
        return Response.json(
          { error: "relay_challenge_limit_exceeded" },
          { status: 429 },
        );
      }
      if (isWakeupDestinationLimitError(error)) {
        return Response.json(
          { error: "wakeup_destination_limit_exceeded" },
          { status: 429 },
        );
      }
      if (isCustodyViolationError(error)) {
        return Response.json(
          { error: "custody_violation", detail: error.message },
          { status: 400 },
        );
      }
      return Response.json(
        { error: error instanceof Error ? error.message : "invalid_request" },
        { status: 400 },
      );
    }
  }
}

export class RemoteControlPlaneClient
  implements
    MachineKeyStore,
    OAuthChallengeStore,
    RelayChallengeStore,
    AsyncRepoInstallationStore
{
  private readonly stub: RepoHubStub;
  public readonly wakeupDestinations: WakeupDestinationStore;

  public constructor(stub: RepoHubStub) {
    this.stub = stub;
    this.wakeupDestinations = {
      createOrResetChallenge: async (input, nowMs) =>
        this.postJson(
          "/internal/wakeup/destinations/challenge",
          {
            destinationId: input.destinationId,
            ownerUserId: input.ownerUserId,
            url: input.url,
            host: input.host,
            label: input.label,
            challengeToken: input.challengeToken,
            challengeExpiresAtMs: input.challengeExpiresAtMs,
            nowIso: input.nowIso,
            ...(nowMs !== undefined ? { nowMs } : {}),
          },
          WakeupDestinationChallengeResponseSchema,
        ),
      getForOwner: async (ownerUserId, destinationId) => {
        const res = await this.postJson(
          "/internal/wakeup/destinations/get",
          { ownerUserId, destinationId },
          NullableWakeupDestinationResponseSchema,
        );
        return res.destination;
      },
      getPendingChallenge: async (ownerUserId, destinationId, nowMs) => {
        const res = await this.postJson(
          "/internal/wakeup/destinations/get-pending",
          {
            ownerUserId,
            destinationId,
            ...(nowMs !== undefined ? { nowMs } : {}),
          },
          WakeupDestinationPendingResponseSchema,
        );
        return res.pending;
      },
      getInternalVerified: async (ownerUserId, destinationId) => {
        const res = await this.postJson(
          "/internal/wakeup/destinations/get-verified",
          { ownerUserId, destinationId },
          WakeupDestinationVerifiedResponseSchema,
        );
        return res.verified;
      },
      markVerified: async (ownerUserId, destinationId, verifiedAtIso) => {
        const res = await this.postJson(
          "/internal/wakeup/destinations/mark-verified",
          { ownerUserId, destinationId, verifiedAtIso },
          WakeupDestinationVerifiedResponseSchema,
        );
        return res.verified;
      },
      listByOwner: async (ownerUserId) => {
        const res = await this.postJson(
          "/internal/wakeup/destinations/list-by-owner",
          { ownerUserId },
          WakeupDestinationsListResponseSchema,
        );
        return res.destinations;
      },
      disable: async (ownerUserId, destinationId, disabledAtIso) => {
        const res = await this.postJson(
          "/internal/wakeup/destinations/disable",
          { ownerUserId, destinationId, disabledAtIso },
          NullableWakeupDestinationResponseSchema,
        );
        return res.destination;
      },
    };
  }

  private async postJson<T>(
    path: string,
    payload: unknown,
    schema: z.ZodType<T>,
  ): Promise<T> {
    const response = await this.stub.fetch(`https://control-plane.internal${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (response.status === 429) {
      if (path === "/internal/keys/put") {
        let errorCode: string | undefined;
        try {
          const errBody: unknown = await response.json();
          const parsedErr = z.object({ error: z.string().optional() }).safeParse(errBody);
          if (parsedErr.success) {
            errorCode = parsedErr.data.error;
          }
        } catch {
          // fall through to default key limit error
        }
        if (errorCode === "global_daily_budget_exceeded") {
          throw new GlobalOwnerLimitError(DEFAULT_MAX_GLOBAL_REGISTERED_OWNERS);
        }
        throw new MachineKeyLimitError(DEFAULT_MAX_ACTIVE_KEYS_PER_OWNER);
      }
      if (path === "/internal/relay/targets/upsert") {
        let scope: "owner" | "scope" = "owner";
        try {
          const errBody: unknown = await response.json();
          const parsedErr = z.object({ scope: z.enum(["owner", "scope"]).optional() }).safeParse(errBody);
          if (parsedErr.success && parsedErr.data.scope !== undefined) {
            scope = parsedErr.data.scope;
          }
        } catch {
          // keep default scope
        }
        throw new RelayTargetLimitError(
          scope,
          scope === "scope"
            ? DEFAULT_MAX_RELAY_TARGETS_PER_SCOPE
            : DEFAULT_MAX_RELAY_TARGETS_PER_OWNER,
        );
      }
      if (path === "/internal/oauth/set") {
        throw new OAuthChallengeLimitError(DEFAULT_MAX_ACTIVE_OAUTH_CHALLENGES);
      }
      if (path === "/internal/relay/challenge/set") {
        throw new RelayChallengeLimitError(DEFAULT_MAX_PENDING_RELAY_CHALLENGES_PER_OWNER);
      }
      if (path === "/internal/wakeup/destinations/challenge") {
        throw new WakeupDestinationLimitError(DEFAULT_MAX_WAKEUP_DESTINATIONS_PER_OWNER);
      }
    }
    if (response.status === 400) {
      let errMessage = "Custody violation rejected";
      let isCustody = false;
      try {
        const errBody: unknown = await response.json();
        const parsedErr = z
          .object({
            error: z.string().optional(),
            detail: z.string().optional(),
          })
          .safeParse(errBody);
        if (parsedErr.success && parsedErr.data.error === "custody_violation") {
          isCustody = true;
          if (parsedErr.data.detail !== undefined) {
            errMessage = parsedErr.data.detail;
          }
        }
      } catch {
        // fall through to generic RPC error
      }
      if (isCustody) {
        throw new CustodyViolationError(errMessage);
      }
    }
    if (!response.ok) {
      throw new Error(`ControlPlane RPC ${path} failed with HTTP ${String(response.status)}`);
    }
    const raw: unknown = await response.json();
    const parsed = schema.safeParse(raw);
    if (!parsed.success) {
      throw new Error(`ControlPlane RPC ${path} returned invalid response payload`);
    }
    return parsed.data;
  }

  public async put(record: MachineKeyRecord): Promise<void> {
    await this.postJson("/internal/keys/put", { record }, OkResponseSchema);
  }

  public async findByHash(tokenHash: string): Promise<MachineKeyRecord | null> {
    const res = await this.postJson(
      "/internal/keys/find-by-hash",
      { tokenHash },
      RecordResponseSchema,
    );
    return res.record;
  }

  public async listByOwner(ownerUserId: number): Promise<readonly MachineKeyRecord[]> {
    const res = await this.postJson(
      "/internal/keys/list-by-owner",
      { ownerUserId },
      KeysListResponseSchema,
    );
    return res.keys;
  }

  public async revoke(
    id: string,
    ownerUserId: number,
    revokedAt: string,
  ): Promise<MachineKeyRecord | null> {
    const res = await this.postJson(
      "/internal/keys/revoke",
      { id, ownerUserId, revokedAt },
      RecordResponseSchema,
    );
    return res.record;
  }

  public async touchLastUsed(id: string, lastUsedAt: string): Promise<void> {
    await this.postJson(
      "/internal/keys/touch-last-used",
      { id, lastUsedAt },
      OkResponseSchema,
    );
  }

  public set(
    sessionId: string,
    challenge: OAuthLoginChallenge,
    nowMs?: number,
  ): Promise<void>;
  public set(
    ownerUserId: number,
    host: string,
    challenge: StoredRelayChallenge,
    nowMs?: number,
  ): Promise<void>;
  public async set(
    sessionIdOrOwnerId: string | number,
    challengeOrHost: OAuthLoginChallenge | string,
    nowMsOrChallenge?: number | StoredRelayChallenge,
    nowMs?: number,
  ): Promise<void> {
    if (typeof sessionIdOrOwnerId === "string" && typeof challengeOrHost !== "string") {
      await this.postJson(
        "/internal/oauth/set",
        {
          sessionId: sessionIdOrOwnerId,
          challenge: challengeOrHost,
          ...(typeof nowMsOrChallenge === "number" ? { nowMs: nowMsOrChallenge } : {}),
        },
        OkResponseSchema,
      );
      return;
    }
    if (
      typeof sessionIdOrOwnerId === "number" &&
      typeof challengeOrHost === "string" &&
      typeof nowMsOrChallenge === "object" &&
      nowMsOrChallenge !== null
    ) {
      await this.postJson(
        "/internal/relay/challenge/set",
        {
          ownerUserId: sessionIdOrOwnerId,
          host: challengeOrHost,
          challenge: nowMsOrChallenge,
          ...(nowMs !== undefined ? { nowMs } : {}),
        },
        OkResponseSchema,
      );
      return;
    }
    throw new Error("Invalid arguments to RemoteControlPlaneClient.set");
  }

  public get(sessionId: string, nowMs?: number): Promise<OAuthLoginChallenge | null>;
  public get(
    ownerUserId: number,
    host: string,
    nowMs: number,
  ): Promise<StoredRelayChallenge | null>;
  public async get(
    sessionIdOrOwnerId: string | number,
    nowMsOrHost?: number | string,
    nowMs?: number,
  ): Promise<OAuthLoginChallenge | StoredRelayChallenge | null> {
    if (typeof sessionIdOrOwnerId === "string") {
      const res = await this.postJson(
        "/internal/oauth/get",
        {
          sessionId: sessionIdOrOwnerId,
          ...(typeof nowMsOrHost === "number" ? { nowMs: nowMsOrHost } : {}),
        },
        OAuthChallengeResponseSchema,
      );
      return res.challenge;
    }
    if (typeof nowMsOrHost === "string" && typeof nowMs === "number") {
      const res = await this.postJson(
        "/internal/relay/challenge/get",
        { ownerUserId: sessionIdOrOwnerId, host: nowMsOrHost, nowMs },
        RelayChallengeResponseSchema,
      );
      return res.challenge;
    }
    throw new Error("Invalid arguments to RemoteControlPlaneClient.get");
  }

  public consume(sessionId: string, nowMs: number): Promise<OAuthLoginChallenge | null>;
  public consume(
    ownerUserId: number,
    host: string,
    nowMs: number,
  ): Promise<StoredRelayChallenge | null>;
  public async consume(
    sessionIdOrOwnerId: string | number,
    nowMsOrHost: number | string,
    nowMs?: number,
  ): Promise<OAuthLoginChallenge | StoredRelayChallenge | null> {
    if (typeof sessionIdOrOwnerId === "string" && typeof nowMsOrHost === "number") {
      const res = await this.postJson(
        "/internal/oauth/consume",
        { sessionId: sessionIdOrOwnerId, nowMs: nowMsOrHost },
        OAuthChallengeResponseSchema,
      );
      return res.challenge;
    }
    if (
      typeof sessionIdOrOwnerId === "number" &&
      typeof nowMsOrHost === "string" &&
      typeof nowMs === "number"
    ) {
      const res = await this.postJson(
        "/internal/relay/challenge/consume",
        { ownerUserId: sessionIdOrOwnerId, host: nowMsOrHost, nowMs },
        RelayChallengeResponseSchema,
      );
      return res.challenge;
    }
    throw new Error("Invalid arguments to RemoteControlPlaneClient.consume");
  }

  public async consumeMatching(
    ownerUserId: number,
    host: string,
    expectedToken: string,
    nowMs: number,
  ): Promise<boolean> {
    const res = await this.postJson(
      "/internal/relay/challenge/consume-matching",
      { ownerUserId, host, expectedToken, nowMs },
      ConsumedResponseSchema,
    );
    return res.consumed;
  }

  public delete(sessionId: string): Promise<void>;
  public delete(ownerUserId: number, host: string): Promise<void>;
  public async delete(
    sessionIdOrOwnerId: string | number,
    host?: string,
  ): Promise<void> {
    if (typeof sessionIdOrOwnerId === "string") {
      await this.postJson(
        "/internal/oauth/delete",
        { sessionId: sessionIdOrOwnerId },
        OkResponseSchema,
      );
      return;
    }
    if (typeof host === "string") {
      await this.postJson(
        "/internal/relay/challenge/delete",
        { ownerUserId: sessionIdOrOwnerId, host },
        OkResponseSchema,
      );
      return;
    }
    throw new Error("Invalid arguments to RemoteControlPlaneClient.delete");
  }

  public async record(
    repo: string,
    installationId: number,
    nowMs?: number,
  ): Promise<void> {
    await this.postJson(
      "/internal/installations/record",
      {
        repo,
        installationId,
        ...(nowMs !== undefined ? { nowMs } : {}),
      },
      OkResponseSchema,
    );
  }

  public async getInstallation(repo: string): Promise<number | undefined> {
    const res = await this.postJson(
      "/internal/installations/get",
      { repo },
      InstallationIdResponseSchema,
    );
    return res.installationId ?? undefined;
  }

  public async getAll(repo: string): Promise<readonly number[]> {
    const id = await this.getInstallation(repo);
    return id === undefined ? [] : [id];
  }

  public async getBatch(
    repos: readonly string[],
  ): Promise<Record<string, readonly number[]>> {
    const seen = new Set<string>();
    const uniqueRepos: string[] = [];
    for (const repo of repos) {
      const normalized = normalizeRepoSlug(repo);
      if (normalized !== null && !seen.has(normalized)) {
        seen.add(normalized);
        uniqueRepos.push(normalized);
      }
    }
    if (uniqueRepos.length === 0) {
      return {};
    }
    const merged: Record<string, readonly number[]> = {};
    for (let offset = 0; offset < uniqueRepos.length; offset += REMOTE_INSTALL_BATCH_CHUNK_SIZE) {
      const chunk = uniqueRepos.slice(offset, offset + REMOTE_INSTALL_BATCH_CHUNK_SIZE);
      const res = await this.postJson(
        "/internal/installations/batch",
        { repos: chunk },
        InstallationsBatchResponseSchema,
      );
      for (const [repoKey, instIds] of Object.entries(res.installations)) {
        Object.defineProperty(merged, repoKey, {
          value: instIds,
          enumerable: true,
          configurable: true,
          writable: true,
        });
      }
    }
    return merged;
  }

  public async getByInstallations(
    installationIds: readonly number[],
  ): Promise<Record<string, readonly number[]>> {
    const seen = new Set<number>();
    const uniqueIds: number[] = [];
    for (const id of installationIds) {
      if (Number.isSafeInteger(id) && id > 0 && !seen.has(id)) {
        seen.add(id);
        uniqueIds.push(id);
      }
    }
    if (uniqueIds.length === 0) {
      return {};
    }
    const merged: Record<string, readonly number[]> = {};
    for (let offset = 0; offset < uniqueIds.length; offset += REMOTE_INSTALL_BATCH_CHUNK_SIZE) {
      const chunk = uniqueIds.slice(offset, offset + REMOTE_INSTALL_BATCH_CHUNK_SIZE);
      const res = await this.postJson(
        "/internal/installations/by-installations",
        { installationIds: chunk },
        InstallationsBatchResponseSchema,
      );
      for (const [repoKey, instIds] of Object.entries(res.installations)) {
        Object.defineProperty(merged, repoKey, {
          value: instIds,
          enumerable: true,
          configurable: true,
          writable: true,
        });
      }
    }
    return merged;
  }

  public async upsertRelayTarget(
    input: UpsertRelayTargetInput,
  ): Promise<RelayTargetBinding> {
    const res = await this.postJson(
      "/internal/relay/targets/upsert",
      input,
      TargetResponseSchema,
    );
    return res.target;
  }

  public async lookupRelayTargets(query: {
    readonly repo?: string;
    readonly installationId?: number;
  }): Promise<readonly RelayTargetBinding[]> {
    const res = await this.postJson(
      "/internal/relay/targets/lookup",
      {
        ...(query.repo !== undefined ? { repo: query.repo } : {}),
        ...(query.installationId !== undefined
          ? { installationId: query.installationId }
          : {}),
      },
      TargetsListResponseSchema,
    );
    return res.targets;
  }

  public async listRelayTargetsByOwner(
    ownerUserId: number,
  ): Promise<readonly RelayTargetBinding[]> {
    const res = await this.postJson(
      "/internal/relay/targets/list-by-owner",
      { ownerUserId },
      TargetsListResponseSchema,
    );
    return res.targets;
  }

  public async disableRelayTarget(
    targetId: string,
    ownerUserId: number,
    nowIso: string,
  ): Promise<RelayTargetBinding | null> {
    const res = await this.postJson(
      "/internal/relay/targets/disable",
      { targetId, ownerUserId, nowIso },
      NullableTargetResponseSchema,
    );
    return res.target;
  }

  public async consumeRelayQuota(
    targetId: string,
    limit: number,
    nowMs?: number,
  ): Promise<RelayQuotaResult> {
    return this.postJson(
      "/internal/relay/quota/consume",
      {
        targetId,
        limit,
        ...(nowMs !== undefined ? { nowMs } : {}),
      },
      RelayQuotaResultSchema,
    );
  }

  public async getRelayQuotaUsage(
    targetId: string,
    nowMs?: number,
  ): Promise<RelayQuotaUsage> {
    return this.postJson(
      "/internal/relay/quota/usage",
      {
        targetId,
        ...(nowMs !== undefined ? { nowMs } : {}),
      },
      RelayQuotaUsageSchema,
    );
  }

  public async admitRelayQuota(input: {
    readonly quotaKey: string;
    readonly monthlyLimit: number;
    readonly globalDailyLimit: number;
    readonly nowMs: number;
  }): Promise<RelayQuotaAdmitResult> {
    return this.postJson(
      "/internal/relay/quota/admit",
      input,
      RelayQuotaAdmitResponseSchema,
    );
  }

  public async checkRelayCircuit(
    targetId: string,
    nowMs?: number,
  ): Promise<
    { readonly allowed: true } | { readonly allowed: false; readonly retryAfterMs: number }
  > {
    return this.postJson(
      "/internal/relay/circuit/check",
      {
        targetId,
        ...(nowMs !== undefined ? { nowMs } : {}),
      },
      CircuitCheckResultSchema,
    );
  }

  public async recordRelaySuccess(targetId: string): Promise<void> {
    await this.postJson(
      "/internal/relay/circuit/success",
      { targetId },
      OkResponseSchema,
    );
  }

  public async recordRelayProbeSettled(targetId: string): Promise<void> {
    await this.postJson(
      "/internal/relay/circuit/probe-settled",
      { targetId },
      OkResponseSchema,
    );
  }

  public async recordRelayFailure(
    targetId: string,
    nowMs?: number,
  ): Promise<CircuitState> {
    const res = await this.postJson(
      "/internal/relay/circuit/failure",
      {
        targetId,
        ...(nowMs !== undefined ? { nowMs } : {}),
      },
      CircuitStateResponseSchema,
    );
    return res.state;
  }

  public async getRelayCircuitState(
    targetId: string,
    nowMs?: number,
  ): Promise<CircuitState> {
    const res = await this.postJson(
      "/internal/relay/circuit/state",
      {
        targetId,
        ...(nowMs !== undefined ? { nowMs } : {}),
      },
      CircuitStateResponseSchema,
    );
    return res.state;
  }

  public async consumeBudget(
    bucketKey: string,
    windowKind: RateBudgetWindowKind,
    limit: number,
    nowMs?: number,
  ): Promise<RateBudgetResult> {
    return this.postJson(
      "/internal/budgets/consume",
      {
        bucketKey,
        windowKind,
        limit,
        ...(nowMs !== undefined ? { nowMs } : {}),
      },
      RateBudgetResultSchema,
    );
  }

  public async admitAuthExchange(input: {
    readonly ownerUserId: number;
    readonly ownerDailyLimit: number;
    readonly globalDailyLimit: number;
    readonly nowMs: number;
  }): Promise<AuthAdmitResult> {
    return this.postJson(
      "/internal/auth/admit",
      input,
      AuthAdmitResponseSchema,
    );
  }

  public async admitWebhook(input: {
    readonly owner: string;
    readonly repo: string;
    readonly installationId?: number;
    readonly includeRelayTargets: boolean;
    readonly ownerMinuteLimit: number;
    readonly ownerDailyLimit: number;
    readonly globalDailyLimit: number;
    readonly nowMs: number;
  }): Promise<WebhookAdmitResult> {
    return this.postJson(
      "/internal/webhooks/admit",
      {
        owner: input.owner,
        repo: input.repo,
        ...(input.installationId !== undefined
          ? { installationId: input.installationId }
          : {}),
        includeRelayTargets: input.includeRelayTargets,
        ownerMinuteLimit: input.ownerMinuteLimit,
        ownerDailyLimit: input.ownerDailyLimit,
        globalDailyLimit: input.globalDailyLimit,
        nowMs: input.nowMs,
      },
      WebhookAdmitResponseSchema,
    );
  }

  public async getDailyStats(nowMs?: number): Promise<DailyPlatformStats> {
    return this.postJson(
      "/internal/stats/daily",
      {
        ...(nowMs !== undefined ? { nowMs } : {}),
      },
      DailyPlatformStatsSchema,
    );
  }

  public async reserveActiveWait(
    input: ReserveActiveWaitInput,
  ): Promise<ReserveActiveWaitResult> {
    const res = await this.postJson(
      "/internal/waits/reserve",
      {
        waitId: input.waitId,
        ownerUserId: input.ownerUserId,
        repo: input.repo,
        ...(input.clientIntentId !== undefined
          ? { clientIntentId: input.clientIntentId }
          : {}),
        timeoutAtMs: input.timeoutAtMs,
        maxActive: input.maxActive,
        nowMs: input.nowMs,
      },
      ReserveActiveWaitResponseSchema,
    );
    if (!res.reserved) {
      return res;
    }
    return {
      reserved: true,
      ...(res.existingWaitId !== undefined
        ? { existingWaitId: res.existingWaitId }
        : {}),
    };
  }

  public async releaseActiveWait(waitId: string): Promise<void> {
    await this.postJson("/internal/waits/release", { waitId }, OkResponseSchema);
  }

  public async admitWakeupDelivery(input: {
    readonly ownerUserId: number;
    readonly ownerDailyLimit: number;
    readonly globalDailyLimit: number;
    readonly nowMs: number;
  }): Promise<WakeupAdmitResult> {
    return this.postJson(
      "/internal/wakeup/admit",
      input,
      WakeupAdmitResponseSchema,
    );
  }
}

export interface ForwardOfficialAppRelayInput {
  readonly targets: readonly RelayTargetBinding[];
  readonly rawBody: Uint8Array;
  readonly relaySecret: string;
  readonly githubSignature256?: string | null;
  readonly githubEvent?: string;
  readonly githubDelivery?: string;
  readonly contentType?: string;
  readonly maxMonthlyLimit?: number;
  readonly nowMs?: number;
}

export interface DurableRelayOperations {
  readonly checkRelayCircuit: (
    targetId: string,
    nowMs: number,
  ) => Promise<
    { readonly allowed: true } | { readonly allowed: false; readonly retryAfterMs: number }
  >;
  readonly consumeRelayQuota: (
    targetId: string,
    limit: number,
    nowMs: number,
  ) => Promise<RelayQuotaResult>;
  readonly admitRelayQuota?: (
    quotaKey: string,
    monthlyLimit: number,
    nowMs: number,
  ) => Promise<RelayQuotaAdmitResult>;
  readonly recordRelaySuccess: (targetId: string) => Promise<void>;
  readonly recordRelayProbeSettled: (targetId: string) => Promise<void>;
  readonly recordRelayFailure: (targetId: string, nowMs: number) => Promise<CircuitState>;
  readonly consumeGlobalRelayBudget?: (
    nowMs: number,
  ) => Promise<{
    readonly allowed: boolean;
    readonly retryAfterSeconds: number;
    readonly resetAt: string;
  }>;
  readonly fetchImpl?: typeof fetch;
  readonly timeoutMs?: number;
  readonly ssrfOptions?: SsrfGuardOptions;
}

export interface OfficialAppRelayTargetOutcome {
  readonly targetId: string;
  readonly result: RelayForwardResult;
}

export async function forwardOfficialAppRelay(
  input: ForwardOfficialAppRelayInput,
  ops: DurableRelayOperations,
): Promise<readonly OfficialAppRelayTargetOutcome[]> {
  const nowMs = input.nowMs ?? Date.now();
  const boundedTargets = input.targets.slice(0, MAX_RELAY_TARGETS_PER_EVENT);

  interface EligibleDispatch {
    readonly index: number;
    readonly target: RelayTargetBinding;
    readonly validatedUrl: string;
    readonly effectiveMonthlyLimit: number;
    readonly quota: Extract<RelayQuotaResult, { readonly allowed: true }>;
  }

  const outcomes: (OfficialAppRelayTargetOutcome | undefined)[] = new Array(
    boundedTargets.length,
  ).fill(undefined);
  const eligible: EligibleDispatch[] = [];

  for (let index = 0; index < boundedTargets.length; index += 1) {
    const target = boundedTargets[index];
    if (target === undefined) {
      continue;
    }
    let circuitAcquired = false;
    try {
      if (!target.enabled) {
        outcomes[index] = {
          targetId: target.targetId,
          result: {
            ok: false,
            status: "domain_unverified",
            detail: "Relay target is disabled",
          },
        };
        continue;
      }

      const validated = validateRelayUrl(target.targetUrl, ops.ssrfOptions);
      if (!validated.ok) {
        outcomes[index] = {
          targetId: target.targetId,
          result: {
            ok: false,
            status: "ssrf_blocked",
            reason: validated.reason,
            detail: validated.detail,
          },
        };
        continue;
      }

      if (normalizeHost(target.verifiedHost) !== validated.hostname) {
        outcomes[index] = {
          targetId: target.targetId,
          result: {
            ok: false,
            status: "domain_unverified",
            detail: "Relay target host does not match verified domain",
          },
        };
        continue;
      }

      if (typeof input.relaySecret !== "string" || input.relaySecret.length === 0) {
        outcomes[index] = {
          targetId: target.targetId,
          result: {
            ok: false,
            status: "invalid_config",
            detail: "Relay signing secret must be non-empty",
          },
        };
        continue;
      }

      const circuit = await ops.checkRelayCircuit(target.targetId, nowMs);
      if (!circuit.allowed) {
        outcomes[index] = {
          targetId: target.targetId,
          result: {
            ok: false,
            status: "circuit_open",
            detail: "Relay target circuit breaker is open",
            retryAfterMs: circuit.retryAfterMs,
          },
        };
        continue;
      }
      circuitAcquired = true;

      const effectiveMonthlyLimit =
        input.maxMonthlyLimit !== undefined
          ? Math.min(target.monthlyLimit, input.maxMonthlyLimit)
          : target.monthlyLimit;
      const quotaKey = `owner:${String(target.ownerUserId)}`;
      let admittedQuota: Extract<RelayQuotaResult, { readonly allowed: true }>;

      if (ops.admitRelayQuota !== undefined) {
        const admitted = await ops.admitRelayQuota(
          quotaKey,
          effectiveMonthlyLimit,
          nowMs,
        );
        if (!admitted.allowed) {
          await ops.recordRelayProbeSettled(target.targetId);
          circuitAcquired = false;
          if (admitted.reason === "owner_quota_exceeded") {
            outcomes[index] = {
              targetId: target.targetId,
              result: {
                ok: false,
                status: "quota_exceeded",
                detail: `Monthly relay delivery limit of ${String(admitted.quota.limit)} reached for ${admitted.quota.month}`,
                resetAt: admitted.quota.resetAt,
              },
            };
          } else {
            outcomes[index] = {
              targetId: target.targetId,
              result: {
                ok: false,
                status: "quota_exceeded",
                detail: "Global daily relay delivery budget reached",
                resetAt: admitted.resetAt,
              },
            };
          }
          continue;
        }
        admittedQuota = admitted.quota;
      } else {
        if (ops.consumeGlobalRelayBudget !== undefined) {
          const globalBudget = await ops.consumeGlobalRelayBudget(nowMs);
          if (!globalBudget.allowed) {
            await ops.recordRelayProbeSettled(target.targetId);
            circuitAcquired = false;
            outcomes[index] = {
              targetId: target.targetId,
              result: {
                ok: false,
                status: "quota_exceeded",
                detail: "Global daily relay delivery budget reached",
                resetAt: globalBudget.resetAt,
              },
            };
            continue;
          }
        }
        const quota = await ops.consumeRelayQuota(
          quotaKey,
          effectiveMonthlyLimit,
          nowMs,
        );
        if (!quota.allowed) {
          await ops.recordRelayProbeSettled(target.targetId);
          circuitAcquired = false;
          outcomes[index] = {
            targetId: target.targetId,
            result: {
              ok: false,
              status: "quota_exceeded",
              detail: `Monthly relay delivery limit of ${String(quota.limit)} reached for ${quota.month}`,
              resetAt: quota.resetAt,
            },
          };
          continue;
        }
        admittedQuota = quota;
      }

      eligible.push({
        index,
        target,
        validatedUrl: validated.url.toString(),
        effectiveMonthlyLimit,
        quota: admittedQuota,
      });
    } catch (error: unknown) {
      if (circuitAcquired) {
        await ops.recordRelayProbeSettled(target.targetId).catch(() => undefined);
      }
      outcomes[index] = {
        targetId: target.targetId,
        result: {
          ok: false,
          status: "network_error",
          detail: error instanceof Error ? error.message : "Relay pre-flight failed",
        },
      };
    }
  }

  await Promise.allSettled(
    eligible.map(async ({ index, target, validatedUrl, effectiveMonthlyLimit, quota }) => {
      try {
        const result = await forwardWebhookRelay(
          {
            targetId: target.targetId,
            targetUrl: validatedUrl,
            domainVerified: true,
            verifiedHost: target.verifiedHost,
            monthlyLimit: effectiveMonthlyLimit,
            rawBody: input.rawBody,
            relaySecret: input.relaySecret,
            ...(input.githubSignature256 !== undefined && input.githubSignature256 !== null
              ? { githubSignature256: input.githubSignature256 }
              : {}),
            ...(input.githubEvent !== undefined ? { githubEvent: input.githubEvent } : {}),
            ...(input.githubDelivery !== undefined
              ? { githubDelivery: input.githubDelivery }
              : {}),
            ...(input.contentType !== undefined ? { contentType: input.contentType } : {}),
            nowMs,
          },
          {
            quotaStore: {
              consume: () => quota,
              getUsage: () => ({
                month: quota.month,
                used: quota.used,
                resetAt: quota.resetAt,
              }),
            },
            circuitBreaker: new RelayCircuitBreaker(),
            ...(ops.fetchImpl !== undefined ? { fetchImpl: ops.fetchImpl } : {}),
            ...(ops.timeoutMs !== undefined ? { timeoutMs: ops.timeoutMs } : {}),
            ...(ops.ssrfOptions !== undefined ? { ssrfOptions: ops.ssrfOptions } : {}),
          },
        );

        if (result.ok) {
          await ops.recordRelaySuccess(target.targetId);
        } else if (
          result.status === "redirect_blocked" ||
          result.status === "timeout" ||
          result.status === "network_error" ||
          (result.status === "upstream_error" &&
            result.httpStatus !== undefined &&
            result.httpStatus >= 500)
        ) {
          await ops.recordRelayFailure(target.targetId, nowMs);
        } else {
          await ops.recordRelayProbeSettled(target.targetId);
        }

        outcomes[index] = { targetId: target.targetId, result };
      } catch (error: unknown) {
        await ops.recordRelayProbeSettled(target.targetId).catch(() => undefined);
        outcomes[index] = {
          targetId: target.targetId,
          result: {
            ok: false,
            status: "network_error",
            detail: error instanceof Error ? error.message : "Relay delivery failed",
          },
        };
      }
    }),
  );

  return outcomes.filter(
    (entry): entry is OfficialAppRelayTargetOutcome => entry !== undefined,
  );
}
