import {
  DetachedWaitRecordSchema,
  EXIT_CODE,
  InboxItemRecordSchema,
  VerdictOutputSchema,
  WaitTargetSchema,
  WfgEventSchema,
  type DetachedWaitRecord,
  type DetachedWaitStatus,
  type InboxItemRecord,
  type PredicateEvaluation,
  type VerdictOutput,
  type WaitTarget,
  type WfgEvent,
} from "@wfg/protocol";
import { z } from "zod";
import { PLATFORM_LIMITS } from "../policies/platform-limits.js";
import type { SsrfGuardOptions } from "../relay/ssrf.js";
import {
  buildWakeupPayload,
  deliverWakeupNotification,
  nextWakeupBackoffMs,
} from "./wakeup.js";
import {
  WakeBudgetTracker,
  coalesceDigestEvents,
  matchUrgentTriggers,
  shouldIgnoreEvent,
  type DigestBatch,
} from "./digest-coalescer.js";
import { isWithinQuietHours, nextActiveAt, parseQuietHours } from "./quiet-hours.js";
import {
  DEFAULT_RING_BUFFER_MAX_EVENTS,
  DEFAULT_RING_BUFFER_TTL_MS,
  EventRingBuffer,
  formatSequenceCursor,
  parseSequenceCursor,
  type AppendEventResult,
  type SqlStorageAdapter,
} from "./ring-buffer.js";
import {
  ClientFrameSchema,
  DEFAULT_MAX_INTERESTS_PER_SOCKET,
  InterestSchema,
  MAX_CLIENT_FRAME_BYTES,
  WS_CLOSE_ROTATE,
  WS_MAX_AGE_MS,
  WS_ROTATE_HINT_MS,
  parseSocketAttachment,
  serializeSocketAttachment,
  type Interest,
  type ServerFrame,
  type SocketAttachment,
} from "./ws-protocol.js";

export interface RepoSnapshot {
  readonly repo: string;
  readonly seededAtMs: number;
  readonly headSha?: string;
  readonly openPrNumbers: readonly number[];
  readonly metadata?: Readonly<Record<string, string | number | boolean | null>>;
}

export interface SnapshotSeeder {
  seed(repo: string): Promise<RepoSnapshot>;
}

export interface SnapshotSeedCoalescerOptions {
  readonly cacheTtlMs?: number;
  readonly nowMs?: () => number;
}

export class SnapshotSeedCoalescer {
  private readonly seeder: SnapshotSeeder;
  private readonly cacheTtlMs: number | null;
  private readonly nowMs: () => number;
  private readonly cache = new Map<string, RepoSnapshot>();
  private readonly inFlight = new Map<string, Promise<RepoSnapshot>>();
  private readonly generations = new Map<string, number>();

  public constructor(seeder: SnapshotSeeder, options: SnapshotSeedCoalescerOptions = {}) {
    this.seeder = seeder;
    this.cacheTtlMs = options.cacheTtlMs ?? null;
    this.nowMs = options.nowMs ?? (() => Date.now());
  }

  public getCached(repo: string, nowMs: number = this.nowMs()): RepoSnapshot | null {
    const key = repo.toLowerCase();
    const cached = this.cache.get(key);
    if (!cached) {
      return null;
    }
    if (this.cacheTtlMs !== null && nowMs - cached.seededAtMs >= this.cacheTtlMs) {
      this.cache.delete(key);
      return null;
    }
    return cached;
  }

  public invalidate(repo: string): void {
    const key = repo.toLowerCase();
    this.generations.set(key, (this.generations.get(key) ?? 0) + 1);
    this.cache.delete(key);
  }

  public seedOnce(repo: string, nowMs: number = this.nowMs()): Promise<RepoSnapshot> {
    const key = repo.toLowerCase();
    const cached = this.getCached(key, nowMs);
    if (cached) {
      return Promise.resolve(cached);
    }

    const existing = this.inFlight.get(key);
    if (existing) {
      return existing;
    }

    const generation = this.generations.get(key) ?? 0;
    const promise = this.seeder
      .seed(repo)
      .then((snapshot) => {
        if ((this.generations.get(key) ?? 0) === generation) {
          this.cache.set(key, snapshot);
        }
        return snapshot;
      })
      .finally(() => {
        if (this.inFlight.get(key) === promise) {
          this.inFlight.delete(key);
        }
      });

    this.inFlight.set(key, promise);
    return promise;
  }
}

export interface HibernatableSocketLike {
  send(message: string): void;
  close(code?: number, reason?: string): void;
  serializeAttachment(attachment: SocketAttachment): void;
  deserializeAttachment(): unknown;
}

export interface SocketRegistry {
  getWebSockets(): readonly HibernatableSocketLike[];
}

export interface AlarmScheduler {
  setAlarm(timestampMs: number): Promise<void>;
  getAlarm(): Promise<number | null>;
  deleteAlarm?(): Promise<void>;
}

export interface RepoHubCoreOptions {
  readonly ttlMs?: number;
  readonly maxEvents?: number;
  readonly maxInterestsPerSocket?: number;
  readonly maxConcurrentSocketsPerOwner?: number;
  readonly maxConcurrentSocketsPerKey?: number;
  readonly maxClientFramesPerMinute?: number;
  readonly maxInterestSyncsPerMinute?: number;
  readonly maxReplayEventsPerSync?: number;
  readonly maxPendingDigestEventsPerSubscription?: number;
  readonly seeder?: SnapshotSeeder;
  readonly snapshotCacheTtlMs?: number;
  readonly nowMs?: () => number;
  readonly authorizeRepo?: (
    repo: string,
    context: { readonly socketId: string; readonly principalId: string },
  ) => boolean;
  readonly evaluateWaitTarget?: (
    repo: string,
    target: WaitTarget,
    nowMs: number,
    context?: {
      readonly armedAtMs?: number;
      readonly compositeStateJson?: string;
      readonly onCompositeStateChange?: (nextJson: string) => void;
    },
  ) => PredicateEvaluation;
  readonly onInterestArmed?: (
    socketId: string,
    interestIds: readonly string[],
    interests: readonly Interest[],
  ) => void;
  readonly onSocketDetached?: (socketId: string) => void;
  readonly maxActiveDetachedWaitsPerOwner?: number;
  readonly inboxRetentionHours?: number;
  readonly authorizeDetachedWait?: (input: {
    readonly repo: string;
    readonly keyId: string;
    readonly ownerUserId: number;
    readonly allowedRepos: readonly string[];
    readonly allowedInstallations: readonly number[];
  }) => boolean;
  readonly resolveWakeupDestination?: (
    ownerUserId: number,
    destinationId: string,
  ) => Promise<{ readonly url: string; readonly signingSecret: string } | null>;
  readonly admitWakeupDelivery?: (
    ownerUserId: number,
    nowMs: number,
  ) => Promise<{
    readonly allowed: boolean;
    readonly retryAfterSeconds: number;
    readonly resetAt: string;
  }>;
  readonly wakeupFetchImpl?: typeof fetch;
  readonly wakeupSsrfOptions?: SsrfGuardOptions;
  readonly onDetachedWaitArmed?: (wait: DetachedWaitRecord) => void;
  readonly onDetachedWaitFinished?: (waitId: string) => void;
}

export interface RegisterDetachedWaitInput {
  readonly waitId?: string;
  readonly ownerUserId: number;
  readonly keyId: string;
  readonly repo: string;
  readonly target: WaitTarget;
  readonly timeoutSeconds: number;
  readonly clientIntentId?: string;
  readonly label?: string;
  readonly destinationId?: string;
  readonly allowedRepos: readonly string[];
  readonly allowedInstallations: readonly number[];
}

export type RegisterDetachedWaitResult =
  | {
      readonly ok: true;
      readonly wait: DetachedWaitRecord;
      readonly deduplicated: boolean;
      readonly inboxItem?: InboxItemRecord;
    }
  | {
      readonly ok: false;
      readonly error: "detached_wait_quota_exceeded";
      readonly limit: number;
      readonly activeCount: number;
    }
  | {
      readonly ok: false;
      readonly error: "repo_forbidden";
    };

export interface ClaimInboxItemsInput {
  readonly ownerUserId: number;
  readonly repo: string;
  readonly consumerId: string;
  readonly leaseSeconds: number;
  readonly maxItems: number;
  readonly waitId?: string;
}

export interface AckInboxItemInput {
  readonly ownerUserId: number;
  readonly repo: string;
  readonly inboxId: string;
  readonly leaseGeneration: number;
}

export type AckInboxItemResult =
  | { readonly status: "not_found" }
  | { readonly status: "expired" }
  | { readonly status: "lease_mismatch"; readonly currentGeneration: number }
  | { readonly status: "lease_expired"; readonly currentGeneration: number }
  | {
      readonly status: "acked";
      readonly alreadyAcked: boolean;
      readonly item: InboxItemRecord;
    };

interface DetachedWaitRowParsed {
  readonly wait: DetachedWaitRecord;
  readonly allowedRepos: readonly string[];
  readonly allowedInstallations: readonly number[];
  readonly nextCheckAtMs: number | null;
  readonly compositeStateJson: string | null;
}

const StringArrayJsonSchema = z.array(z.string());
const PositiveIntArrayJsonSchema = z.array(z.number().int().positive());

const DETACHED_WAIT_COLUMNS =
  "wait_id, owner_user_id, key_id, repo, target_json, status, client_intent_id, label, destination_id, allowed_repos_json, allowed_installations_json, created_at_ms, timeout_at_ms, next_check_at_ms, composite_state_json, completed_at_ms, inbox_id";

const INBOX_COLUMNS =
  "inbox_id, wait_id, owner_user_id, key_id, repo, client_intent_id, label, verdict_json, created_at_ms, expires_at_ms, lease_holder, lease_generation, lease_expires_at_ms, acked_at_ms, destination_id, delivery_status, delivery_attempts, next_delivery_at_ms";

function readRowString(row: Record<string, unknown>, col: string): string | null {
  const val = row[col];
  return typeof val === "string" ? val : null;
}

function readRowNumber(row: Record<string, unknown>, col: string): number | null {
  const val = row[col];
  return typeof val === "number" && Number.isFinite(val) ? val : null;
}

function parseDetachedWaitRow(
  row: Record<string, unknown> | undefined,
): DetachedWaitRowParsed | null {
  if (row === undefined) {
    return null;
  }
  const targetRaw = readRowString(row, "target_json");
  const allowedReposRaw = readRowString(row, "allowed_repos_json");
  const allowedInstallsRaw = readRowString(row, "allowed_installations_json");
  if (targetRaw === null || allowedReposRaw === null || allowedInstallsRaw === null) {
    return null;
  }
  const parsedTarget = WaitTargetSchema.safeParse(safeParseJson(targetRaw));
  const parsedRepos = StringArrayJsonSchema.safeParse(safeParseJson(allowedReposRaw));
  const parsedInstalls = PositiveIntArrayJsonSchema.safeParse(safeParseJson(allowedInstallsRaw));
  if (!parsedTarget.success || !parsedRepos.success || !parsedInstalls.success) {
    return null;
  }
  const clientIntentId = readRowString(row, "client_intent_id");
  const label = readRowString(row, "label");
  const destinationId = readRowString(row, "destination_id");
  const completedAtMs = readRowNumber(row, "completed_at_ms");
  const inboxId = readRowString(row, "inbox_id");
  const candidate = {
    waitId: readRowString(row, "wait_id"),
    ownerUserId: readRowNumber(row, "owner_user_id"),
    keyId: readRowString(row, "key_id"),
    repo: readRowString(row, "repo"),
    target: parsedTarget.data,
    status: readRowString(row, "status"),
    ...(clientIntentId !== null ? { clientIntentId } : {}),
    ...(label !== null ? { label } : {}),
    ...(destinationId !== null ? { destinationId } : {}),
    createdAtMs: readRowNumber(row, "created_at_ms"),
    timeoutAtMs: readRowNumber(row, "timeout_at_ms"),
    ...(completedAtMs !== null ? { completedAtMs } : {}),
    ...(inboxId !== null ? { inboxId } : {}),
  };
  const parsedWait = DetachedWaitRecordSchema.safeParse(candidate);
  if (!parsedWait.success) {
    return null;
  }
  return {
    wait: parsedWait.data,
    allowedRepos: parsedRepos.data,
    allowedInstallations: parsedInstalls.data,
    nextCheckAtMs: readRowNumber(row, "next_check_at_ms"),
    compositeStateJson: readRowString(row, "composite_state_json"),
  };
}

function parseInboxItemRow(
  row: Record<string, unknown> | undefined,
): InboxItemRecord | null {
  if (row === undefined) {
    return null;
  }
  const verdictRaw = readRowString(row, "verdict_json");
  if (verdictRaw === null) {
    return null;
  }
  const parsedVerdict = VerdictOutputSchema.safeParse(safeParseJson(verdictRaw));
  if (!parsedVerdict.success) {
    return null;
  }
  const clientIntentId = readRowString(row, "client_intent_id");
  const label = readRowString(row, "label");
  const candidate = {
    inboxId: readRowString(row, "inbox_id"),
    waitId: readRowString(row, "wait_id"),
    ownerUserId: readRowNumber(row, "owner_user_id"),
    keyId: readRowString(row, "key_id"),
    repo: readRowString(row, "repo"),
    ...(clientIntentId !== null ? { clientIntentId } : {}),
    ...(label !== null ? { label } : {}),
    verdict: parsedVerdict.data,
    createdAtMs: readRowNumber(row, "created_at_ms"),
    expiresAtMs: readRowNumber(row, "expires_at_ms"),
    leaseHolder: readRowString(row, "lease_holder"),
    leaseGeneration: readRowNumber(row, "lease_generation"),
    leaseExpiresAtMs: readRowNumber(row, "lease_expires_at_ms"),
    ackedAtMs: readRowNumber(row, "acked_at_ms"),
    destinationId: readRowString(row, "destination_id"),
    deliveryStatus: readRowString(row, "delivery_status"),
    deliveryAttempts: readRowNumber(row, "delivery_attempts"),
    nextDeliveryAtMs: readRowNumber(row, "next_delivery_at_ms"),
  };
  const parsed = InboxItemRecordSchema.safeParse(candidate);
  return parsed.success ? parsed.data : null;
}

export interface AttachSocketOptions {
  readonly socketId: string;
  readonly principalId?: string;
  readonly nowMs?: number;
  readonly keyId?: string;
  readonly ownerLogin?: string;
  readonly allowedRepos?: readonly string[];
  readonly allowedInstallations?: readonly number[];
}

interface StoredSchedule {
  readonly subscriptionKey: string;
  readonly dueAtMs: number;
  readonly morningDigest: boolean;
  readonly interest: Interest;
}

const WakeTimestampsSchema = z.array(z.number().int().nonnegative());
const utf8Encoder = new TextEncoder();

function buildSubscriptionKey(
  principalId: string,
  interestId: string,
  repo: string,
): string {
  return `${encodeURIComponent(principalId)}::${encodeURIComponent(repo.toLowerCase())}::${encodeURIComponent(interestId)}`;
}

function parseSubscriptionKey(
  subscriptionKey: string,
): {
  readonly principalId: string;
  readonly repo: string;
  readonly interestId: string;
} | null {
  const firstIdx = subscriptionKey.indexOf("::");
  if (firstIdx === -1) {
    return null;
  }
  const secondIdx = subscriptionKey.indexOf("::", firstIdx + 2);
  if (secondIdx === -1) {
    return null;
  }
  try {
    return {
      principalId: decodeURIComponent(subscriptionKey.slice(0, firstIdx)),
      repo: decodeURIComponent(subscriptionKey.slice(firstIdx + 2, secondIdx)),
      interestId: decodeURIComponent(subscriptionKey.slice(secondIdx + 2)),
    };
  } catch {
    return null;
  }
}

function safeParseJson(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function trySendFrame(socket: HibernatableSocketLike, frame: ServerFrame): boolean {
  try {
    socket.send(JSON.stringify(frame));
    return true;
  } catch {
    return false;
  }
}

function maxCursor(current: string, candidate: string): string {
  const curSeq = parseSequenceCursor(current);
  const candSeq = parseSequenceCursor(candidate);
  if (curSeq === null) {
    return candidate;
  }
  if (candSeq === null) {
    return current;
  }
  return candSeq >= curSeq ? candidate : current;
}

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeValue);
  }
  if (value !== null && typeof value === "object") {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value).sort()) {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (descriptor !== undefined) {
        Object.defineProperty(sorted, key, {
          value: canonicalizeValue(descriptor.value),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }
    return sorted;
  }
  return value;
}

function canonicalInterestJson(interest: Interest): string {
  return JSON.stringify(canonicalizeValue(interest));
}

function canonicalInterestIdentityJson(interest: Interest): string {
  if (interest.waitTarget !== undefined) {
    return JSON.stringify(
      canonicalizeValue({
        id: interest.id,
        repo: interest.repo.toLowerCase(),
        waitTarget: interest.waitTarget,
      }),
    );
  }
  return canonicalInterestJson(interest);
}

function deduplicateInterests(interests: readonly Interest[]): Interest[] {
  const map = new Map<string, Interest>();
  for (const interest of interests) {
    map.set(interest.id, interest);
  }
  return Array.from(map.values());
}

function deduplicateEventsBySeq(events: readonly WfgEvent[]): WfgEvent[] {
  const map = new Map<number, WfgEvent>();
  for (const event of events) {
    map.set(event.seq, event);
  }
  return Array.from(map.values()).sort((a, b) => a.seq - b.seq);
}

function matchesInterest(event: WfgEvent, interest: Interest): boolean {
  if (event.repo.toLowerCase() !== interest.repo.toLowerCase()) {
    return false;
  }
  if (interest.events && interest.events.length > 0) {
    const matched = interest.events.some(
      (candidate) => candidate.toLowerCase() === event.event.toLowerCase(),
    );
    if (!matched) {
      return false;
    }
  }
  if (interest.prNumbers && interest.prNumbers.length > 0) {
    const matched = event.prNumbers.some((pr) => interest.prNumbers?.includes(pr) ?? false);
    if (!matched) {
      return false;
    }
  }
  if (interest.runIds && interest.runIds.length > 0) {
    if (event.runId === undefined || !interest.runIds.includes(event.runId)) {
      return false;
    }
  }
  return true;
}

function resolveIgnoreSelf(
  ignoreSelf: string | undefined,
  ownerLogin: string | undefined,
): string | undefined {
  if (ignoreSelf === undefined) {
    return undefined;
  }
  if (ignoreSelf === "__self__") {
    return ownerLogin !== undefined && ownerLogin.length > 0 ? ownerLogin : undefined;
  }
  return ignoreSelf;
}

function filterConfigFromInterest(
  interest: Interest,
  ownerLogin?: string,
): {
  readonly selfActor?: string;
  readonly ignoreBots: boolean;
  readonly ignoreBotPatterns: readonly string[];
} {
  const selfActor = resolveIgnoreSelf(interest.ignoreSelf, ownerLogin);
  return {
    ignoreBots: interest.ignoreBots,
    ignoreBotPatterns: interest.ignoreBotPatterns,
    ...(selfActor !== undefined ? { selfActor } : {}),
  };
}

export interface IngestOutcome {
  readonly appendResult: AppendEventResult;
  readonly deliveredRealtimeCount: number;
  readonly deliveredUrgentCount: number;
  readonly bufferedDigestCount: number;
  readonly closedRotatedSockets: number;
}

export interface AlarmOutcome {
  readonly closedRotatedSockets: number;
  readonly flushedDigests: readonly {
    readonly interestId: string;
    readonly principalId: string;
    readonly batch: DigestBatch;
    readonly recipients: number;
  }[];
  readonly nextAlarmMs: number | null;
}

export class RepoHubCore {
  public readonly ringBuffer: EventRingBuffer;
  private readonly sql: SqlStorageAdapter;
  private readonly sockets: SocketRegistry;
  private readonly alarms: AlarmScheduler;
  private readonly ttlMs: number;
  private readonly maxInterestsPerSocket: number;
  private readonly maxConcurrentSocketsPerOwner: number;
  private readonly maxConcurrentSocketsPerKey: number;
  private readonly maxClientFramesPerMinute: number;
  private readonly maxInterestSyncsPerMinute: number;
  private readonly maxReplayEventsPerSync: number;
  private readonly maxPendingDigestEventsPerSubscription: number;
  private readonly nowMs: () => number;
  private readonly seedCoalescer: SnapshotSeedCoalescer | null;
  private readonly authorizeRepo:
    | ((
        repo: string,
        context: { readonly socketId: string; readonly principalId: string },
      ) => boolean)
    | undefined;
  private readonly evaluateWaitTarget:
    | ((
        repo: string,
        target: WaitTarget,
        nowMs: number,
        context?: {
          readonly armedAtMs?: number;
          readonly compositeStateJson?: string;
          readonly onCompositeStateChange?: (nextJson: string) => void;
        },
      ) => PredicateEvaluation)
    | undefined;
  private readonly onInterestArmed:
    | ((
        socketId: string,
        interestIds: readonly string[],
        interests: readonly Interest[],
      ) => void)
    | undefined;
  private readonly onSocketDetached: ((socketId: string) => void) | undefined;
  private readonly maxActiveDetachedWaitsPerOwner: number;
  private readonly inboxRetentionMs: number;
  private readonly authorizeDetachedWait:
    | ((input: {
        readonly repo: string;
        readonly keyId: string;
        readonly ownerUserId: number;
        readonly allowedRepos: readonly string[];
        readonly allowedInstallations: readonly number[];
      }) => boolean)
    | undefined;
  private readonly resolveWakeupDestination:
    | ((
        ownerUserId: number,
        destinationId: string,
      ) => Promise<{ readonly url: string; readonly signingSecret: string } | null>)
    | undefined;
  private readonly admitWakeupDelivery:
    | ((
        ownerUserId: number,
        nowMs: number,
      ) => Promise<{
        readonly allowed: boolean;
        readonly retryAfterSeconds: number;
        readonly resetAt: string;
      }>)
    | undefined;
  private readonly wakeupFetchImpl: typeof fetch | undefined;
  private readonly wakeupSsrfOptions: SsrfGuardOptions | undefined;
  private readonly onDetachedWaitArmed: ((wait: DetachedWaitRecord) => void) | undefined;
  private readonly onDetachedWaitFinished: ((waitId: string) => void) | undefined;
  private readonly inFlightWakeupInboxIds = new Set<string>();
  private readonly waitTargetCheckAtMs = new Map<string, number>();

  public constructor(
    sql: SqlStorageAdapter,
    sockets: SocketRegistry,
    alarms: AlarmScheduler,
    options: RepoHubCoreOptions = {},
  ) {
    const maxInterestsPerSocket =
      options.maxInterestsPerSocket ?? DEFAULT_MAX_INTERESTS_PER_SOCKET;
    if (!Number.isSafeInteger(maxInterestsPerSocket) || maxInterestsPerSocket <= 0) {
      throw new Error(
        "RepoHubCore maxInterestsPerSocket must be a positive integer",
      );
    }
    const maxConcurrentSocketsPerOwner =
      options.maxConcurrentSocketsPerOwner ?? PLATFORM_LIMITS.maxConcurrentSocketsPerOwner;
    if (!Number.isSafeInteger(maxConcurrentSocketsPerOwner) || maxConcurrentSocketsPerOwner <= 0) {
      throw new Error(
        "RepoHubCore maxConcurrentSocketsPerOwner must be a positive integer",
      );
    }
    const maxConcurrentSocketsPerKey =
      options.maxConcurrentSocketsPerKey ?? PLATFORM_LIMITS.maxConcurrentSocketsPerKey;
    if (!Number.isSafeInteger(maxConcurrentSocketsPerKey) || maxConcurrentSocketsPerKey <= 0) {
      throw new Error(
        "RepoHubCore maxConcurrentSocketsPerKey must be a positive integer",
      );
    }
    const maxClientFramesPerMinute =
      options.maxClientFramesPerMinute ?? PLATFORM_LIMITS.maxClientFramesPerMinute;
    if (!Number.isSafeInteger(maxClientFramesPerMinute) || maxClientFramesPerMinute <= 0) {
      throw new Error(
        "RepoHubCore maxClientFramesPerMinute must be a positive integer",
      );
    }
    const maxInterestSyncsPerMinute =
      options.maxInterestSyncsPerMinute ?? PLATFORM_LIMITS.maxInterestSyncsPerMinute;
    if (!Number.isSafeInteger(maxInterestSyncsPerMinute) || maxInterestSyncsPerMinute <= 0) {
      throw new Error(
        "RepoHubCore maxInterestSyncsPerMinute must be a positive integer",
      );
    }
    const maxReplayEventsPerSync =
      options.maxReplayEventsPerSync ?? PLATFORM_LIMITS.maxReplayEventsPerSync;
    if (!Number.isSafeInteger(maxReplayEventsPerSync) || maxReplayEventsPerSync <= 0) {
      throw new Error(
        "RepoHubCore maxReplayEventsPerSync must be a positive integer",
      );
    }
    const maxPendingDigestEventsPerSubscription =
      options.maxPendingDigestEventsPerSubscription ??
      PLATFORM_LIMITS.maxPendingDigestEventsPerSubscription;
    if (
      !Number.isSafeInteger(maxPendingDigestEventsPerSubscription) ||
      maxPendingDigestEventsPerSubscription <= 0
    ) {
      throw new Error(
        "RepoHubCore maxPendingDigestEventsPerSubscription must be a positive integer",
      );
    }
    this.sql = sql;
    this.sockets = sockets;
    this.alarms = alarms;
    this.ttlMs = options.ttlMs ?? DEFAULT_RING_BUFFER_TTL_MS;
    this.maxInterestsPerSocket = maxInterestsPerSocket;
    this.maxConcurrentSocketsPerOwner = maxConcurrentSocketsPerOwner;
    this.maxConcurrentSocketsPerKey = maxConcurrentSocketsPerKey;
    this.maxClientFramesPerMinute = maxClientFramesPerMinute;
    this.maxInterestSyncsPerMinute = maxInterestSyncsPerMinute;
    this.maxReplayEventsPerSync = maxReplayEventsPerSync;
    this.maxPendingDigestEventsPerSubscription = maxPendingDigestEventsPerSubscription;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.authorizeRepo = options.authorizeRepo;
    this.evaluateWaitTarget = options.evaluateWaitTarget;
    this.onInterestArmed = options.onInterestArmed;
    this.onSocketDetached = options.onSocketDetached;
    this.maxActiveDetachedWaitsPerOwner =
      options.maxActiveDetachedWaitsPerOwner ??
      PLATFORM_LIMITS.maxActiveDetachedWaitsPerOwner;
    const retentionHours =
      options.inboxRetentionHours ?? PLATFORM_LIMITS.inboxRetentionHours;
    this.inboxRetentionMs = Math.max(1, retentionHours) * 3_600_000;
    this.authorizeDetachedWait = options.authorizeDetachedWait;
    this.resolveWakeupDestination = options.resolveWakeupDestination;
    this.admitWakeupDelivery = options.admitWakeupDelivery;
    this.wakeupFetchImpl = options.wakeupFetchImpl;
    this.wakeupSsrfOptions = options.wakeupSsrfOptions;
    this.onDetachedWaitArmed = options.onDetachedWaitArmed;
    this.onDetachedWaitFinished = options.onDetachedWaitFinished;
    this.ringBuffer = new EventRingBuffer(sql, {
      ttlMs: this.ttlMs,
      maxEvents: options.maxEvents ?? DEFAULT_RING_BUFFER_MAX_EVENTS,
      nowMs: this.nowMs,
    });
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_wait_checks (socket_id TEXT NOT NULL, interest_id TEXT NOT NULL, check_at_ms INTEGER NOT NULL, PRIMARY KEY (socket_id, interest_id))",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_suppressed_watermarks (subscription_key TEXT PRIMARY KEY, last_seq INTEGER NOT NULL)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_digest_overflows (subscription_key TEXT PRIMARY KEY, dropped_count INTEGER NOT NULL, last_evicted_seq INTEGER NOT NULL)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_principal_rates (principal_id TEXT PRIMARY KEY, window_start_ms INTEGER NOT NULL, frames_count INTEGER NOT NULL, syncs_count INTEGER NOT NULL)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_detached_waits (wait_id TEXT PRIMARY KEY, owner_user_id INTEGER NOT NULL, key_id TEXT NOT NULL, repo TEXT NOT NULL, target_json TEXT NOT NULL, status TEXT NOT NULL, client_intent_id TEXT, label TEXT, destination_id TEXT, allowed_repos_json TEXT NOT NULL, allowed_installations_json TEXT NOT NULL, created_at_ms INTEGER NOT NULL, timeout_at_ms INTEGER NOT NULL, next_check_at_ms INTEGER, composite_state_json TEXT, completed_at_ms INTEGER, inbox_id TEXT)",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_repo_hub_detached_waits_owner_status ON repo_hub_detached_waits (owner_user_id, status)",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_repo_hub_detached_waits_repo_status ON repo_hub_detached_waits (repo, status)",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_repo_hub_detached_waits_intent ON repo_hub_detached_waits (owner_user_id, repo, client_intent_id)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_inbox (inbox_id TEXT PRIMARY KEY, wait_id TEXT NOT NULL UNIQUE, owner_user_id INTEGER NOT NULL, key_id TEXT NOT NULL, repo TEXT NOT NULL, client_intent_id TEXT, label TEXT, verdict_json TEXT NOT NULL, created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, lease_holder TEXT, lease_generation INTEGER NOT NULL DEFAULT 0, lease_expires_at_ms INTEGER, acked_at_ms INTEGER, destination_id TEXT, delivery_status TEXT NOT NULL DEFAULT 'none', delivery_attempts INTEGER NOT NULL DEFAULT 0, next_delivery_at_ms INTEGER)",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_repo_hub_inbox_owner_repo ON repo_hub_inbox (owner_user_id, repo, created_at_ms)",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_repo_hub_inbox_delivery ON repo_hub_inbox (delivery_status, next_delivery_at_ms)",
    );
    const savedWaitChecks = this.sql.exec(
      "SELECT socket_id, interest_id, check_at_ms FROM repo_hub_wait_checks",
    );
    for (const row of savedWaitChecks) {
      const socketId = row["socket_id"];
      const interestId = row["interest_id"];
      const checkAtMs = row["check_at_ms"];
      if (
        typeof socketId === "string" &&
        typeof interestId === "string" &&
        typeof checkAtMs === "number" &&
        Number.isFinite(checkAtMs)
      ) {
        this.waitTargetCheckAtMs.set(`${socketId}\0${interestId}`, checkAtMs);
      }
    }
    this.seedCoalescer = options.seeder
      ? new SnapshotSeedCoalescer(options.seeder, {
          nowMs: this.nowMs,
          ...(options.snapshotCacheTtlMs !== undefined
            ? { cacheTtlMs: options.snapshotCacheTtlMs }
            : {}),
        })
      : null;
  }

  public async ensureSnapshotSeeded(
    repo: string,
    nowMs: number = this.nowMs(),
  ): Promise<RepoSnapshot> {
    if (!this.seedCoalescer) {
      throw new Error("SnapshotSeeder is not configured on RepoHubCore");
    }
    return this.seedCoalescer.seedOnce(repo, nowMs);
  }

  public invalidateSnapshot(repo: string): void {
    this.seedCoalescer?.invalidate(repo);
  }

  public checkSocketCapacity(
    keyId: string | undefined,
    nowMs: number = this.nowMs(),
  ): { readonly allowed: true } | { readonly allowed: false; readonly scope: "owner" | "key" } {
    this.closeExpiredSockets(nowMs);
    let ownerCount = 0;
    let keyCount = 0;
    for (const socket of this.sockets.getWebSockets()) {
      const attachment = parseSocketAttachment(socket.deserializeAttachment());
      if (!attachment || nowMs >= attachment.maxAgeAtMs) {
        continue;
      }
      ownerCount += 1;
      if (keyId !== undefined && attachment.keyId === keyId) {
        keyCount += 1;
      }
    }
    if (ownerCount >= this.maxConcurrentSocketsPerOwner) {
      return { allowed: false, scope: "owner" };
    }
    if (keyId !== undefined && keyCount >= this.maxConcurrentSocketsPerKey) {
      return { allowed: false, scope: "key" };
    }
    return { allowed: true };
  }

  public async attachSocket(
    socket: HibernatableSocketLike,
    target: string | AttachSocketOptions,
    nowMsArg?: number,
  ): Promise<SocketAttachment> {
    const socketId = typeof target === "string" ? target : target.socketId;
    const principalId =
      typeof target === "string" ? target : (target.principalId ?? target.socketId);
    const nowMs =
      nowMsArg ?? (typeof target === "string" ? this.nowMs() : (target.nowMs ?? this.nowMs()));

    const keyId = typeof target === "string" ? undefined : target.keyId;
    const ownerLogin = typeof target === "string" ? undefined : target.ownerLogin;
    const allowedRepos = typeof target === "string" ? undefined : target.allowedRepos;
    const allowedInstallations =
      typeof target === "string" ? undefined : target.allowedInstallations;

    const attachment = serializeSocketAttachment({
      socketId,
      principalId,
      connectedAtMs: nowMs,
      rotateAtMs: nowMs + WS_ROTATE_HINT_MS,
      maxAgeAtMs: nowMs + WS_MAX_AGE_MS,
      lastCursor: this.ringBuffer.getLatestCursor(),
      ...(keyId !== undefined ? { keyId } : {}),
      ...(ownerLogin !== undefined ? { ownerLogin } : {}),
      ...(allowedRepos !== undefined ? { allowedRepos: [...allowedRepos] } : {}),
      ...(allowedInstallations !== undefined
        ? { allowedInstallations: [...allowedInstallations] }
        : {}),
    });
    socket.serializeAttachment(attachment);
    await this.scheduleNextAlarm(nowMs);
    return attachment;
  }

  public async handleClientMessage(
    socket: HibernatableSocketLike,
    rawMessage: string,
    nowMs: number = this.nowMs(),
  ): Promise<void> {
    try {
      this.closeExpiredSockets(nowMs);

      const attachment = parseSocketAttachment(socket.deserializeAttachment());
      if (!attachment) {
        trySendFrame(socket, {
          type: "error",
          code: "missing_attachment",
          message: "Socket attachment state missing or invalid",
        });
        return;
      }

      if (nowMs >= attachment.maxAgeAtMs) {
        socket.close(WS_CLOSE_ROTATE, "max_age_reached");
        return;
      }

      const RATE_WINDOW_MS = 60_000;
      const rateState = this.recordPrincipalFrame(attachment.principalId, nowMs, RATE_WINDOW_MS);
      const rateWindowStartMs = rateState.windowStartMs;
      const nextFramesInWindow = rateState.framesCount;
      let nextSyncsInWindow = rateState.syncsCount;

      if (nextFramesInWindow > this.maxClientFramesPerMinute) {
        trySendFrame(socket, {
          type: "error",
          code: "rate_limited",
          message: "Client frame rate limit exceeded",
        });
        this.detachSocket(attachment.socketId, nowMs);
        socket.close(1008, "rate_limited");
        return;
      }

      let currentAttachment = serializeSocketAttachment({
        ...attachment,
        rateWindowStartMs,
        framesInWindow: nextFramesInWindow,
        syncsInWindow: nextSyncsInWindow,
      });
      socket.serializeAttachment(currentAttachment);

      if (utf8Encoder.encode(rawMessage).byteLength > MAX_CLIENT_FRAME_BYTES) {
        trySendFrame(socket, {
          type: "error",
          code: "frame_too_large",
          message: `Client frame exceeded ${String(MAX_CLIENT_FRAME_BYTES)} bytes`,
        });
        return;
      }

      let decoded: unknown;
      try {
        decoded = JSON.parse(rawMessage);
      } catch {
        trySendFrame(socket, {
          type: "error",
          code: "invalid_json",
          message: "Client frame must be valid JSON",
        });
        return;
      }

      let parsedFrame: ReturnType<typeof ClientFrameSchema.safeParse>;
      try {
        parsedFrame = ClientFrameSchema.safeParse(decoded);
      } catch {
        trySendFrame(socket, {
          type: "error",
          code: "invalid_frame",
          message: "Client frame failed schema validation",
        });
        return;
      }
      if (!parsedFrame.success) {
        trySendFrame(socket, {
          type: "error",
          code: "invalid_frame",
          message: "Client frame failed schema validation",
        });
        return;
      }

      const frame = parsedFrame.data;
      if (frame.type === "interest.sync" || frame.type === "interest.add") {
        nextSyncsInWindow = this.recordPrincipalSync(
          attachment.principalId,
          rateWindowStartMs,
          nextFramesInWindow,
          nextSyncsInWindow,
        );
        if (nextSyncsInWindow > this.maxInterestSyncsPerMinute) {
          trySendFrame(socket, {
            type: "error",
            code: "rate_limited",
            message: "Client frame rate limit exceeded",
          });
          this.detachSocket(attachment.socketId, nowMs);
          socket.close(1008, "rate_limited");
          return;
        }
        currentAttachment = serializeSocketAttachment({
          ...currentAttachment,
          syncsInWindow: nextSyncsInWindow,
        });
        socket.serializeAttachment(currentAttachment);
      }

      if (frame.type === "heartbeat") {
        trySendFrame(socket, {
          type: "heartbeatAck",
          serverTimeMs: nowMs,
        });
        return;
      }

      const existingInterests = this.loadSocketInterests(attachment.socketId);
      let nextInterests: Interest[];
      let addedInterests: Interest[] = [];
      let removedInterests: Interest[] = [];

      if (frame.type === "interest.sync") {
        const deduped = deduplicateInterests(frame.interests);
        const existingByKey = new Map<string, string>();
        for (const item of existingInterests) {
          existingByKey.set(
            `${item.id}\0${item.repo.toLowerCase()}`,
            canonicalInterestIdentityJson(item),
          );
        }
        const nextByPairKey = new Map<string, Interest>();
        for (const item of deduped) {
          nextByPairKey.set(`${item.id}\0${item.repo.toLowerCase()}`, item);
        }
        removedInterests = existingInterests.filter((item) => {
          const pairKey = `${item.id}\0${item.repo.toLowerCase()}`;
          const next = nextByPairKey.get(pairKey);
          return (
            next === undefined ||
            (item.waitTarget === undefined && next.waitTarget !== undefined)
          );
        });
        nextInterests = deduped;
        addedInterests = deduped.filter((item) => {
          const prevCanonical = existingByKey.get(`${item.id}\0${item.repo.toLowerCase()}`);
          return prevCanonical !== canonicalInterestIdentityJson(item);
        });
      } else if (frame.type === "interest.add") {
        const dedupedIncoming = deduplicateInterests(frame.interests);
        const merged = new Map<string, Interest>();
        for (const existing of existingInterests) {
          merged.set(existing.id, existing);
        }
        for (const incoming of dedupedIncoming) {
          const prev = merged.get(incoming.id);
          if (
            prev !== undefined &&
            (prev.repo.toLowerCase() !== incoming.repo.toLowerCase() ||
              (prev.waitTarget === undefined && incoming.waitTarget !== undefined))
          ) {
            removedInterests.push(prev);
          }
          merged.set(incoming.id, incoming);
        }
        nextInterests = Array.from(merged.values());
        addedInterests = dedupedIncoming;
      } else {
        const removeSet = new Set<string>(frame.interestIds);
        removedInterests = existingInterests.filter((item) => removeSet.has(item.id));
        nextInterests = existingInterests.filter((item) => !removeSet.has(item.id));
      }

      if (nextInterests.length > this.maxInterestsPerSocket) {
        trySendFrame(socket, {
          type: "error",
          code: "interest_limit_exceeded",
          message: `Socket exceeded maximum interest limit of ${String(this.maxInterestsPerSocket)}`,
        });
        return;
      }

      if (this.authorizeRepo !== undefined) {
        const authContext = {
          socketId: attachment.socketId,
          principalId: attachment.principalId,
        };
        for (const interest of addedInterests) {
          if (!this.authorizeRepo(interest.repo, authContext)) {
            trySendFrame(socket, {
              type: "error",
              code: "repo_forbidden",
              message: `Machine Key is not authorized for repository ${interest.repo}`,
              interestId: interest.id,
            });
            return;
          }
        }
      }

      for (const interest of addedInterests) {
        if (interest.quietHours !== undefined) {
          const parsedQh = parseQuietHours(interest.quietHours);
          if (!parsedQh.ok) {
            trySendFrame(socket, {
              type: "error",
              code: "invalid_quiet_hours",
              message: parsedQh.error,
              interestId: interest.id,
            });
            return;
          }
        }
      }

      const armedAtById = this.replaceSocketInterests(
        attachment.socketId,
        attachment.principalId,
        nextInterests,
        nowMs,
      );

      for (const removed of removedInterests) {
        this.deleteWaitCheck(attachment.socketId, removed.id);
        if (removed.waitTarget === undefined) {
          this.cleanupSubscriptionIfOrphaned(
            attachment.principalId,
            removed.id,
            removed.repo,
            nowMs,
          );
        } else if (removed.waitTarget.kind === "composite") {
          const removedSubKey = buildSubscriptionKey(
            attachment.principalId,
            removed.id,
            removed.repo,
          );
          const replacedBySameComposite = nextInterests.some(
            (item) =>
              item.id === removed.id &&
              item.repo.toLowerCase() === removed.repo.toLowerCase() &&
              item.waitTarget?.kind === "composite" &&
              canonicalInterestIdentityJson(item) === canonicalInterestIdentityJson(removed),
          );
          if (!replacedBySameComposite) {
            this.deletePersistedCompositeState(removedSubKey);
          }
        }
      }

      let gapDetected = false;
      const latestCursor = this.ringBuffer.getLatestCursor();
      let lastCursor = attachment.lastCursor;

      // Single replay pass starting from the minimum `since` cursor across added interests.
      let minSinceSeq: number | null = null;
      for (const interest of addedInterests) {
        if (interest.since !== undefined) {
          const seq = parseSequenceCursor(interest.since);
          if (seq !== null && (minSinceSeq === null || seq < minSinceSeq)) {
            minSinceSeq = seq;
          }
        }
      }

      if (minSinceSeq !== null) {
        const replay = this.ringBuffer.replaySince(
          minSinceSeq,
          nowMs,
          this.maxReplayEventsPerSync,
        );
        if (replay.gapDetected) {
          gapDetected = true;
        }
        let totalRealtimeReplayFrames = 0;

        for (const interest of addedInterests) {
          if (interest.waitTarget !== undefined) {
            continue;
          }
          if (interest.since === undefined) {
            continue;
          }
          const interestSinceSeq = parseSequenceCursor(interest.since);
          if (interestSinceSeq === null) {
            continue;
          }
          const filterConfig = filterConfigFromInterest(interest, attachment.ownerLogin);
          const candidateEvents = replay.events.filter(
            (event) => event.seq > interestSinceSeq && matchesInterest(event, interest),
          );
          const subKey = buildSubscriptionKey(
            attachment.principalId,
            interest.id,
            interest.repo,
          );
          const parsedQh =
            interest.quietHours !== undefined
              ? parseQuietHours(interest.quietHours)
              : null;
          const inQuietHours =
            parsedQh !== null &&
            parsedQh.ok &&
            isWithinQuietHours(parsedQh.spec, nowMs);

          if (interest.mode === "realtime") {
            for (const event of candidateEvents) {
              if (shouldIgnoreEvent(event, filterConfig)) {
                this.recordSuppressedEvent(subKey, event.seq);
                continue;
              }
              const triggers = matchUrgentTriggers(event, interest.urgentOn);
              const urgentBypass =
                triggers.length > 0 && interest.urgentBypassQuietHours;
              if (inQuietHours && !urgentBypass) {
                this.bufferPendingEvent(subKey, interest, event, nowMs);
                continue;
              }
              if (totalRealtimeReplayFrames >= this.maxReplayEventsPerSync) {
                gapDetected = true;
                break;
              }
              const cursor = formatSequenceCursor(event.seq);
              lastCursor = maxCursor(lastCursor, cursor);
              const watermark = this.loadSuppressedWatermark(subKey);
              const suppressedCount =
                event.seq >= watermark ? this.loadSuppressedCount(subKey) : 0;
              const sent = trySendFrame(socket, {
                type: "event",
                cursor,
                interestId: interest.id,
                event,
                ...(suppressedCount > 0 ? { suppressedCount } : {}),
              });
              totalRealtimeReplayFrames += 1;
              if (sent && suppressedCount > 0) {
                this.resetSuppressedCount(subKey);
              }
            }
            continue;
          }

          const matching: WfgEvent[] = [];
          let maxMatchedSeq: number | null = null;
          for (const event of candidateEvents) {
            if (maxMatchedSeq === null || event.seq > maxMatchedSeq) {
              maxMatchedSeq = event.seq;
            }
            if (shouldIgnoreEvent(event, filterConfig)) {
              this.recordSuppressedEvent(subKey, event.seq);
            } else {
              matching.push(event);
            }
          }

          if (matching.length === 0) {
            continue;
          }

          {
            let hasUrgent = false;

            for (const event of matching) {
              const triggers = matchUrgentTriggers(event, interest.urgentOn);
              if (
                triggers.length > 0 &&
                (!inQuietHours || interest.urgentBypassQuietHours)
              ) {
                hasUrgent = true;
              }
              this.bufferPendingEvent(subKey, interest, event, nowMs);
            }

            if (hasUrgent) {
              const pending = this.loadPendingEvents(subKey, nowMs);
              const extraDroppedCount =
                this.loadSuppressedCount(subKey) + this.loadDigestOverflowCount(subKey);
              const batch = coalesceDigestEvents(pending, {
                ...filterConfig,
                urgentOn: interest.urgentOn,
                morningDigest: false,
                extraDroppedCount,
              });
              if (batch) {
                const batchEndSeq = parseSequenceCursor(batch.windowEndCursor) ?? 0;
                const finalEndCursor =
                  maxMatchedSeq !== null && maxMatchedSeq > batchEndSeq
                    ? formatSequenceCursor(maxMatchedSeq)
                    : batch.windowEndCursor;
                const adjustedBatch: DigestBatch =
                  finalEndCursor !== batch.windowEndCursor
                    ? { ...batch, windowEndCursor: finalEndCursor }
                    : batch;
                this.clearPendingEvents(subKey);
                this.removeSchedule(subKey);
                this.resetSuppressedCount(subKey);
                this.recordWake(subKey, nowMs);
                this.broadcastDigest(attachment.principalId, interest.id, adjustedBatch, nowMs);
                lastCursor = maxCursor(lastCursor, adjustedBatch.windowEndCursor);
              }
            } else if (!inQuietHours) {
              const firstMatched = matching[0];
              const firstEventMs =
                firstMatched !== undefined ? Date.parse(firstMatched.receivedAt) : Number.NaN;
              const tracker = this.getWakeTracker(subKey);
              const effectiveWindowMs = tracker.effectiveWindowMs(
                interest.window,
                interest.maxWakesPerHour,
                nowMs,
              );
              if (
                Number.isFinite(firstEventMs) &&
                firstEventMs + effectiveWindowMs <= nowMs
              ) {
                const pending = this.loadPendingEvents(subKey, nowMs);
                const extraDroppedCount =
                  this.loadSuppressedCount(subKey) + this.loadDigestOverflowCount(subKey);
                const batch = coalesceDigestEvents(pending, {
                  ...filterConfig,
                  urgentOn: interest.urgentOn,
                  morningDigest: false,
                  extraDroppedCount,
                });
                if (batch) {
                  const batchEndSeq = parseSequenceCursor(batch.windowEndCursor) ?? 0;
                  const finalEndCursor =
                    maxMatchedSeq !== null && maxMatchedSeq > batchEndSeq
                      ? formatSequenceCursor(maxMatchedSeq)
                      : batch.windowEndCursor;
                  const adjustedBatch: DigestBatch =
                    finalEndCursor !== batch.windowEndCursor
                      ? { ...batch, windowEndCursor: finalEndCursor }
                      : batch;
                  this.clearPendingEvents(subKey);
                  this.removeSchedule(subKey);
                  this.resetSuppressedCount(subKey);
                  this.recordWake(subKey, nowMs);
                  this.broadcastDigest(attachment.principalId, interest.id, adjustedBatch, nowMs);
                  lastCursor = maxCursor(lastCursor, adjustedBatch.windowEndCursor);
                }
              } else {
                const rawTargetDueMs = Number.isFinite(firstEventMs)
                  ? firstEventMs + effectiveWindowMs
                  : nowMs + effectiveWindowMs;
                const landsInQuietHours =
                  parsedQh !== null &&
                  parsedQh.ok &&
                  isWithinQuietHours(parsedQh.spec, rawTargetDueMs);
                const computedDueAtMs = landsInQuietHours
                  ? nextActiveAt(parsedQh.spec, rawTargetDueMs)
                  : rawTargetDueMs;
                const existing = this.loadSchedule(subKey);
                const dueAtMs =
                  existing !== null
                    ? Math.min(existing.dueAtMs, computedDueAtMs)
                    : computedDueAtMs;
                this.saveSchedule({
                  subscriptionKey: subKey,
                  dueAtMs,
                  morningDigest:
                    landsInQuietHours &&
                    (existing === null || computedDueAtMs <= existing.dueAtMs)
                      ? true
                      : (existing?.morningDigest ?? false),
                  interest,
                });
              }
            }
          }
        }
      }

      if (maxCursor(currentAttachment.lastCursor, lastCursor) !== currentAttachment.lastCursor) {
        const nextCursor = maxCursor(currentAttachment.lastCursor, lastCursor);
        lastCursor = nextCursor;
        currentAttachment = serializeSocketAttachment({
          ...currentAttachment,
          lastCursor: nextCursor,
        });
        socket.serializeAttachment(currentAttachment);
      }

      const armedIds = nextInterests.map((item) => item.id);
      trySendFrame(socket, {
        type: "armed",
        socketId: attachment.socketId,
        interestIds: armedIds,
        latestCursor,
        rotateAfterMs: Math.max(1, attachment.rotateAtMs - nowMs),
        maxAgeMs: Math.max(1, attachment.maxAgeAtMs - nowMs),
        gapDetected,
      });

      if (this.evaluateWaitTarget !== undefined) {
        let evalCursorUpdated = lastCursor;
        const armedRecordsById = new Map(
          this.loadSocketInterestRecords(attachment.socketId).map((rec) => [
            rec.interest.id,
            rec,
          ]),
        );
        for (const interest of addedInterests) {
          if (interest.waitTarget === undefined) {
            continue;
          }
          const armedAtMs = armedAtById.get(interest.id);
          const compositeStateJson = armedRecordsById.get(interest.id)?.compositeStateJson;
          const evaluation = this.evaluateWaitTarget(
            interest.repo,
            interest.waitTarget,
            nowMs,
            {
              ...(armedAtMs !== undefined ? { armedAtMs } : {}),
              ...(compositeStateJson !== undefined ? { compositeStateJson } : {}),
              onCompositeStateChange: (nextJson) => {
                this.updateCompositeState(
                  attachment.socketId,
                  attachment.principalId,
                  interest,
                  nextJson,
                  nowMs,
                );
              },
            },
          );
          if (evaluation.status === "terminal") {
            if (interest.waitTarget.kind === "composite") {
              this.deletePersistedCompositeState(
                buildSubscriptionKey(attachment.principalId, interest.id, interest.repo),
              );
            }
            this.removeSocketInterest(attachment.socketId, interest.id);
            const sent = trySendFrame(socket, {
              type: "verdict",
              cursor: latestCursor,
              interestId: interest.id,
              verdict: evaluation.output,
            });
            if (sent) {
              evalCursorUpdated = maxCursor(evalCursorUpdated, latestCursor);
            }
          } else if (evaluation.nextCheckAtMs !== undefined) {
            this.setWaitCheck(attachment.socketId, interest.id, evaluation.nextCheckAtMs);
          } else {
            this.deleteWaitCheck(attachment.socketId, interest.id);
          }
        }
        const finalEvalCursor = maxCursor(lastCursor, evalCursorUpdated);
        if (finalEvalCursor !== lastCursor) {
          currentAttachment = serializeSocketAttachment({
            ...currentAttachment,
            lastCursor: finalEvalCursor,
          });
          socket.serializeAttachment(currentAttachment);
        }
      }

      this.onInterestArmed?.(attachment.socketId, armedIds, nextInterests);
    } finally {
      await this.scheduleNextAlarm(nowMs);
    }
  }

  public async ingestEvent(
    rawEvent: unknown,
    nowMs: number = this.nowMs(),
  ): Promise<IngestOutcome> {
    const appendResult = this.ringBuffer.append(rawEvent, nowMs);
    if (appendResult.deduplicated) {
      return {
        appendResult,
        deliveredRealtimeCount: 0,
        deliveredUrgentCount: 0,
        bufferedDigestCount: 0,
        closedRotatedSockets: 0,
      };
    }

    let deliveredRealtimeCount = 0;
    let deliveredUrgentCount = 0;
    let bufferedDigestCount = 0;
    let closedRotatedSockets = 0;

    try {
      closedRotatedSockets = this.closeExpiredSockets(nowMs);
      const event = appendResult.event;

      const urgentSubscriptions = new Map<
        string,
        {
          readonly principalId: string;
          readonly interest: Interest;
          readonly ownerLogin?: string;
        }
      >();
      const bufferedSubscriptions = new Set<string>();
      const suppressedSubscriptions = new Set<string>();
      const realtimeSuppressedCounts = new Map<string, number>();
      const deliveredRealtimeSuppressedSubs = new Set<string>();

      for (const socket of this.sockets.getWebSockets()) {
        const attachment = parseSocketAttachment(socket.deserializeAttachment());
        if (!attachment || nowMs >= attachment.maxAgeAtMs) {
          continue;
        }

        const interestRecords = this.loadSocketInterestRecords(attachment.socketId);
        let cursorUpdated = attachment.lastCursor;

        for (const entry of interestRecords) {
          const interest = entry.interest;
          if (
            this.authorizeRepo !== undefined &&
            !this.authorizeRepo(interest.repo, {
              socketId: attachment.socketId,
              principalId: attachment.principalId,
            })
          ) {
            this.removeSocketInterest(attachment.socketId, interest.id);
            if (interest.waitTarget === undefined) {
              this.cleanupSubscriptionIfOrphaned(
                attachment.principalId,
                interest.id,
                interest.repo,
                nowMs,
              );
            }
            continue;
          }

          if (interest.waitTarget !== undefined) {
            if (
              event.repo.toLowerCase() !== interest.repo.toLowerCase() ||
              this.evaluateWaitTarget === undefined
            ) {
              continue;
            }
            const evaluation = this.evaluateWaitTarget(
              interest.repo,
              interest.waitTarget,
              nowMs,
              {
                ...(entry.createdAtMs !== undefined ? { armedAtMs: entry.createdAtMs } : {}),
                ...(entry.compositeStateJson !== undefined
                  ? { compositeStateJson: entry.compositeStateJson }
                  : {}),
                onCompositeStateChange: (nextJson) => {
                  this.updateCompositeState(
                    attachment.socketId,
                    attachment.principalId,
                    interest,
                    nextJson,
                    nowMs,
                  );
                },
              },
            );
            if (evaluation.status === "terminal") {
              if (interest.waitTarget.kind === "composite") {
                this.deletePersistedCompositeState(
                  buildSubscriptionKey(attachment.principalId, interest.id, interest.repo),
                );
              }
              this.removeSocketInterest(attachment.socketId, interest.id);
              const sent = trySendFrame(socket, {
                type: "verdict",
                cursor: appendResult.cursor,
                interestId: interest.id,
                verdict: evaluation.output,
              });
              if (sent) {
                cursorUpdated = maxCursor(cursorUpdated, appendResult.cursor);
                deliveredRealtimeCount += 1;
              }
            } else if (evaluation.nextCheckAtMs !== undefined) {
              this.setWaitCheck(attachment.socketId, interest.id, evaluation.nextCheckAtMs);
            } else {
              this.deleteWaitCheck(attachment.socketId, interest.id);
            }
            continue;
          }

          if (!matchesInterest(event, interest)) {
            continue;
          }

          const subKey = buildSubscriptionKey(
            attachment.principalId,
            interest.id,
            interest.repo,
          );
          const qhSpec =
            interest.quietHours !== undefined
              ? parseQuietHours(interest.quietHours)
              : null;
          const inQuietHours =
            qhSpec !== null && qhSpec.ok && isWithinQuietHours(qhSpec.spec, nowMs);

          if (shouldIgnoreEvent(event, filterConfigFromInterest(interest, attachment.ownerLogin))) {
            if (!suppressedSubscriptions.has(subKey)) {
              this.recordSuppressedEvent(subKey, event.seq);
              suppressedSubscriptions.add(subKey);
            }
            continue;
          }

          const triggers = matchUrgentTriggers(event, interest.urgentOn);
          const urgentBypass = triggers.length > 0 && interest.urgentBypassQuietHours;

          if (interest.mode === "realtime") {
            if (inQuietHours && !urgentBypass) {
              if (!bufferedSubscriptions.has(subKey)) {
                this.bufferPendingEvent(subKey, interest, event, nowMs);
                bufferedSubscriptions.add(subKey);
                bufferedDigestCount += 1;
              }
              continue;
            }
            if (inQuietHours && urgentBypass) {
              const buffered = this.loadPendingEvents(subKey, nowMs);
              if (buffered.length > 0) {
                urgentSubscriptions.set(subKey, {
                  principalId: attachment.principalId,
                  interest,
                  ...(attachment.ownerLogin !== undefined
                    ? { ownerLogin: attachment.ownerLogin }
                    : {}),
                });
                continue;
              }
            }
            let suppressedCount = realtimeSuppressedCounts.get(subKey);
            if (suppressedCount === undefined) {
              suppressedCount = this.loadSuppressedCount(subKey);
              realtimeSuppressedCounts.set(subKey, suppressedCount);
            }
            const sent = trySendFrame(socket, {
              type: "event",
              cursor: appendResult.cursor,
              interestId: interest.id,
              event,
              ...(suppressedCount > 0 ? { suppressedCount } : {}),
            });
            if (sent) {
              if (suppressedCount > 0) {
                deliveredRealtimeSuppressedSubs.add(subKey);
              }
              cursorUpdated = maxCursor(cursorUpdated, appendResult.cursor);
              deliveredRealtimeCount += 1;
            }
            continue;
          }

          if (triggers.length > 0 && (!inQuietHours || interest.urgentBypassQuietHours)) {
            urgentSubscriptions.set(subKey, {
              principalId: attachment.principalId,
              interest,
              ...(attachment.ownerLogin !== undefined
                ? { ownerLogin: attachment.ownerLogin }
                : {}),
            });
            continue;
          }

          if (!bufferedSubscriptions.has(subKey)) {
            this.bufferPendingEvent(subKey, interest, event, nowMs);
            bufferedSubscriptions.add(subKey);
            bufferedDigestCount += 1;
          }
        }

        if (cursorUpdated !== attachment.lastCursor) {
          socket.serializeAttachment(
            serializeSocketAttachment({
              ...attachment,
              lastCursor: cursorUpdated,
            }),
          );
        }
      }

      for (const subKey of deliveredRealtimeSuppressedSubs) {
        this.resetSuppressedCount(subKey);
      }

      for (const [subKey, target] of urgentSubscriptions.entries()) {
        const pending = this.loadPendingEvents(subKey, nowMs);
        const combined = deduplicateEventsBySeq([...pending, event]);
        const extraDroppedCount =
          this.loadSuppressedCount(subKey) + this.loadDigestOverflowCount(subKey);
        const batch = coalesceDigestEvents(combined, {
          ...filterConfigFromInterest(target.interest, target.ownerLogin),
          urgentOn: target.interest.urgentOn,
          morningDigest: false,
          extraDroppedCount,
        });
        if (batch) {
          this.clearPendingEvents(subKey);
          this.removeSchedule(subKey);
          this.resetSuppressedCount(subKey);
          this.recordWake(subKey, nowMs);
          const recipients = this.broadcastDigest(
            target.principalId,
            target.interest.id,
            batch,
            nowMs,
          );
          deliveredUrgentCount += recipients;
        }
      }

      const detachedFinalized = this.evaluateActiveDetachedWaits(nowMs, event.repo);
      if (detachedFinalized.length > 0) {
        await this.processDueWakeups(nowMs).catch(() => undefined);
      }
    } finally {
      await this.scheduleNextAlarm(nowMs);
    }

    return {
      appendResult,
      deliveredRealtimeCount,
      deliveredUrgentCount,
      bufferedDigestCount,
      closedRotatedSockets,
    };
  }

  public async onAlarm(nowMs: number = this.nowMs()): Promise<AlarmOutcome> {
    let closedRotatedSockets = 0;
    const flushedDigests: {
      readonly interestId: string;
      readonly principalId: string;
      readonly batch: DigestBatch;
      readonly recipients: number;
    }[] = [];

    try {
      closedRotatedSockets = this.closeExpiredSockets(nowMs);
      this.pruneCompositeStates(nowMs);
      this.pruneInbox(nowMs);
      this.evaluatePendingWaitTargets(nowMs);
      this.evaluateActiveDetachedWaits(nowMs);
      await this.processDueWakeups(nowMs).catch(() => undefined);
      const schedules = this.loadAllSchedules();

      for (const schedule of schedules) {
        if (schedule.dueAtMs > nowMs) {
          continue;
        }

        const decodedKey = parseSubscriptionKey(schedule.subscriptionKey);
        if (!decodedKey) {
          this.clearPendingEvents(schedule.subscriptionKey);
          this.removeSchedule(schedule.subscriptionKey);
          this.removeWakeHistory(schedule.subscriptionKey);
          this.resetSuppressedCount(schedule.subscriptionKey, true);
          continue;
        }

        const parsedQh =
          schedule.interest.quietHours !== undefined
            ? parseQuietHours(schedule.interest.quietHours)
            : null;
        if (
          parsedQh !== null &&
          parsedQh.ok &&
          isWithinQuietHours(parsedQh.spec, nowMs)
        ) {
          const activeAt = nextActiveAt(parsedQh.spec, nowMs);
          this.saveSchedule({
            ...schedule,
            dueAtMs: activeAt,
            morningDigest: true,
          });
          continue;
        }

        const pendingEvents = this.loadPendingEvents(schedule.subscriptionKey, nowMs);
        if (pendingEvents.length === 0) {
          const hasLive = this.hasLiveSocketForSubscription(
            decodedKey.principalId,
            decodedKey.interestId,
            decodedKey.repo,
            nowMs,
          );
          this.clearPendingEvents(schedule.subscriptionKey);
          this.removeSchedule(schedule.subscriptionKey);
          if (!hasLive) {
            this.removeWakeHistory(schedule.subscriptionKey);
          }
          this.resetSuppressedCount(schedule.subscriptionKey, !hasLive);
          continue;
        }

        const hasLiveRecipient = this.hasLiveSocketForSubscription(
          decodedKey.principalId,
          decodedKey.interestId,
          decodedKey.repo,
          nowMs,
        );
        if (!hasLiveRecipient) {
          // Retain buffered digest across 4001 rotations until recipient reconnects or 24h TTL expires.
          this.removeSchedule(schedule.subscriptionKey);
          this.saveSchedule({
            ...schedule,
            dueAtMs: nowMs + 60_000,
          });
          continue;
        }

        const ownerLogin = this.findLiveOwnerLoginForSubscription(
          decodedKey.principalId,
          decodedKey.interestId,
          decodedKey.repo,
          nowMs,
        );
        const extraDroppedCount =
          this.loadSuppressedCount(schedule.subscriptionKey) +
          this.loadDigestOverflowCount(schedule.subscriptionKey);
        const batch = coalesceDigestEvents(pendingEvents, {
          ...filterConfigFromInterest(schedule.interest, ownerLogin),
          urgentOn: schedule.interest.urgentOn,
          morningDigest: schedule.morningDigest,
          extraDroppedCount,
        });

        this.clearPendingEvents(schedule.subscriptionKey);
        this.removeSchedule(schedule.subscriptionKey);

        if (!batch) {
          continue;
        }

        this.resetSuppressedCount(schedule.subscriptionKey);
        this.recordWake(schedule.subscriptionKey, nowMs);
        const recipients = this.broadcastDigest(
          decodedKey.principalId,
          decodedKey.interestId,
          batch,
          nowMs,
        );
        flushedDigests.push({
          interestId: decodedKey.interestId,
          principalId: decodedKey.principalId,
          batch,
          recipients,
        });
      }
    } finally {
      // Re-arm next alarm even when a socket send throws.
      const nextAlarmMs = await this.scheduleNextAlarm(nowMs);
      void nextAlarmMs;
    }

    const nextAlarmMs = this.computeNextAlarmMs(nowMs);
    return {
      closedRotatedSockets,
      flushedDigests,
      nextAlarmMs,
    };
  }

  private setWaitCheck(socketId: string, interestId: string, checkAtMs: number): void {
    this.waitTargetCheckAtMs.set(`${socketId}\0${interestId}`, checkAtMs);
    this.sql.exec(
      "INSERT INTO repo_hub_wait_checks (socket_id, interest_id, check_at_ms) VALUES (?, ?, ?) ON CONFLICT(socket_id, interest_id) DO UPDATE SET check_at_ms = excluded.check_at_ms",
      socketId,
      interestId,
      checkAtMs,
    );
  }

  private deleteWaitCheck(socketId: string, interestId: string): void {
    this.waitTargetCheckAtMs.delete(`${socketId}\0${interestId}`);
    this.sql.exec(
      "DELETE FROM repo_hub_wait_checks WHERE socket_id = ? AND interest_id = ?",
      socketId,
      interestId,
    );
  }

  private deleteAllWaitChecksForSocket(socketId: string): void {
    const prefix = `${socketId}\0`;
    for (const key of Array.from(this.waitTargetCheckAtMs.keys())) {
      if (key.startsWith(prefix)) {
        this.waitTargetCheckAtMs.delete(key);
      }
    }
    this.sql.exec("DELETE FROM repo_hub_wait_checks WHERE socket_id = ?", socketId);
  }

  public detachSocket(socketId: string, nowMs: number = this.nowMs()): void {
    const rows = this.sql.exec(
      "SELECT principal_id, interest_json FROM repo_hub_socket_interests WHERE socket_id = ?",
      socketId,
    );
    const detached: { readonly principalId: string; readonly interest: Interest }[] = [];
    for (const row of rows) {
      const principalId = row["principal_id"];
      const raw = row["interest_json"];
      if (typeof principalId !== "string" || typeof raw !== "string") {
        continue;
      }
      const parsed = InterestSchema.safeParse(safeParseJson(raw));
      if (parsed.success) {
        detached.push({ principalId, interest: parsed.data });
      }
    }
    this.sql.exec(
      "DELETE FROM repo_hub_socket_interests WHERE socket_id = ?",
      socketId,
    );
    this.deleteAllWaitChecksForSocket(socketId);
    this.onSocketDetached?.(socketId);
    for (const { principalId, interest } of detached) {
      if (interest.waitTarget !== undefined) {
        continue;
      }
      const subKey = buildSubscriptionKey(principalId, interest.id, interest.repo);
      if (
        !this.hasLiveSocketForSubscription(principalId, interest.id, interest.repo, nowMs) &&
        this.loadSchedule(subKey) === null
      ) {
        this.removeWakeHistory(subKey);
        this.resetSuppressedCount(subKey, true);
      }
    }
  }

  private removeSocketInterest(socketId: string, interestId: string): void {
    this.sql.exec(
      "DELETE FROM repo_hub_socket_interests WHERE socket_id = ? AND interest_id = ?",
      socketId,
      interestId,
    );
    this.deleteWaitCheck(socketId, interestId);
  }

  public hasActiveInterest(socketId: string, interestId: string): boolean {
    const rows = this.sql.exec(
      "SELECT 1 FROM repo_hub_socket_interests WHERE socket_id = ? AND interest_id = ? LIMIT 1",
      socketId,
      interestId,
    );
    return rows.length > 0;
  }

  public async reevaluateRepo(repo: string, nowMs: number = this.nowMs()): Promise<number> {
    if (this.evaluateWaitTarget === undefined) {
      return 0;
    }
    let verdictsSent = 0;
    const repoLower = repo.toLowerCase();
    try {
      this.closeExpiredSockets(nowMs);
      const latestCursor = this.ringBuffer.getLatestCursor();
      for (const socket of this.sockets.getWebSockets()) {
        const attachment = parseSocketAttachment(socket.deserializeAttachment());
        if (!attachment || nowMs >= attachment.maxAgeAtMs) {
          continue;
        }
        const interestRecords = this.loadSocketInterestRecords(attachment.socketId);
        let cursorUpdated = attachment.lastCursor;
        for (const entry of interestRecords) {
          const interest = entry.interest;
          if (interest.waitTarget === undefined) {
            continue;
          }
          if (interest.repo.toLowerCase() !== repoLower) {
            continue;
          }
          if (
            this.authorizeRepo !== undefined &&
            !this.authorizeRepo(interest.repo, {
              socketId: attachment.socketId,
              principalId: attachment.principalId,
            })
          ) {
            this.removeSocketInterest(attachment.socketId, interest.id);
            continue;
          }
          const evaluation = this.evaluateWaitTarget(
            interest.repo,
            interest.waitTarget,
            nowMs,
            {
              ...(entry.createdAtMs !== undefined ? { armedAtMs: entry.createdAtMs } : {}),
              ...(entry.compositeStateJson !== undefined
                ? { compositeStateJson: entry.compositeStateJson }
                : {}),
              onCompositeStateChange: (nextJson) => {
                this.updateCompositeState(
                  attachment.socketId,
                  attachment.principalId,
                  interest,
                  nextJson,
                  nowMs,
                );
              },
            },
          );
          if (evaluation.status === "terminal") {
            if (interest.waitTarget.kind === "composite") {
              this.deletePersistedCompositeState(
                buildSubscriptionKey(attachment.principalId, interest.id, interest.repo),
              );
            }
            this.removeSocketInterest(attachment.socketId, interest.id);
            const sent = trySendFrame(socket, {
              type: "verdict",
              cursor: latestCursor,
              interestId: interest.id,
              verdict: evaluation.output,
            });
            if (sent) {
              cursorUpdated = maxCursor(cursorUpdated, latestCursor);
              verdictsSent += 1;
            }
          } else if (evaluation.nextCheckAtMs !== undefined) {
            this.setWaitCheck(attachment.socketId, interest.id, evaluation.nextCheckAtMs);
          } else {
            this.deleteWaitCheck(attachment.socketId, interest.id);
          }
        }
        if (cursorUpdated !== attachment.lastCursor) {
          socket.serializeAttachment(
            serializeSocketAttachment({
              ...attachment,
              lastCursor: cursorUpdated,
            }),
          );
        }
      }
      const detachedFinalized = this.evaluateActiveDetachedWaits(nowMs, repoLower);
      if (detachedFinalized.length > 0) {
        await this.processDueWakeups(nowMs).catch(() => undefined);
      }
    } finally {
      await this.scheduleNextAlarm(nowMs);
    }
    return verdictsSent;
  }

  public evaluatePendingWaitTargets(nowMs: number = this.nowMs()): number {
    if (this.evaluateWaitTarget === undefined) {
      return 0;
    }
    let verdictsSent = 0;
    const latestCursor = this.ringBuffer.getLatestCursor();
    for (const socket of this.sockets.getWebSockets()) {
      const attachment = parseSocketAttachment(socket.deserializeAttachment());
      if (!attachment || nowMs >= attachment.maxAgeAtMs) {
        continue;
      }
      const interestRecords = this.loadSocketInterestRecords(attachment.socketId);
      let cursorUpdated = attachment.lastCursor;
      for (const entry of interestRecords) {
        const interest = entry.interest;
        if (interest.waitTarget === undefined) {
          continue;
        }
        if (
          this.authorizeRepo !== undefined &&
          !this.authorizeRepo(interest.repo, {
            socketId: attachment.socketId,
            principalId: attachment.principalId,
          })
        ) {
          this.removeSocketInterest(attachment.socketId, interest.id);
          continue;
        }
        const checkKey = `${attachment.socketId}\0${interest.id}`;
        const scheduledAt = this.waitTargetCheckAtMs.get(checkKey);
        if (scheduledAt === undefined || scheduledAt > nowMs) {
          continue;
        }
        const evaluation = this.evaluateWaitTarget(
          interest.repo,
          interest.waitTarget,
          nowMs,
          {
            ...(entry.createdAtMs !== undefined ? { armedAtMs: entry.createdAtMs } : {}),
            ...(entry.compositeStateJson !== undefined
              ? { compositeStateJson: entry.compositeStateJson }
              : {}),
            onCompositeStateChange: (nextJson) => {
              this.updateCompositeState(
                attachment.socketId,
                attachment.principalId,
                interest,
                nextJson,
                nowMs,
              );
            },
          },
        );
        if (evaluation.status === "terminal") {
          if (interest.waitTarget.kind === "composite") {
            this.deletePersistedCompositeState(
              buildSubscriptionKey(attachment.principalId, interest.id, interest.repo),
            );
          }
          this.removeSocketInterest(attachment.socketId, interest.id);
          const sent = trySendFrame(socket, {
            type: "verdict",
            cursor: latestCursor,
            interestId: interest.id,
            verdict: evaluation.output,
          });
          if (sent) {
            cursorUpdated = maxCursor(cursorUpdated, latestCursor);
            verdictsSent += 1;
          }
        } else if (evaluation.nextCheckAtMs !== undefined) {
          this.setWaitCheck(attachment.socketId, interest.id, evaluation.nextCheckAtMs);
        } else {
          this.deleteWaitCheck(attachment.socketId, interest.id);
        }
      }
      if (cursorUpdated !== attachment.lastCursor) {
        socket.serializeAttachment(
          serializeSocketAttachment({
            ...attachment,
            lastCursor: cursorUpdated,
          }),
        );
      }
    }
    return verdictsSent;
  }

  private closeExpiredSockets(nowMs: number): number {
    let closed = 0;
    for (const socket of this.sockets.getWebSockets()) {
      const attachment = parseSocketAttachment(socket.deserializeAttachment());
      if (attachment && nowMs >= attachment.maxAgeAtMs) {
        this.detachSocket(attachment.socketId, nowMs);
        try {
          socket.close(WS_CLOSE_ROTATE, "max_age_reached");
        } catch {
          // Socket may already be closed or throw during teardown.
        }
        closed += 1;
      }
    }
    return closed;
  }

  private cleanupSubscriptionIfOrphaned(
    principalId: string,
    interestId: string,
    repo: string,
    nowMs: number,
  ): void {
    if (!this.hasLiveSocketForSubscription(principalId, interestId, repo, nowMs)) {
      const subKey = buildSubscriptionKey(principalId, interestId, repo);
      this.clearPendingEvents(subKey);
      this.removeSchedule(subKey);
      this.removeWakeHistory(subKey);
      this.resetSuppressedCount(subKey, true);
    }
  }

  private hasLiveSocketForSubscription(
    principalId: string,
    interestId: string,
    repo: string,
    nowMs: number,
  ): boolean {
    const repoLower = repo.toLowerCase();
    for (const socket of this.sockets.getWebSockets()) {
      const attachment = parseSocketAttachment(socket.deserializeAttachment());
      if (!attachment || nowMs >= attachment.maxAgeAtMs) {
        continue;
      }
      if (attachment.principalId !== principalId) {
        continue;
      }
      if (
        this.authorizeRepo !== undefined &&
        !this.authorizeRepo(repo, {
          socketId: attachment.socketId,
          principalId: attachment.principalId,
        })
      ) {
        continue;
      }
      const interests = this.loadSocketInterests(attachment.socketId);
      if (
        interests.some(
          (item) =>
            item.waitTarget === undefined &&
            item.id === interestId &&
            item.repo.toLowerCase() === repoLower,
        )
      ) {
        return true;
      }
    }
    return false;
  }

  private findLiveOwnerLoginForSubscription(
    principalId: string,
    interestId: string,
    repo: string,
    nowMs: number,
  ): string | undefined {
    const repoLower = repo.toLowerCase();
    for (const socket of this.sockets.getWebSockets()) {
      const attachment = parseSocketAttachment(socket.deserializeAttachment());
      if (!attachment || nowMs >= attachment.maxAgeAtMs) {
        continue;
      }
      if (attachment.principalId !== principalId) {
        continue;
      }
      if (
        this.authorizeRepo !== undefined &&
        !this.authorizeRepo(repo, {
          socketId: attachment.socketId,
          principalId: attachment.principalId,
        })
      ) {
        continue;
      }
      const interests = this.loadSocketInterests(attachment.socketId);
      if (
        interests.some(
          (item) =>
            item.waitTarget === undefined &&
            item.id === interestId &&
            item.repo.toLowerCase() === repoLower,
        )
      ) {
        return attachment.ownerLogin;
      }
    }
    return undefined;
  }

  private broadcastDigest(
    principalId: string,
    interestId: string,
    batch: DigestBatch,
    nowMs: number,
  ): number {
    let recipients = 0;
    const batchRepoLower = batch.repo.toLowerCase();
    for (const socket of this.sockets.getWebSockets()) {
      const attachment = parseSocketAttachment(socket.deserializeAttachment());
      if (!attachment || nowMs >= attachment.maxAgeAtMs) {
        continue;
      }
      if (attachment.principalId !== principalId) {
        continue;
      }
      if (
        this.authorizeRepo !== undefined &&
        !this.authorizeRepo(batch.repo, {
          socketId: attachment.socketId,
          principalId: attachment.principalId,
        })
      ) {
        continue;
      }
      const interests = this.loadSocketInterests(attachment.socketId);
      if (
        !interests.some(
          (item) =>
            item.waitTarget === undefined &&
            item.id === interestId &&
            item.repo.toLowerCase() === batchRepoLower,
        )
      ) {
        continue;
      }
      const sent = trySendFrame(socket, {
        type: "digest",
        cursor: batch.windowEndCursor,
        interestId,
        digest: batch,
      });
      if (sent) {
        socket.serializeAttachment(
          serializeSocketAttachment({
            ...attachment,
            lastCursor: maxCursor(attachment.lastCursor, batch.windowEndCursor),
          }),
        );
        recipients += 1;
      }
    }
    return recipients;
  }

  private static readonly COMPOSITE_STATE_TTL_MS = 259_200_000;

  private pruneCompositeStates(nowMs: number): void {
    this.sql.exec(
      "DELETE FROM repo_hub_composite_states WHERE updated_at_ms < ?",
      nowMs - RepoHubCore.COMPOSITE_STATE_TTL_MS,
    );
  }

  private loadPersistedCompositeState(
    subscriptionKey: string,
    interestSig: string,
    nowMs: number,
  ): string | null {
    const rows = this.sql.exec(
      "SELECT interest_sig, state_json, updated_at_ms FROM repo_hub_composite_states WHERE subscription_key = ?",
      subscriptionKey,
    );
    const row = rows[0];
    if (row === undefined) {
      return null;
    }
    const storedSig = row["interest_sig"];
    const stateJson = row["state_json"];
    const updatedAtMs = row["updated_at_ms"];
    if (
      typeof storedSig !== "string" ||
      typeof stateJson !== "string" ||
      typeof updatedAtMs !== "number" ||
      !Number.isFinite(updatedAtMs)
    ) {
      return null;
    }
    if (nowMs - updatedAtMs >= RepoHubCore.COMPOSITE_STATE_TTL_MS) {
      return null;
    }
    return storedSig === interestSig ? stateJson : null;
  }

  private savePersistedCompositeState(
    subscriptionKey: string,
    interestSig: string,
    stateJson: string,
    nowMs: number,
  ): void {
    this.sql.exec(
      "INSERT INTO repo_hub_composite_states (subscription_key, interest_sig, state_json, updated_at_ms) VALUES (?, ?, ?, ?) ON CONFLICT(subscription_key) DO UPDATE SET interest_sig = excluded.interest_sig, state_json = excluded.state_json, updated_at_ms = excluded.updated_at_ms",
      subscriptionKey,
      interestSig,
      stateJson,
      nowMs,
    );
  }

  private deletePersistedCompositeState(subscriptionKey: string): void {
    this.sql.exec(
      "DELETE FROM repo_hub_composite_states WHERE subscription_key = ?",
      subscriptionKey,
    );
  }

  private updateCompositeState(
    socketId: string,
    principalId: string,
    interest: Interest,
    nextJson: string,
    nowMs: number,
  ): void {
    this.sql.exec(
      "UPDATE repo_hub_socket_interests SET composite_state_json = ? WHERE socket_id = ? AND interest_id = ?",
      nextJson,
      socketId,
      interest.id,
    );
    this.savePersistedCompositeState(
      buildSubscriptionKey(principalId, interest.id, interest.repo),
      canonicalInterestIdentityJson(interest),
      nextJson,
      nowMs,
    );
    this.pruneCompositeStates(nowMs);
  }

  private loadSocketInterestRecords(
    socketId: string,
  ): {
    readonly interest: Interest;
    readonly createdAtMs: number | undefined;
    readonly compositeStateJson: string | undefined;
  }[] {
    const rows = this.sql.exec(
      "SELECT interest_json, created_at_ms, composite_state_json FROM repo_hub_socket_interests WHERE socket_id = ?",
      socketId,
    );
    const records: {
      readonly interest: Interest;
      readonly createdAtMs: number | undefined;
      readonly compositeStateJson: string | undefined;
    }[] = [];
    for (const row of rows) {
      const raw = row["interest_json"];
      if (typeof raw !== "string") {
        continue;
      }
      const parsed = InterestSchema.safeParse(safeParseJson(raw));
      if (!parsed.success) {
        continue;
      }
      const rawCreatedAt = row["created_at_ms"];
      const createdAtMs =
        typeof rawCreatedAt === "number" && Number.isFinite(rawCreatedAt)
          ? rawCreatedAt
          : undefined;
      const rawComposite = row["composite_state_json"];
      const compositeStateJson = typeof rawComposite === "string" ? rawComposite : undefined;
      records.push({ interest: parsed.data, createdAtMs, compositeStateJson });
    }
    return records;
  }

  private loadSocketInterests(socketId: string): Interest[] {
    return this.loadSocketInterestRecords(socketId).map((record) => record.interest);
  }

  private replaceSocketInterests(
    socketId: string,
    principalId: string,
    interests: readonly Interest[],
    nowMs: number,
  ): Map<string, number> {
    const existingRecords = this.loadSocketInterestRecords(socketId);
    const existingCreatedAtBySignature = new Map<string, number>();
    const existingCompositeBySignature = new Map<string, string>();
    for (const record of existingRecords) {
      const sig = `${record.interest.id}\0${record.interest.repo.toLowerCase()}\0${canonicalInterestIdentityJson(record.interest)}`;
      if (record.createdAtMs !== undefined) {
        existingCreatedAtBySignature.set(sig, record.createdAtMs);
      }
      if (record.compositeStateJson !== undefined) {
        existingCompositeBySignature.set(sig, record.compositeStateJson);
      }
    }

    const keepIds = new Set(
      interests.filter((item) => item.waitTarget !== undefined).map((item) => item.id),
    );
    const prefix = `${socketId}\0`;
    for (const key of Array.from(this.waitTargetCheckAtMs.keys())) {
      if (key.startsWith(prefix) && !keepIds.has(key.slice(prefix.length))) {
        this.deleteWaitCheck(socketId, key.slice(prefix.length));
      }
    }
    this.sql.exec(
      "DELETE FROM repo_hub_socket_interests WHERE socket_id = ?",
      socketId,
    );
    const armedAtById = new Map<string, number>();
    for (const interest of interests) {
      const canonicalSig = canonicalInterestIdentityJson(interest);
      const sig = `${interest.id}\0${interest.repo.toLowerCase()}\0${canonicalSig}`;
      let createdAtMs = existingCreatedAtBySignature.get(sig) ?? nowMs;
      let compositeStateJson = existingCompositeBySignature.get(sig) ?? null;
      if (interest.waitTarget?.kind === "composite") {
        const subKey = buildSubscriptionKey(principalId, interest.id, interest.repo);
        if (compositeStateJson === null) {
          const restored = this.loadPersistedCompositeState(subKey, canonicalSig, nowMs);
          if (restored !== null) {
            compositeStateJson = restored;
            try {
              const parsedState: unknown = JSON.parse(restored);
              if (
                typeof parsedState === "object" &&
                parsedState !== null &&
                "armedAtMs" in parsedState &&
                typeof parsedState.armedAtMs === "number" &&
                Number.isFinite(parsedState.armedAtMs)
              ) {
                createdAtMs = parsedState.armedAtMs;
              }
            } catch {
              // Ignore unparseable armedAtMs metadata.
            }
          }
        }
        if (compositeStateJson === null) {
          compositeStateJson = JSON.stringify({
            version: 1,
            armedAtMs: createdAtMs,
            armedSeq: interest.waitTarget.sinceSeq ?? this.ringBuffer.getLatestSeq(),
            sequences: {},
            holdTrueSinceMs: {},
            deadlineArmedAtMs: {},
          });
        }
        this.savePersistedCompositeState(subKey, canonicalSig, compositeStateJson, nowMs);
      }
      armedAtById.set(interest.id, createdAtMs);
      this.sql.exec(
        "INSERT INTO repo_hub_socket_interests (socket_id, principal_id, interest_id, interest_json, created_at_ms, composite_state_json) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(socket_id, interest_id) DO UPDATE SET principal_id = excluded.principal_id, interest_json = excluded.interest_json, created_at_ms = excluded.created_at_ms, composite_state_json = excluded.composite_state_json",
        socketId,
        principalId,
        interest.id,
        JSON.stringify(interest),
        createdAtMs,
        compositeStateJson,
      );
    }
    return armedAtById;
  }

  private bufferPendingEvent(
    subscriptionKey: string,
    interest: Interest,
    event: WfgEvent,
    nowMs: number,
  ): void {
    if (event.seq <= this.loadDigestOverflowWatermark(subscriptionKey)) {
      return;
    }
    this.sql.exec(
      "INSERT INTO repo_hub_pending_digests (interest_id, seq, payload_json) VALUES (?, ?, ?) ON CONFLICT(interest_id, seq) DO UPDATE SET payload_json = excluded.payload_json",
      subscriptionKey,
      event.seq,
      JSON.stringify(event),
    );

    const countRows = this.sql.exec(
      "SELECT COUNT(*) AS TOTAL FROM repo_hub_pending_digests WHERE interest_id = ?",
      subscriptionKey,
    );
    const rawTotal = countRows[0]?.["TOTAL"] ?? countRows[0]?.["total"];
    const totalPending = typeof rawTotal === "number" && Number.isFinite(rawTotal) ? rawTotal : 0;
    if (totalPending > this.maxPendingDigestEventsPerSubscription) {
      const overflowCount = totalPending - this.maxPendingDigestEventsPerSubscription;
      const oldestRows = this.sql.exec(
        "SELECT seq FROM repo_hub_pending_digests WHERE interest_id = ? ORDER BY seq ASC LIMIT ?",
        subscriptionKey,
        overflowCount,
      );
      const maxDroppedSeq = oldestRows[oldestRows.length - 1]?.["seq"];
      if (typeof maxDroppedSeq === "number" && Number.isFinite(maxDroppedSeq)) {
        this.sql.exec(
          "DELETE FROM repo_hub_pending_digests WHERE interest_id = ? AND seq <= ?",
          subscriptionKey,
          maxDroppedSeq,
        );
        this.recordDigestOverflow(subscriptionKey, overflowCount, maxDroppedSeq);
      }
    }

    const parsedQh =
      interest.quietHours !== undefined ? parseQuietHours(interest.quietHours) : null;
    let computedDueAtMs: number;
    let computedMorningDigest: boolean;

    if (parsedQh !== null && parsedQh.ok && isWithinQuietHours(parsedQh.spec, nowMs)) {
      computedDueAtMs = nextActiveAt(parsedQh.spec, nowMs);
      computedMorningDigest = true;
    } else {
      const tracker = this.getWakeTracker(subscriptionKey);
      const effectiveMs = tracker.effectiveWindowMs(
        interest.window,
        interest.maxWakesPerHour,
        nowMs,
      );
      const candidateDueAtMs = nowMs + effectiveMs;
      if (
        parsedQh !== null &&
        parsedQh.ok &&
        isWithinQuietHours(parsedQh.spec, candidateDueAtMs)
      ) {
        computedDueAtMs = nextActiveAt(parsedQh.spec, candidateDueAtMs);
        computedMorningDigest = true;
      } else {
        computedDueAtMs = candidateDueAtMs;
        computedMorningDigest = false;
      }
    }

    const existing = this.loadSchedule(subscriptionKey);
    if (existing !== null) {
      if (computedDueAtMs < existing.dueAtMs) {
        this.saveSchedule({
          subscriptionKey,
          dueAtMs: computedDueAtMs,
          morningDigest: computedMorningDigest,
          interest,
        });
      } else {
        this.saveSchedule({
          ...existing,
          interest,
        });
      }
      return;
    }

    this.saveSchedule({
      subscriptionKey,
      dueAtMs: computedDueAtMs,
      morningDigest: computedMorningDigest,
      interest,
    });
  }

  private loadPendingEvents(subscriptionKey: string, nowMs: number): WfgEvent[] {
    const rows = this.sql.exec(
      "SELECT payload_json FROM repo_hub_pending_digests WHERE interest_id = ? ORDER BY seq ASC",
      subscriptionKey,
    );
    const cutoffMs = nowMs - this.ttlMs;
    const events: WfgEvent[] = [];
    for (const row of rows) {
      const json = row["payload_json"];
      if (typeof json !== "string") {
        continue;
      }
      const parsed = WfgEventSchema.safeParse(safeParseJson(json));
      if (!parsed.success) {
        continue;
      }
      const eventTimeMs = Date.parse(parsed.data.receivedAt);
      if (Number.isFinite(eventTimeMs) && eventTimeMs < cutoffMs) {
        continue;
      }
      events.push(parsed.data);
    }
    return events;
  }

  private clearPendingEvents(subscriptionKey: string): void {
    this.sql.exec(
      "DELETE FROM repo_hub_pending_digests WHERE interest_id = ?",
      subscriptionKey,
    );
    this.clearDigestOverflow(subscriptionKey);
  }

  private loadSchedule(subscriptionKey: string): StoredSchedule | null {
    const rows = this.sql.exec(
      "SELECT subscription_key, due_at_ms, morning_digest, interest_json FROM repo_hub_schedules WHERE subscription_key = ?",
      subscriptionKey,
    );
    const row = rows[0];
    if (!row) {
      return null;
    }
    const dueAtMs = row["due_at_ms"];
    const morningDigest = row["morning_digest"];
    const interestJson = row["interest_json"];
    if (
      typeof dueAtMs !== "number" ||
      typeof morningDigest !== "number" ||
      typeof interestJson !== "string"
    ) {
      return null;
    }
    const parsedInterest = InterestSchema.safeParse(safeParseJson(interestJson));
    if (!parsedInterest.success) {
      return null;
    }
    return {
      subscriptionKey,
      dueAtMs,
      morningDigest: morningDigest !== 0,
      interest: parsedInterest.data,
    };
  }

  private loadAllSchedules(): StoredSchedule[] {
    const rows = this.sql.exec(
      "SELECT subscription_key, due_at_ms, morning_digest, interest_json FROM repo_hub_schedules",
    );
    const schedules: StoredSchedule[] = [];
    for (const row of rows) {
      const subscriptionKey = row["subscription_key"];
      const dueAtMs = row["due_at_ms"];
      const morningDigest = row["morning_digest"];
      const interestJson = row["interest_json"];
      if (
        typeof subscriptionKey !== "string" ||
        typeof dueAtMs !== "number" ||
        typeof morningDigest !== "number" ||
        typeof interestJson !== "string"
      ) {
        continue;
      }
      const parsedInterest = InterestSchema.safeParse(safeParseJson(interestJson));
      if (!parsedInterest.success) {
        continue;
      }
      schedules.push({
        subscriptionKey,
        dueAtMs,
        morningDigest: morningDigest !== 0,
        interest: parsedInterest.data,
      });
    }
    return schedules;
  }

  private saveSchedule(schedule: StoredSchedule): void {
    this.sql.exec(
      "INSERT INTO repo_hub_schedules (subscription_key, due_at_ms, morning_digest, interest_json) VALUES (?, ?, ?, ?) ON CONFLICT(subscription_key) DO UPDATE SET due_at_ms = excluded.due_at_ms, morning_digest = excluded.morning_digest, interest_json = excluded.interest_json",
      schedule.subscriptionKey,
      schedule.dueAtMs,
      schedule.morningDigest ? 1 : 0,
      JSON.stringify(schedule.interest),
    );
  }

  private removeSchedule(subscriptionKey: string): void {
    this.sql.exec(
      "DELETE FROM repo_hub_schedules WHERE subscription_key = ?",
      subscriptionKey,
    );
  }

  private getWakeTracker(subscriptionKey: string): WakeBudgetTracker {
    const rows = this.sql.exec(
      "SELECT timestamps_json FROM repo_hub_wake_history WHERE subscription_key = ?",
      subscriptionKey,
    );
    const raw = rows[0]?.["timestamps_json"];
    if (typeof raw !== "string") {
      return new WakeBudgetTracker();
    }
    const parsed = WakeTimestampsSchema.safeParse(safeParseJson(raw));
    return new WakeBudgetTracker(parsed.success ? parsed.data : []);
  }

  private recordWake(subscriptionKey: string, nowMs: number): void {
    const tracker = this.getWakeTracker(subscriptionKey);
    tracker.recordWake(nowMs);
    this.sql.exec(
      "INSERT INTO repo_hub_wake_history (subscription_key, timestamps_json) VALUES (?, ?) ON CONFLICT(subscription_key) DO UPDATE SET timestamps_json = excluded.timestamps_json",
      subscriptionKey,
      JSON.stringify(tracker.getTimestamps(nowMs)),
    );
  }

  private removeWakeHistory(subscriptionKey: string): void {
    this.sql.exec(
      "DELETE FROM repo_hub_wake_history WHERE subscription_key = ?",
      subscriptionKey,
    );
  }

  private loadSuppressedCount(subscriptionKey: string): number {
    const rows = this.sql.exec(
      "SELECT count FROM repo_hub_suppressed_counts WHERE subscription_key = ?",
      subscriptionKey,
    );
    const val = rows[0]?.["count"];
    return typeof val === "number" && Number.isFinite(val) && val > 0 ? Math.trunc(val) : 0;
  }

  private incrementSuppressedCount(subscriptionKey: string, delta: number = 1): void {
    if (!Number.isSafeInteger(delta) || delta <= 0) {
      return;
    }
    this.sql.exec(
      "INSERT INTO repo_hub_suppressed_counts (subscription_key, count) VALUES (?, ?) ON CONFLICT(subscription_key) DO UPDATE SET count = count + excluded.count",
      subscriptionKey,
      delta,
    );
  }

  private loadSuppressedWatermark(subscriptionKey: string): number {
    const rows = this.sql.exec(
      "SELECT last_seq FROM repo_hub_suppressed_watermarks WHERE subscription_key = ?",
      subscriptionKey,
    );
    const val = rows[0]?.["last_seq"];
    return typeof val === "number" && Number.isFinite(val) && val > 0 ? Math.trunc(val) : 0;
  }

  private recordSuppressedEvent(subscriptionKey: string, seq: number): boolean {
    if (!Number.isSafeInteger(seq) || seq <= 0) {
      return false;
    }
    if (seq <= this.loadSuppressedWatermark(subscriptionKey)) {
      return false;
    }
    this.incrementSuppressedCount(subscriptionKey, 1);
    this.sql.exec(
      "INSERT INTO repo_hub_suppressed_watermarks (subscription_key, last_seq) VALUES (?, ?) ON CONFLICT(subscription_key) DO UPDATE SET last_seq = MAX(last_seq, excluded.last_seq)",
      subscriptionKey,
      seq,
    );
    return true;
  }

  private resetSuppressedCount(subscriptionKey: string, clearWatermark: boolean = false): void {
    this.sql.exec(
      "DELETE FROM repo_hub_suppressed_counts WHERE subscription_key = ?",
      subscriptionKey,
    );
    if (clearWatermark) {
      this.sql.exec(
        "DELETE FROM repo_hub_suppressed_watermarks WHERE subscription_key = ?",
        subscriptionKey,
      );
    }
  }

  private loadDigestOverflow(subscriptionKey: string): {
    readonly droppedCount: number;
    readonly lastEvictedSeq: number;
  } {
    const rows = this.sql.exec(
      "SELECT dropped_count, last_evicted_seq FROM repo_hub_digest_overflows WHERE subscription_key = ?",
      subscriptionKey,
    );
    const row = rows[0];
    const droppedRaw = row?.["dropped_count"];
    const seqRaw = row?.["last_evicted_seq"];
    return {
      droppedCount:
        typeof droppedRaw === "number" && Number.isFinite(droppedRaw) && droppedRaw > 0
          ? Math.trunc(droppedRaw)
          : 0,
      lastEvictedSeq:
        typeof seqRaw === "number" && Number.isFinite(seqRaw) && seqRaw > 0
          ? Math.trunc(seqRaw)
          : 0,
    };
  }

  private loadDigestOverflowCount(subscriptionKey: string): number {
    return this.loadDigestOverflow(subscriptionKey).droppedCount;
  }

  private loadDigestOverflowWatermark(subscriptionKey: string): number {
    return this.loadDigestOverflow(subscriptionKey).lastEvictedSeq;
  }

  private recordDigestOverflow(
    subscriptionKey: string,
    evictedCount: number,
    maxEvictedSeq: number,
  ): void {
    if (
      !Number.isSafeInteger(evictedCount) ||
      evictedCount <= 0 ||
      !Number.isSafeInteger(maxEvictedSeq) ||
      maxEvictedSeq <= 0
    ) {
      return;
    }
    this.sql.exec(
      "INSERT INTO repo_hub_digest_overflows (subscription_key, dropped_count, last_evicted_seq) VALUES (?, ?, ?) ON CONFLICT(subscription_key) DO UPDATE SET dropped_count = dropped_count + excluded.dropped_count, last_evicted_seq = MAX(last_evicted_seq, excluded.last_evicted_seq)",
      subscriptionKey,
      evictedCount,
      maxEvictedSeq,
    );
  }

  private clearDigestOverflow(subscriptionKey: string): void {
    this.sql.exec(
      "DELETE FROM repo_hub_digest_overflows WHERE subscription_key = ?",
      subscriptionKey,
    );
  }

  private recordPrincipalFrame(
    principalId: string,
    nowMs: number,
    windowMs: number,
  ): {
    readonly windowStartMs: number;
    readonly framesCount: number;
    readonly syncsCount: number;
  } {
    const run = () => {
      this.sql.exec(
        "DELETE FROM repo_hub_principal_rates WHERE window_start_ms <= ?",
        nowMs - windowMs,
      );
      const rows = this.sql.exec(
        "SELECT window_start_ms, frames_count, syncs_count FROM repo_hub_principal_rates WHERE principal_id = ?",
        principalId,
      );
      const row = rows[0];
      const existingStart = row?.["window_start_ms"];
      const existingFrames = row?.["frames_count"];
      const existingSyncs = row?.["syncs_count"];
      const expired =
        typeof existingStart !== "number" ||
        !Number.isFinite(existingStart) ||
        nowMs < existingStart ||
        nowMs - existingStart >= windowMs;
      const windowStartMs = expired ? nowMs : existingStart;
      const framesCount =
        expired || typeof existingFrames !== "number" || !Number.isFinite(existingFrames)
          ? 1
          : Math.trunc(existingFrames) + 1;
      const syncsCount =
        expired || typeof existingSyncs !== "number" || !Number.isFinite(existingSyncs)
          ? 0
          : Math.trunc(existingSyncs);
      this.sql.exec(
        "INSERT INTO repo_hub_principal_rates (principal_id, window_start_ms, frames_count, syncs_count) VALUES (?, ?, ?, ?) ON CONFLICT(principal_id) DO UPDATE SET window_start_ms = excluded.window_start_ms, frames_count = excluded.frames_count, syncs_count = excluded.syncs_count",
        principalId,
        windowStartMs,
        framesCount,
        syncsCount,
      );
      return { windowStartMs, framesCount, syncsCount };
    };
    return this.sql.transactionSync ? this.sql.transactionSync(run) : run();
  }

  private recordPrincipalSync(
    principalId: string,
    windowStartMs: number,
    framesCount: number,
    currentSyncsCount: number,
  ): number {
    const nextSyncs = currentSyncsCount + 1;
    this.sql.exec(
      "INSERT INTO repo_hub_principal_rates (principal_id, window_start_ms, frames_count, syncs_count) VALUES (?, ?, ?, ?) ON CONFLICT(principal_id) DO UPDATE SET window_start_ms = excluded.window_start_ms, frames_count = excluded.frames_count, syncs_count = excluded.syncs_count",
      principalId,
      windowStartMs,
      framesCount,
      nextSyncs,
    );
    return nextSyncs;
  }

  private computeNextAlarmMs(nowMs: number): number | null {
    let earliest: number | null = null;

    for (const schedule of this.loadAllSchedules()) {
      if (earliest === null || schedule.dueAtMs < earliest) {
        earliest = schedule.dueAtMs;
      }
    }

    for (const socket of this.sockets.getWebSockets()) {
      const attachment = parseSocketAttachment(socket.deserializeAttachment());
      if (!attachment) {
        continue;
      }
      if (attachment.maxAgeAtMs > nowMs) {
        if (earliest === null || attachment.maxAgeAtMs < earliest) {
          earliest = attachment.maxAgeAtMs;
        }
      }
    }

    for (const checkAtMs of this.waitTargetCheckAtMs.values()) {
      const clamped = Math.max(nowMs, checkAtMs);
      if (earliest === null || clamped < earliest) {
        earliest = clamped;
      }
    }

    const activeDetachedRows = this.sql.exec(
      `SELECT ${DETACHED_WAIT_COLUMNS} FROM repo_hub_detached_waits WHERE status = 'active'`,
    );
    for (const row of activeDetachedRows) {
      const parsed = parseDetachedWaitRow(row);
      if (parsed === null) {
        continue;
      }
      const timeoutClamped = Math.max(nowMs, parsed.wait.timeoutAtMs);
      if (earliest === null || timeoutClamped < earliest) {
        earliest = timeoutClamped;
      }
      if (parsed.nextCheckAtMs !== null) {
        const checkClamped = Math.max(nowMs, parsed.nextCheckAtMs);
        if (earliest === null || checkClamped < earliest) {
          earliest = checkClamped;
        }
      }
    }

    const dueRows = this.sql.exec(
      "SELECT MIN(next_delivery_at_ms) AS MIN_DUE FROM repo_hub_inbox WHERE delivery_status = 'pending' AND acked_at_ms IS NULL AND next_delivery_at_ms IS NOT NULL",
    );
    const minDueRaw = dueRows[0]?.["MIN_DUE"];
    if (typeof minDueRaw === "number" && Number.isFinite(minDueRaw)) {
      const clampedDue = Math.max(nowMs, minDueRaw);
      if (earliest === null || clampedDue < earliest) {
        earliest = clampedDue;
      }
    }

    return earliest;
  }

  private pruneInbox(nowMs: number): void {
    this.sql.exec("DELETE FROM repo_hub_inbox WHERE expires_at_ms <= ?", nowMs);
    const finishedCutoffMs = nowMs - this.inboxRetentionMs;
    this.sql.exec(
      "DELETE FROM repo_hub_detached_waits WHERE status IN ('completed', 'cancelled') AND COALESCE(completed_at_ms, created_at_ms) <= ?",
      finishedCutoffMs,
    );
  }

  public lookupDetachedWaitByIntent(
    ownerUserId: number,
    repo: string,
    clientIntentId: string,
    nowMs: number = this.nowMs(),
  ): { readonly wait: DetachedWaitRecord; readonly inboxItem?: InboxItemRecord } | null {
    const repoLower = repo.toLowerCase();
    this.pruneInbox(nowMs);
    this.evaluateActiveDetachedWaits(nowMs, repoLower);
    const existingRows = this.sql.exec(
      `SELECT ${DETACHED_WAIT_COLUMNS} FROM repo_hub_detached_waits WHERE owner_user_id = ? AND repo = ? AND client_intent_id = ? AND status != 'cancelled' LIMIT 1`,
      ownerUserId,
      repoLower,
      clientIntentId,
    );
    const existing = parseDetachedWaitRow(existingRows[0]);
    if (existing === null) {
      return null;
    }
    const inboxItem =
      existing.wait.inboxId !== undefined
        ? this.loadInboxItemById(existing.wait.inboxId)
        : null;
    return {
      wait: existing.wait,
      ...(inboxItem !== null ? { inboxItem } : {}),
    };
  }

  private loadDetachedWaitById(waitId: string): DetachedWaitRowParsed | null {
    const rows = this.sql.exec(
      `SELECT ${DETACHED_WAIT_COLUMNS} FROM repo_hub_detached_waits WHERE wait_id = ?`,
      waitId,
    );
    return parseDetachedWaitRow(rows[0]);
  }

  private loadInboxItemById(inboxId: string): InboxItemRecord | null {
    const rows = this.sql.exec(
      `SELECT ${INBOX_COLUMNS} FROM repo_hub_inbox WHERE inbox_id = ?`,
      inboxId,
    );
    return parseInboxItemRow(rows[0]);
  }

  private finalizeDetachedWaitTransactional(
    parsedWait: DetachedWaitRowParsed,
    verdict: VerdictOutput,
    nowMs: number,
  ): { readonly wait: DetachedWaitRecord; readonly inboxItem: InboxItemRecord } | null {
    const run = (): {
      readonly wait: DetachedWaitRecord;
      readonly inboxItem: InboxItemRecord;
    } | null => {
      const current = this.loadDetachedWaitById(parsedWait.wait.waitId);
      if (current === null || current.wait.status !== "active") {
        return null;
      }
      const inboxId = `inb_${crypto.randomUUID()}`;
      const expiresAtMs = nowMs + this.inboxRetentionMs;
      const hasDestination = current.wait.destinationId !== undefined;
      const deliveryStatus = hasDestination ? "pending" : "none";
      const nextDeliveryAtMs = hasDestination ? nowMs : null;

      this.sql.exec(
        "INSERT INTO repo_hub_inbox (inbox_id, wait_id, owner_user_id, key_id, repo, client_intent_id, label, verdict_json, created_at_ms, expires_at_ms, lease_holder, lease_generation, lease_expires_at_ms, acked_at_ms, destination_id, delivery_status, delivery_attempts, next_delivery_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, NULL, NULL, ?, ?, 0, ?)",
        inboxId,
        current.wait.waitId,
        current.wait.ownerUserId,
        current.wait.keyId,
        current.wait.repo,
        current.wait.clientIntentId ?? null,
        current.wait.label ?? null,
        JSON.stringify(verdict),
        nowMs,
        expiresAtMs,
        current.wait.destinationId ?? null,
        deliveryStatus,
        nextDeliveryAtMs,
      );
      this.sql.exec(
        "UPDATE repo_hub_detached_waits SET status = 'completed', completed_at_ms = ?, inbox_id = ?, next_check_at_ms = NULL WHERE wait_id = ? AND status = 'active'",
        nowMs,
        inboxId,
        current.wait.waitId,
      );

      const completedWait: DetachedWaitRecord = {
        ...current.wait,
        status: "completed",
        completedAtMs: nowMs,
        inboxId,
      };
      const inboxItem: InboxItemRecord = {
        inboxId,
        waitId: current.wait.waitId,
        ownerUserId: current.wait.ownerUserId,
        keyId: current.wait.keyId,
        repo: current.wait.repo,
        ...(current.wait.clientIntentId !== undefined
          ? { clientIntentId: current.wait.clientIntentId }
          : {}),
        ...(current.wait.label !== undefined ? { label: current.wait.label } : {}),
        verdict,
        createdAtMs: nowMs,
        expiresAtMs,
        leaseHolder: null,
        leaseGeneration: 0,
        leaseExpiresAtMs: null,
        ackedAtMs: null,
        destinationId: current.wait.destinationId ?? null,
        deliveryStatus,
        deliveryAttempts: 0,
        nextDeliveryAtMs,
      };
      return { wait: completedWait, inboxItem };
    };
    return this.sql.transactionSync ? this.sql.transactionSync(run) : run();
  }

  private evaluateSingleDetachedWait(
    parsedWait: DetachedWaitRowParsed,
    nowMs: number,
  ): { readonly wait: DetachedWaitRecord; readonly inboxItem: InboxItemRecord } | null {
    if (
      this.authorizeDetachedWait !== undefined &&
      !this.authorizeDetachedWait({
        repo: parsedWait.wait.repo,
        keyId: parsedWait.wait.keyId,
        ownerUserId: parsedWait.wait.ownerUserId,
        allowedRepos: parsedWait.allowedRepos,
        allowedInstallations: parsedWait.allowedInstallations,
      })
    ) {
      this.sql.exec(
        "UPDATE repo_hub_detached_waits SET status = 'cancelled', next_check_at_ms = NULL WHERE wait_id = ? AND status = 'active'",
        parsedWait.wait.waitId,
      );
      this.onDetachedWaitFinished?.(parsedWait.wait.waitId);
      return null;
    }

    if (nowMs >= parsedWait.wait.timeoutAtMs) {
      const timeoutVerdict: VerdictOutput = {
        verdict: "TIMEOUT",
        exitCode: EXIT_CODE.TIMEOUT,
        repo: parsedWait.wait.repo,
        target: parsedWait.wait.target.kind,
        cursor: this.ringBuffer.getLatestCursor(),
        failingChecks: [],
        pendingChecks: [],
        reason: "DETACHED_WAIT_TIMEOUT",
      };
      const finalized = this.finalizeDetachedWaitTransactional(
        parsedWait,
        timeoutVerdict,
        nowMs,
      );
      if (finalized !== null) {
        this.onDetachedWaitFinished?.(parsedWait.wait.waitId);
      }
      return finalized;
    }

    if (this.evaluateWaitTarget === undefined) {
      return null;
    }

    const evaluation = this.evaluateWaitTarget(
      parsedWait.wait.repo,
      parsedWait.wait.target,
      nowMs,
      {
        armedAtMs: parsedWait.wait.createdAtMs,
        ...(parsedWait.compositeStateJson !== null
          ? { compositeStateJson: parsedWait.compositeStateJson }
          : {}),
        onCompositeStateChange: (nextJson) => {
          this.sql.exec(
            "UPDATE repo_hub_detached_waits SET composite_state_json = ? WHERE wait_id = ? AND status = 'active'",
            nextJson,
            parsedWait.wait.waitId,
          );
        },
      },
    );

    if (evaluation.status === "terminal") {
      const output: VerdictOutput = {
        ...evaluation.output,
        cursor: evaluation.output.cursor ?? this.ringBuffer.getLatestCursor(),
      };
      const finalized = this.finalizeDetachedWaitTransactional(parsedWait, output, nowMs);
      if (finalized !== null) {
        this.onDetachedWaitFinished?.(parsedWait.wait.waitId);
      }
      return finalized;
    }

    const nextCheckAtMs = evaluation.nextCheckAtMs ?? null;
    this.sql.exec(
      "UPDATE repo_hub_detached_waits SET next_check_at_ms = ? WHERE wait_id = ? AND status = 'active'",
      nextCheckAtMs,
      parsedWait.wait.waitId,
    );
    return null;
  }

  public evaluateActiveDetachedWaits(
    nowMs: number = this.nowMs(),
    repoFilter?: string,
  ): readonly InboxItemRecord[] {
    this.pruneInbox(nowMs);
    const rows =
      repoFilter !== undefined
        ? this.sql.exec(
            `SELECT ${DETACHED_WAIT_COLUMNS} FROM repo_hub_detached_waits WHERE status = 'active' AND repo = ?`,
            repoFilter.toLowerCase(),
          )
        : this.sql.exec(
            `SELECT ${DETACHED_WAIT_COLUMNS} FROM repo_hub_detached_waits WHERE status = 'active'`,
          );
    const finalized: InboxItemRecord[] = [];
    for (const row of rows) {
      const parsed = parseDetachedWaitRow(row);
      if (parsed === null) {
        continue;
      }
      const outcome = this.evaluateSingleDetachedWait(parsed, nowMs);
      if (outcome !== null) {
        finalized.push(outcome.inboxItem);
      }
    }
    return finalized;
  }

  public async registerDetachedWait(
    input: RegisterDetachedWaitInput,
    nowMs: number = this.nowMs(),
  ): Promise<RegisterDetachedWaitResult> {
    const repoLower = input.repo.toLowerCase();
    this.pruneInbox(nowMs);
    this.evaluateActiveDetachedWaits(nowMs, repoLower);

    if (
      this.authorizeDetachedWait !== undefined &&
      !this.authorizeDetachedWait({
        repo: repoLower,
        keyId: input.keyId,
        ownerUserId: input.ownerUserId,
        allowedRepos: input.allowedRepos,
        allowedInstallations: input.allowedInstallations,
      })
    ) {
      return { ok: false, error: "repo_forbidden" };
    }

    if (input.clientIntentId !== undefined) {
      const existing = this.lookupDetachedWaitByIntent(
        input.ownerUserId,
        repoLower,
        input.clientIntentId,
        nowMs,
      );
      if (existing !== null) {
        return {
          ok: true,
          wait: existing.wait,
          deduplicated: true,
          ...(existing.inboxItem !== undefined ? { inboxItem: existing.inboxItem } : {}),
        };
      }
    }

    const countRows = this.sql.exec(
      "SELECT COUNT(*) AS ACTIVE_COUNT FROM repo_hub_detached_waits WHERE owner_user_id = ? AND status = 'active' AND timeout_at_ms > ?",
      input.ownerUserId,
      nowMs,
    );
    const activeCountRaw = countRows[0]?.["ACTIVE_COUNT"];
    const activeCount = typeof activeCountRaw === "number" ? activeCountRaw : 0;
    if (activeCount >= this.maxActiveDetachedWaitsPerOwner) {
      return {
        ok: false,
        error: "detached_wait_quota_exceeded",
        limit: this.maxActiveDetachedWaitsPerOwner,
        activeCount,
      };
    }

    const waitId = input.waitId ?? `dw_${crypto.randomUUID()}`;
    const timeoutAtMs = nowMs + input.timeoutSeconds * 1000;
    this.sql.exec(
      "INSERT INTO repo_hub_detached_waits (wait_id, owner_user_id, key_id, repo, target_json, status, client_intent_id, label, destination_id, allowed_repos_json, allowed_installations_json, created_at_ms, timeout_at_ms, next_check_at_ms, composite_state_json, completed_at_ms, inbox_id) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL)",
      waitId,
      input.ownerUserId,
      input.keyId,
      repoLower,
      JSON.stringify(input.target),
      input.clientIntentId ?? null,
      input.label ?? null,
      input.destinationId ?? null,
      JSON.stringify(input.allowedRepos),
      JSON.stringify(input.allowedInstallations),
      nowMs,
      timeoutAtMs,
    );

    const inserted = this.loadDetachedWaitById(waitId);
    if (inserted === null) {
      throw new Error("Failed to load newly registered detached wait");
    }

    this.onDetachedWaitArmed?.(inserted.wait);

    let resultWait = inserted.wait;
    let resultInboxItem: InboxItemRecord | undefined;
    const immediate = this.evaluateSingleDetachedWait(inserted, nowMs);
    if (immediate !== null) {
      resultWait = immediate.wait;
      resultInboxItem = immediate.inboxItem;
      if (resultWait.destinationId !== undefined) {
        await this.processDueWakeups(nowMs).catch(() => undefined);
        const refreshed = this.loadInboxItemById(resultInboxItem.inboxId);
        if (refreshed !== null) {
          resultInboxItem = refreshed;
        }
      }
    } else {
      const reloaded = this.loadDetachedWaitById(waitId);
      if (reloaded !== null) {
        resultWait = reloaded.wait;
      }
    }

    await this.scheduleNextAlarm(nowMs);
    return {
      ok: true,
      wait: resultWait,
      deduplicated: false,
      ...(resultInboxItem !== undefined ? { inboxItem: resultInboxItem } : {}),
    };
  }

  public listDetachedWaits(
    ownerUserId: number,
    repo: string,
    statusFilter: DetachedWaitStatus | "all" = "all",
    nowMs: number = this.nowMs(),
  ): readonly DetachedWaitRecord[] {
    const repoLower = repo.toLowerCase();
    this.pruneInbox(nowMs);
    this.evaluateActiveDetachedWaits(nowMs, repoLower);
    const rows = this.sql.exec(
      `SELECT ${DETACHED_WAIT_COLUMNS} FROM repo_hub_detached_waits WHERE owner_user_id = ? AND repo = ? ORDER BY created_at_ms DESC LIMIT 200`,
      ownerUserId,
      repoLower,
    );
    const out: DetachedWaitRecord[] = [];
    for (const row of rows) {
      const parsed = parseDetachedWaitRow(row);
      if (parsed === null) {
        continue;
      }
      if (statusFilter === "all" || parsed.wait.status === statusFilter) {
        out.push(parsed.wait);
      }
    }
    return out;
  }

  public async cancelDetachedWait(
    ownerUserId: number,
    repo: string,
    waitId: string,
    nowMs: number = this.nowMs(),
  ): Promise<DetachedWaitRecord | null> {
    const repoLower = repo.toLowerCase();
    const existing = this.loadDetachedWaitById(waitId);
    if (
      existing === null ||
      existing.wait.ownerUserId !== ownerUserId ||
      existing.wait.repo !== repoLower
    ) {
      return null;
    }
    if (existing.wait.status === "active") {
      this.sql.exec(
        "UPDATE repo_hub_detached_waits SET status = 'cancelled', next_check_at_ms = NULL WHERE wait_id = ? AND status = 'active'",
        waitId,
      );
      this.onDetachedWaitFinished?.(waitId);
    }
    await this.scheduleNextAlarm(nowMs);
    const updated = this.loadDetachedWaitById(waitId);
    return updated?.wait ?? null;
  }

  public revokeKeyDetachedWaits(keyId: string): readonly string[] {
    const activeRows = this.sql.exec(
      "SELECT wait_id FROM repo_hub_detached_waits WHERE status = 'active' AND key_id = ?",
      keyId,
    );
    const cancelledWaitIds: string[] = [];
    for (const row of activeRows) {
      const waitId = readRowString(row, "wait_id");
      if (waitId !== null) {
        this.sql.exec(
          "UPDATE repo_hub_detached_waits SET status = 'cancelled', next_check_at_ms = NULL WHERE wait_id = ? AND status = 'active'",
          waitId,
        );
        cancelledWaitIds.push(waitId);
        this.onDetachedWaitFinished?.(waitId);
      }
    }
    this.sql.exec(
      "UPDATE repo_hub_inbox SET delivery_status = 'quarantined', next_delivery_at_ms = NULL WHERE key_id = ? AND delivery_status = 'pending'",
      keyId,
    );
    return cancelledWaitIds;
  }

  public listInboxItems(
    ownerUserId: number,
    repo: string,
    includeAcked: boolean = false,
    nowMs: number = this.nowMs(),
  ): readonly InboxItemRecord[] {
    const repoLower = repo.toLowerCase();
    this.pruneInbox(nowMs);
    const rows = this.sql.exec(
      `SELECT ${INBOX_COLUMNS} FROM repo_hub_inbox WHERE owner_user_id = ? AND repo = ? ORDER BY created_at_ms ASC`,
      ownerUserId,
      repoLower,
    );
    const out: InboxItemRecord[] = [];
    for (const row of rows) {
      const item = parseInboxItemRow(row);
      if (item === null) {
        continue;
      }
      if (!includeAcked && item.ackedAtMs !== null) {
        continue;
      }
      out.push(item);
    }
    return out;
  }

  public claimInboxItems(
    input: ClaimInboxItemsInput,
    nowMs: number = this.nowMs(),
  ): readonly InboxItemRecord[] {
    const repoLower = input.repo.toLowerCase();
    const run = (): readonly InboxItemRecord[] => {
      this.pruneInbox(nowMs);
      const rows = this.sql.exec(
        `SELECT ${INBOX_COLUMNS} FROM repo_hub_inbox WHERE owner_user_id = ? AND repo = ? AND acked_at_ms IS NULL AND expires_at_ms > ? ORDER BY created_at_ms ASC`,
        input.ownerUserId,
        repoLower,
        nowMs,
      );
      const claimed: InboxItemRecord[] = [];
      const leaseExpiresAtMs = nowMs + input.leaseSeconds * 1000;
      for (const row of rows) {
        if (claimed.length >= input.maxItems) {
          break;
        }
        const item = parseInboxItemRow(row);
        if (item === null) {
          continue;
        }
        if (input.waitId !== undefined && item.waitId !== input.waitId) {
          continue;
        }
        if (item.leaseExpiresAtMs !== null && item.leaseExpiresAtMs > nowMs) {
          continue;
        }
        this.sql.exec(
          "UPDATE repo_hub_inbox SET lease_holder = ?, lease_generation = lease_generation + 1, lease_expires_at_ms = ? WHERE inbox_id = ?",
          input.consumerId,
          leaseExpiresAtMs,
          item.inboxId,
        );
        const updated = this.loadInboxItemById(item.inboxId);
        if (updated !== null) {
          claimed.push(updated);
        }
      }
      return claimed;
    };
    return this.sql.transactionSync ? this.sql.transactionSync(run) : run();
  }

  public ackInboxItem(
    input: AckInboxItemInput,
    nowMs: number = this.nowMs(),
  ): AckInboxItemResult {
    const repoLower = input.repo.toLowerCase();
    const run = (): AckInboxItemResult => {
      const rows = this.sql.exec(
        `SELECT ${INBOX_COLUMNS} FROM repo_hub_inbox WHERE inbox_id = ? AND owner_user_id = ? AND repo = ?`,
        input.inboxId,
        input.ownerUserId,
        repoLower,
      );
      const item = parseInboxItemRow(rows[0]);
      if (item === null) {
        return { status: "not_found" };
      }
      if (item.ackedAtMs !== null) {
        if (item.leaseGeneration === input.leaseGeneration) {
          return { status: "acked", alreadyAcked: true, item };
        }
        return { status: "lease_mismatch", currentGeneration: item.leaseGeneration };
      }
      if (item.expiresAtMs <= nowMs) {
        return { status: "expired" };
      }
      if (item.leaseGeneration === 0 || item.leaseGeneration !== input.leaseGeneration) {
        return { status: "lease_mismatch", currentGeneration: item.leaseGeneration };
      }
      if (item.leaseExpiresAtMs !== null && item.leaseExpiresAtMs <= nowMs) {
        return { status: "lease_expired", currentGeneration: item.leaseGeneration };
      }
      this.sql.exec(
        "UPDATE repo_hub_inbox SET acked_at_ms = ?, lease_expires_at_ms = NULL, next_delivery_at_ms = NULL WHERE inbox_id = ? AND owner_user_id = ? AND repo = ? AND lease_generation = ? AND acked_at_ms IS NULL",
        nowMs,
        input.inboxId,
        input.ownerUserId,
        repoLower,
        input.leaseGeneration,
      );
      const updated = this.loadInboxItemById(input.inboxId);
      if (updated === null) {
        return { status: "not_found" };
      }
      return { status: "acked", alreadyAcked: false, item: updated };
    };
    return this.sql.transactionSync ? this.sql.transactionSync(run) : run();
  }

  public async processDueWakeups(nowMs: number = this.nowMs()): Promise<number> {
    if (this.resolveWakeupDestination === undefined) {
      return 0;
    }
    this.pruneInbox(nowMs);
    const rows = this.sql.exec(
      `SELECT ${INBOX_COLUMNS} FROM repo_hub_inbox WHERE delivery_status = 'pending' AND acked_at_ms IS NULL AND expires_at_ms > ? AND destination_id IS NOT NULL ORDER BY next_delivery_at_ms ASC`,
      nowMs,
    );
    let attempted = 0;
    for (const row of rows) {
      const item = parseInboxItemRow(row);
      if (item === null || item.destinationId === null) {
        continue;
      }
      if (item.nextDeliveryAtMs !== null && item.nextDeliveryAtMs > nowMs) {
        continue;
      }
      if (this.inFlightWakeupInboxIds.has(item.inboxId)) {
        continue;
      }
      this.inFlightWakeupInboxIds.add(item.inboxId);
      try {
        const waitRow = this.loadDetachedWaitById(item.waitId);
        if (
          waitRow === null ||
          (this.authorizeDetachedWait !== undefined &&
            !this.authorizeDetachedWait({
              repo: item.repo,
              keyId: item.keyId,
              ownerUserId: item.ownerUserId,
              allowedRepos: waitRow.allowedRepos,
              allowedInstallations: waitRow.allowedInstallations,
            }))
        ) {
          this.sql.exec(
            "UPDATE repo_hub_inbox SET delivery_status = ?, delivery_attempts = ?, next_delivery_at_ms = ? WHERE inbox_id = ? AND acked_at_ms IS NULL",
            "quarantined",
            item.deliveryAttempts,
            null,
            item.inboxId,
          );
          continue;
        }

        const destination = await this.resolveWakeupDestination(
          item.ownerUserId,
          item.destinationId,
        );
        if (destination === null) {
          this.sql.exec(
            "UPDATE repo_hub_inbox SET delivery_status = ?, delivery_attempts = ?, next_delivery_at_ms = ? WHERE inbox_id = ? AND acked_at_ms IS NULL",
            "quarantined",
            item.deliveryAttempts,
            null,
            item.inboxId,
          );
          continue;
        }

        if (this.admitWakeupDelivery !== undefined) {
          const budget = await this.admitWakeupDelivery(item.ownerUserId, nowMs);
          if (!budget.allowed) {
            const retryMs = Math.max(
              30_000,
              Math.min(budget.retryAfterSeconds * 1000, 600_000),
            );
            this.sql.exec(
              "UPDATE repo_hub_inbox SET delivery_status = ?, delivery_attempts = ?, next_delivery_at_ms = ? WHERE inbox_id = ? AND acked_at_ms IS NULL",
              "pending",
              item.deliveryAttempts,
              nowMs + retryMs,
              item.inboxId,
            );
            continue;
          }
        }

        attempted += 1;
        const nextAttempt = item.deliveryAttempts + 1;
        let payload;
        try {
          payload = buildWakeupPayload(item);
        } catch {
          this.sql.exec(
            "UPDATE repo_hub_inbox SET delivery_status = ?, delivery_attempts = ?, next_delivery_at_ms = ? WHERE inbox_id = ? AND acked_at_ms IS NULL",
            "quarantined",
            nextAttempt,
            null,
            item.inboxId,
          );
          continue;
        }

        const delivery = await deliverWakeupNotification({
          url: destination.url,
          payload,
          signingSecret: destination.signingSecret,
          deliveryId: `${item.inboxId}:${String(nextAttempt)}`,
          nowMs,
          ...(this.wakeupFetchImpl !== undefined ? { fetchImpl: this.wakeupFetchImpl } : {}),
          ...(this.wakeupSsrfOptions !== undefined
            ? { ssrfOptions: this.wakeupSsrfOptions }
            : {}),
        });

        if (delivery.outcome === "delivered") {
          this.sql.exec(
            "UPDATE repo_hub_inbox SET delivery_status = ?, delivery_attempts = ?, next_delivery_at_ms = ? WHERE inbox_id = ? AND acked_at_ms IS NULL",
            "delivered",
            nextAttempt,
            null,
            item.inboxId,
          );
        } else if (delivery.outcome === "quarantine") {
          this.sql.exec(
            "UPDATE repo_hub_inbox SET delivery_status = ?, delivery_attempts = ?, next_delivery_at_ms = ? WHERE inbox_id = ? AND acked_at_ms IS NULL",
            "quarantined",
            nextAttempt,
            null,
            item.inboxId,
          );
        } else {
          const backoffMs = nextWakeupBackoffMs(nextAttempt);
          if (backoffMs === null) {
            this.sql.exec(
              "UPDATE repo_hub_inbox SET delivery_status = ?, delivery_attempts = ?, next_delivery_at_ms = ? WHERE inbox_id = ? AND acked_at_ms IS NULL",
              "quarantined",
              nextAttempt,
              null,
              item.inboxId,
            );
          } else {
            this.sql.exec(
              "UPDATE repo_hub_inbox SET delivery_status = ?, delivery_attempts = ?, next_delivery_at_ms = ? WHERE inbox_id = ? AND acked_at_ms IS NULL",
              "pending",
              nextAttempt,
              nowMs + backoffMs,
              item.inboxId,
            );
          }
        }
      } finally {
        this.inFlightWakeupInboxIds.delete(item.inboxId);
      }
    }
    return attempted;
  }

  private async scheduleNextAlarm(nowMs: number): Promise<number | null> {
    const earliest = this.computeNextAlarmMs(nowMs);
    if (earliest !== null) {
      await this.alarms.setAlarm(earliest);
    } else if (this.alarms.deleteAlarm) {
      await this.alarms.deleteAlarm();
    }
    return earliest;
  }
}
