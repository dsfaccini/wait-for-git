import {
  DetachedWaitRecordSchema,
  InboxItemRecordSchema,
  MAX_DETACHED_WAIT_TIMEOUT_SECONDS,
  WaitTargetSchema,
  WfgEventSchema,
  type DetachedWaitRecord,
  type DetachedWaitStatus,
  type InboxItemRecord,
  type Verdict,
  type WaitTarget,
} from "@wfg/protocol";
import { z } from "zod";
import {
  InMemoryMachineKeyStore,
  canSubscribeRepo,
  createGitHubAppInstallationClient,
  createGitHubRestAuthClient,
  createGitHubSnapshotFetcher,
  exchangeGitHubOAuthCode,
  normalizeRepoSlug,
  sha256Hex,
  type ExchangeGitHubOAuthCodeResult,
  type GitHubAuthClient,
  type GitHubSnapshotFetcher,
  type MachineKeyRecord,
  type MachineKeyStore,
  type SnapshotTargetHints,
} from "./auth/index.js";
import {
  RepoHubCore,
  parseSocketAttachment,
  type AckInboxItemResult,
  type HibernatableSocketLike,
  type Interest,
  type RegisterDetachedWaitResult,
  type SocketAttachment,
  type SqlParam,
  type SqlRow,
  type SqlStorageAdapter,
} from "./do/index.js";
import {
  DEFAULT_MAX_EVENTS,
  applyWebhookEvent,
  collectCompositeHeadShas,
  collectCompositePrNumbers,
  collectLeafNodes,
  compactRepoStateForStorage,
  createRepoState,
  dictGet,
  evaluatePredicate,
  explainPullRequest,
  matchGlob,
  mergeRepoSnapshot,
  parseRepoState,
  type RecordedEventEntry,
  type RepoState,
} from "./engine/index.js";
import {
  OwnerWebhookQuotaExceededError,
  RepoInstallationRegistry,
  RepoStateQueryResultSchema,
  authorizeMachineKeyRepo,
  createGatewayHandler,
  parseStateExplainQueryParams,
  summarizeRepoState,
  toHubIncomingEvent,
  type BudgetCheckOutcome,
  type OAuthChallengeStore,
  type RelayChallengeStore,
  type RepoStateQueryResult,
  type WebOAuthConfig,
  type WebhookDispatchResult,
} from "./hub-runtime.js";
import {
  PLATFORM_LIMITS,
  computeUtcWindow,
  resolvePlatformLimits,
  type ResolvedPlatformLimits,
} from "./policies/platform-limits.js";
import {
  ControlPlaneDO,
  RemoteControlPlaneClient,
  forwardOfficialAppRelay,
  type RelayTargetBinding,
} from "./registry/index.js";
import type { SsrfGuardOptions } from "./relay/index.js";
import type { NormalizedWebhookRecord } from "./webhooks/index.js";

export { ControlPlaneDO };

export interface RepoHubStub {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface RepoHubBinding {
  getByName(name: string): RepoHubStub;
}

export interface Env {
  readonly REPO_HUB: RepoHubBinding;
  readonly CONTROL_PLANE?: RepoHubBinding;
  readonly GITHUB_WEBHOOK_SECRET?: string;
  readonly GITHUB_APP_ID?: string;
  readonly GITHUB_APP_PRIVATE_KEY?: string;
  readonly GITHUB_API_BASE_URL?: string;
  readonly GITHUB_CLIENT_ID?: string;
  readonly GITHUB_CLIENT_SECRET?: string;
  readonly GITHUB_OAUTH_BASE_URL?: string;
  readonly CONSOLE_ORIGIN?: string;
  readonly WFG_ALLOW_LOOPBACK_GITHUB?: string;
  readonly RELAY_SIGNING_SECRET?: string;
  readonly RELAY_DEFAULT_MONTHLY_LIMIT?: string;
  readonly WFG_GLOBAL_INGEST_PAUSED?: string;
  readonly WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY?: string;
  readonly WFG_MAX_WEBHOOKS_PER_OWNER_PER_DAY?: string;
  readonly WFG_MAX_GLOBAL_AUTH_EXCHANGES_PER_DAY?: string;
  readonly WFG_MAX_GLOBAL_RELAY_DELIVERIES_PER_DAY?: string;
  readonly WFG_MAX_ACTIVE_DETACHED_WAITS_PER_OWNER?: string;
  readonly WFG_INBOX_RETENTION_HOURS?: string;
  readonly WFG_MAX_WAKEUP_DELIVERIES_PER_OWNER_PER_DAY?: string;
  readonly WFG_MAX_GLOBAL_WAKEUP_DELIVERIES_PER_DAY?: string;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
}

export interface WorkerFetchOptions {
  readonly github?: GitHubAuthClient;
  readonly snapshotFetcher?: GitHubSnapshotFetcher;
  readonly oauthCodeExchanger?: (input: {
    readonly code: string;
    readonly codeVerifier: string;
    readonly redirectUri: string;
  }) => Promise<ExchangeGitHubOAuthCodeResult>;
  readonly relayFetchImpl?: typeof fetch;
  readonly relaySsrfOptions?: SsrfGuardOptions;
  readonly wakeupFetchImpl?: typeof fetch;
  readonly wakeupSsrfOptions?: SsrfGuardOptions;
  readonly nowMs?: () => number;
}

export interface RepoHubDOOptions {
  readonly snapshotFetcher?: GitHubSnapshotFetcher;
  readonly fetchImpl?: typeof fetch;
  readonly wakeupFetchImpl?: typeof fetch;
  readonly wakeupSsrfOptions?: SsrfGuardOptions;
  readonly nowMs?: () => number;
}

const DEFAULT_GITHUB_CLIENT_ID = "Iv23ligue05Cj4yzMH3I";

const REVOKED_KEY_RETENTION_MS = 48 * 3600 * 1000;
const MAX_SEEDED_REPO_INSTALLATIONS = 200;
const MAX_SEED_CACHE_ENTRIES = 256;
const MAX_CONCURRENT_SEEDS_PER_HUB = 6;
const SEED_CACHE_TTL_MS = 15_000;
const SEED_RETRY_BACKOFF_MS = 5_000;
const OWNER_SEGMENT_REGEX = /^[a-z0-9_.-]+$/;

function isPositiveMatchVerdict(verdict: Verdict): boolean {
  return (
    verdict === "READY" ||
    verdict === "GREEN" ||
    verdict === "COMPLETE" ||
    verdict === "QUIET"
  );
}

function dedupeSortedNumbers(values: readonly number[]): number[] {
  return Array.from(new Set(values)).sort((a, b) => a - b);
}

function dedupeSortedStrings(values: readonly string[]): string[] {
  return Array.from(new Set(values.map((v) => v.trim()).filter((v) => v.length > 0))).sort();
}

export function extractSnapshotHints(target: WaitTarget): SnapshotTargetHints {
  switch (target.kind) {
    case "pr_ready":
    case "pr_ci":
    case "pr_quiet":
      return {
        prNumbers: dedupeSortedNumbers([target.prNumber, ...(target.prNumbers ?? [])]),
        headShas: target.headSha !== undefined ? dedupeSortedStrings([target.headSha]) : [],
      };
    case "pr_review":
    case "pr_comment":
    case "pr_label":
    case "pr_queue":
    case "pr_closed":
      return {
        prNumbers: [target.prNumber],
      };
    case "run":
      return {
        runIds: target.runId !== undefined ? [target.runId] : [],
        headShas: target.headSha !== undefined ? dedupeSortedStrings([target.headSha]) : [],
      };
    case "status":
      return {
        headShas: dedupeSortedStrings([target.headSha ?? target.ref]),
      };
    case "issue":
      return {
        issueNumbers: [target.issueNumber],
      };
    case "deploy":
      return {
        prNumbers: target.prNumber !== undefined ? [target.prNumber] : [],
        headShas: target.headSha !== undefined ? dedupeSortedStrings([target.headSha]) : [],
      };
    case "event":
      return {
        prNumbers: target.prNumber !== undefined ? [target.prNumber] : [],
      };
    case "release":
      return {};
    case "composite":
      return {
        prNumbers: collectCompositePrNumbers(target.expr),
        headShas: collectCompositeHeadShas(target),
      };
  }
}

function buildSnapshotScopeKey(hints: SnapshotTargetHints): string {
  const prs = dedupeSortedNumbers(hints.prNumbers ?? []);
  const shas = dedupeSortedStrings(hints.headShas ?? []);
  const runs = dedupeSortedNumbers(hints.runIds ?? []);
  const issues = dedupeSortedNumbers(hints.issueNumbers ?? []);
  if (prs.length === 0 && shas.length === 0 && runs.length === 0 && issues.length === 0) {
    return "";
  }
  return `pr:${prs.join(",")}|sha:${shas.join(",")}|run:${runs.join(",")}|iss:${issues.join(",")}`;
}

function hasAnySignalForSha(state: RepoState, headSha: string): boolean {
  for (const check of Object.values(state.checkRuns)) {
    if (check.headSha === headSha) {
      return true;
    }
  }
  for (const run of Object.values(state.workflowRuns)) {
    if (run.headSha === headSha) {
      return true;
    }
  }
  for (const status of Object.values(state.commitStatuses)) {
    if (status.headSha === headSha) {
      return true;
    }
  }
  return false;
}

export function needsSnapshotSeeding(state: RepoState, target: WaitTarget): boolean {
  switch (target.kind) {
    case "pr_ready":
    case "pr_ci": {
      const prNumbers = dedupeSortedNumbers([target.prNumber, ...(target.prNumbers ?? [])]);
      for (const prNumber of prNumbers) {
        const pr = dictGet(state.pullRequests, String(prNumber));
        if (pr === undefined || pr.isPlaceholder === true || pr.headSha.length === 0) {
          return true;
        }
        if (pr.state === "OPEN" && !pr.merged) {
          if (!hasAnySignalForSha(state, pr.headSha)) {
            return true;
          }
          if (target.kind === "pr_ready") {
            if (
              target.allowThreads !== true &&
              pr.unresolvedThreadsCount === undefined &&
              Object.keys(pr.threads).length === 0
            ) {
              return true;
            }
            if (target.requireMergeable !== false && pr.mergeable === "UNKNOWN") {
              return true;
            }
          }
        }
      }
      return false;
    }
    case "pr_quiet": {
      const prNumbers = dedupeSortedNumbers([target.prNumber, ...(target.prNumbers ?? [])]);
      for (const prNumber of prNumbers) {
        const pr = dictGet(state.pullRequests, String(prNumber));
        if (pr === undefined || pr.isPlaceholder === true) {
          return true;
        }
      }
      return false;
    }
    case "pr_review": {
      const pr = dictGet(state.pullRequests, String(target.prNumber));
      return pr === undefined || pr.isPlaceholder === true || Object.keys(pr.reviews).length === 0;
    }
    case "pr_comment":
    case "pr_label":
    case "pr_queue":
    case "pr_closed": {
      const pr = dictGet(state.pullRequests, String(target.prNumber));
      return pr === undefined || pr.isPlaceholder === true;
    }
    case "run": {
      if (target.runId !== undefined && dictGet(state.workflowRuns, String(target.runId)) === undefined) {
        return true;
      }
      if (target.headSha !== undefined) {
        const hasRun = Object.values(state.workflowRuns).some((r) => r.headSha === target.headSha);
        if (!hasRun) {
          return true;
        }
      }
      return false;
    }
    case "status": {
      const sha = target.headSha ?? target.ref;
      return !Object.values(state.commitStatuses).some(
        (st) => st.headSha === sha && matchGlob(target.context, st.context),
      );
    }
    case "issue": {
      const issue = dictGet(state.issues, String(target.issueNumber));
      return issue === undefined || issue.isPlaceholder === true;
    }
    case "deploy":
    case "event": {
      if (target.prNumber !== undefined) {
        const pr = dictGet(state.pullRequests, String(target.prNumber));
        return pr === undefined || pr.isPlaceholder === true;
      }
      return false;
    }
    case "release":
      return false;
    case "composite": {
      const leaves = collectLeafNodes(target.expr);
      for (const leaf of leaves) {
        const pr = dictGet(state.pullRequests, String(leaf.prNumber));
        if (pr === undefined || pr.isPlaceholder === true || pr.headSha.length === 0) {
          return true;
        }
        if (pr.state === "OPEN" && !pr.merged) {
          switch (leaf.spec.predicate) {
            case "ci_green":
            case "ci_failed":
            case "ci_complete":
              if (!hasAnySignalForSha(state, pr.headSha)) {
                return true;
              }
              break;
            case "threads_resolved":
            case "threads_open":
              if (
                pr.unresolvedThreadsCount === undefined &&
                Object.keys(pr.threads).length === 0
              ) {
                return true;
              }
              break;
            case "mergeable":
              if (pr.mergeable === "UNKNOWN") {
                return true;
              }
              break;
            case "review_approved":
            case "review_changes_requested":
              if (Object.keys(pr.reviews).length === 0) {
                return true;
              }
              break;
            default:
              break;
          }
        }
      }
      return false;
    }
  }
}

function limitsFromEnv(env: Env): ResolvedPlatformLimits {
  return resolvePlatformLimits({
    RELAY_DEFAULT_MONTHLY_LIMIT: env.RELAY_DEFAULT_MONTHLY_LIMIT,
    WFG_GLOBAL_INGEST_PAUSED: env.WFG_GLOBAL_INGEST_PAUSED,
    WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY: env.WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY,
    WFG_MAX_WEBHOOKS_PER_OWNER_PER_DAY: env.WFG_MAX_WEBHOOKS_PER_OWNER_PER_DAY,
    WFG_MAX_GLOBAL_AUTH_EXCHANGES_PER_DAY: env.WFG_MAX_GLOBAL_AUTH_EXCHANGES_PER_DAY,
    WFG_MAX_GLOBAL_RELAY_DELIVERIES_PER_DAY: env.WFG_MAX_GLOBAL_RELAY_DELIVERIES_PER_DAY,
    WFG_MAX_ACTIVE_DETACHED_WAITS_PER_OWNER: env.WFG_MAX_ACTIVE_DETACHED_WAITS_PER_OWNER,
    WFG_INBOX_RETENTION_HOURS: env.WFG_INBOX_RETENTION_HOURS,
    WFG_MAX_WAKEUP_DELIVERIES_PER_OWNER_PER_DAY:
      env.WFG_MAX_WAKEUP_DELIVERIES_PER_OWNER_PER_DAY,
    WFG_MAX_GLOBAL_WAKEUP_DELIVERIES_PER_DAY:
      env.WFG_MAX_GLOBAL_WAKEUP_DELIVERIES_PER_DAY,
  });
}

function normalizeOwnerSlug(raw: string): string | null {
  const owner = raw.trim().toLowerCase();
  if (
    owner.length === 0 ||
    owner.length > 100 ||
    owner === "." ||
    owner === ".." ||
    !OWNER_SEGMENT_REGEX.test(owner)
  ) {
    return null;
  }
  return owner;
}

function extractOwnerFromRepo(repo: string): string | null {
  const normalized = normalizeRepoSlug(repo);
  if (normalized === null) {
    return null;
  }
  const slashIndex = normalized.indexOf("/");
  return slashIndex > 0 ? normalized.slice(0, slashIndex) : null;
}

export function repoOwnerShard(repo: string): string {
  const owner = extractOwnerFromRepo(repo);
  if (owner === null) {
    throw new Error(`Invalid repository slug: ${repo}`);
  }
  return `owner:${owner}`;
}

function setRecordEntry(
  target: Record<string, readonly number[]>,
  key: string,
  value: readonly number[],
): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    configurable: true,
    writable: true,
  });
}

export async function buildRelayTargetId(
  ownerUserId: number,
  host: string,
  repo: string | undefined,
  installationId: number | undefined,
): Promise<string> {
  const normalizedHost = host.trim().toLowerCase().replace(/\.+$/, "");
  const digest = await sha256Hex(
    JSON.stringify([ownerUserId, normalizedHost, repo ?? null, installationId ?? null]),
  );
  return `relay_${digest}`;
}

const DoWebhookBodySchema = z.object({
  repo: z.string().min(1),
  installationId: z.number().int().positive().optional(),
  quotaAdmitted: z.boolean().optional(),
  nowMs: z.number().int().nonnegative(),
  record: z.custom<NormalizedWebhookRecord>(
    (value) => typeof value === "object" && value !== null && "event" in value && "detail" in value,
  ),
});

const NO_STORE_HEADERS: Readonly<Record<string, string>> = {
  "Cache-Control": "no-store",
  Pragma: "no-cache",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Robots-Tag": "noindex, nofollow",
};

function jsonNoStore(body: unknown, status: number): Response {
  return Response.json(body, {
    status,
    headers: NO_STORE_HEADERS,
  });
}

const DoConnectHeaderSchema = z
  .object({
    socketId: z.string().min(1).max(128),
    principalId: z.string().min(1).max(128),
    keyId: z.string().min(1).max(128),
    ownerLogin: z.string().trim().min(1).max(100).optional(),
    allowedRepos: z.array(z.string().min(1).max(200)).max(200),
    allowedInstallations: z.array(z.number().int().positive()).max(100),
    repoInstallations: z
      .record(z.string(), z.array(z.number().int().positive()))
      .refine((obj) => Object.keys(obj).length <= MAX_SEEDED_REPO_INSTALLATIONS, {
        message: "repoInstallations exceeds maximum allowed entries",
      })
      .optional(),
  })
  .strict();

const StoredStringArraySchema = z.array(z.string());
const StoredPositiveIntArraySchema = z.array(z.number().int().positive());

const DoRevokeKeyBodySchema = z
  .object({
    keyId: z.string().min(1).max(128),
    nowMs: z.number().int().nonnegative().optional(),
  })
  .strict();

const sharedKeyStore: MachineKeyStore = new InMemoryMachineKeyStore();
const sharedInstallationRegistry = new RepoInstallationRegistry();
const sharedOAuthChallenges: OAuthChallengeStore | undefined = undefined;
const sharedRelayChallenges: RelayChallengeStore | undefined = undefined;

function wrapCfWebSocket(ws: WebSocket): HibernatableSocketLike {
  return {
    send(message: string): void {
      ws.send(message);
    },
    close(code?: number, reason?: string): void {
      ws.close(code, reason);
    },
    serializeAttachment(attachment: SocketAttachment): void {
      ws.serializeAttachment(attachment);
    },
    deserializeAttachment(): unknown {
      return ws.deserializeAttachment();
    },
  };
}

export interface RepoHubSqlLike {
  exec(query: string, ...bindings: readonly SqlParam[]): { toArray(): SqlRow[] };
}

export interface RepoHubStorageLike {
  readonly sql: RepoHubSqlLike;
  transactionSync<T>(fn: () => T): T;
  getAlarm(): Promise<number | null>;
  setAlarm(timestampMs: number): Promise<void>;
  deleteAlarm(): Promise<void>;
}

export interface RepoHubContextLike {
  readonly storage: RepoHubStorageLike;
  getWebSockets(): readonly WebSocket[];
  acceptWebSocket(ws: WebSocket): void;
  waitUntil?(promise: Promise<unknown>): void;
}

function adaptRepoHubSql(
  sqlLike: RepoHubSqlLike,
  transactionSync: <T>(fn: () => T) => T,
): SqlStorageAdapter {
  return {
    exec(query: string, ...bindings: readonly SqlParam[]): readonly SqlRow[] {
      return sqlLike.exec(query, ...bindings).toArray();
    },
    transactionSync,
  };
}

export class RepoHubDO implements DurableObject {
  private readonly ctx: RepoHubContextLike;
  private readonly env: Env;
  private readonly core: RepoHubCore;
  private readonly repoStates = new Map<string, RepoState>();
  private readonly socketScopes = new Map<
    string,
    {
      readonly keyId?: string;
      readonly ownerLogin?: string;
      readonly allowedRepos: readonly string[];
      readonly allowedInstallations: readonly number[];
    }
  >();
  private readonly installationRegistry = new RepoInstallationRegistry();
  private readonly nowMs: () => number;
  private readonly injectedSnapshotFetcher: GitHubSnapshotFetcher | undefined;
  private readonly fetchImpl: typeof fetch | undefined;
  private cachedSnapshotFetcher: GitHubSnapshotFetcher | null | undefined = undefined;
  private readonly seedInFlight = new Map<string, Promise<boolean>>();
  private readonly seedQueue = new Map<
    string,
    { readonly repoKey: string; readonly hints: SnapshotTargetHints }
  >();
  private readonly seedCompletedAtMs = new Map<string, number>();
  private readonly seedGenerations = new Map<string, number>();

  public constructor(ctx: RepoHubContextLike, env: Env, options: RepoHubDOOptions = {}) {
    this.ctx = ctx;
    this.env = env;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.injectedSnapshotFetcher = options.snapshotFetcher;
    this.fetchImpl = options.fetchImpl;
    const sql = adaptRepoHubSql(this.ctx.storage.sql, (fn) =>
      this.ctx.storage.transactionSync(fn),
    );
    sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_installations (repo TEXT PRIMARY KEY, installation_id INTEGER NOT NULL)",
    );
    sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_states (repo TEXT PRIMARY KEY, state_json TEXT NOT NULL, updated_at_ms INTEGER NOT NULL)",
    );
    sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_revoked_keys (key_id TEXT PRIMARY KEY, revoked_at_ms INTEGER NOT NULL)",
    );
    sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_socket_scopes (socket_id TEXT PRIMARY KEY, key_id TEXT NOT NULL, allowed_repos_json TEXT NOT NULL, allowed_installations_json TEXT NOT NULL, owner_login TEXT)",
    );
    sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_webhook_quotas (window_kind TEXT PRIMARY KEY, window_id TEXT NOT NULL, count INTEGER NOT NULL)",
    );
    try {
      sql.exec("ALTER TABLE repo_hub_socket_scopes ADD COLUMN owner_login TEXT");
    } catch {
      // Column already exists on migrated Durable Objects.
    }
    const savedInstalls = sql.exec("SELECT repo, installation_id FROM repo_hub_installations");
    for (const row of savedInstalls) {
      const repoVal = row["repo"];
      const instVal = row["installation_id"];
      if (typeof repoVal === "string" && typeof instVal === "number") {
        this.installationRegistry.record(repoVal, instVal);
      }
    }
    const doLimits = limitsFromEnv(this.env);
    const controlPlaneClient =
      this.env.CONTROL_PLANE !== undefined
        ? new RemoteControlPlaneClient(this.env.CONTROL_PLANE.getByName("global"))
        : undefined;
    this.core = new RepoHubCore(
      sql,
      {
        getWebSockets: () => this.ctx.getWebSockets().map(wrapCfWebSocket),
      },
      {
        setAlarm: async (timestampMs: number) => {
          await this.ctx.storage.setAlarm(timestampMs);
        },
        getAlarm: async () => this.ctx.storage.getAlarm(),
        deleteAlarm: async () => {
          await this.ctx.storage.deleteAlarm();
        },
      },
      {
        nowMs: this.nowMs,
        maxActiveDetachedWaitsPerOwner: doLimits.maxActiveDetachedWaitsPerOwner,
        inboxRetentionHours: doLimits.inboxRetentionHours,
        onSocketDetached: (socketId) => {
          this.deleteSocketScope(socketId);
        },
        onInterestArmed: (socketId, _armedIds, interests) => {
          this.scheduleSeedingForArmedInterests(socketId, interests);
        },
        onDetachedWaitArmed: (wait) => {
          this.scheduleSeedTarget(wait.repo.toLowerCase(), wait.target, this.nowMs());
        },
        onDetachedWaitFinished: (waitId) => {
          if (controlPlaneClient !== undefined) {
            const releasePromise = controlPlaneClient
              .releaseActiveWait(waitId)
              .catch(() => undefined);
            this.ctx.waitUntil?.(releasePromise);
          }
        },
        authorizeDetachedWait: (input) => {
          if (this.isKeyRevoked(input.keyId)) {
            return false;
          }
          const syntheticRecord: MachineKeyRecord = {
            id: input.keyId,
            tokenHash: "0".repeat(64),
            prefix: "wfg_000000",
            ownerUserId: input.ownerUserId,
            ownerLogin: "cf",
            allowedRepos: input.allowedRepos,
            allowedInstallations: input.allowedInstallations,
            label: "detached",
            createdAt: "1970-01-01T00:00:00.000Z",
            lastUsedAt: null,
            revoked: false,
            revokedAt: null,
          };
          return authorizeMachineKeyRepo(syntheticRecord, input.repo, this.installationRegistry);
        },
        ...(controlPlaneClient !== undefined
          ? {
              resolveWakeupDestination: async (ownerUserId, destinationId) => {
                const verified = await controlPlaneClient.wakeupDestinations.getInternalVerified(
                  ownerUserId,
                  destinationId,
                );
                if (verified === null) {
                  return null;
                }
                return {
                  url: verified.destination.url,
                  signingSecret: verified.signingSecret,
                };
              },
              admitWakeupDelivery: async (ownerUserId, ts) => {
                const admitted = await controlPlaneClient.admitWakeupDelivery({
                  ownerUserId,
                  ownerDailyLimit: doLimits.maxWakeupDeliveriesPerOwnerPerDay,
                  globalDailyLimit: doLimits.maxGlobalWakeupDeliveriesPerDay,
                  nowMs: ts,
                });
                return {
                  allowed: admitted.allowed,
                  retryAfterSeconds: admitted.retryAfterSeconds,
                  resetAt: admitted.resetAt,
                };
              },
            }
          : {}),
        ...(options.wakeupFetchImpl !== undefined
          ? { wakeupFetchImpl: options.wakeupFetchImpl }
          : options.fetchImpl !== undefined
            ? { wakeupFetchImpl: options.fetchImpl }
            : {}),
        ...(options.wakeupSsrfOptions !== undefined
          ? { wakeupSsrfOptions: options.wakeupSsrfOptions }
          : {}),
        authorizeRepo: (repo, context) => {
          let scope = this.loadSocketScope(context.socketId);
          if (scope === undefined) {
            for (const ws of this.ctx.getWebSockets()) {
              const attachment = parseSocketAttachment(ws.deserializeAttachment());
              if (attachment !== null && attachment.socketId === context.socketId) {
                if (
                  attachment.allowedRepos !== undefined &&
                  attachment.allowedInstallations !== undefined
                ) {
                  scope = {
                    ...(attachment.keyId !== undefined ? { keyId: attachment.keyId } : {}),
                    ...(attachment.ownerLogin !== undefined
                      ? { ownerLogin: attachment.ownerLogin }
                      : {}),
                    allowedRepos: attachment.allowedRepos,
                    allowedInstallations: attachment.allowedInstallations,
                  };
                  this.socketScopes.set(context.socketId, scope);
                }
                break;
              }
            }
          }
          if (scope === undefined || this.isKeyRevoked(scope.keyId)) {
            return false;
          }
          const syntheticRecord: MachineKeyRecord = {
            id: scope.keyId ?? `mk_cf_${context.socketId}`,
            tokenHash: "0".repeat(64),
            prefix: "wfg_000000",
            ownerUserId: 1,
            ownerLogin: scope.ownerLogin ?? "cf",
            allowedRepos: scope.allowedRepos,
            allowedInstallations: scope.allowedInstallations,
            label: "ws",
            createdAt: "1970-01-01T00:00:00.000Z",
            lastUsedAt: null,
            revoked: false,
            revokedAt: null,
          };
          return authorizeMachineKeyRepo(syntheticRecord, repo, this.installationRegistry);
        },
        evaluateWaitTarget: (repo, target, nowMs, context) => {
          const state = this.getOrCreateState(repo);
          const repoKey = repo.toLowerCase();
          if (
            target.kind === "composite" &&
            this.getSnapshotFetcher() !== null &&
            needsSnapshotSeeding(state, target) &&
            !this.hasFreshSeed(repoKey, target, nowMs)
          ) {
            this.scheduleSeedTarget(repoKey, target, nowMs);
            return {
              status: "pending",
              reason: "AWAITING_SNAPSHOT_SEED",
              pendingChecks: [],
              failingChecks: [],
              nextCheckAtMs: nowMs + SEED_RETRY_BACKOFF_MS,
            };
          }
          const evaluation = evaluatePredicate(state, target, nowMs, context);
          if (
            evaluation.status === "terminal" &&
            isPositiveMatchVerdict(evaluation.output.verdict) &&
            this.getSnapshotFetcher() !== null &&
            needsSnapshotSeeding(state, target) &&
            !this.hasFreshSeed(repoKey, target, nowMs)
          ) {
            this.scheduleSeedTarget(repoKey, target, nowMs);
            return {
              status: "pending",
              reason: "AWAITING_SNAPSHOT_SEED",
              pendingChecks: [],
              failingChecks: [],
              nextCheckAtMs: nowMs + SEED_RETRY_BACKOFF_MS,
            };
          }
          return evaluation;
        },
      },
    );
  }

  private getSnapshotFetcher(): GitHubSnapshotFetcher | null {
    if (this.injectedSnapshotFetcher !== undefined) {
      return this.injectedSnapshotFetcher;
    }
    if (this.cachedSnapshotFetcher !== undefined) {
      return this.cachedSnapshotFetcher;
    }
    const privateKeyPem = this.env.GITHUB_APP_PRIVATE_KEY?.trim() ?? "";
    if (privateKeyPem.length === 0) {
      this.cachedSnapshotFetcher = null;
      return null;
    }
    const appIdRaw = this.env.GITHUB_APP_ID?.trim() ?? "";
    const clientIdRaw = this.env.GITHUB_CLIENT_ID?.trim() ?? "";
    const appId =
      appIdRaw.length > 0
        ? appIdRaw
        : clientIdRaw.length > 0
          ? clientIdRaw
          : DEFAULT_GITHUB_CLIENT_ID;
    const apiBaseUrl = this.env.GITHUB_API_BASE_URL?.trim() ?? "";
    const allowLoopbackHttp = this.env.WFG_ALLOW_LOOPBACK_GITHUB === "true";
    try {
      const installationClient = createGitHubAppInstallationClient({
        appId,
        privateKeyPem,
        ...(apiBaseUrl.length > 0 ? { apiBaseUrl } : {}),
        allowLoopbackHttp,
        ...(this.fetchImpl !== undefined ? { fetchImpl: this.fetchImpl } : {}),
        nowMs: this.nowMs,
        onInstallationResolved: (resolvedRepo, resolvedId) => {
          this.persistInstallation(resolvedRepo, resolvedId);
        },
      });
      this.cachedSnapshotFetcher = createGitHubSnapshotFetcher({
        installationClient,
        ...(apiBaseUrl.length > 0 ? { apiBaseUrl } : {}),
        allowLoopbackHttp,
        ...(this.fetchImpl !== undefined ? { fetchImpl: this.fetchImpl } : {}),
        nowMs: this.nowMs,
      });
    } catch {
      this.cachedSnapshotFetcher = null;
    }
    return this.cachedSnapshotFetcher;
  }

  private hasFreshSeed(repoKey: string, target: WaitTarget, nowMs: number): boolean {
    const scopeKey = buildSnapshotScopeKey(extractSnapshotHints(target));
    if (scopeKey.length === 0) {
      return true;
    }
    const cacheKey = `${repoKey}::${scopeKey}`;
    const lastCompleted = this.seedCompletedAtMs.get(cacheKey);
    return lastCompleted !== undefined && nowMs - lastCompleted < SEED_CACHE_TTL_MS;
  }

  private recordSeedCompleted(cacheKey: string, completedAtMs: number): void {
    if (this.seedCompletedAtMs.has(cacheKey)) {
      this.seedCompletedAtMs.delete(cacheKey);
    } else {
      while (this.seedCompletedAtMs.size >= MAX_SEED_CACHE_ENTRIES) {
        const oldestKey = this.seedCompletedAtMs.keys().next().value;
        if (oldestKey === undefined) {
          break;
        }
        this.seedCompletedAtMs.delete(oldestKey);
      }
    }
    this.seedCompletedAtMs.set(cacheKey, completedAtMs);
  }

  private invalidateSeedCacheForRepo(repoKey: string): void {
    this.seedGenerations.set(repoKey, (this.seedGenerations.get(repoKey) ?? 0) + 1);
    const prefix = `${repoKey}::`;
    for (const cacheKey of Array.from(this.seedCompletedAtMs.keys())) {
      if (cacheKey.startsWith(prefix)) {
        this.seedCompletedAtMs.delete(cacheKey);
      }
    }
    this.core.invalidateSnapshot(repoKey);
  }

  private launchSeedTask(
    fetcher: GitHubSnapshotFetcher,
    cacheKey: string,
    repoKey: string,
    hints: SnapshotTargetHints,
  ): Promise<boolean> {
    const generation = this.seedGenerations.get(repoKey) ?? 0;
    const installationId = this.installationRegistry.get(repoKey);
    const fetchHints: SnapshotTargetHints =
      installationId !== undefined ? { ...hints, installationId } : hints;
    const seedPromise = (async (): Promise<boolean> => {
      const snapshot = await fetcher.fetchSnapshot(repoKey, fetchHints);
      const merged = mergeRepoSnapshot(this.getOrCreateState(repoKey), snapshot);
      const doneNowMs = this.nowMs();
      this.persistState(merged, doneNowMs);
      if ((this.seedGenerations.get(repoKey) ?? 0) === generation) {
        this.recordSeedCompleted(cacheKey, doneNowMs);
      }
      await this.core.reevaluateRepo(repoKey, doneNowMs);
      return true;
    })()
      .catch(() => false)
      .finally(() => {
        if (this.seedInFlight.get(cacheKey) === seedPromise) {
          this.seedInFlight.delete(cacheKey);
        }
        this.drainSeedQueue();
      });
    this.seedInFlight.set(cacheKey, seedPromise);
    this.ctx.waitUntil?.(seedPromise);
    return seedPromise;
  }

  private drainSeedQueue(): void {
    const fetcher = this.getSnapshotFetcher();
    if (fetcher === null) {
      this.seedQueue.clear();
      return;
    }
    while (this.seedInFlight.size < MAX_CONCURRENT_SEEDS_PER_HUB && this.seedQueue.size > 0) {
      const firstEntry = this.seedQueue.entries().next().value;
      if (firstEntry === undefined) {
        break;
      }
      const [cacheKey, queued] = firstEntry;
      this.seedQueue.delete(cacheKey);
      if (this.seedInFlight.has(cacheKey)) {
        continue;
      }
      const lastCompleted = this.seedCompletedAtMs.get(cacheKey);
      if (lastCompleted !== undefined && this.nowMs() - lastCompleted < SEED_CACHE_TTL_MS) {
        continue;
      }
      this.launchSeedTask(fetcher, cacheKey, queued.repoKey, queued.hints);
    }
  }

  private scheduleSeedTarget(repoKey: string, target: WaitTarget, nowMs: number): void {
    const fetcher = this.getSnapshotFetcher();
    if (fetcher === null) {
      return;
    }
    const hints = extractSnapshotHints(target);
    const scopeKey = buildSnapshotScopeKey(hints);
    if (scopeKey.length === 0) {
      return;
    }
    const cacheKey = `${repoKey}::${scopeKey}`;
    if (this.seedInFlight.has(cacheKey) || this.seedQueue.has(cacheKey)) {
      return;
    }
    const lastCompleted = this.seedCompletedAtMs.get(cacheKey);
    if (lastCompleted !== undefined && nowMs - lastCompleted < SEED_CACHE_TTL_MS) {
      return;
    }
    if (this.seedInFlight.size >= MAX_CONCURRENT_SEEDS_PER_HUB) {
      if (this.seedQueue.size < MAX_SEED_CACHE_ENTRIES) {
        this.seedQueue.set(cacheKey, { repoKey, hints });
      }
      return;
    }
    this.launchSeedTask(fetcher, cacheKey, repoKey, hints);
  }

  private scheduleSeedingForArmedInterests(
    socketId: string,
    interests: readonly Interest[],
  ): void {
    if (this.getSnapshotFetcher() === null) {
      return;
    }
    const now = this.nowMs();
    for (const interest of interests) {
      if (interest.waitTarget === undefined) {
        continue;
      }
      if (!this.core.hasActiveInterest(socketId, interest.id)) {
        continue;
      }
      const repoKey = interest.repo.toLowerCase();
      const currentState = this.getOrCreateState(repoKey);
      if (!needsSnapshotSeeding(currentState, interest.waitTarget)) {
        continue;
      }
      this.scheduleSeedTarget(repoKey, interest.waitTarget, now);
    }
  }

  private persistSocketScope(
    socketId: string,
    scope: {
      readonly keyId: string;
      readonly ownerLogin?: string;
      readonly allowedRepos: readonly string[];
      readonly allowedInstallations: readonly number[];
    },
  ): void {
    this.socketScopes.set(socketId, scope);
    this.ctx.storage.sql.exec(
      "INSERT INTO repo_hub_socket_scopes (socket_id, key_id, allowed_repos_json, allowed_installations_json, owner_login) VALUES (?, ?, ?, ?, ?) ON CONFLICT(socket_id) DO UPDATE SET key_id = excluded.key_id, allowed_repos_json = excluded.allowed_repos_json, allowed_installations_json = excluded.allowed_installations_json, owner_login = excluded.owner_login",
      socketId,
      scope.keyId,
      JSON.stringify(scope.allowedRepos),
      JSON.stringify(scope.allowedInstallations),
      scope.ownerLogin ?? null,
    );
  }

  private loadSocketScope(
    socketId: string,
  ):
    | {
        readonly keyId?: string;
        readonly ownerLogin?: string;
        readonly allowedRepos: readonly string[];
        readonly allowedInstallations: readonly number[];
      }
    | undefined {
    const cached = this.socketScopes.get(socketId);
    if (cached !== undefined) {
      return cached;
    }
    const rows = this.ctx.storage.sql
      .exec(
        "SELECT key_id, allowed_repos_json, allowed_installations_json, owner_login FROM repo_hub_socket_scopes WHERE socket_id = ?",
        socketId,
      )
      .toArray();
    const row = rows[0];
    if (row === undefined) {
      return undefined;
    }
    const keyId = row["key_id"];
    const reposRaw = row["allowed_repos_json"];
    const installsRaw = row["allowed_installations_json"];
    const ownerLoginRaw = row["owner_login"];
    if (typeof keyId !== "string" || typeof reposRaw !== "string" || typeof installsRaw !== "string") {
      return undefined;
    }
    try {
      const reposParsed = StoredStringArraySchema.safeParse(JSON.parse(reposRaw));
      const installsParsed = StoredPositiveIntArraySchema.safeParse(JSON.parse(installsRaw));
      if (!reposParsed.success || !installsParsed.success) {
        return undefined;
      }
      const ownerLogin =
        typeof ownerLoginRaw === "string" && ownerLoginRaw.length > 0
          ? ownerLoginRaw
          : undefined;
      const scope = {
        keyId,
        ...(ownerLogin !== undefined ? { ownerLogin } : {}),
        allowedRepos: reposParsed.data,
        allowedInstallations: installsParsed.data,
      };
      this.socketScopes.set(socketId, scope);
      return scope;
    } catch {
      return undefined;
    }
  }

  private deleteSocketScope(socketId: string): void {
    this.socketScopes.delete(socketId);
    this.ctx.storage.sql.exec("DELETE FROM repo_hub_socket_scopes WHERE socket_id = ?", socketId);
  }

  private isKeyRevoked(keyId: string | undefined): boolean {
    if (keyId === undefined) {
      return false;
    }
    const rows = this.ctx.storage.sql
      .exec("SELECT 1 AS revoked FROM repo_hub_revoked_keys WHERE key_id = ? LIMIT 1", keyId)
      .toArray();
    return rows.length > 0;
  }

  private consumeWebhookQuota(
    nowMs: number,
  ):
    | { readonly allowed: true }
    | { readonly allowed: false; readonly scope: "minute" | "day"; readonly retryAfterSeconds: number } {
    const limits = limitsFromEnv(this.env);
    const minuteWindow = computeUtcWindow("utc_minute", nowMs);
    const dayWindow = computeUtcWindow("utc_day", nowMs);

    return this.ctx.storage.transactionSync(() => {
      const readCount = (windowKind: "minute" | "day", windowId: string): number => {
        const rows = this.ctx.storage.sql
          .exec(
            "SELECT window_id, count FROM repo_hub_webhook_quotas WHERE window_kind = ?",
            windowKind,
          )
          .toArray();
        const row = rows[0];
        if (row === undefined || row["window_id"] !== windowId) {
          return 0;
        }
        const raw = row["count"];
        return typeof raw === "number" && Number.isFinite(raw) ? raw : 0;
      };

      const minuteCount = readCount("minute", minuteWindow.windowId);
      if (minuteCount >= limits.maxWebhookBurstPerOwnerPerMinute) {
        return {
          allowed: false,
          scope: "minute",
          retryAfterSeconds: minuteWindow.retryAfterSeconds,
        };
      }

      const dayCount = readCount("day", dayWindow.windowId);
      if (dayCount >= limits.maxWebhooksPerOwnerPerDay) {
        return {
          allowed: false,
          scope: "day",
          retryAfterSeconds: dayWindow.retryAfterSeconds,
        };
      }

      this.ctx.storage.sql.exec(
        "INSERT INTO repo_hub_webhook_quotas (window_kind, window_id, count) VALUES (?, ?, ?) ON CONFLICT(window_kind) DO UPDATE SET window_id = excluded.window_id, count = excluded.count",
        "minute",
        minuteWindow.windowId,
        minuteCount + 1,
      );
      this.ctx.storage.sql.exec(
        "INSERT INTO repo_hub_webhook_quotas (window_kind, window_id, count) VALUES (?, ?, ?) ON CONFLICT(window_kind) DO UPDATE SET window_id = excluded.window_id, count = excluded.count",
        "day",
        dayWindow.windowId,
        dayCount + 1,
      );
      return { allowed: true };
    });
  }

  private persistInstallation(repo: string, installationId: number): void {
    const key = normalizeRepoSlug(repo);
    if (key === null || !Number.isSafeInteger(installationId) || installationId <= 0) {
      return;
    }
    if (this.installationRegistry.get(key) === installationId) {
      return;
    }
    this.installationRegistry.record(key, installationId);
    this.ctx.storage.sql.exec(
      "INSERT INTO repo_hub_installations (repo, installation_id) VALUES (?, ?) ON CONFLICT(repo) DO UPDATE SET installation_id = excluded.installation_id",
      key,
      installationId,
    );
  }

  private seedInstallation(repo: string, installationId: number): void {
    const key = normalizeRepoSlug(repo);
    if (key === null || !Number.isSafeInteger(installationId) || installationId <= 0) {
      return;
    }
    if (this.installationRegistry.get(key) !== undefined) {
      return;
    }
    this.installationRegistry.record(key, installationId);
    this.ctx.storage.sql.exec(
      "INSERT OR IGNORE INTO repo_hub_installations (repo, installation_id) VALUES (?, ?)",
      key,
      installationId,
    );
  }

  private persistState(state: RepoState, nowMs: number): void {
    const key = state.repo.toLowerCase();
    const warmEvents = state.events.slice(-DEFAULT_MAX_EVENTS);
    const multiMarkerEvents = warmEvents.filter((entry) => entry.markers.length > 1);
    const compacted = compactRepoStateForStorage({
      ...state,
      events: multiMarkerEvents,
    });
    this.repoStates.set(key, {
      ...compacted.state,
      events: warmEvents,
    });
    this.ctx.storage.sql.exec(
      "INSERT INTO repo_hub_states (repo, state_json, updated_at_ms) VALUES (?, ?, ?) ON CONFLICT(repo) DO UPDATE SET state_json = excluded.state_json, updated_at_ms = excluded.updated_at_ms",
      key,
      compacted.json,
      nowMs,
    );
  }

  private rehydrateEventsFromRingBuffer(
    repoKey: string,
    persistedEvents: readonly RecordedEventEntry[],
  ): readonly RecordedEventEntry[] {
    const bySeq = new Map<number, RecordedEventEntry>();
    const ingestRow = (row: SqlRow): void => {
      const payloadJson = row["payload_json"];
      if (typeof payloadJson !== "string") {
        return;
      }
      try {
        const parsedEvt = WfgEventSchema.safeParse(JSON.parse(payloadJson));
        if (!parsedEvt.success) {
          return;
        }
        const evt = parsedEvt.data;
        if (evt.repo.toLowerCase() !== repoKey) {
          return;
        }
        bySeq.set(evt.seq, {
          seq: evt.seq,
          deliveryId: evt.deliveryId,
          event: evt.event,
          ...(evt.action !== undefined ? { action: evt.action } : {}),
          receivedAt: evt.receivedAt,
          prNumbers: [...evt.prNumbers],
          ...(evt.headSha !== undefined ? { headSha: evt.headSha } : {}),
          ...(evt.actor !== undefined ? { actor: evt.actor } : {}),
          actorIsBot: evt.actorIsBot,
          ...(evt.marker !== undefined ? { marker: evt.marker } : {}),
          markers: evt.marker !== undefined ? [evt.marker] : [],
          ...(evt.url !== undefined ? { url: evt.url } : {}),
        });
      } catch {
        // Ignore malformed event row.
      }
    };

    const indexedRows = this.ctx.storage.sql
      .exec(
        "SELECT payload_json FROM repo_hub_events WHERE repo = ? ORDER BY seq DESC LIMIT ?",
        repoKey,
        DEFAULT_MAX_EVENTS,
      )
      .toArray();
    for (const row of indexedRows) {
      ingestRow(row);
    }

    if (bySeq.size < DEFAULT_MAX_EVENTS) {
      const legacyRows = this.ctx.storage.sql
        .exec("SELECT payload_json FROM repo_hub_events WHERE repo IS NULL ORDER BY seq DESC")
        .toArray();
      for (const row of legacyRows) {
        if (bySeq.size >= DEFAULT_MAX_EVENTS) {
          break;
        }
        ingestRow(row);
      }
    }

    for (const entry of persistedEvents) {
      bySeq.set(entry.seq, entry);
    }
    const merged = Array.from(bySeq.values()).sort((a, b) => a.seq - b.seq);
    return merged.length <= DEFAULT_MAX_EVENTS
      ? merged
      : merged.slice(merged.length - DEFAULT_MAX_EVENTS);
  }

  private getOrCreateState(repo: string): RepoState {
    const key = repo.toLowerCase();
    const existing = this.repoStates.get(key);
    if (existing !== undefined) {
      return existing;
    }
    const rows = this.ctx.storage.sql
      .exec("SELECT state_json FROM repo_hub_states WHERE repo = ?", key)
      .toArray();
    const rawJson = rows[0]?.["state_json"];
    if (typeof rawJson === "string") {
      try {
        const decoded: unknown = JSON.parse(rawJson);
        const parsed = parseRepoState(decoded);
        if (parsed !== null && parsed.repo.toLowerCase() === key) {
          const rehydrated: RepoState = {
            ...parsed,
            events: this.rehydrateEventsFromRingBuffer(key, parsed.events),
          };
          this.repoStates.set(key, rehydrated);
          return rehydrated;
        }
      } catch {
        // Fall through to fresh state on corrupted row.
      }
    }
    const created = createRepoState(key);
    this.repoStates.set(key, created);
    return created;
  }

  public async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/internal/webhook" && request.method === "POST") {
      let rawBody: unknown;
      try {
        rawBody = await request.json();
      } catch {
        return Response.json({ error: "invalid_json" }, { status: 400 });
      }
      const parsed = DoWebhookBodySchema.safeParse(rawBody);
      if (!parsed.success) {
        return Response.json({ error: "invalid_webhook_dispatch" }, { status: 400 });
      }
      if (parsed.data.quotaAdmitted !== true) {
        const quotaCheck = this.consumeWebhookQuota(parsed.data.nowMs);
        if (!quotaCheck.allowed) {
          return Response.json(
            {
              error: "owner_webhook_quota_exceeded",
              scope: quotaCheck.scope,
              retryAfterSeconds: quotaCheck.retryAfterSeconds,
            },
            {
              status: 429,
              headers: {
                "Retry-After": String(quotaCheck.retryAfterSeconds),
                "Cache-Control": "no-store",
              },
            },
          );
        }
      }
      const key = parsed.data.repo.toLowerCase();
      this.invalidateSeedCacheForRepo(key);
      if (parsed.data.installationId !== undefined) {
        this.persistInstallation(key, parsed.data.installationId);
      }
      const prevState = this.getOrCreateState(key);
      const deliveryId = parsed.data.record.event.deliveryId;
      const isDuplicate =
        prevState.seenDeliveryIds.includes(deliveryId) ||
        this.core.ringBuffer.hasDelivery(deliveryId);
      const forcedSeq = isDuplicate ? undefined : this.core.ringBuffer.getLatestSeq() + 1;
      const nextState = isDuplicate
        ? prevState
        : applyWebhookEvent(
            prevState,
            parsed.data.record,
            forcedSeq !== undefined ? { forcedSeq } : undefined,
          );
      if (nextState !== prevState) {
        this.repoStates.set(key, nextState);
      }
      let outcome: Awaited<ReturnType<RepoHubCore["ingestEvent"]>>;
      try {
        outcome = await this.core.ingestEvent(
          toHubIncomingEvent(parsed.data.record),
          parsed.data.nowMs,
        );
      } catch (err: unknown) {
        if (nextState !== prevState && this.repoStates.get(key) === nextState) {
          this.repoStates.set(key, prevState);
        }
        throw err;
      }
      if (nextState !== prevState && !outcome.appendResult.deduplicated) {
        if (this.repoStates.get(key) === nextState) {
          this.persistState(nextState, parsed.data.nowMs);
        }
      } else if (outcome.appendResult.deduplicated && nextState !== prevState) {
        if (this.repoStates.get(key) === nextState) {
          this.repoStates.set(key, prevState);
        }
      }
      const result: WebhookDispatchResult = {
        seq: outcome.appendResult.event.seq,
        cursor: outcome.appendResult.cursor,
        deduplicated: outcome.appendResult.deduplicated,
      };
      return Response.json(result, { status: 200 });
    }

    if (url.pathname === "/internal/revoke-key" && request.method === "POST") {
      let rawBody: unknown;
      try {
        rawBody = await request.json();
      } catch {
        return Response.json({ error: "invalid_json" }, { status: 400 });
      }
      const parsed = DoRevokeKeyBodySchema.safeParse(rawBody);
      if (!parsed.success) {
        return Response.json({ error: "invalid_revoke_key" }, { status: 400 });
      }
      const nowMs = parsed.data.nowMs ?? this.nowMs();
      const cutoffMs = Math.max(0, nowMs - REVOKED_KEY_RETENTION_MS);
      this.ctx.storage.sql.exec(
        "DELETE FROM repo_hub_revoked_keys WHERE revoked_at_ms < ?",
        cutoffMs,
      );
      this.ctx.storage.sql.exec(
        "INSERT INTO repo_hub_revoked_keys (key_id, revoked_at_ms) VALUES (?, ?) ON CONFLICT(key_id) DO UPDATE SET revoked_at_ms = excluded.revoked_at_ms",
        parsed.data.keyId,
        nowMs,
      );
      this.core.revokeKeyDetachedWaits(parsed.data.keyId);
      let closedSockets = 0;
      for (const ws of this.ctx.getWebSockets()) {
        const attachment = parseSocketAttachment(ws.deserializeAttachment());
        if (attachment !== null && attachment.keyId === parsed.data.keyId) {
          this.deleteSocketScope(attachment.socketId);
          this.core.detachSocket(attachment.socketId);
          try {
            ws.close(1008, "key_revoked");
          } catch {
            // already closed
          }
          closedSockets += 1;
        }
      }
      return Response.json({ ok: true, closedSockets }, { status: 200 });
    }

    if (url.pathname === "/internal/waits/lookup-intent" && request.method === "GET") {
      const ownerUserId = Number(url.searchParams.get("ownerUserId"));
      const repo = url.searchParams.get("repo");
      const clientIntentId = url.searchParams.get("clientIntentId");
      if (
        !Number.isSafeInteger(ownerUserId) ||
        ownerUserId <= 0 ||
        repo === null ||
        clientIntentId === null ||
        clientIntentId.length === 0
      ) {
        return Response.json({ error: "invalid_request" }, { status: 400 });
      }
      const existing = this.core.lookupDetachedWaitByIntent(
        ownerUserId,
        repo,
        clientIntentId,
        this.nowMs(),
      );
      return Response.json(
        { found: existing !== null, ...(existing !== null ? existing : {}) },
        { status: 200 },
      );
    }

    if (url.pathname === "/internal/waits") {
      if (request.method === "POST") {
        let rawBody: unknown;
        try {
          rawBody = await request.json();
        } catch {
          return Response.json({ error: "invalid_json" }, { status: 400 });
        }
        const parsed = z
          .object({
            waitId: z.string().min(1).max(128).optional(),
            ownerUserId: z.number().int().positive(),
            keyId: z.string().min(1).max(128),
            repo: z.string().min(3).max(200),
            target: WaitTargetSchema,
            timeoutSeconds: z.number().int().positive().max(MAX_DETACHED_WAIT_TIMEOUT_SECONDS),
            clientIntentId: z.string().min(1).max(128).optional(),
            label: z.string().min(1).max(200).optional(),
            destinationId: z.string().min(1).max(128).optional(),
            allowedRepos: z.array(z.string()),
            allowedInstallations: z.array(z.number().int().positive()),
            installationIds: z.array(z.number().int().positive()).max(50).optional(),
            nowMs: z.number().int().nonnegative().optional(),
          })
          .strict()
          .safeParse(rawBody);
        if (!parsed.success) {
          return Response.json({ error: "invalid_request" }, { status: 400 });
        }
        if (parsed.data.installationIds !== undefined) {
          for (const instId of parsed.data.installationIds) {
            this.seedInstallation(parsed.data.repo, instId);
          }
        }
        const result = await this.core.registerDetachedWait(
          {
            ...(parsed.data.waitId !== undefined ? { waitId: parsed.data.waitId } : {}),
            ownerUserId: parsed.data.ownerUserId,
            keyId: parsed.data.keyId,
            repo: parsed.data.repo,
            target: parsed.data.target,
            timeoutSeconds: parsed.data.timeoutSeconds,
            ...(parsed.data.clientIntentId !== undefined
              ? { clientIntentId: parsed.data.clientIntentId }
              : {}),
            ...(parsed.data.label !== undefined ? { label: parsed.data.label } : {}),
            ...(parsed.data.destinationId !== undefined
              ? { destinationId: parsed.data.destinationId }
              : {}),
            allowedRepos: parsed.data.allowedRepos,
            allowedInstallations: parsed.data.allowedInstallations,
          },
          parsed.data.nowMs ?? this.nowMs(),
        );
        const status = result.ok ? 200 : result.error === "repo_forbidden" ? 403 : 429;
        return Response.json(result, { status });
      }
      if (request.method === "GET") {
        const ownerUserId = Number(url.searchParams.get("ownerUserId"));
        const repo = url.searchParams.get("repo");
        const statusRaw = url.searchParams.get("status") ?? "all";
        const parsedStatus = z
          .enum(["active", "completed", "cancelled", "all"])
          .safeParse(statusRaw);
        if (
          !Number.isSafeInteger(ownerUserId) ||
          ownerUserId <= 0 ||
          repo === null ||
          !parsedStatus.success
        ) {
          return Response.json({ error: "invalid_request" }, { status: 400 });
        }
        const waits = this.core.listDetachedWaits(
          ownerUserId,
          repo,
          parsedStatus.data,
          this.nowMs(),
        );
        return Response.json({ waits }, { status: 200 });
      }
      if (request.method === "DELETE") {
        let rawBody: unknown;
        try {
          rawBody = await request.json();
        } catch {
          return Response.json({ error: "invalid_json" }, { status: 400 });
        }
        const parsed = z
          .object({
            ownerUserId: z.number().int().positive(),
            repo: z.string().min(3).max(200),
            waitId: z.string().min(1).max(128),
            nowMs: z.number().int().nonnegative().optional(),
          })
          .strict()
          .safeParse(rawBody);
        if (!parsed.success) {
          return Response.json({ error: "invalid_request" }, { status: 400 });
        }
        const wait = await this.core.cancelDetachedWait(
          parsed.data.ownerUserId,
          parsed.data.repo,
          parsed.data.waitId,
          parsed.data.nowMs ?? this.nowMs(),
        );
        return Response.json({ wait }, { status: 200 });
      }
      return Response.json({ error: "method_not_allowed" }, { status: 405 });
    }

    if (url.pathname === "/internal/inbox") {
      if (request.method === "GET") {
        const ownerUserId = Number(url.searchParams.get("ownerUserId"));
        const repo = url.searchParams.get("repo");
        const includeAcked = url.searchParams.get("includeAcked") === "true";
        if (!Number.isSafeInteger(ownerUserId) || ownerUserId <= 0 || repo === null) {
          return Response.json({ error: "invalid_request" }, { status: 400 });
        }
        const items = this.core.listInboxItems(
          ownerUserId,
          repo,
          includeAcked,
          this.nowMs(),
        );
        return Response.json({ items }, { status: 200 });
      }
      if (request.method === "POST") {
        let rawBody: unknown;
        try {
          rawBody = await request.json();
        } catch {
          return Response.json({ error: "invalid_json" }, { status: 400 });
        }
        const parsed = z
          .discriminatedUnion("action", [
            z
              .object({
                action: z.literal("claim"),
                ownerUserId: z.number().int().positive(),
                repo: z.string().min(3).max(200),
                consumerId: z.string().min(1).max(128),
                leaseSeconds: z.number().int().min(15).max(600),
                maxItems: z.number().int().min(1).max(20),
                waitId: z.string().min(1).max(128).optional(),
                nowMs: z.number().int().nonnegative().optional(),
              })
              .strict(),
            z
              .object({
                action: z.literal("ack"),
                ownerUserId: z.number().int().positive(),
                repo: z.string().min(3).max(200),
                inboxId: z.string().min(1).max(128),
                leaseGeneration: z.number().int().positive(),
                nowMs: z.number().int().nonnegative().optional(),
              })
              .strict(),
          ])
          .safeParse(rawBody);
        if (!parsed.success) {
          return Response.json({ error: "invalid_request" }, { status: 400 });
        }
        if (parsed.data.action === "claim") {
          const items = this.core.claimInboxItems(
            {
              ownerUserId: parsed.data.ownerUserId,
              repo: parsed.data.repo,
              consumerId: parsed.data.consumerId,
              leaseSeconds: parsed.data.leaseSeconds,
              maxItems: parsed.data.maxItems,
              ...(parsed.data.waitId !== undefined ? { waitId: parsed.data.waitId } : {}),
            },
            parsed.data.nowMs ?? this.nowMs(),
          );
          return Response.json({ items }, { status: 200 });
        }
        const ackResult = this.core.ackInboxItem(
          {
            ownerUserId: parsed.data.ownerUserId,
            repo: parsed.data.repo,
            inboxId: parsed.data.inboxId,
            leaseGeneration: parsed.data.leaseGeneration,
          },
          parsed.data.nowMs ?? this.nowMs(),
        );
        return Response.json(ackResult, { status: 200 });
      }
      return Response.json({ error: "method_not_allowed" }, { status: 405 });
    }

    if (url.pathname === "/internal/state" && request.method === "GET") {
      const repo = url.searchParams.get("repo");
      if (repo === null || repo.length === 0) {
        return Response.json({ error: "invalid_repo" }, { status: 400 });
      }
      const parsedExplain = parseStateExplainQueryParams(url.searchParams);
      if (!parsedExplain.ok) {
        return Response.json({ error: parsedExplain.error }, { status: 400 });
      }
      let target: WaitTarget | undefined;
      const rawTarget = url.searchParams.get("target");
      if (rawTarget !== null) {
        let decoded: unknown;
        try {
          decoded = JSON.parse(rawTarget);
        } catch {
          return Response.json({ error: "invalid_target" }, { status: 400 });
        }
        const parsedTarget = WaitTargetSchema.safeParse(decoded);
        if (!parsedTarget.success) {
          return Response.json({ error: "invalid_target" }, { status: 400 });
        }
        target = parsedTarget.data;
      }

      const key = repo.toLowerCase();
      const nowMs = this.nowMs();
      let state = this.getOrCreateState(key);
      let seeded = false;
      const explain = parsedExplain.explain;

      if (explain?.prNumber !== undefined) {
        const explainTarget: WaitTarget = {
          kind: "pr_ready",
          prNumber: explain.prNumber,
          ...(explain.headSha !== undefined ? { headSha: explain.headSha } : {}),
          ...(explain.ignore !== undefined && explain.ignore.length > 0
            ? { ignore: [...explain.ignore] }
            : {}),
          ...(explain.quiet !== undefined && explain.quiet.length > 0
            ? { quiet: [...explain.quiet] }
            : {}),
        };
        const fetcher = this.getSnapshotFetcher();
        if (
          fetcher !== null &&
          needsSnapshotSeeding(state, explainTarget) &&
          !this.hasFreshSeed(key, explainTarget, nowMs)
        ) {
          const hints = extractSnapshotHints(explainTarget);
          const scopeKey = buildSnapshotScopeKey(hints);
          const cacheKey = `${key}::${scopeKey}`;
          const existingSeed = this.seedInFlight.get(cacheKey);
          if (existingSeed !== undefined) {
            seeded = await existingSeed;
            state = this.getOrCreateState(key);
          } else if (
            scopeKey.length > 0 &&
            this.seedInFlight.size < MAX_CONCURRENT_SEEDS_PER_HUB
          ) {
            this.seedQueue.delete(cacheKey);
            seeded = await this.launchSeedTask(fetcher, cacheKey, key, hints);
            state = this.getOrCreateState(key);
          } else {
            seeded = false;
          }
        }
      }

      const evalNowMs = this.nowMs();
      const seq = this.core.ringBuffer.getLatestSeq();
      const cursor = this.core.ringBuffer.getLatestCursor();
      const stateSummary = summarizeRepoState(state);
      const evaluation =
        target !== undefined ? evaluatePredicate(state, target, evalNowMs) : undefined;
      const pr =
        explain?.prNumber !== undefined
          ? explainPullRequest(
              state,
              explain.prNumber,
              {
                ...(explain.headSha !== undefined ? { headSha: explain.headSha } : {}),
                ...(explain.ignore !== undefined ? { ignore: explain.ignore } : {}),
                ...(explain.quiet !== undefined ? { quiet: explain.quiet } : {}),
              },
              evalNowMs,
            )
          : undefined;
      const payload: RepoStateQueryResult = {
        repo: key,
        seq,
        cursor,
        stateSummary,
        ...(evaluation !== undefined ? { evaluation } : {}),
        ...(pr !== undefined ? { pr, seeded } : {}),
      };
      return Response.json(payload, { status: 200 });
    }

    if (url.pathname === "/internal/connect" && request.method === "GET") {
      const metaRaw = request.headers.get("X-Wfg-Socket-Scope");
      if (metaRaw === null) {
        return jsonNoStore({ error: "missing_socket_scope" }, 400);
      }
      let metaJson: unknown;
      try {
        metaJson = JSON.parse(metaRaw);
      } catch {
        return jsonNoStore({ error: "invalid_socket_scope" }, 400);
      }
      const parsedMeta = DoConnectHeaderSchema.safeParse(metaJson);
      if (!parsedMeta.success) {
        return jsonNoStore({ error: "invalid_socket_scope" }, 400);
      }
      if (this.isKeyRevoked(parsedMeta.data.keyId)) {
        return jsonNoStore({ error: "key_revoked" }, 403);
      }
      const capacity = this.core.checkSocketCapacity(parsedMeta.data.keyId, this.nowMs());
      if (!capacity.allowed) {
        return jsonNoStore(
          { error: "socket_limit_exceeded", scope: capacity.scope },
          429,
        );
      }

      const pair = new WebSocketPair();
      const client = pair[0];
      const server = pair[1];
      this.ctx.acceptWebSocket(server);
      if (parsedMeta.data.repoInstallations !== undefined) {
        for (const [repoKey, instIds] of Object.entries(parsedMeta.data.repoInstallations)) {
          for (const instId of instIds) {
            this.seedInstallation(repoKey, instId);
          }
        }
      }
      this.persistSocketScope(parsedMeta.data.socketId, {
        keyId: parsedMeta.data.keyId,
        ...(parsedMeta.data.ownerLogin !== undefined
          ? { ownerLogin: parsedMeta.data.ownerLogin }
          : {}),
        allowedRepos: parsedMeta.data.allowedRepos,
        allowedInstallations: parsedMeta.data.allowedInstallations,
      });
      await this.core.attachSocket(wrapCfWebSocket(server), {
        socketId: parsedMeta.data.socketId,
        principalId: parsedMeta.data.principalId,
        keyId: parsedMeta.data.keyId,
        ...(parsedMeta.data.ownerLogin !== undefined
          ? { ownerLogin: parsedMeta.data.ownerLogin }
          : {}),
      });
      return new Response(null, { status: 101, webSocket: client });
    }

    return jsonNoStore({ error: "not_found" }, 404);
  }

  public async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const raw =
      typeof message === "string"
        ? message
        : new TextDecoder("utf-8").decode(new Uint8Array(message));
    await this.core.handleClientMessage(wrapCfWebSocket(ws), raw, this.nowMs());
  }

  public async webSocketClose(ws: WebSocket): Promise<void> {
    const attachment = parseSocketAttachment(ws.deserializeAttachment());
    if (attachment !== null) {
      this.deleteSocketScope(attachment.socketId);
      this.core.detachSocket(attachment.socketId);
    }
  }

  public async webSocketError(ws: WebSocket): Promise<void> {
    const attachment = parseSocketAttachment(ws.deserializeAttachment());
    if (attachment !== null) {
      this.deleteSocketScope(attachment.socketId);
      this.core.detachSocket(attachment.socketId);
    }
  }

  public async alarm(): Promise<void> {
    await this.core.onAlarm(this.nowMs());
  }
}

export function createWorkerFetch(
  options: WorkerFetchOptions = {},
): (
  request: Request,
  env: Env,
  ctx?: ExecutionContextLike,
) => Promise<Response> {
  const nowMsFn = options.nowMs ?? (() => Date.now());

  type GlobalTripKey = "webhooks" | "auth_exchanges" | "relay_deliveries";
  const globalTripUntilMs = new Map<
    GlobalTripKey,
    { readonly untilMs: number; readonly resetAt: string }
  >();

  const getTrippedBudget = (
    key: GlobalTripKey,
    nowMs: number,
  ): BudgetCheckOutcome | null => {
    const entry = globalTripUntilMs.get(key);
    if (entry === undefined) {
      return null;
    }
    if (nowMs >= entry.untilMs) {
      globalTripUntilMs.delete(key);
      return null;
    }
    const resetMs = Date.parse(entry.resetAt);
    const retryAfterSeconds = Number.isFinite(resetMs)
      ? Math.max(1, Math.ceil((resetMs - nowMs) / 1000))
      : Math.max(1, Math.ceil((entry.untilMs - nowMs) / 1000));
    return {
      allowed: false,
      retryAfterSeconds,
      resetAt: entry.resetAt,
    };
  };

  const markBudgetTripped = (
    key: GlobalTripKey,
    resetAt: string,
    nowMs: number,
    tripTtlMs: number,
  ): void => {
    const resetMs = Date.parse(resetAt);
    const untilMs = Number.isFinite(resetMs)
      ? Math.min(nowMs + tripTtlMs, resetMs)
      : nowMs + tripTtlMs;
    if (untilMs > nowMs) {
      globalTripUntilMs.set(key, { untilMs, resetAt });
    }
  };

  return async (
    request: Request,
    env: Env,
    ctx?: ExecutionContextLike,
  ): Promise<Response> => {
    const limits = limitsFromEnv(env);
    const controlPlane =
      env.CONTROL_PLANE !== undefined
        ? new RemoteControlPlaneClient(env.CONTROL_PLANE.getByName("global"))
        : undefined;
    const reqPathname = new URL(request.url).pathname;
    let admittedRelayTargets: readonly RelayTargetBinding[] | undefined;

    let github: GitHubAuthClient | undefined = options.github;
    if (
      github === undefined &&
      request.method !== "OPTIONS" &&
      (reqPathname === "/v1/auth/exchange" || reqPathname === "/v1/auth/github/callback")
    ) {
      try {
        github = createGitHubRestAuthClient({
          ...(env.GITHUB_API_BASE_URL !== undefined && env.GITHUB_API_BASE_URL.trim().length > 0
            ? { apiBaseUrl: env.GITHUB_API_BASE_URL.trim() }
            : {}),
          allowLoopbackHttp: env.WFG_ALLOW_LOOPBACK_GITHUB === "true",
        });
      } catch {
        if (reqPathname === "/v1/auth/exchange") {
          return jsonNoStore({ error: "github_auth_client_misconfigured" }, 503);
        }
      }
    }

    const clientIdRaw = env.GITHUB_CLIENT_ID?.trim() ?? "";
    const effectiveClientId =
      clientIdRaw.length > 0 ? clientIdRaw : DEFAULT_GITHUB_CLIENT_ID;
    const clientSecret = env.GITHUB_CLIENT_SECRET?.trim() ?? "";
    const oauthBaseUrlRaw = env.GITHUB_OAUTH_BASE_URL?.trim() ?? "";
    const allowLoopbackHttp = env.WFG_ALLOW_LOOPBACK_GITHUB === "true";

    let webOAuth: WebOAuthConfig | undefined;
    if (options.oauthCodeExchanger !== undefined) {
      webOAuth = {
        clientId: effectiveClientId,
        ...(oauthBaseUrlRaw.length > 0 ? { oauthBaseUrl: oauthBaseUrlRaw } : {}),
        allowLoopbackHttp,
        exchangeCode: options.oauthCodeExchanger,
      };
    } else if (clientSecret.length > 0) {
      webOAuth = {
        clientId: effectiveClientId,
        ...(oauthBaseUrlRaw.length > 0 ? { oauthBaseUrl: oauthBaseUrlRaw } : {}),
        allowLoopbackHttp,
        exchangeCode: (input) =>
          exchangeGitHubOAuthCode({
            clientId: effectiveClientId,
            clientSecret,
            code: input.code,
            codeVerifier: input.codeVerifier,
            redirectUri: input.redirectUri,
            ...(oauthBaseUrlRaw.length > 0 ? { oauthBaseUrl: oauthBaseUrlRaw } : {}),
            allowLoopbackHttp,
          }),
      };
    }

    const resolveKnownRepoInstallations = async (
      record: MachineKeyRecord,
    ): Promise<Record<string, readonly number[]>> => {
      const merged: Record<string, readonly number[]> = {};
      const mergeEntries = (source: Record<string, readonly number[]>): void => {
        for (const [repoKey, ids] of Object.entries(source)) {
          const norm = normalizeRepoSlug(repoKey);
          if (norm !== null && ids.length > 0) {
            setRecordEntry(merged, norm, ids);
          }
        }
      };

      if (record.allowedRepos.length > 0) {
        if (controlPlane !== undefined) {
          mergeEntries(await controlPlane.getBatch(record.allowedRepos));
        } else {
          for (const repo of record.allowedRepos) {
            const norm = normalizeRepoSlug(repo);
            if (norm !== null) {
              const ids = sharedInstallationRegistry.getAll(norm);
              if (ids.length > 0) {
                setRecordEntry(merged, norm, ids);
              }
            }
          }
        }
      }
      if (record.allowedInstallations.length > 0) {
        if (controlPlane !== undefined) {
          mergeEntries(await controlPlane.getByInstallations(record.allowedInstallations));
        } else {
          mergeEntries(
            sharedInstallationRegistry.getByInstallations(record.allowedInstallations),
          );
        }
      }
      return merged;
    };

    const handler = createGatewayHandler({
      ...(env.GITHUB_WEBHOOK_SECRET !== undefined
        ? { webhookSecret: env.GITHUB_WEBHOOK_SECRET }
        : {}),
      ...(github !== undefined ? { github } : {}),
      ...(webOAuth !== undefined ? { webOAuth } : {}),
      ...(env.CONSOLE_ORIGIN !== undefined ? { consoleOrigin: env.CONSOLE_ORIGIN } : {}),
      keyStore: controlPlane ?? sharedKeyStore,
      installationRegistry: sharedInstallationRegistry,
      ...(controlPlane !== undefined
        ? {
            installationStore: {
              record: async (repo: string, installationId: number) => {
                await controlPlane.record(repo, installationId);
              },
              getAll: (repo: string) => controlPlane.getAll(repo),
            },
          }
        : {}),
      ...(controlPlane !== undefined
        ? { oauthChallenges: controlPlane }
        : sharedOAuthChallenges !== undefined
          ? { oauthChallenges: sharedOAuthChallenges }
          : {}),
      ...(controlPlane !== undefined
        ? { relayChallenges: controlPlane }
        : sharedRelayChallenges !== undefined
          ? { relayChallenges: sharedRelayChallenges }
          : {}),
      ingestPaused: limits.ingestPaused,
      ...(ctx !== undefined
        ? {
            scheduleBackground: (promise: Promise<unknown>) => {
              ctx.waitUntil(promise);
            },
          }
        : {}),
      ...(controlPlane !== undefined
        ? {
            isGlobalWebhookTripped: (nowMs) => getTrippedBudget("webhooks", nowMs),
            isGlobalAuthExchangeTripped: (nowMs) => getTrippedBudget("auth_exchanges", nowMs),
            checkOAuthStartBudget: async (nowMs) => {
              const result = await controlPlane.consumeBudget(
                "global:oauth_starts",
                "utc_day",
                limits.maxGlobalAuthExchangesPerDay * 2,
                nowMs,
              );
              return {
                allowed: result.allowed,
                retryAfterSeconds: result.retryAfterSeconds,
                resetAt: result.resetAt,
              };
            },
            admitWebhook: async (input) => {
              const tripped = getTrippedBudget("webhooks", input.nowMs);
              if (tripped !== null) {
                return {
                  allowed: false,
                  reason: "global_budget_exceeded",
                  retryAfterSeconds: tripped.retryAfterSeconds,
                  resetAt: tripped.resetAt,
                };
              }
              const owner = extractOwnerFromRepo(input.repo);
              if (owner === null) {
                throw new Error(`Invalid repository slug: ${input.repo}`);
              }
              const includeRelayTargets =
                env.RELAY_SIGNING_SECRET !== undefined &&
                env.RELAY_SIGNING_SECRET.length > 0;
              const admitted = await controlPlane.admitWebhook({
                owner,
                repo: input.repo,
                ...(input.installationId !== undefined
                  ? { installationId: input.installationId }
                  : {}),
                includeRelayTargets,
                ownerMinuteLimit: limits.maxWebhookBurstPerOwnerPerMinute,
                ownerDailyLimit: limits.maxWebhooksPerOwnerPerDay,
                globalDailyLimit: limits.maxGlobalWebhooksPerDay,
                nowMs: input.nowMs,
              });
              if (!admitted.allowed) {
                if (admitted.reason === "global_budget_exceeded") {
                  markBudgetTripped(
                    "webhooks",
                    admitted.resetAt,
                    input.nowMs,
                    limits.globalTripCacheTtlMs,
                  );
                }
                return admitted;
              }
              admittedRelayTargets = admitted.relayTargets;
              return {
                allowed: true,
                retryAfterSeconds: admitted.retryAfterSeconds,
                resetAt: admitted.resetAt,
              };
            },
            admitAuthExchange: async (ownerUserId, nowMs) => {
              const tripped = getTrippedBudget("auth_exchanges", nowMs);
              if (tripped !== null) {
                return {
                  allowed: false,
                  reason: "global_budget_exceeded",
                  retryAfterSeconds: tripped.retryAfterSeconds,
                  resetAt: tripped.resetAt,
                };
              }
              const result = await controlPlane.admitAuthExchange({
                ownerUserId,
                ownerDailyLimit: limits.maxAuthExchangesPerOwnerPerDay,
                globalDailyLimit: limits.maxGlobalAuthExchangesPerDay,
                nowMs,
              });
              if (!result.allowed && result.reason === "global_budget_exceeded") {
                markBudgetTripped(
                  "auth_exchanges",
                  result.resetAt,
                  nowMs,
                  limits.globalTripCacheTtlMs,
                );
              }
              return result;
            },
            checkKeyMutationBudget: async (ownerUserId, nowMs) => {
              const result = await controlPlane.consumeBudget(
                `owner:${String(ownerUserId)}:key_mutations`,
                "utc_day",
                limits.maxKeyMutationsPerOwnerPerDay,
                nowMs,
              );
              return {
                allowed: result.allowed,
                retryAfterSeconds: result.retryAfterSeconds,
                resetAt: result.resetAt,
              };
            },
            checkRelayVerifyBudget: async (ownerUserId, nowMs) => {
              const hourRes = await controlPlane.consumeBudget(
                `owner:${String(ownerUserId)}:relay_probes_hr`,
                "utc_hour",
                limits.maxRelayVerifyProbesPerOwnerPerHour,
                nowMs,
              );
              if (!hourRes.allowed) {
                return {
                  allowed: false,
                  retryAfterSeconds: hourRes.retryAfterSeconds,
                  resetAt: hourRes.resetAt,
                };
              }
              const dayRes = await controlPlane.consumeBudget(
                `owner:${String(ownerUserId)}:relay_probes_day`,
                "utc_day",
                limits.maxRelayVerifyProbesPerOwnerPerDay,
                nowMs,
              );
              return {
                allowed: dayRes.allowed,
                retryAfterSeconds: dayRes.retryAfterSeconds,
                resetAt: dayRes.resetAt,
              };
            },
          }
        : {}),
      onKeyRevoked: async (keyId, record) => {
        const shards = new Set<string>();
        for (const repo of record.allowedRepos) {
          const owner = extractOwnerFromRepo(repo);
          if (owner !== null) {
            shards.add(`owner:${owner}`);
          }
        }
        if (record.allowedInstallations.length > 0) {
          const byInst =
            controlPlane !== undefined
              ? await controlPlane.getByInstallations(record.allowedInstallations)
              : sharedInstallationRegistry.getByInstallations(record.allowedInstallations);
          for (const repoKey of Object.keys(byInst)) {
            const owner = extractOwnerFromRepo(repoKey);
            if (owner !== null) {
              shards.add(`owner:${owner}`);
            }
          }
        }
        const ownerLogin = normalizeOwnerSlug(record.ownerLogin);
        if (ownerLogin !== null) {
          shards.add(`owner:${ownerLogin}`);
        }
        const revokeNowMs = nowMsFn();
        await Promise.allSettled(
          Array.from(shards).map(async (shard) => {
            const stub = env.REPO_HUB.getByName(shard);
            const resp = await stub.fetch("https://repo-hub.internal/internal/revoke-key", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ keyId, nowMs: revokeNowMs }),
            });
            await resp.body?.cancel().catch(() => undefined);
          }),
        );
      },
      ...(options.relayFetchImpl !== undefined ? { relayFetchImpl: options.relayFetchImpl } : {}),
      ...(options.relaySsrfOptions !== undefined
        ? { relaySsrfOptions: options.relaySsrfOptions }
        : {}),
      ...(options.nowMs !== undefined ? { nowMs: options.nowMs } : {}),
      ...(controlPlane !== undefined
        ? {
            onRelayVerified: async (ctx) => {
              const monthlyLimit = limits.defaultRelayMonthlyLimitPerOwner;
              for (const scope of ctx.resolvedScopes) {
                const targetId = await buildRelayTargetId(
                  ctx.record.ownerUserId,
                  ctx.host,
                  scope.repo,
                  scope.installationId,
                );
                await controlPlane.upsertRelayTarget({
                  targetId,
                  ownerUserId: ctx.record.ownerUserId,
                  ...(scope.repo !== undefined ? { repo: scope.repo } : {}),
                  ...(scope.installationId !== undefined
                    ? { installationId: scope.installationId }
                    : {}),
                  targetUrl: ctx.targetUrl,
                  verifiedHost: ctx.host,
                  monthlyLimit,
                  verifiedAt: ctx.nowIso,
                  updatedAt: ctx.nowIso,
                  enabled: true,
                });
              }
            },
            onWebhookRelay: async (relayCtx) => {
              if (
                env.RELAY_SIGNING_SECRET === undefined ||
                env.RELAY_SIGNING_SECRET.length === 0
              ) {
                return;
              }
              try {
                const targets =
                  admittedRelayTargets !== undefined
                    ? admittedRelayTargets
                    : await controlPlane.lookupRelayTargets({
                        repo: relayCtx.repo,
                        ...(relayCtx.installationId !== undefined
                          ? { installationId: relayCtx.installationId }
                          : {}),
                      });
                if (targets.length === 0) {
                  return;
                }
                const relayNowMs = nowMsFn();
                if (getTrippedBudget("relay_deliveries", relayNowMs) !== null) {
                  return;
                }
                await forwardOfficialAppRelay(
                  {
                    targets,
                    rawBody: relayCtx.rawBody,
                    relaySecret: env.RELAY_SIGNING_SECRET,
                    githubSignature256: relayCtx.signature256,
                    githubEvent: relayCtx.event,
                    githubDelivery: relayCtx.deliveryId,
                    maxMonthlyLimit: limits.defaultRelayMonthlyLimitPerOwner,
                    nowMs: relayNowMs,
                  },
                  {
                    checkRelayCircuit: (targetId, ts) =>
                      controlPlane.checkRelayCircuit(targetId, ts),
                    consumeRelayQuota: (targetId, limit, ts) =>
                      controlPlane.consumeRelayQuota(targetId, limit, ts),
                    admitRelayQuota: async (quotaKey, monthlyLimit, ts) => {
                      const tripped = getTrippedBudget("relay_deliveries", ts);
                      if (tripped !== null) {
                        return {
                          allowed: false,
                          reason: "global_budget_exceeded",
                          retryAfterSeconds: tripped.retryAfterSeconds,
                          resetAt: tripped.resetAt,
                        };
                      }
                      const res = await controlPlane.admitRelayQuota({
                        quotaKey,
                        monthlyLimit,
                        globalDailyLimit: limits.maxGlobalRelayDeliveriesPerDay,
                        nowMs: ts,
                      });
                      if (!res.allowed && res.reason === "global_budget_exceeded") {
                        markBudgetTripped(
                          "relay_deliveries",
                          res.resetAt,
                          ts,
                          limits.globalTripCacheTtlMs,
                        );
                      }
                      return res;
                    },
                    consumeGlobalRelayBudget: async (ts) => {
                      const tripped = getTrippedBudget("relay_deliveries", ts);
                      if (tripped !== null) {
                        return tripped;
                      }
                      const res = await controlPlane.consumeBudget(
                        "global:relay_deliveries",
                        "utc_day",
                        limits.maxGlobalRelayDeliveriesPerDay,
                        ts,
                      );
                      if (!res.allowed) {
                        markBudgetTripped(
                          "relay_deliveries",
                          res.resetAt,
                          ts,
                          limits.globalTripCacheTtlMs,
                        );
                      }
                      return {
                        allowed: res.allowed,
                        retryAfterSeconds: res.retryAfterSeconds,
                        resetAt: res.resetAt,
                      };
                    },
                    recordRelaySuccess: (targetId) => controlPlane.recordRelaySuccess(targetId),
                    recordRelayProbeSettled: (targetId) =>
                      controlPlane.recordRelayProbeSettled(targetId),
                    recordRelayFailure: (targetId, ts) =>
                      controlPlane.recordRelayFailure(targetId, ts),
                    timeoutMs: PLATFORM_LIMITS.relayFetchTimeoutMs,
                    ...(options.relayFetchImpl !== undefined
                      ? { fetchImpl: options.relayFetchImpl }
                      : {}),
                    ...(options.relaySsrfOptions !== undefined
                      ? { ssrfOptions: options.relaySsrfOptions }
                      : {}),
                  },
                );
              } catch {
                // Keep webhook ingestion resilient to downstream relay faults.
              }
            },
          }
        : {}),
      dispatchWebhook: async (repo, record, nowMs, installationId) => {
        const stub = env.REPO_HUB.getByName(repoOwnerShard(repo));
        const resp = await stub.fetch("https://repo-hub.internal/internal/webhook", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            repo,
            ...(installationId !== undefined ? { installationId } : {}),
            ...(controlPlane !== undefined ? { quotaAdmitted: true } : {}),
            nowMs,
            record,
          }),
        });
        if (resp.status === 429) {
          const errBody: unknown = await resp.json();
          const parsedErr = z
            .object({
              error: z.string(),
              scope: z.enum(["minute", "day"]).optional(),
              retryAfterSeconds: z.number().positive().optional(),
            })
            .safeParse(errBody);
          if (parsedErr.success && parsedErr.data.error === "owner_webhook_quota_exceeded") {
            throw new OwnerWebhookQuotaExceededError(
              parsedErr.data.scope ?? "day",
              parsedErr.data.retryAfterSeconds ?? 60,
            );
          }
          throw new OwnerWebhookQuotaExceededError("day", 60);
        }
        const body: unknown = await resp.json();
        const parsed = z
          .object({
            seq: z.number().int().nonnegative(),
            cursor: z.string().min(1),
            deduplicated: z.boolean(),
          })
          .parse(body);
        return parsed;
      },
      queryRepoState: async (repo, target, _nowMs, explain) => {
        const stub = env.REPO_HUB.getByName(repoOwnerShard(repo));
        const targetUrl = new URL("https://repo-hub.internal/internal/state");
        targetUrl.searchParams.set("repo", repo);
        if (target !== undefined) {
          targetUrl.searchParams.set("target", JSON.stringify(target));
        }
        if (explain?.prNumber !== undefined) {
          targetUrl.searchParams.set("pr", String(explain.prNumber));
        }
        if (explain?.headSha !== undefined) {
          targetUrl.searchParams.set("head", explain.headSha);
        }
        for (const pat of explain?.ignore ?? []) {
          targetUrl.searchParams.append("ignore", pat);
        }
        const firstQuiet = explain?.quiet?.[0];
        if (firstQuiet !== undefined) {
          targetUrl.searchParams.set("quiet_stream", firstQuiet.stream);
          targetUrl.searchParams.set("quiet_seconds", String(firstQuiet.seconds));
        }
        const resp = await stub.fetch(targetUrl.toString(), { method: "GET" });
        if (!resp.ok) {
          await resp.body?.cancel().catch(() => undefined);
          throw new Error(`RepoHub state query failed with status ${String(resp.status)}`);
        }
        const body: unknown = await resp.json();
        const parsed = RepoStateQueryResultSchema.parse(body);
        return {
          repo: parsed.repo,
          seq: parsed.seq,
          cursor: parsed.cursor,
          stateSummary: parsed.stateSummary,
          ...(parsed.evaluation !== undefined ? { evaluation: parsed.evaluation } : {}),
          ...(parsed.pr !== undefined ? { pr: parsed.pr } : {}),
          ...(parsed.seeded !== undefined ? { seeded: parsed.seeded } : {}),
        };
      },
      ...(controlPlane !== undefined ? { wakeupDestinations: controlPlane.wakeupDestinations } : {}),
      registerDetachedWait: async (input, nowMs): Promise<RegisterDetachedWaitResult> => {
        const stub = env.REPO_HUB.getByName(repoOwnerShard(input.repo));

        // Deduplicate against active or completed waits BEFORE touching ControlPlaneDO quota.
        if (input.clientIntentId !== undefined) {
          const lookupUrl = new URL("https://repo-hub.internal/internal/waits/lookup-intent");
          lookupUrl.searchParams.set("ownerUserId", String(input.ownerUserId));
          lookupUrl.searchParams.set("repo", input.repo);
          lookupUrl.searchParams.set("clientIntentId", input.clientIntentId);
          const lookupResp = await stub.fetch(lookupUrl.toString(), { method: "GET" });
          if (lookupResp.ok) {
            const lookupRaw: unknown = await lookupResp.json();
            const parsedLookup = z
              .object({
                found: z.boolean(),
                wait: DetachedWaitRecordSchema.optional(),
                inboxItem: InboxItemRecordSchema.optional(),
              })
              .safeParse(lookupRaw);
            if (parsedLookup.success && parsedLookup.data.found && parsedLookup.data.wait !== undefined) {
              return {
                ok: true,
                wait: parsedLookup.data.wait,
                deduplicated: true,
                ...(parsedLookup.data.inboxItem !== undefined
                  ? { inboxItem: parsedLookup.data.inboxItem }
                  : {}),
              };
            }
          } else {
            await lookupResp.body?.cancel().catch(() => undefined);
          }
        }

        const installationIds =
          controlPlane !== undefined
            ? await controlPlane.getAll(input.repo)
            : sharedInstallationRegistry.getAll(input.repo);

        const waitId = input.waitId ?? `dw_${crypto.randomUUID()}`;
        const timeoutAtMs = nowMs + input.timeoutSeconds * 1000;
        let reserved = false;
        if (controlPlane !== undefined) {
          const reservation = await controlPlane.reserveActiveWait({
            waitId,
            ownerUserId: input.ownerUserId,
            repo: input.repo,
            ...(input.clientIntentId !== undefined
              ? { clientIntentId: input.clientIntentId }
              : {}),
            timeoutAtMs,
            maxActive: limits.maxActiveDetachedWaitsPerOwner,
            nowMs,
          });
          if (!reservation.reserved) {
            return {
              ok: false,
              error: "detached_wait_quota_exceeded",
              limit: reservation.limit,
              activeCount: reservation.activeCount,
            };
          }
          if (reservation.existingWaitId === undefined) {
            reserved = true;
          }
        }

        let parsed: RegisterDetachedWaitResult;
        try {
          const resp = await stub.fetch("https://repo-hub.internal/internal/waits", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              ...input,
              waitId,
              ...(installationIds.length > 0 ? { installationIds } : {}),
              nowMs,
            }),
          });
          const raw: unknown = await resp.json();
          const parsedBody = z
            .union([
              z
                .object({
                  ok: z.literal(true),
                  wait: DetachedWaitRecordSchema,
                  deduplicated: z.boolean(),
                  inboxItem: InboxItemRecordSchema.optional(),
                })
                .strict(),
              z
                .object({
                  ok: z.literal(false),
                  error: z.literal("detached_wait_quota_exceeded"),
                  limit: z.number().int().positive(),
                  activeCount: z.number().int().nonnegative(),
                })
                .strict(),
              z
                .object({
                  ok: z.literal(false),
                  error: z.literal("repo_forbidden"),
                })
                .strict(),
            ])
            .parse(raw);
          if (!parsedBody.ok) {
            parsed = parsedBody;
          } else {
            parsed = {
              ok: true,
              wait: parsedBody.wait,
              deduplicated: parsedBody.deduplicated,
              ...(parsedBody.inboxItem !== undefined ? { inboxItem: parsedBody.inboxItem } : {}),
            };
          }
        } catch (err: unknown) {
          if (reserved && controlPlane !== undefined) {
            await controlPlane.releaseActiveWait(waitId).catch(() => undefined);
          }
          throw err;
        }
        if (
          reserved &&
          controlPlane !== undefined &&
          (!parsed.ok || parsed.deduplicated || parsed.wait.status !== "active")
        ) {
          await controlPlane.releaseActiveWait(waitId).catch(() => undefined);
        }
        return parsed;
      },
      listDetachedWaits: async (
        ownerUserId,
        repo,
        status: DetachedWaitStatus | "all",
      ): Promise<readonly DetachedWaitRecord[]> => {
        const stub = env.REPO_HUB.getByName(repoOwnerShard(repo));
        const targetUrl = new URL("https://repo-hub.internal/internal/waits");
        targetUrl.searchParams.set("ownerUserId", String(ownerUserId));
        targetUrl.searchParams.set("repo", repo);
        targetUrl.searchParams.set("status", status);
        const resp = await stub.fetch(targetUrl.toString(), { method: "GET" });
        const raw: unknown = await resp.json();
        return z.object({ waits: z.array(DetachedWaitRecordSchema) }).parse(raw).waits;
      },
      cancelDetachedWait: async (
        ownerUserId,
        repo,
        waitId,
        nowMs,
      ): Promise<DetachedWaitRecord | null> => {
        const stub = env.REPO_HUB.getByName(repoOwnerShard(repo));
        const resp = await stub.fetch("https://repo-hub.internal/internal/waits", {
          method: "DELETE",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ownerUserId, repo, waitId, nowMs }),
        });
        const raw: unknown = await resp.json();
        const parsed = z.object({ wait: DetachedWaitRecordSchema.nullable() }).parse(raw);
        if (parsed.wait !== null && controlPlane !== undefined) {
          await controlPlane.releaseActiveWait(parsed.wait.waitId).catch(() => undefined);
        }
        return parsed.wait;
      },
      listInboxItems: async (
        ownerUserId,
        repo,
        includeAcked,
      ): Promise<readonly InboxItemRecord[]> => {
        const stub = env.REPO_HUB.getByName(repoOwnerShard(repo));
        const targetUrl = new URL("https://repo-hub.internal/internal/inbox");
        targetUrl.searchParams.set("ownerUserId", String(ownerUserId));
        targetUrl.searchParams.set("repo", repo);
        targetUrl.searchParams.set("includeAcked", String(includeAcked));
        const resp = await stub.fetch(targetUrl.toString(), { method: "GET" });
        const raw: unknown = await resp.json();
        return z.object({ items: z.array(InboxItemRecordSchema) }).parse(raw).items;
      },
      claimInboxItems: async (input, nowMs): Promise<readonly InboxItemRecord[]> => {
        const stub = env.REPO_HUB.getByName(repoOwnerShard(input.repo));
        const resp = await stub.fetch("https://repo-hub.internal/internal/inbox", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "claim", ...input, nowMs }),
        });
        const raw: unknown = await resp.json();
        return z.object({ items: z.array(InboxItemRecordSchema) }).parse(raw).items;
      },
      ackInboxItem: async (input, nowMs): Promise<AckInboxItemResult> => {
        const stub = env.REPO_HUB.getByName(repoOwnerShard(input.repo));
        const resp = await stub.fetch("https://repo-hub.internal/internal/inbox", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "ack", ...input, nowMs }),
        });
        const raw: unknown = await resp.json();
        return z
          .union([
            z.object({ status: z.literal("not_found") }).strict(),
            z.object({ status: z.literal("expired") }).strict(),
            z
              .object({
                status: z.literal("lease_mismatch"),
                currentGeneration: z.number().int().nonnegative(),
              })
              .strict(),
            z
              .object({
                status: z.literal("lease_expired"),
                currentGeneration: z.number().int().nonnegative(),
              })
              .strict(),
            z
              .object({
                status: z.literal("acked"),
                alreadyAcked: z.boolean(),
                item: InboxItemRecordSchema,
              })
              .strict(),
          ])
          .parse(raw);
      },
      handleWebSocketUpgrade: async (req, record) => {
        if (record.allowedRepos.length === 0 && record.allowedInstallations.length === 0) {
          return jsonNoStore({ error: "repo_forbidden" }, 403);
        }

        const reqUrl = new URL(req.url);
        const rawOwner = reqUrl.searchParams.get("owner");
        const rawRepo = reqUrl.searchParams.get("repo");

        let requestedOwner: string | null = null;
        if (rawOwner !== null) {
          requestedOwner = normalizeOwnerSlug(rawOwner);
          if (requestedOwner === null) {
            return jsonNoStore({ error: "invalid_owner" }, 400);
          }
        }

        let requestedRepo: string | null = null;
        if (rawRepo !== null) {
          requestedRepo = normalizeRepoSlug(rawRepo);
          if (requestedRepo === null) {
            return jsonNoStore({ error: "invalid_repo" }, 400);
          }
        }

        if (requestedOwner !== null && requestedRepo !== null) {
          const repoOwner = extractOwnerFromRepo(requestedRepo);
          if (repoOwner !== requestedOwner) {
            return jsonNoStore({ error: "owner_repo_mismatch" }, 400);
          }
        }

        const allMappings = await resolveKnownRepoInstallations(record);

        if (requestedRepo !== null) {
          const knownInstallations = Object.hasOwn(allMappings, requestedRepo)
            ? (allMappings[requestedRepo] ?? [])
            : [];
          const authorized =
            knownInstallations.length === 0
              ? canSubscribeRepo(record, { repo: requestedRepo })
              : knownInstallations.some((installationId) =>
                  canSubscribeRepo(record, { repo: requestedRepo, installationId }),
                );
          if (!authorized) {
            return jsonNoStore({ error: "repo_forbidden" }, 403);
          }
        }

        let targetOwner: string | null = null;
        if (requestedRepo !== null) {
          targetOwner = extractOwnerFromRepo(requestedRepo);
        } else if (requestedOwner !== null) {
          targetOwner = requestedOwner;
        } else {
          for (const repo of record.allowedRepos) {
            const owner = extractOwnerFromRepo(repo);
            if (owner !== null) {
              targetOwner = owner;
              break;
            }
          }
          if (targetOwner === null) {
            for (const repoKey of Object.keys(allMappings).sort()) {
              const owner = extractOwnerFromRepo(repoKey);
              if (owner !== null) {
                targetOwner = owner;
                break;
              }
            }
          }
          if (targetOwner === null) {
            targetOwner = normalizeOwnerSlug(record.ownerLogin);
          }
        }

        if (targetOwner === null) {
          return jsonNoStore({ error: "invalid_owner" }, 400);
        }

        const ownerPrefix = `${targetOwner}/`;
        if (requestedOwner !== null) {
          if (record.allowedRepos.length > 0) {
            const hasAllowedInOwner = record.allowedRepos.some((repo) => {
              const norm = normalizeRepoSlug(repo);
              return norm !== null && norm.startsWith(ownerPrefix);
            });
            if (!hasAllowedInOwner) {
              return jsonNoStore({ error: "repo_forbidden" }, 403);
            }
          } else {
            const hasMappedInOwner = Object.keys(allMappings).some((repoKey) =>
              repoKey.startsWith(ownerPrefix),
            );
            const matchesOwnerLogin = targetOwner === normalizeOwnerSlug(record.ownerLogin);
            if (!hasMappedInOwner && !matchesOwnerLogin) {
              return jsonNoStore({ error: "repo_forbidden" }, 403);
            }
          }
        }

        const scopedAllowedRepos =
          record.allowedRepos.length > 0
            ? record.allowedRepos.filter((repo) => {
                const norm = normalizeRepoSlug(repo);
                return norm !== null && norm.startsWith(ownerPrefix);
              })
            : record.allowedRepos;

        const repoInstallations: Record<string, readonly number[]> = {};
        let seededCount = 0;
        const addSeedEntry = (repoKey: string): void => {
          if (
            seededCount >= MAX_SEEDED_REPO_INSTALLATIONS ||
            Object.hasOwn(repoInstallations, repoKey) ||
            !repoKey.startsWith(ownerPrefix)
          ) {
            return;
          }
          const ids = Object.hasOwn(allMappings, repoKey) ? allMappings[repoKey] : undefined;
          if (ids !== undefined && ids.length > 0) {
            setRecordEntry(repoInstallations, repoKey, ids);
            seededCount += 1;
          }
        };

        if (requestedRepo !== null) {
          addSeedEntry(requestedRepo);
        }
        for (const repo of scopedAllowedRepos) {
          const norm = normalizeRepoSlug(repo);
          if (norm !== null) {
            addSeedEntry(norm);
          }
        }
        for (const repoKey of Object.keys(allMappings).sort()) {
          addSeedEntry(repoKey);
        }

        const stub = env.REPO_HUB.getByName(`owner:${targetOwner}`);
        return stub.fetch("https://repo-hub.internal/internal/connect", {
          method: "GET",
          headers: {
            Upgrade: "websocket",
            "X-Wfg-Socket-Scope": JSON.stringify({
              socketId: crypto.randomUUID(),
              principalId: `key:${record.id}`,
              keyId: record.id,
              ownerLogin: record.ownerLogin,
              allowedRepos: scopedAllowedRepos,
              allowedInstallations: record.allowedInstallations,
              repoInstallations,
            }),
          },
        });
      },
    });
    return handler(request);
  };
}

export default {
  fetch: createWorkerFetch(),
};
