import {
  WaitTargetSchema,
  type PredicateEvaluation,
  type WaitTarget,
} from "@wfg/protocol";
import { z } from "zod";
import {
  GitHubInstallationReposResponseSchema,
  canSubscribeRepo,
  constantTimeEqual,
  handleAuthExchange,
  mintMachineKey,
  normalizeRepoSlug,
  verifyMachineKey,
  verifyOAuthCallback,
  type GitHubAuthClient,
  type MachineKeyRecord,
  type MachineKeyStore,
  type OAuthLoginChallenge,
} from "./auth/index.js";
import {
  InMemoryRepoHubSqlAdapter,
  RepoHubCore,
  type AlarmOutcome,
  type AlarmScheduler,
  type AttachSocketOptions,
  type HibernatableSocketLike,
  type IngestOutcome,
  type Interest,
  type SocketRegistry,
  type SqlStorageAdapter,
} from "./do/index.js";
import {
  applyWebhookEvent,
  createRepoState,
  evaluatePredicate,
  type RepoState,
} from "./engine/index.js";
import {
  buildChallengeUrl,
  generateChallengeToken,
  verifyDomainOwnership,
  type SsrfGuardOptions,
} from "./relay/index.js";
import { PLATFORM_LIMITS } from "./policies/platform-limits.js";
import { GATEWAY_ROUTES } from "./routes.js";
import {
  DEFAULT_MAX_WEBHOOK_PAYLOAD_BYTES,
  normalizeGitHubWebhook,
  verifyGitHubWebhook,
  type NormalizedWebhookRecord,
} from "./webhooks/index.js";

const NO_STORE_HEADERS: Readonly<Record<string, string>> = {
  "Cache-Control": "no-store",
  Pragma: "no-cache",
};

const MAX_API_BODY_BYTES = 64 * 1024;
export const MAX_KEYS_PER_OWNER = PLATFORM_LIMITS.maxActiveKeysPerOwner;
export const OAUTH_SESSION_COOKIE_NAME = "__Host-wfg_oauth";
export const DEFAULT_RELAY_CHALLENGE_TTL_MS = 10 * 60 * 1000;

const CreateKeyBodySchema = z
  .object({
    label: z.string().trim().min(1).max(100),
    repos: z.array(z.string().trim().min(3).max(200)).min(1).max(200).optional(),
    installationIds: z.array(z.number().int().positive()).min(1).max(100).optional(),
  })
  .strict();

const DeleteKeyBodySchema = z
  .object({
    id: z.string().trim().min(1).max(128),
  })
  .strict();

const RelayVerifyBodySchema = z.union([
  z
    .object({
      action: z.literal("challenge"),
      targetUrl: z.string().trim().min(1).max(2048),
    })
    .strict(),
  z
    .object({
      action: z.literal("verify").optional(),
      targetUrl: z.string().trim().min(1).max(2048),
      repo: z.string().trim().min(3).max(200).optional(),
      installationId: z.number().int().positive().optional(),
    })
    .strict(),
]);

const WebhookInstallationEnvelopeSchema = z.object({
  installation: z
    .object({
      id: z.number().int().positive(),
    })
    .optional(),
});

function jsonNoStore(
  body: unknown,
  status: number,
  extraHeaders?: Readonly<Record<string, string>>,
): Response {
  return Response.json(body, {
    status,
    headers: {
      ...NO_STORE_HEADERS,
      ...(extraHeaders ?? {}),
    },
  });
}

function extractRawPath(rawUrl: string): string {
  const withoutOrigin = rawUrl.replace(/^https?:\/\/[^/?#\\]*/i, "");
  const endIdx = withoutOrigin.search(/[?#]/);
  return endIdx === -1 ? withoutOrigin : withoutOrigin.slice(0, endIdx);
}

function hasForbiddenRawPath(rawUrl: string): boolean {
  const rawPath = extractRawPath(rawUrl);
  if (rawPath.includes("..") || rawPath.includes("//") || rawPath.includes("\\")) {
    return true;
  }
  if (rawPath.split("/").some((segment) => segment === "." || segment === "..")) {
    return true;
  }
  const lowered = rawPath.toLowerCase();
  return (
    lowered.includes("%25") ||
    lowered.includes("%2e") ||
    lowered.includes("%2f") ||
    lowered.includes("%5c") ||
    lowered.includes("%00")
  );
}

function hasJsonContentType(request: Request): boolean {
  const raw = request.headers.get("Content-Type");
  if (raw === null) {
    return false;
  }
  const mediaType = (raw.split(";", 1)[0] ?? "").trim().toLowerCase();
  return mediaType === "application/json";
}

async function readBoundedBytes(
  request: Request,
  maxBytes: number,
): Promise<
  | { readonly ok: true; readonly bytes: Uint8Array<ArrayBuffer> }
  | { readonly ok: false; readonly reason: "too_large" | "read_error" }
> {
  const contentLength = request.headers.get("Content-Length");
  if (contentLength !== null) {
    const parsedLength = Number(contentLength);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      return { ok: false, reason: "too_large" };
    }
  }
  if (request.body === null) {
    return { ok: true, bytes: new Uint8Array(new ArrayBuffer(0)) };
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
      if (total > maxBytes) {
        await reader.cancel();
        return { ok: false, reason: "too_large" };
      }
      chunks.push(next.value);
    }
  } catch {
    return { ok: false, reason: "read_error" };
  }
  const buffer = new ArrayBuffer(total);
  const merged = new Uint8Array(buffer);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: merged };
}

function sanitizeKeyRecord(record: MachineKeyRecord): {
  readonly id: string;
  readonly prefix: string;
  readonly ownerUserId: number;
  readonly ownerLogin: string;
  readonly allowedInstallations: readonly number[];
  readonly allowedRepos: readonly string[];
  readonly label: string;
  readonly createdAt: string;
  readonly lastUsedAt: string | null;
  readonly revoked: boolean;
  readonly revokedAt: string | null;
} {
  return {
    id: record.id,
    prefix: record.prefix,
    ownerUserId: record.ownerUserId,
    ownerLogin: record.ownerLogin,
    allowedInstallations: record.allowedInstallations,
    allowedRepos: record.allowedRepos,
    label: record.label,
    createdAt: record.createdAt,
    lastUsedAt: record.lastUsedAt,
    revoked: record.revoked,
    revokedAt: record.revokedAt,
  };
}

function parseCookieValue(cookieHeader: string | null, name: string): string | null {
  if (cookieHeader === null) {
    return null;
  }
  const parts = cookieHeader.split(";");
  for (const part of parts) {
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) {
      continue;
    }
    const key = part.slice(0, eqIdx).trim();
    if (key === name) {
      const value = part.slice(eqIdx + 1).trim();
      return value.length > 0 ? value : null;
    }
  }
  return null;
}

export function buildOAuthSessionCookie(sessionId: string, maxAgeSec: number): string {
  return `${OAUTH_SESSION_COOKIE_NAME}=${sessionId}; Path=/; Max-Age=${String(maxAgeSec)}; HttpOnly; Secure; SameSite=Lax`;
}

export function isKeyScopeSubset(candidate: MachineKeyRecord, caller: MachineKeyRecord): boolean {
  if (candidate.ownerUserId !== caller.ownerUserId) {
    return false;
  }
  for (const instId of candidate.allowedInstallations) {
    if (!caller.allowedInstallations.includes(instId)) {
      return false;
    }
  }
  if (caller.allowedRepos.length > 0) {
    if (candidate.allowedRepos.length === 0) {
      return false;
    }
    const callerRepoSet = new Set<string>();
    for (const repo of caller.allowedRepos) {
      const norm = normalizeRepoSlug(repo);
      if (norm !== null) {
        callerRepoSet.add(norm);
      }
    }
    for (const repo of candidate.allowedRepos) {
      const norm = normalizeRepoSlug(repo);
      if (norm === null || !callerRepoSet.has(norm)) {
        return false;
      }
    }
  }
  return true;
}

export class RepoInstallationRegistry {
  private readonly installationsByRepo = new Map<string, number>();

  public record(repo: string, installationId: number): void {
    const normalized = normalizeRepoSlug(repo);
    if (normalized === null || !Number.isSafeInteger(installationId) || installationId <= 0) {
      return;
    }
    // Overwrite stale historical installation IDs with latest authoritative value.
    this.installationsByRepo.set(normalized, installationId);
  }

  public get(repo: string): number | undefined {
    const normalized = normalizeRepoSlug(repo);
    if (normalized === null) {
      return undefined;
    }
    return this.installationsByRepo.get(normalized);
  }

  public getAll(repo: string): readonly number[] {
    const current = this.get(repo);
    return current === undefined ? [] : [current];
  }

  public getByInstallations(
    installationIds: readonly number[],
  ): Record<string, readonly number[]> {
    const wanted = new Set<number>();
    for (const id of installationIds) {
      if (Number.isSafeInteger(id) && id > 0) {
        wanted.add(id);
      }
    }
    const out: Record<string, readonly number[]> = {};
    if (wanted.size === 0) {
      return out;
    }
    for (const [repo, instId] of this.installationsByRepo.entries()) {
      if (wanted.has(instId)) {
        Object.defineProperty(out, repo, {
          value: [instId],
          enumerable: true,
          configurable: true,
          writable: true,
        });
      }
    }
    return out;
  }
}

export interface AsyncRepoInstallationStore {
  record(repo: string, installationId: number): Promise<void> | void;
  getAll(repo: string): Promise<readonly number[]> | readonly number[];
}

export function authorizeMachineKeyRepo(
  record: MachineKeyRecord,
  repo: string,
  registry: RepoInstallationRegistry,
): boolean {
  const normalized = normalizeRepoSlug(repo);
  if (normalized === null) {
    return false;
  }
  const knownInstallations = registry.getAll(normalized);
  if (knownInstallations.length === 0) {
    return canSubscribeRepo(record, { repo: normalized });
  }
  return knownInstallations.some((installationId) =>
    canSubscribeRepo(record, { repo: normalized, installationId }),
  );
}

async function authorizeMachineKeyRepoAsync(
  record: MachineKeyRecord,
  repo: string,
  store: AsyncRepoInstallationStore,
): Promise<boolean> {
  const normalized = normalizeRepoSlug(repo);
  if (normalized === null) {
    return false;
  }
  const knownInstallations = await store.getAll(normalized);
  if (knownInstallations.length === 0) {
    return canSubscribeRepo(record, { repo: normalized });
  }
  return knownInstallations.some((installationId) =>
    canSubscribeRepo(record, { repo: normalized, installationId }),
  );
}

export interface OAuthChallengeStore {
  set?(sessionId: string, challenge: OAuthLoginChallenge): Promise<void> | void;
  get(sessionId: string, nowMs?: number): Promise<OAuthLoginChallenge | null>;
  delete(sessionId: string): Promise<void>;
  consume?(sessionId: string, nowMs: number): Promise<OAuthLoginChallenge | null>;
}

export class InMemoryOAuthChallengeStore implements OAuthChallengeStore {
  private readonly challenges = new Map<string, OAuthLoginChallenge>();

  public set(sessionId: string, challenge: OAuthLoginChallenge): void {
    this.challenges.set(sessionId, challenge);
  }

  public async get(sessionId: string, nowMs?: number): Promise<OAuthLoginChallenge | null> {
    const entry = this.challenges.get(sessionId);
    if (entry === undefined) {
      return null;
    }
    if (nowMs !== undefined && nowMs >= entry.expiresAtMs) {
      this.challenges.delete(sessionId);
      return null;
    }
    return entry;
  }

  public async consume(sessionId: string, nowMs: number): Promise<OAuthLoginChallenge | null> {
    const entry = this.challenges.get(sessionId);
    if (entry === undefined) {
      return null;
    }
    this.challenges.delete(sessionId);
    if (nowMs >= entry.expiresAtMs) {
      return null;
    }
    return entry;
  }

  public async delete(sessionId: string): Promise<void> {
    this.challenges.delete(sessionId);
  }
}

export interface StoredRelayChallenge {
  readonly token: string;
  readonly host: string;
  readonly expiresAtMs: number;
}

export interface RelayChallengeStore {
  set(
    ownerUserId: number,
    host: string,
    challenge: StoredRelayChallenge,
    nowMs?: number,
  ): Promise<void>;
  get(ownerUserId: number, host: string, nowMs: number): Promise<StoredRelayChallenge | null>;
  delete(ownerUserId: number, host: string): Promise<void>;
  consume?(ownerUserId: number, host: string, nowMs: number): Promise<StoredRelayChallenge | null>;
  consumeMatching?(
    ownerUserId: number,
    host: string,
    expectedToken: string,
    nowMs: number,
  ): Promise<boolean>;
}

export class InMemoryRelayChallengeStore implements RelayChallengeStore {
  private readonly challenges = new Map<string, StoredRelayChallenge>();

  private makeKey(ownerUserId: number, host: string): string {
    return `${String(ownerUserId)}\0${host.trim().toLowerCase().replace(/\.+$/, "")}`;
  }

  public async set(
    ownerUserId: number,
    host: string,
    challenge: StoredRelayChallenge,
    _nowMs?: number,
  ): Promise<void> {
    this.challenges.set(this.makeKey(ownerUserId, host), challenge);
  }

  public async get(
    ownerUserId: number,
    host: string,
    nowMs: number,
  ): Promise<StoredRelayChallenge | null> {
    const key = this.makeKey(ownerUserId, host);
    const entry = this.challenges.get(key);
    if (entry === undefined) {
      return null;
    }
    if (nowMs >= entry.expiresAtMs) {
      this.challenges.delete(key);
      return null;
    }
    return entry;
  }

  public async consume(
    ownerUserId: number,
    host: string,
    nowMs: number,
  ): Promise<StoredRelayChallenge | null> {
    const key = this.makeKey(ownerUserId, host);
    const entry = this.challenges.get(key);
    if (entry === undefined) {
      return null;
    }
    this.challenges.delete(key);
    if (nowMs >= entry.expiresAtMs) {
      return null;
    }
    return entry;
  }

  public async consumeMatching(
    ownerUserId: number,
    host: string,
    expectedToken: string,
    nowMs: number,
  ): Promise<boolean> {
    const key = this.makeKey(ownerUserId, host);
    const entry = this.challenges.get(key);
    if (entry === undefined) {
      return false;
    }
    if (nowMs >= entry.expiresAtMs) {
      this.challenges.delete(key);
      return false;
    }
    if (!constantTimeEqual(entry.token, expectedToken)) {
      return false;
    }
    this.challenges.delete(key);
    return true;
  }

  public async delete(ownerUserId: number, host: string): Promise<void> {
    this.challenges.delete(this.makeKey(ownerUserId, host));
  }
}

export interface RepoStateSummary {
  readonly lastSeq: number;
  readonly pullRequests: number;
  readonly issues: number;
  readonly checkRuns: number;
  readonly workflowRuns: number;
  readonly commitStatuses: number;
  readonly deployments: number;
  readonly pendingDeployments: number;
  readonly releases: number;
  readonly advisories: number;
}

export function summarizeRepoState(state: RepoState): RepoStateSummary {
  return {
    lastSeq: state.lastSeq,
    pullRequests: Object.keys(state.pullRequests).length,
    issues: Object.keys(state.issues).length,
    checkRuns: Object.keys(state.checkRuns).length,
    workflowRuns: Object.keys(state.workflowRuns).length,
    commitStatuses: Object.keys(state.commitStatuses).length,
    deployments: Object.keys(state.deployments).length,
    pendingDeployments: Object.keys(state.pendingDeployments).length,
    releases: Object.keys(state.releases).length,
    advisories: Object.keys(state.advisories).length,
  };
}

export interface WebhookDispatchResult {
  readonly seq: number;
  readonly cursor: string;
  readonly deduplicated: boolean;
}

export interface WebhookRelayContext {
  readonly repo: string;
  readonly installationId?: number;
  readonly rawBody: Uint8Array<ArrayBuffer>;
  readonly deliveryId: string;
  readonly event: string;
  readonly signature256: string | null;
}

export interface RepoStateQueryResult {
  readonly repo: string;
  readonly seq: number;
  readonly cursor: string;
  readonly stateSummary: RepoStateSummary;
  readonly evaluation?: PredicateEvaluation;
}

export function toHubIncomingEvent(record: NormalizedWebhookRecord): Record<string, unknown> {
  const baseEvent =
    record.detail.event === "pull_request" && record.detail.mergeable === "CONFLICTING"
      ? { ...record.event, state: "conflicting" }
      : record.event;
  const { seq: _ignoredSeq, ...incomingEvent } = baseEvent;
  return incomingEvent;
}

export interface ResolvedRelayScope {
  readonly repo?: string;
  readonly installationId?: number;
}

export interface RelayVerifiedContext {
  readonly record: MachineKeyRecord;
  readonly host: string;
  readonly targetUrl: string;
  readonly repo?: string;
  readonly installationId?: number;
  readonly resolvedScopes: readonly ResolvedRelayScope[];
  readonly nowIso: string;
}

export type AuthExchangeAdmitOutcome =
  | {
      readonly allowed: true;
      readonly retryAfterSeconds: number;
      readonly resetAt: string;
    }
  | {
      readonly allowed: false;
      readonly reason: "owner_quota_exceeded" | "global_budget_exceeded";
      readonly retryAfterSeconds: number;
      readonly resetAt: string;
    };

export type WebhookAdmitOutcome =
  | {
      readonly allowed: true;
      readonly retryAfterSeconds: number;
      readonly resetAt: string;
    }
  | {
      readonly allowed: false;
      readonly reason: "owner_quota_exceeded";
      readonly scope: "minute" | "day";
      readonly retryAfterSeconds: number;
      readonly resetAt: string;
    }
  | {
      readonly allowed: false;
      readonly reason: "global_budget_exceeded";
      readonly retryAfterSeconds: number;
      readonly resetAt: string;
    };

export interface BudgetCheckOutcome {
  readonly allowed: boolean;
  readonly retryAfterSeconds: number;
  readonly resetAt: string;
}

export class OwnerWebhookQuotaExceededError extends Error {
  public readonly code: "owner_webhook_quota_exceeded" = "owner_webhook_quota_exceeded";
  public readonly scope: "minute" | "day";
  public readonly retryAfterSeconds: number;

  public constructor(scope: "minute" | "day", retryAfterSeconds: number) {
    super(`Owner webhook ${scope} quota exceeded`);
    this.name = "OwnerWebhookQuotaExceededError";
    this.scope = scope;
    this.retryAfterSeconds = Math.max(1, Math.ceil(retryAfterSeconds));
  }
}

export function isOwnerWebhookQuotaExceededError(
  error: unknown,
): error is OwnerWebhookQuotaExceededError {
  if (error instanceof OwnerWebhookQuotaExceededError) {
    return true;
  }
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "owner_webhook_quota_exceeded" &&
    "scope" in error &&
    (error.scope === "minute" || error.scope === "day") &&
    "retryAfterSeconds" in error &&
    typeof error.retryAfterSeconds === "number"
  );
}

export interface GatewayRuntimeDeps {
  readonly webhookSecret?: string;
  readonly keyStore: MachineKeyStore;
  readonly installationRegistry: RepoInstallationRegistry;
  readonly installationStore?: AsyncRepoInstallationStore;
  readonly github?: GitHubAuthClient;
  readonly oauthChallenges?: OAuthChallengeStore;
  readonly relayChallenges?: RelayChallengeStore;
  readonly relayChallengeTtlMs?: number;
  readonly relayFetchImpl?: typeof fetch;
  readonly relaySsrfOptions?: SsrfGuardOptions;
  readonly ingestPaused?: boolean;
  readonly isGlobalWebhookTripped?: (nowMs: number) => BudgetCheckOutcome | null;
  readonly isGlobalAuthExchangeTripped?: (nowMs: number) => BudgetCheckOutcome | null;
  readonly admitWebhook?: (input: {
    readonly repo: string;
    readonly installationId?: number;
    readonly nowMs: number;
  }) => Promise<WebhookAdmitOutcome>;
  readonly admitAuthExchange?: (
    ownerUserId: number,
    nowMs: number,
  ) => Promise<AuthExchangeAdmitOutcome>;
  readonly checkGlobalAuthExchangeBudget?: (nowMs: number) => Promise<BudgetCheckOutcome>;
  readonly checkOwnerAuthExchangeBudget?: (
    ownerUserId: number,
    nowMs: number,
  ) => Promise<BudgetCheckOutcome>;
  readonly checkKeyMutationBudget?: (
    ownerUserId: number,
    nowMs: number,
  ) => Promise<BudgetCheckOutcome>;
  readonly checkRelayVerifyBudget?: (
    ownerUserId: number,
    nowMs: number,
  ) => Promise<BudgetCheckOutcome>;
  readonly scheduleBackground?: (promise: Promise<unknown>) => void;
  readonly onKeyRevoked?: (keyId: string, record: MachineKeyRecord) => void | Promise<void>;
  readonly onRelayVerified?: (ctx: RelayVerifiedContext) => Promise<void> | void;
  readonly onWebhookRelay?: (ctx: WebhookRelayContext) => Promise<void>;
  readonly dispatchWebhook: (
    repo: string,
    record: NormalizedWebhookRecord,
    nowMs: number,
    installationId?: number,
  ) => Promise<WebhookDispatchResult>;
  readonly queryRepoState: (
    repo: string,
    target: WaitTarget | undefined,
    nowMs: number,
  ) => Promise<RepoStateQueryResult>;
  readonly handleWebSocketUpgrade: (
    request: Request,
    record: MachineKeyRecord,
    registry: RepoInstallationRegistry,
  ) => Promise<Response>;
  readonly nowMs?: () => number;
  readonly maxWebhookPayloadBytes?: number;
}

function mapVerificationFailure(code: string): { readonly status: number; readonly error: string } {
  switch (code) {
    case "PAYLOAD_TOO_LARGE":
      return { status: 413, error: "payload_too_large" };
    case "INVALID_SECRET":
      return { status: 503, error: "webhook_secret_missing" };
    case "MISSING_DELIVERY_ID":
    case "MISSING_EVENT":
    case "DUPLICATE_HEADER":
      return { status: 400, error: code.toLowerCase() };
    case "INVALID_MAX_PAYLOAD_BYTES":
      return { status: 500, error: code.toLowerCase() };
    default:
      return { status: 401, error: code.toLowerCase() };
  }
}

export function createGatewayHandler(deps: GatewayRuntimeDeps): (request: Request) => Promise<Response> {
  const nowMsFn = deps.nowMs ?? (() => Date.now());
  const maxWebhookBytes = deps.maxWebhookPayloadBytes ?? DEFAULT_MAX_WEBHOOK_PAYLOAD_BYTES;
  const installationStore: AsyncRepoInstallationStore =
    deps.installationStore ?? deps.installationRegistry;

  return async (request: Request): Promise<Response> => {
    if (hasForbiddenRawPath(request.url)) {
      return jsonNoStore({ error: "not_found" }, 404);
    }
    const rawPath = extractRawPath(request.url);
    const url = new URL(request.url);
    if (rawPath !== url.pathname) {
      return jsonNoStore({ error: "not_found" }, 404);
    }
    const route = GATEWAY_ROUTES.find((entry) => entry.path === url.pathname);
    if (!route) {
      return jsonNoStore({ error: "not_found" }, 404);
    }
    if (!route.methods.some((method) => method === request.method)) {
      return jsonNoStore(
        { error: "method_not_allowed" },
        405,
        { Allow: route.methods.join(", ") },
      );
    }

    const nowMs = nowMsFn();
    const nowIso = new Date(nowMs).toISOString();

    switch (url.pathname) {
      case "/healthz": {
        return Response.json({ status: "ok" });
      }

      case "/webhooks/github": {
        if (deps.ingestPaused === true) {
          return jsonNoStore({ error: "service_paused" }, 503, { "Retry-After": "300" });
        }
        if (deps.webhookSecret === undefined || deps.webhookSecret.length === 0) {
          return jsonNoStore({ error: "webhook_secret_missing" }, 503);
        }

        if (!hasJsonContentType(request)) {
          return jsonNoStore({ error: "unsupported_media_type" }, 415);
        }

        const bodyRead = await readBoundedBytes(request, maxWebhookBytes);
        if (!bodyRead.ok) {
          if (bodyRead.reason === "too_large") {
            return jsonNoStore({ error: "payload_too_large" }, 413);
          }
          return jsonNoStore({ error: "invalid_body" }, 400);
        }

        const verified = await verifyGitHubWebhook({
          secret: deps.webhookSecret,
          headers: request.headers,
          rawBody: bodyRead.bytes,
          maxPayloadBytes: maxWebhookBytes,
        });
        if (!verified.ok) {
          const mapped = mapVerificationFailure(verified.code);
          return jsonNoStore(
            { error: mapped.error, message: verified.message },
            mapped.status,
          );
        }

        let payload: unknown;
        try {
          const text = new TextDecoder("utf-8").decode(verified.payloadBytes);
          payload = JSON.parse(text);
        } catch {
          return jsonNoStore({ error: "invalid_json" }, 400);
        }

        const installationParsed = WebhookInstallationEnvelopeSchema.safeParse(payload);
        const installationId = installationParsed.success
          ? installationParsed.data.installation?.id
          : undefined;

        const normalized = normalizeGitHubWebhook({
          deliveryId: verified.deliveryId,
          event: verified.event,
          payload,
          receivedAt: nowIso,
        });
        if (!normalized.ok) {
          if (normalized.code === "UNSUPPORTED_EVENT") {
            return Response.json(
              { accepted: true, ignored: true, reason: "unsupported_event" },
              { status: 202 },
            );
          }
          return jsonNoStore(
            { error: "invalid_payload", message: normalized.message },
            400,
          );
        }

        const repo = normalizeRepoSlug(normalized.record.event.repo);
        if (repo === null) {
          return jsonNoStore({ error: "invalid_repo" }, 400);
        }

        if (deps.isGlobalWebhookTripped !== undefined) {
          const tripped = deps.isGlobalWebhookTripped(nowMs);
          if (tripped !== null) {
            return jsonNoStore(
              { error: "global_daily_budget_exceeded" },
              429,
              { "Retry-After": String(Math.max(1, Math.ceil(tripped.retryAfterSeconds))) },
            );
          }
        }

        if (deps.admitWebhook !== undefined) {
          const admitted = await deps.admitWebhook({
            repo,
            ...(installationId !== undefined ? { installationId } : {}),
            nowMs,
          });
          if (!admitted.allowed) {
            if (admitted.reason === "owner_quota_exceeded") {
              return jsonNoStore(
                {
                  error: "owner_webhook_quota_exceeded",
                  scope: admitted.scope,
                  retryAfterSeconds: admitted.retryAfterSeconds,
                },
                429,
                { "Retry-After": String(Math.max(1, Math.ceil(admitted.retryAfterSeconds))) },
              );
            }
            return jsonNoStore(
              { error: "global_daily_budget_exceeded" },
              429,
              { "Retry-After": String(Math.max(1, Math.ceil(admitted.retryAfterSeconds))) },
            );
          }
        }

        let dispatched: WebhookDispatchResult;
        try {
          dispatched = await deps.dispatchWebhook(
            repo,
            normalized.record,
            nowMs,
            installationId,
          );
        } catch (error: unknown) {
          if (isOwnerWebhookQuotaExceededError(error)) {
            return jsonNoStore(
              {
                error: "owner_webhook_quota_exceeded",
                scope: error.scope,
                retryAfterSeconds: error.retryAfterSeconds,
              },
              429,
              { "Retry-After": String(Math.max(1, Math.ceil(error.retryAfterSeconds))) },
            );
          }
          throw error;
        }

        if (deps.admitWebhook === undefined && installationId !== undefined) {
          await installationStore.record(repo, installationId);
        }

        if (deps.onWebhookRelay !== undefined) {
          const relayPromise = deps.onWebhookRelay({
            repo,
            ...(installationId !== undefined ? { installationId } : {}),
            rawBody: verified.payloadBytes,
            deliveryId: verified.deliveryId,
            event: verified.event,
            signature256: request.headers.get("X-Hub-Signature-256"),
          });
          if (deps.scheduleBackground !== undefined) {
            deps.scheduleBackground(relayPromise);
          } else {
            await relayPromise;
          }
        }

        return Response.json(
          {
            accepted: true,
            seq: dispatched.seq,
            cursor: dispatched.cursor,
            deliveryId: verified.deliveryId,
            deduplicated: dispatched.deduplicated,
          },
          { status: 202 },
        );
      }

      case "/v1/auth/github/callback": {
        const state = url.searchParams.get("state");
        const code = url.searchParams.get("code");
        if (code === null || code.trim().length === 0) {
          return jsonNoStore({ error: "missing_code" }, 400);
        }
        if (state === null || state.length === 0) {
          return jsonNoStore({ error: "missing_state" }, 400);
        }
        if (deps.oauthChallenges === undefined) {
          return jsonNoStore({ error: "oauth_not_configured" }, 503);
        }
        const sessionId = parseCookieValue(
          request.headers.get("Cookie"),
          OAUTH_SESSION_COOKIE_NAME,
        );
        if (sessionId === null) {
          return jsonNoStore({ error: "missing_oauth_session" }, 400);
        }
        const challenge =
          deps.oauthChallenges.consume !== undefined
            ? await deps.oauthChallenges.consume(sessionId, nowMs)
            : await deps.oauthChallenges.get(sessionId, nowMs);
        if (challenge === null) {
          return jsonNoStore({ error: "invalid_state" }, 400);
        }
        const checked = verifyOAuthCallback({
          challenge,
          receivedState: state,
          nowMs,
        });
        if (deps.oauthChallenges.consume === undefined) {
          await deps.oauthChallenges.delete(sessionId);
        }
        const clearCookie = buildOAuthSessionCookie("", 0);
        if (!checked.ok) {
          return jsonNoStore({ error: checked.reason }, 400, { "Set-Cookie": clearCookie });
        }
        return jsonNoStore({ ok: true, state }, 200, { "Set-Cookie": clearCookie });
      }

      case "/v1/auth/exchange": {
        if (deps.ingestPaused === true) {
          return jsonNoStore({ error: "service_paused" }, 503, { "Retry-After": "300" });
        }
        if (deps.isGlobalAuthExchangeTripped !== undefined) {
          const tripped = deps.isGlobalAuthExchangeTripped(nowMs);
          if (tripped !== null) {
            return jsonNoStore(
              { error: "global_daily_budget_exceeded" },
              429,
              { "Retry-After": String(Math.max(1, Math.ceil(tripped.retryAfterSeconds))) },
            );
          }
        }
        if (deps.github === undefined) {
          return jsonNoStore({ error: "github_auth_not_configured" }, 503);
        }
        const baseGithub = deps.github;
        const candidateMappings: { readonly repo: string; readonly installationId: number }[] = [];
        const trackingGithub: GitHubAuthClient = {
          getAuthenticatedUser: (token) => baseGithub.getAuthenticatedUser(token),
          listUserInstallations: (token) => baseGithub.listUserInstallations(token),
          listInstallationRepositories: async (token, installationId) => {
            const rawRepos = await baseGithub.listInstallationRepositories(token, installationId);
            const parsedRepos = GitHubInstallationReposResponseSchema.safeParse(rawRepos);
            if (parsedRepos.success) {
              for (const repo of parsedRepos.data.repositories) {
                const normalized = normalizeRepoSlug(repo.full_name);
                if (normalized !== null) {
                  candidateMappings.push({ repo: normalized, installationId });
                }
              }
            }
            return rawRepos;
          },
        };

        const admitAuthExchangeFn = deps.admitAuthExchange;
        let response: Response;
        try {
          response = await handleAuthExchange(request, {
            github: trackingGithub,
            store: deps.keyStore,
            nowIso,
            ...(admitAuthExchangeFn !== undefined
              ? {
                  admitAuthExchange: (ownerUserId: number) =>
                    admitAuthExchangeFn(ownerUserId, nowMs),
                }
              : {}),
            ...(deps.checkGlobalAuthExchangeBudget !== undefined
              ? {
                  checkGlobalBudget: () =>
                    deps.checkGlobalAuthExchangeBudget !== undefined
                      ? deps.checkGlobalAuthExchangeBudget(nowMs)
                      : Promise.resolve({
                          allowed: true,
                          retryAfterSeconds: 1,
                          resetAt: nowIso,
                        }),
                }
              : {}),
            ...(deps.checkOwnerAuthExchangeBudget !== undefined
              ? {
                  checkOwnerBudget: (ownerUserId: number) =>
                    deps.checkOwnerAuthExchangeBudget !== undefined
                      ? deps.checkOwnerAuthExchangeBudget(ownerUserId, nowMs)
                      : Promise.resolve({
                          allowed: true,
                          retryAfterSeconds: 1,
                          resetAt: nowIso,
                        }),
                }
              : {}),
          });
        } catch (error: unknown) {
          if (
            typeof error === "object" &&
            error !== null &&
            "code" in error &&
            error.code === "global_owner_limit_exceeded"
          ) {
            return jsonNoStore(
              { error: "global_daily_budget_exceeded" },
              429,
              { "Retry-After": "300" },
            );
          }
          if (
            typeof error === "object" &&
            error !== null &&
            "code" in error &&
            error.code === "key_limit_exceeded"
          ) {
            return jsonNoStore({ error: "key_limit_exceeded" }, 429);
          }
          if (
            typeof error === "object" &&
            error !== null &&
            "code" in error &&
            error.code === "custody_violation"
          ) {
            return jsonNoStore({ error: "invalid_request" }, 400);
          }
          throw error;
        }
        if (response.status === 201) {
          for (const mapping of candidateMappings) {
            await installationStore.record(mapping.repo, mapping.installationId);
          }
        }
        return response;
      }

      case "/v1/keys": {
        const auth = await verifyMachineKey(
          request.headers.get("Authorization"),
          deps.keyStore,
          nowIso,
        );
        if (!auth.ok) {
          return jsonNoStore({ error: auth.reason }, 401);
        }

        if (request.method === "GET") {
          const keys = await deps.keyStore.listByOwner(auth.record.ownerUserId);
          const visible = keys.filter((entry) => isKeyScopeSubset(entry, auth.record));
          return jsonNoStore({ keys: visible.map(sanitizeKeyRecord) }, 200);
        }

        if (request.method === "POST") {
          if (deps.checkKeyMutationBudget !== undefined) {
            const mutBudget = await deps.checkKeyMutationBudget(auth.record.ownerUserId, nowMs);
            if (!mutBudget.allowed) {
              return jsonNoStore(
                { error: "key_mutation_rate_exceeded" },
                429,
                { "Retry-After": String(Math.max(1, Math.ceil(mutBudget.retryAfterSeconds))) },
              );
            }
          }
          const ownerKeys = await deps.keyStore.listByOwner(auth.record.ownerUserId);
          const activeCount = ownerKeys.filter((entry) => !entry.revoked && entry.revokedAt === null).length;
          if (activeCount >= MAX_KEYS_PER_OWNER) {
            return jsonNoStore({ error: "key_limit_exceeded" }, 429);
          }

          if (!hasJsonContentType(request)) {
            return jsonNoStore({ error: "unsupported_media_type" }, 415);
          }

          const bodyRead = await readBoundedBytes(request, MAX_API_BODY_BYTES);
          if (!bodyRead.ok) {
            return jsonNoStore(
              { error: bodyRead.reason === "too_large" ? "payload_too_large" : "invalid_json" },
              bodyRead.reason === "too_large" ? 413 : 400,
            );
          }
          let rawBody: unknown;
          try {
            rawBody = JSON.parse(new TextDecoder("utf-8").decode(bodyRead.bytes));
          } catch {
            return jsonNoStore({ error: "invalid_json" }, 400);
          }
          const parsed = CreateKeyBodySchema.safeParse(rawBody);
          if (!parsed.success) {
            return jsonNoStore({ error: "invalid_request" }, 400);
          }

          let requestedInstallations: readonly number[];
          if (parsed.data.installationIds !== undefined) {
            const uniqueInstalls = Array.from(new Set(parsed.data.installationIds));
            for (const instId of uniqueInstalls) {
              if (!auth.record.allowedInstallations.includes(instId)) {
                return jsonNoStore({ error: "installation_scope_denied" }, 403);
              }
            }
            requestedInstallations = uniqueInstalls;
          } else {
            requestedInstallations = [...auth.record.allowedInstallations];
          }

          let requestedRepos: readonly string[];
          if (parsed.data.repos !== undefined) {
            const normalizedRepos: string[] = [];
            for (const rawRepo of parsed.data.repos) {
              const normalized = normalizeRepoSlug(rawRepo);
              if (normalized === null) {
                return jsonNoStore({ error: "invalid_repo_format" }, 400);
              }
              normalizedRepos.push(normalized);
            }
            const uniqueRepos = Array.from(new Set(normalizedRepos));
            for (const repo of uniqueRepos) {
              if (!(await authorizeMachineKeyRepoAsync(auth.record, repo, installationStore))) {
                return jsonNoStore({ error: "repo_scope_denied" }, 403);
              }
            }
            requestedRepos = uniqueRepos;
          } else {
            requestedRepos = [...auth.record.allowedRepos];
          }

          if (requestedRepos.length === 0 && requestedInstallations.length === 0) {
            return jsonNoStore({ error: "empty_scope" }, 403);
          }

          const minted = await mintMachineKey({
            ownerUserId: auth.record.ownerUserId,
            ownerLogin: auth.record.ownerLogin,
            allowedInstallations: [...requestedInstallations],
            allowedRepos: [...requestedRepos],
            label: parsed.data.label,
            nowIso,
          });
          try {
            await deps.keyStore.put(minted.record);
          } catch (error: unknown) {
            if (
              typeof error === "object" &&
              error !== null &&
              "code" in error &&
              error.code === "key_limit_exceeded"
            ) {
              return jsonNoStore({ error: "key_limit_exceeded" }, 429);
            }
            if (
              typeof error === "object" &&
              error !== null &&
              "code" in error &&
              error.code === "custody_violation"
            ) {
              return jsonNoStore({ error: "invalid_request" }, 400);
            }
            throw error;
          }

          return jsonNoStore(
            {
              token: minted.token,
              key: sanitizeKeyRecord(minted.record),
            },
            201,
          );
        }

        if (deps.checkKeyMutationBudget !== undefined) {
          const mutBudget = await deps.checkKeyMutationBudget(auth.record.ownerUserId, nowMs);
          if (!mutBudget.allowed) {
            return jsonNoStore(
              { error: "key_mutation_rate_exceeded" },
              429,
              { "Retry-After": String(Math.max(1, Math.ceil(mutBudget.retryAfterSeconds))) },
            );
          }
        }

        let targetId = url.searchParams.get("id");
        if (targetId === null || targetId.trim().length === 0) {
          const bodyRead = await readBoundedBytes(request, MAX_API_BODY_BYTES);
          if (!bodyRead.ok) {
            return jsonNoStore(
              { error: bodyRead.reason === "too_large" ? "payload_too_large" : "invalid_json" },
              bodyRead.reason === "too_large" ? 413 : 400,
            );
          }
          let rawBody: unknown;
          try {
            rawBody = JSON.parse(new TextDecoder("utf-8").decode(bodyRead.bytes));
          } catch {
            return jsonNoStore({ error: "missing_key_id" }, 400);
          }
          const parsed = DeleteKeyBodySchema.safeParse(rawBody);
          if (!parsed.success) {
            return jsonNoStore({ error: "missing_key_id" }, 400);
          }
          targetId = parsed.data.id;
        }

        const ownerKeys = await deps.keyStore.listByOwner(auth.record.ownerUserId);
        const targetRecord = ownerKeys.find((entry) => entry.id === targetId.trim());
        if (targetRecord === undefined || !isKeyScopeSubset(targetRecord, auth.record)) {
          return jsonNoStore({ error: "key_not_found" }, 404);
        }
        const revoked = await deps.keyStore.revoke(targetId.trim(), auth.record.ownerUserId, nowIso);
        if (revoked === null) {
          return jsonNoStore({ error: "key_not_found" }, 404);
        }
        if (deps.onKeyRevoked !== undefined) {
          await deps.onKeyRevoked(revoked.id, revoked);
        }
        return jsonNoStore({ revoked: true, key: sanitizeKeyRecord(revoked) }, 200);
      }

      case "/v1/relay/verify": {
        const auth = await verifyMachineKey(
          request.headers.get("Authorization"),
          deps.keyStore,
          nowIso,
        );
        if (!auth.ok) {
          return jsonNoStore({ error: auth.reason }, 401);
        }
        if (deps.relayChallenges === undefined) {
          return jsonNoStore({ error: "relay_challenges_not_configured" }, 503);
        }

        if (!hasJsonContentType(request)) {
          return jsonNoStore({ error: "unsupported_media_type" }, 415);
        }

        const bodyRead = await readBoundedBytes(request, MAX_API_BODY_BYTES);
        if (!bodyRead.ok) {
          return jsonNoStore(
            { error: bodyRead.reason === "too_large" ? "payload_too_large" : "invalid_json" },
            bodyRead.reason === "too_large" ? 413 : 400,
          );
        }
        let rawBody: unknown;
        try {
          rawBody = JSON.parse(new TextDecoder("utf-8").decode(bodyRead.bytes));
        } catch {
          return jsonNoStore({ error: "invalid_json" }, 400);
        }
        const parsed = RelayVerifyBodySchema.safeParse(rawBody);
        if (!parsed.success) {
          return jsonNoStore({ error: "invalid_request" }, 400);
        }

        const built = buildChallengeUrl(parsed.data.targetUrl, deps.relaySsrfOptions);
        if (!built.ok) {
          return jsonNoStore(
            { verified: false, reason: built.reason, detail: built.detail },
            422,
          );
        }

        if (deps.checkRelayVerifyBudget !== undefined) {
          const verifyBudget = await deps.checkRelayVerifyBudget(auth.record.ownerUserId, nowMs);
          if (!verifyBudget.allowed) {
            return jsonNoStore(
              { error: "relay_verify_rate_exceeded" },
              429,
              { "Retry-After": String(Math.max(1, Math.ceil(verifyBudget.retryAfterSeconds))) },
            );
          }
        }

        if (parsed.data.action === "challenge") {
          const challengeToken = generateChallengeToken();
          const ttlMs = deps.relayChallengeTtlMs ?? DEFAULT_RELAY_CHALLENGE_TTL_MS;
          const expiresAtMs = nowMs + ttlMs;
          try {
            await deps.relayChallenges.set(
              auth.record.ownerUserId,
              built.host,
              {
                token: challengeToken,
                host: built.host,
                expiresAtMs,
              },
              nowMs,
            );
          } catch (error: unknown) {
            if (
              typeof error === "object" &&
              error !== null &&
              "code" in error &&
              error.code === "relay_challenge_limit_exceeded"
            ) {
              return jsonNoStore({ error: "relay_challenge_limit_exceeded" }, 429);
            }
            throw error;
          }
          return jsonNoStore(
            {
              challengeToken,
              challengeUrl: built.url,
              host: built.host,
              expiresAtMs,
            },
            201,
          );
        }

        let verifiedRepo: string | undefined;
        let verifiedInstallationId: number | undefined = parsed.data.installationId;
        const resolvedScopes: ResolvedRelayScope[] = [];

        if (parsed.data.repo === undefined && parsed.data.installationId !== undefined) {
          if (auth.record.allowedRepos.length > 0) {
            return jsonNoStore({ error: "repo_scope_denied" }, 403);
          }
          if (!auth.record.allowedInstallations.includes(parsed.data.installationId)) {
            return jsonNoStore({ error: "installation_scope_denied" }, 403);
          }
          resolvedScopes.push({ installationId: parsed.data.installationId });
        } else if (parsed.data.repo !== undefined) {
          const normalized = normalizeRepoSlug(parsed.data.repo);
          if (normalized === null) {
            return jsonNoStore({ error: "invalid_repo_format" }, 400);
          }
          if (!(await authorizeMachineKeyRepoAsync(auth.record, normalized, installationStore))) {
            return jsonNoStore({ error: "repo_scope_denied" }, 403);
          }
          verifiedRepo = normalized;
          const knownInstallations = await installationStore.getAll(normalized);
          if (parsed.data.installationId !== undefined) {
            if (!auth.record.allowedInstallations.includes(parsed.data.installationId)) {
              return jsonNoStore({ error: "installation_scope_denied" }, 403);
            }
            if (
              knownInstallations.length > 0 &&
              !knownInstallations.includes(parsed.data.installationId)
            ) {
              return jsonNoStore({ error: "installation_scope_denied" }, 403);
            }
            resolvedScopes.push({
              repo: normalized,
              installationId: parsed.data.installationId,
            });
          } else if (auth.record.allowedInstallations.length > 0) {
            const matchedInstallation = knownInstallations.find((instId) =>
              auth.record.allowedInstallations.includes(instId),
            );
            verifiedInstallationId = matchedInstallation;
            resolvedScopes.push({
              repo: normalized,
              ...(matchedInstallation !== undefined ? { installationId: matchedInstallation } : {}),
            });
          } else {
            resolvedScopes.push({ repo: normalized });
          }
        } else if (auth.record.allowedRepos.length > 0) {
          for (const candidateRepo of auth.record.allowedRepos) {
            const normalized = normalizeRepoSlug(candidateRepo);
            if (normalized === null) {
              continue;
            }
            if (!(await authorizeMachineKeyRepoAsync(auth.record, normalized, installationStore))) {
              continue;
            }
            if (auth.record.allowedInstallations.length > 0) {
              const knownInstallations = await installationStore.getAll(normalized);
              const matchedInstallation = knownInstallations.find((instId) =>
                auth.record.allowedInstallations.includes(instId),
              );
              resolvedScopes.push({
                repo: normalized,
                ...(matchedInstallation !== undefined
                  ? { installationId: matchedInstallation }
                  : {}),
              });
            } else {
              resolvedScopes.push({ repo: normalized });
            }
          }
          if (resolvedScopes.length === 0) {
            return jsonNoStore({ error: "repo_scope_denied" }, 403);
          }
        } else if (auth.record.allowedInstallations.length > 0) {
          for (const instId of auth.record.allowedInstallations) {
            resolvedScopes.push({ installationId: instId });
          }
        } else {
          return jsonNoStore({ error: "empty_scope" }, 403);
        }

        const storedChallenge = await deps.relayChallenges.get(
          auth.record.ownerUserId,
          built.host,
          nowMs,
        );
        if (storedChallenge === null) {
          return jsonNoStore({ error: "challenge_not_found" }, 404);
        }

        const result = await verifyDomainOwnership({
          targetUrl: parsed.data.targetUrl,
          expectedToken: storedChallenge.token,
          ...(deps.relayFetchImpl !== undefined ? { fetchImpl: deps.relayFetchImpl } : {}),
          ...(deps.relaySsrfOptions !== undefined ? { ssrfOptions: deps.relaySsrfOptions } : {}),
        });
        if (result.verified) {
          const consumeNowMs = nowMsFn();
          if (deps.relayChallenges.consumeMatching !== undefined) {
            const consumed = await deps.relayChallenges.consumeMatching(
              auth.record.ownerUserId,
              built.host,
              storedChallenge.token,
              consumeNowMs,
            );
            if (!consumed) {
              return jsonNoStore({ error: "challenge_not_found" }, 404);
            }
          } else {
            await deps.relayChallenges.delete(auth.record.ownerUserId, built.host);
          }
          if (deps.onRelayVerified !== undefined) {
            try {
              await deps.onRelayVerified({
                record: auth.record,
                host: result.host,
                targetUrl: parsed.data.targetUrl,
                ...(verifiedRepo !== undefined ? { repo: verifiedRepo } : {}),
                ...(verifiedInstallationId !== undefined
                  ? { installationId: verifiedInstallationId }
                  : {}),
                resolvedScopes,
                nowIso,
              });
            } catch (error: unknown) {
              if (
                typeof error === "object" &&
                error !== null &&
                "code" in error &&
                error.code === "relay_target_limit_exceeded"
              ) {
                return jsonNoStore({ error: "relay_target_limit_exceeded" }, 429);
              }
              if (
                typeof error === "object" &&
                error !== null &&
                "code" in error &&
                error.code === "custody_violation"
              ) {
                return jsonNoStore({ error: "invalid_request" }, 400);
              }
              throw error;
            }
          }
          return jsonNoStore(result, 200);
        }
        return jsonNoStore(result, 422);
      }

      case "/v1/state": {
        const auth = await verifyMachineKey(
          request.headers.get("Authorization"),
          deps.keyStore,
          nowIso,
        );
        if (!auth.ok) {
          return jsonNoStore({ error: auth.reason }, 401);
        }

        const rawRepo = url.searchParams.get("repo");
        const repo = rawRepo !== null ? normalizeRepoSlug(rawRepo) : null;
        if (repo === null) {
          return jsonNoStore({ error: "invalid_repo" }, 400);
        }

        if (!(await authorizeMachineKeyRepoAsync(auth.record, repo, installationStore))) {
          return jsonNoStore({ error: "repo_forbidden" }, 403);
        }

        let target: WaitTarget | undefined;
        const rawTarget = url.searchParams.get("target");
        if (rawTarget !== null) {
          let decodedTarget: unknown;
          try {
            decodedTarget = JSON.parse(rawTarget);
          } catch {
            return jsonNoStore({ error: "invalid_target" }, 400);
          }
          const parsedTarget = WaitTargetSchema.safeParse(decodedTarget);
          if (!parsedTarget.success) {
            return jsonNoStore({ error: "invalid_target" }, 400);
          }
          target = parsedTarget.data;
        }

        const stateResult = await deps.queryRepoState(repo, target, nowMs);
        return jsonNoStore(stateResult, 200);
      }

      case "/v1/connect": {
        const auth = await verifyMachineKey(
          request.headers.get("Authorization"),
          deps.keyStore,
          nowIso,
        );
        if (!auth.ok) {
          return jsonNoStore({ error: auth.reason }, 401);
        }

        const upgrade = request.headers.get("Upgrade");
        if (upgrade === null || upgrade.toLowerCase() !== "websocket") {
          return jsonNoStore({ error: "upgrade_required" }, 426);
        }

        return deps.handleWebSocketUpgrade(request, auth.record, deps.installationRegistry);
      }

      default: {
        return jsonNoStore({ error: "not_found" }, 404);
      }
    }
  };
}

export interface LocalRepoHubOptions {
  readonly sql?: SqlStorageAdapter;
  readonly sockets?: SocketRegistry;
  readonly alarms?: AlarmScheduler;
  readonly nowMs?: () => number;
  readonly maxConcurrentSockets?: number;
  readonly maxConcurrentSocketsPerKey?: number;
  readonly onInterestArmed?: (
    socketId: string,
    interestIds: readonly string[],
    interests: readonly Interest[],
  ) => void;
}

class NoopAlarmScheduler implements AlarmScheduler {
  public scheduledAtMs: number | null = null;

  public async setAlarm(timestampMs: number): Promise<void> {
    this.scheduledAtMs = timestampMs;
  }

  public async getAlarm(): Promise<number | null> {
    return this.scheduledAtMs;
  }

  public async deleteAlarm(): Promise<void> {
    this.scheduledAtMs = null;
  }
}

export class LocalGatewayHub {
  private readonly repoStates = new Map<string, RepoState>();
  private readonly activeSockets = new Set<HibernatableSocketLike>();
  private readonly socketIds = new Map<HibernatableSocketLike, string>();
  private readonly socketAuthRecords = new Map<string, MachineKeyRecord>();
  private readonly revokedKeyIds = new Set<string>();
  private readonly alarms: AlarmScheduler;
  public readonly core: RepoHubCore;
  public readonly installationRegistry: RepoInstallationRegistry;
  private readonly nowMs: () => number;

  public constructor(
    installationRegistry: RepoInstallationRegistry,
    options: LocalRepoHubOptions = {},
  ) {
    this.installationRegistry = installationRegistry;
    this.nowMs = options.nowMs ?? (() => Date.now());
    const sql = options.sql ?? new InMemoryRepoHubSqlAdapter();
    const sockets = options.sockets ?? {
      getWebSockets: () => Array.from(this.activeSockets),
    };
    this.alarms = options.alarms ?? new NoopAlarmScheduler();

    this.core = new RepoHubCore(sql, sockets, this.alarms, {
      nowMs: this.nowMs,
      ...(options.maxConcurrentSockets !== undefined
        ? { maxConcurrentSocketsPerOwner: options.maxConcurrentSockets }
        : {}),
      ...(options.maxConcurrentSocketsPerKey !== undefined
        ? { maxConcurrentSocketsPerKey: options.maxConcurrentSocketsPerKey }
        : {}),
      authorizeRepo: (repo, context) => {
        const record = this.socketAuthRecords.get(context.socketId);
        if (record === undefined || record.revoked || this.revokedKeyIds.has(record.id)) {
          return false;
        }
        return authorizeMachineKeyRepo(record, repo, this.installationRegistry);
      },
      evaluateWaitTarget: (repo, target, nowMs) => {
        const state = this.getOrCreateRepoState(repo);
        return evaluatePredicate(state, target, nowMs);
      },
      ...(options.onInterestArmed !== undefined
        ? { onInterestArmed: options.onInterestArmed }
        : {}),
    });
  }

  public revokeKey(keyId: string): void {
    this.revokedKeyIds.add(keyId);
    for (const socket of Array.from(this.activeSockets)) {
      const socketId = this.socketIds.get(socket);
      const record = socketId !== undefined ? this.socketAuthRecords.get(socketId) : undefined;
      if (socketId !== undefined && record?.id === keyId) {
        this.detachSocket(socket, socketId);
        try {
          socket.close(1008, "key_revoked");
        } catch {
          // already closed
        }
      }
    }
  }

  public getOrCreateRepoState(repo: string): RepoState {
    const key = normalizeRepoSlug(repo) ?? repo.toLowerCase();
    const existing = this.repoStates.get(key);
    if (existing !== undefined) {
      return existing;
    }
    const created = createRepoState(key);
    this.repoStates.set(key, created);
    return created;
  }

  public async attachSocket(
    socket: HibernatableSocketLike,
    options: AttachSocketOptions,
    authRecord: MachineKeyRecord,
  ): Promise<void> {
    const capacity = this.core.checkSocketCapacity(authRecord.id, options.nowMs ?? this.nowMs());
    if (!capacity.allowed) {
      const err = new Error(`Socket limit exceeded for ${capacity.scope}`);
      Object.defineProperty(err, "code", { value: "socket_limit_exceeded" });
      Object.defineProperty(err, "scope", { value: capacity.scope });
      throw err;
    }
    this.socketAuthRecords.set(options.socketId, authRecord);
    this.socketIds.set(socket, options.socketId);
    this.activeSockets.add(socket);
    await this.core.attachSocket(socket, {
      ...options,
      principalId: `key:${authRecord.id}`,
      keyId: authRecord.id,
      ownerLogin: authRecord.ownerLogin,
      allowedRepos: authRecord.allowedRepos,
      allowedInstallations: authRecord.allowedInstallations,
    });
  }

  public detachSocket(socket: HibernatableSocketLike, socketId: string): void {
    this.activeSockets.delete(socket);
    this.socketIds.delete(socket);
    this.socketAuthRecords.delete(socketId);
    this.core.detachSocket(socketId);
  }

  public async handleClientMessage(
    socket: HibernatableSocketLike,
    rawMessage: string,
    nowMs: number = this.nowMs(),
  ): Promise<void> {
    await this.core.handleClientMessage(socket, rawMessage, nowMs);
  }

  public async ingestWebhook(
    repo: string,
    record: NormalizedWebhookRecord,
    nowMs: number = this.nowMs(),
  ): Promise<{ readonly state: RepoState; readonly outcome: IngestOutcome }> {
    const key = normalizeRepoSlug(repo) ?? repo.toLowerCase();
    const prevState = this.getOrCreateRepoState(key);
    const isDuplicate =
      prevState.seenDeliveryIds.includes(record.event.deliveryId) ||
      this.core.ringBuffer.hasDelivery(record.event.deliveryId);
    const forcedSeq = isDuplicate ? undefined : this.core.ringBuffer.getLatestSeq() + 1;
    const nextState = isDuplicate
      ? prevState
      : applyWebhookEvent(
          prevState,
          record,
          forcedSeq !== undefined ? { forcedSeq } : undefined,
        );
    this.repoStates.set(key, nextState);

    const incomingEvent = toHubIncomingEvent(record);
    const outcome = await this.core.ingestEvent(incomingEvent, nowMs);
    if (outcome.appendResult.deduplicated && nextState !== prevState) {
      this.repoStates.set(key, prevState);
      return { state: prevState, outcome };
    }
    return { state: nextState, outcome };
  }

  public queryState(
    repo: string,
    target: WaitTarget | undefined,
    nowMs: number = this.nowMs(),
  ): RepoStateQueryResult {
    const key = normalizeRepoSlug(repo) ?? repo.toLowerCase();
    const state = this.getOrCreateRepoState(key);
    const seq = this.core.ringBuffer.getLatestSeq();
    const cursor = this.core.ringBuffer.getLatestCursor();
    const stateSummary = summarizeRepoState(state);
    if (target === undefined) {
      return { repo: key, seq, cursor, stateSummary };
    }
    const evaluation = evaluatePredicate(state, target, nowMs);
    return { repo: key, seq, cursor, stateSummary, evaluation };
  }

  public async onAlarm(nowMs: number = this.nowMs()): Promise<AlarmOutcome> {
    return this.core.onAlarm(nowMs);
  }
}
