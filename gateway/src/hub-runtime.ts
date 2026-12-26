import {
  WaitTargetSchema,
  type PredicateEvaluation,
  type WaitTarget,
} from "@wfg/protocol";
import { z } from "zod";
import {
  GitHubInstallationReposResponseSchema,
  canSubscribeRepo,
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
  verifyDomainOwnership,
  type SsrfGuardOptions,
} from "./relay/index.js";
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

const RelayVerifyBodySchema = z
  .object({
    targetUrl: z.string().trim().min(1).max(2048),
    expectedToken: z.string().trim().min(1).max(512),
  })
  .strict();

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

export class RepoInstallationRegistry {
  private readonly installationsByRepo = new Map<string, Set<number>>();

  public record(repo: string, installationId: number): void {
    const normalized = normalizeRepoSlug(repo);
    if (normalized === null || !Number.isSafeInteger(installationId) || installationId <= 0) {
      return;
    }
    const existing = this.installationsByRepo.get(normalized) ?? new Set<number>();
    existing.add(installationId);
    this.installationsByRepo.set(normalized, existing);
  }

  public get(repo: string): number | undefined {
    const normalized = normalizeRepoSlug(repo);
    if (normalized === null) {
      return undefined;
    }
    const set = this.installationsByRepo.get(normalized);
    if (set === undefined) {
      return undefined;
    }
    const first = set.values().next();
    return first.done ? undefined : first.value;
  }

  public getAll(repo: string): readonly number[] {
    const normalized = normalizeRepoSlug(repo);
    if (normalized === null) {
      return [];
    }
    const set = this.installationsByRepo.get(normalized);
    return set === undefined ? [] : Array.from(set.values());
  }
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

export interface OAuthChallengeStore {
  get(state: string): Promise<OAuthLoginChallenge | null>;
  delete(state: string): Promise<void>;
}

export class InMemoryOAuthChallengeStore implements OAuthChallengeStore {
  private readonly challenges = new Map<string, OAuthLoginChallenge>();

  public set(challenge: OAuthLoginChallenge): void {
    this.challenges.set(challenge.state, challenge);
  }

  public async get(state: string): Promise<OAuthLoginChallenge | null> {
    return this.challenges.get(state) ?? null;
  }

  public async delete(state: string): Promise<void> {
    this.challenges.delete(state);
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

export interface GatewayRuntimeDeps {
  readonly webhookSecret?: string;
  readonly keyStore: MachineKeyStore;
  readonly installationRegistry: RepoInstallationRegistry;
  readonly github?: GitHubAuthClient;
  readonly oauthChallenges?: OAuthChallengeStore;
  readonly relayFetchImpl?: typeof fetch;
  readonly relaySsrfOptions?: SsrfGuardOptions;
  readonly onWebhookRelay?: (ctx: WebhookRelayContext) => Promise<void>;
  readonly dispatchWebhook: (
    repo: string,
    record: NormalizedWebhookRecord,
    nowMs: number,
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

  return async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const route = GATEWAY_ROUTES.find((entry) => entry.path === url.pathname);
    if (!route) {
      return Response.json({ error: "not_found" }, { status: 404 });
    }
    if (!route.methods.some((method) => method === request.method)) {
      return Response.json(
        { error: "method_not_allowed" },
        { status: 405, headers: { Allow: route.methods.join(", ") } },
      );
    }

    const nowMs = nowMsFn();
    const nowIso = new Date(nowMs).toISOString();

    switch (url.pathname) {
      case "/healthz": {
        return Response.json({ status: "ok" });
      }

      case "/webhooks/github": {
        if (deps.webhookSecret === undefined || deps.webhookSecret.length === 0) {
          return Response.json({ error: "webhook_secret_missing" }, { status: 503 });
        }

        const bodyRead = await readBoundedBytes(request, maxWebhookBytes);
        if (!bodyRead.ok) {
          if (bodyRead.reason === "too_large") {
            return Response.json({ error: "payload_too_large" }, { status: 413 });
          }
          return Response.json({ error: "invalid_body" }, { status: 400 });
        }

        const verified = await verifyGitHubWebhook({
          secret: deps.webhookSecret,
          headers: request.headers,
          rawBody: bodyRead.bytes,
          maxPayloadBytes: maxWebhookBytes,
        });
        if (!verified.ok) {
          const mapped = mapVerificationFailure(verified.code);
          return Response.json(
            { error: mapped.error, message: verified.message },
            { status: mapped.status },
          );
        }

        let payload: unknown;
        try {
          const text = new TextDecoder("utf-8").decode(verified.payloadBytes);
          payload = JSON.parse(text);
        } catch {
          return Response.json({ error: "invalid_json" }, { status: 400 });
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
          return Response.json(
            { error: "invalid_payload", message: normalized.message },
            { status: 400 },
          );
        }

        const repo = normalizeRepoSlug(normalized.record.event.repo);
        if (repo === null) {
          return Response.json({ error: "invalid_repo" }, { status: 400 });
        }

        if (installationId !== undefined) {
          deps.installationRegistry.record(repo, installationId);
        }

        const dispatched = await deps.dispatchWebhook(repo, normalized.record, nowMs);

        if (deps.onWebhookRelay !== undefined) {
          await deps.onWebhookRelay({
            repo,
            ...(installationId !== undefined ? { installationId } : {}),
            rawBody: verified.payloadBytes,
            deliveryId: verified.deliveryId,
            event: verified.event,
            signature256: request.headers.get("X-Hub-Signature-256"),
          });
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
        const challenge = await deps.oauthChallenges.get(state);
        if (challenge === null) {
          return jsonNoStore({ error: "invalid_state" }, 400);
        }
        const checked = verifyOAuthCallback({
          challenge,
          receivedState: state,
          nowMs,
        });
        await deps.oauthChallenges.delete(state);
        if (!checked.ok) {
          return jsonNoStore({ error: checked.reason }, 400);
        }
        return jsonNoStore({ ok: true, state }, 200);
      }

      case "/v1/auth/exchange": {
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

        const response = await handleAuthExchange(request, {
          github: trackingGithub,
          store: deps.keyStore,
          nowIso,
        });
        if (response.status === 201) {
          for (const mapping of candidateMappings) {
            deps.installationRegistry.record(mapping.repo, mapping.installationId);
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
          return jsonNoStore({ keys: keys.map(sanitizeKeyRecord) }, 200);
        }

        if (request.method === "POST") {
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
              if (!authorizeMachineKeyRepo(auth.record, repo, deps.installationRegistry)) {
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
          await deps.keyStore.put(minted.record);

          return jsonNoStore(
            {
              token: minted.token,
              key: sanitizeKeyRecord(minted.record),
            },
            201,
          );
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

        const revoked = await deps.keyStore.revoke(targetId.trim(), auth.record.ownerUserId, nowIso);
        if (revoked === null) {
          return jsonNoStore({ error: "key_not_found" }, 404);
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

        const result = await verifyDomainOwnership({
          targetUrl: parsed.data.targetUrl,
          expectedToken: parsed.data.expectedToken,
          ...(deps.relayFetchImpl !== undefined ? { fetchImpl: deps.relayFetchImpl } : {}),
          ...(deps.relaySsrfOptions !== undefined ? { ssrfOptions: deps.relaySsrfOptions } : {}),
        });
        return jsonNoStore(result, result.verified ? 200 : 422);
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

        if (!authorizeMachineKeyRepo(auth.record, repo, deps.installationRegistry)) {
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
        return Response.json({ error: "not_found" }, { status: 404 });
      }
    }
  };
}

export interface LocalRepoHubOptions {
  readonly sql?: SqlStorageAdapter;
  readonly sockets?: SocketRegistry;
  readonly alarms?: AlarmScheduler;
  readonly nowMs?: () => number;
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
  private readonly socketAuthRecords = new Map<string, MachineKeyRecord>();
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
      authorizeRepo: (repo, context) => {
        const record = this.socketAuthRecords.get(context.socketId);
        if (record === undefined) {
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
    this.socketAuthRecords.set(options.socketId, authRecord);
    this.activeSockets.add(socket);
    await this.core.attachSocket(socket, options);
  }

  public detachSocket(socket: HibernatableSocketLike, socketId: string): void {
    this.activeSockets.delete(socket);
    this.socketAuthRecords.delete(socketId);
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
    const nextState = applyWebhookEvent(prevState, record);
    this.repoStates.set(key, nextState);

    const incomingEvent = toHubIncomingEvent(record);
    const outcome = await this.core.ingestEvent(incomingEvent, nowMs);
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
