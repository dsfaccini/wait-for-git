import { PredicateEvaluationSchema, WaitTargetSchema } from "@wfg/protocol";
import { z } from "zod";
import {
  InMemoryMachineKeyStore,
  type MachineKeyRecord,
  type MachineKeyStore,
} from "./auth/index.js";
import {
  RepoHubCore,
  fromCloudflareSqlStorage,
  type HibernatableSocketLike,
  type SocketAttachment,
} from "./do/index.js";
import {
  applyWebhookEvent,
  createRepoState,
  evaluatePredicate,
  type RepoState,
} from "./engine/index.js";
import {
  RepoInstallationRegistry,
  authorizeMachineKeyRepo,
  createGatewayHandler,
  summarizeRepoState,
  toHubIncomingEvent,
  type OAuthChallengeStore,
  type RepoStateQueryResult,
  type WebhookDispatchResult,
} from "./hub-runtime.js";
import type { NormalizedWebhookRecord } from "./webhooks/index.js";

export interface RepoHubStub {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface RepoHubBinding {
  getByName(name: string): RepoHubStub;
}

export interface Env {
  readonly REPO_HUB: RepoHubBinding;
  readonly GITHUB_WEBHOOK_SECRET?: string;
}

const DoWebhookBodySchema = z.object({
  repo: z.string().min(1),
  installationId: z.number().int().positive().optional(),
  nowMs: z.number().int().nonnegative(),
  record: z.custom<NormalizedWebhookRecord>(
    (value) => typeof value === "object" && value !== null && "event" in value && "detail" in value,
  ),
});

const DoConnectHeaderSchema = z.object({
  socketId: z.string().min(1).max(128),
  principalId: z.string().min(1).max(128),
  allowedRepos: z.array(z.string()),
  allowedInstallations: z.array(z.number().int().positive()),
  repoInstallations: z.record(z.string(), z.array(z.number().int().positive())).optional(),
});

const SocketAuthMetaSchema = z.object({
  socketId: z.string().min(1),
  allowedRepos: z.array(z.string()),
  allowedInstallations: z.array(z.number().int().positive()),
});

const sharedKeyStore: MachineKeyStore = new InMemoryMachineKeyStore();
const sharedInstallationRegistry = new RepoInstallationRegistry();
const sharedOAuthChallenges: OAuthChallengeStore | undefined = undefined;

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

export class RepoHubDO implements DurableObject {
  private readonly ctx: DurableObjectState;
  private readonly core: RepoHubCore;
  private readonly repoStates = new Map<string, RepoState>();
  private readonly socketScopes = new Map<
    string,
    { readonly allowedRepos: readonly string[]; readonly allowedInstallations: readonly number[] }
  >();
  private readonly installationRegistry = new RepoInstallationRegistry();

  public constructor(ctx: DurableObjectState, _env: Env) {
    this.ctx = ctx;
    const sql = fromCloudflareSqlStorage(this.ctx.storage.sql, (fn) =>
      this.ctx.storage.transactionSync(fn),
    );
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
        authorizeRepo: (repo, context) => {
          const scope = this.socketScopes.get(context.socketId);
          if (scope === undefined) {
            return false;
          }
          const syntheticRecord: MachineKeyRecord = {
            id: `mk_cf_${context.socketId}`,
            tokenHash: "0".repeat(64),
            prefix: "wfg_000000",
            ownerUserId: 1,
            ownerLogin: "cf",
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
        evaluateWaitTarget: (repo, target, nowMs) => {
          const state = this.getOrCreateState(repo);
          return evaluatePredicate(state, target, nowMs);
        },
      },
    );
  }

  private getOrCreateState(repo: string): RepoState {
    const key = repo.toLowerCase();
    const existing = this.repoStates.get(key);
    if (existing !== undefined) {
      return existing;
    }
    const created = createRepoState(key);
    this.repoStates.set(key, created);
    return created;
  }

  public async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/internal/webhook" && request.method === "POST") {
      const rawBody: unknown = await request.json();
      const parsed = DoWebhookBodySchema.safeParse(rawBody);
      if (!parsed.success) {
        return Response.json({ error: "invalid_webhook_dispatch" }, { status: 400 });
      }
      const key = parsed.data.repo.toLowerCase();
      if (parsed.data.installationId !== undefined) {
        this.installationRegistry.record(key, parsed.data.installationId);
      }
      const nextState = applyWebhookEvent(this.getOrCreateState(key), parsed.data.record);
      this.repoStates.set(key, nextState);
      const outcome = await this.core.ingestEvent(
        toHubIncomingEvent(parsed.data.record),
        parsed.data.nowMs,
      );
      const result: WebhookDispatchResult = {
        seq: outcome.appendResult.event.seq,
        cursor: outcome.appendResult.cursor,
        deduplicated: outcome.appendResult.deduplicated,
      };
      return Response.json(result, { status: 200 });
    }

    if (url.pathname === "/internal/state" && request.method === "GET") {
      const repo = url.searchParams.get("repo");
      if (repo === null || repo.length === 0) {
        return Response.json({ error: "invalid_repo" }, { status: 400 });
      }
      const key = repo.toLowerCase();
      const state = this.getOrCreateState(key);
      const seq = this.core.ringBuffer.getLatestSeq();
      const cursor = this.core.ringBuffer.getLatestCursor();
      const stateSummary = summarizeRepoState(state);
      const rawTarget = url.searchParams.get("target");
      if (rawTarget === null) {
        const payload: RepoStateQueryResult = { repo: key, seq, cursor, stateSummary };
        return Response.json(payload, { status: 200 });
      }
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
      const evaluation = evaluatePredicate(state, parsedTarget.data, Date.now());
      const payload: RepoStateQueryResult = { repo: key, seq, cursor, stateSummary, evaluation };
      return Response.json(payload, { status: 200 });
    }

    if (url.pathname === "/internal/connect" && request.method === "GET") {
      const metaRaw = request.headers.get("X-Wfg-Socket-Scope");
      if (metaRaw === null) {
        return Response.json({ error: "missing_socket_scope" }, { status: 400 });
      }
      let metaJson: unknown;
      try {
        metaJson = JSON.parse(metaRaw);
      } catch {
        return Response.json({ error: "invalid_socket_scope" }, { status: 400 });
      }
      const parsedMeta = DoConnectHeaderSchema.safeParse(metaJson);
      if (!parsedMeta.success) {
        return Response.json({ error: "invalid_socket_scope" }, { status: 400 });
      }

      const pair = new WebSocketPair();
      const client = pair[0];
      const server = pair[1];
      this.ctx.acceptWebSocket(server);
      if (parsedMeta.data.repoInstallations !== undefined) {
        for (const [repoKey, instIds] of Object.entries(parsedMeta.data.repoInstallations)) {
          for (const instId of instIds) {
            this.installationRegistry.record(repoKey, instId);
          }
        }
      }
      this.socketScopes.set(parsedMeta.data.socketId, {
        allowedRepos: parsedMeta.data.allowedRepos,
        allowedInstallations: parsedMeta.data.allowedInstallations,
      });
      await this.core.attachSocket(wrapCfWebSocket(server), {
        socketId: parsedMeta.data.socketId,
        principalId: parsedMeta.data.principalId,
      });
      return new Response(null, { status: 101, webSocket: client });
    }

    return Response.json({ status: "ok", component: "RepoHubDO" });
  }

  public async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const raw =
      typeof message === "string"
        ? message
        : new TextDecoder("utf-8").decode(new Uint8Array(message));
    await this.core.handleClientMessage(wrapCfWebSocket(ws), raw, Date.now());
  }

  public async webSocketClose(ws: WebSocket): Promise<void> {
    const attachmentParsed = SocketAuthMetaSchema.safeParse(ws.deserializeAttachment());
    if (attachmentParsed.success) {
      this.socketScopes.delete(attachmentParsed.data.socketId);
    }
  }

  public async webSocketError(ws: WebSocket): Promise<void> {
    const attachmentParsed = SocketAuthMetaSchema.safeParse(ws.deserializeAttachment());
    if (attachmentParsed.success) {
      this.socketScopes.delete(attachmentParsed.data.socketId);
    }
  }

  public async alarm(): Promise<void> {
    await this.core.onAlarm(Date.now());
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const handler = createGatewayHandler({
      ...(env.GITHUB_WEBHOOK_SECRET !== undefined
        ? { webhookSecret: env.GITHUB_WEBHOOK_SECRET }
        : {}),
      keyStore: sharedKeyStore,
      installationRegistry: sharedInstallationRegistry,
      ...(sharedOAuthChallenges !== undefined ? { oauthChallenges: sharedOAuthChallenges } : {}),
      dispatchWebhook: async (repo, record, nowMs) => {
        const stub = env.REPO_HUB.getByName(repo);
        const installationId = sharedInstallationRegistry.get(repo);
        const resp = await stub.fetch("https://repo-hub.internal/internal/webhook", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            repo,
            ...(installationId !== undefined ? { installationId } : {}),
            nowMs,
            record,
          }),
        });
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
      queryRepoState: async (repo, target) => {
        const stub = env.REPO_HUB.getByName(repo);
        const targetUrl = new URL("https://repo-hub.internal/internal/state");
        targetUrl.searchParams.set("repo", repo);
        if (target !== undefined) {
          targetUrl.searchParams.set("target", JSON.stringify(target));
        }
        const resp = await stub.fetch(targetUrl.toString(), { method: "GET" });
        const body: unknown = await resp.json();
        const parsed = z
          .object({
            repo: z.string(),
            seq: z.number().int().nonnegative(),
            cursor: z.string(),
            stateSummary: z.object({
              lastSeq: z.number().int().nonnegative(),
              pullRequests: z.number().int().nonnegative(),
              issues: z.number().int().nonnegative(),
              checkRuns: z.number().int().nonnegative(),
              workflowRuns: z.number().int().nonnegative(),
              commitStatuses: z.number().int().nonnegative(),
              deployments: z.number().int().nonnegative(),
              pendingDeployments: z.number().int().nonnegative(),
              releases: z.number().int().nonnegative(),
              advisories: z.number().int().nonnegative(),
            }),
            evaluation: PredicateEvaluationSchema.optional(),
          })
          .parse(body);
        return {
          repo: parsed.repo,
          seq: parsed.seq,
          cursor: parsed.cursor,
          stateSummary: parsed.stateSummary,
          ...(parsed.evaluation !== undefined ? { evaluation: parsed.evaluation } : {}),
        };
      },
      handleWebSocketUpgrade: async (_req, record) => {
        const hubName = record.allowedRepos[0] ?? `user:${String(record.ownerUserId)}`;
        const stub = env.REPO_HUB.getByName(hubName);
        const repoInstallations: Record<string, readonly number[]> = {};
        for (const repo of record.allowedRepos) {
          const ids = sharedInstallationRegistry.getAll(repo);
          if (ids.length > 0) {
            Object.defineProperty(repoInstallations, repo, {
              value: ids,
              enumerable: true,
              configurable: true,
              writable: true,
            });
          }
        }
        return stub.fetch("https://repo-hub.internal/internal/connect", {
          method: "GET",
          headers: {
            Upgrade: "websocket",
            "X-Wfg-Socket-Scope": JSON.stringify({
              socketId: crypto.randomUUID(),
              principalId: `user:${String(record.ownerUserId)}`,
              allowedRepos: record.allowedRepos,
              allowedInstallations: record.allowedInstallations,
              repoInstallations,
            }),
          },
        });
      },
    });
    return handler(request);
  },
};
