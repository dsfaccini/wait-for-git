/// <reference types="node" />

import { generateKeyPairSync } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
  APP_JWT_BACKDATE_SEC,
  APP_JWT_TTL_SEC,
  base64UrlToBytes,
  createGitHubAppInstallationClient,
  createGitHubSnapshotFetcher,
  parseRsaPrivateKeyPem,
  utf8ToBytes,
  type GitHubSnapshotFetcher,
} from "./auth/index.js";
import type { SqlParam, SqlRow } from "./do/index.js";
import {
  createRepoState,
  dictGet,
  mergeRepoSnapshot,
  type RepoState,
} from "./engine/index.js";
import { RepoHubDO, extractSnapshotHints, needsSnapshotSeeding, type Env, type RepoHubContextLike } from "./index.js";
import { normalizeGitHubWebhook } from "./webhooks/index.js";

const SHA_A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BASE_TIME_MS = Date.parse("2026-06-01T12:00:00.000Z");
const BASE_ISO = new Date(BASE_TIME_MS).toISOString();
const OLDER_ISO = new Date(BASE_TIME_MS - 30_000).toISOString();
const NEWER_ISO = new Date(BASE_TIME_MS + 30_000).toISOString();
const TOKEN_EXPIRES_ISO = new Date(BASE_TIME_MS + 60 * 60_000).toISOString();

const RSA_2048 = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});
const RSA_2048_PKCS8_PEM = RSA_2048.privateKey;
const RSA_2048_NATIVE_PKCS1 = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs1", format: "pem" },
});
const RSA_1024 = generateKeyPairSync("rsa", {
  modulusLength: 1024,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const JwtHeaderSchema = z.object({
  alg: z.string(),
  typ: z.string(),
});

const JwtPayloadSchema = z.object({
  iss: z.string(),
  iat: z.number(),
  exp: z.number(),
});

const ArmedFrameSchema = z.object({
  type: z.literal("armed"),
  socketId: z.string(),
  interestIds: z.array(z.string()),
});

const VerdictFrameSchema = z.object({
  type: z.literal("verdict"),
  interestId: z.string(),
  verdict: z.object({
    verdict: z.string(),
    exitCode: z.number(),
    headSha: z.string().optional(),
    unresolvedThreads: z.number().optional(),
    failingChecks: z.array(z.string()),
  }),
});

interface Deferred<T> {
  readonly promise: Promise<T>;
  resolve(value: T): void;
  reject(error: unknown): void;
}

function createDeferred<T>(): Deferred<T> {
  let resolveFn: (value: T) => void = () => undefined;
  let rejectFn: (error: unknown) => void = () => undefined;
  const promise = new Promise<T>((resolve, reject) => {
    resolveFn = resolve;
    rejectFn = reject;
  });
  return {
    promise,
    resolve: (value: T) => resolveFn(value),
    reject: (error: unknown) => rejectFn(error),
  };
}

function decodeSpkiPemToBuffer(pem: string): ArrayBuffer {
  const body = pem
    .replace(/-----BEGIN PUBLIC KEY-----/g, "")
    .replace(/-----END PUBLIC KEY-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(body);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return buffer;
}

async function verifyRs256Jwt(
  jwt: string,
  publicKeyPem: string,
): Promise<{
  readonly header: z.infer<typeof JwtHeaderSchema>;
  readonly payload: z.infer<typeof JwtPayloadSchema>;
  readonly valid: boolean;
}> {
  const parts = jwt.split(".");
  expect(parts.length).toBe(3);
  const [headerB64 = "", payloadB64 = "", sigB64 = ""] = parts;
  const headerBytes = base64UrlToBytes(headerB64);
  const payloadBytes = base64UrlToBytes(payloadB64);
  const sigBytes = base64UrlToBytes(sigB64);
  expect(headerBytes).not.toBeNull();
  expect(payloadBytes).not.toBeNull();
  expect(sigBytes).not.toBeNull();
  const headerJson: unknown = JSON.parse(new TextDecoder().decode(headerBytes ?? new Uint8Array()));
  const payloadJson: unknown = JSON.parse(
    new TextDecoder().decode(payloadBytes ?? new Uint8Array()),
  );
  const cryptoKey = await crypto.subtle.importKey(
    "spki",
    decodeSpkiPemToBuffer(publicKeyPem),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const sigBuffer = new ArrayBuffer(sigBytes?.byteLength ?? 0);
  if (sigBytes !== null) {
    new Uint8Array(sigBuffer).set(sigBytes);
  }
  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    sigBuffer,
    utf8ToBytes(`${headerB64}.${payloadB64}`),
  );
  return {
    header: JwtHeaderSchema.parse(headerJson),
    payload: JwtPayloadSchema.parse(payloadJson),
    valid,
  };
}

class FakeCfWebSocket {
  public readonly sent: string[] = [];
  public readonly bufferedAmount: number = 0;
  public readonly readyState = 1;
  public readonly url: string = "";
  public readonly extensions: string = "";
  public readonly protocol: string = "";
  public readonly binaryType: "arraybuffer" | "blob" = "arraybuffer";
  public readonly CONNECTING = 0;
  public readonly OPEN = 1;
  public readonly CLOSING = 2;
  public readonly CLOSED = 3;
  public readonly webSocket: null = null;
  private attachment: unknown = null;

  public send(message: string): void {
    this.sent.push(message);
  }

  public close(): void {
    // no-op for unit tests
  }

  public accept(): void {
    // no-op for unit tests
  }

  public serializeAttachment(next: unknown): void {
    this.attachment = next;
  }

  public deserializeAttachment(): unknown {
    return this.attachment;
  }

  public addEventListener(): void {
    // no-op for unit tests
  }

  public removeEventListener(): void {
    // no-op for unit tests
  }

  public dispatchEvent(): boolean {
    return false;
  }

  public onmessage: null = null;
  public onclose: null = null;
  public onerror: null = null;
  public onopen: null = null;
}

interface FakeServerSocket {
  readonly sent: string[];
  readonly socket: FakeCfWebSocket;
}

function createFakeServerSocket(): FakeServerSocket {
  const ws = new FakeCfWebSocket();
  return {
    sent: ws.sent,
    socket: ws,
  };
}

function toSqliteInput(value: SqlParam): string | number | Uint8Array | null {
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value);
  }
  return value;
}

function toSqlParam(value: unknown): SqlParam {
  if (value === null || typeof value === "string" || typeof value === "number") {
    return value;
  }
  if (typeof value === "bigint") {
    return Number(value);
  }
  if (value instanceof Uint8Array) {
    const buf = new ArrayBuffer(value.byteLength);
    new Uint8Array(buf).set(value);
    return buf;
  }
  if (value instanceof ArrayBuffer) {
    return value;
  }
  return null;
}

interface TestDoHarness {
  readonly hub: RepoHubDO;
  readonly ctx: RepoHubContextLike;
  readonly waitUntilPromises: Promise<unknown>[];
  readonly getAlarm: () => Promise<number | null>;
  readonly flushWaitUntil: () => Promise<void>;
  readonly connectSocket: (
    socketId: string,
    opts?: {
      readonly repo?: string;
      readonly installationId?: number;
      readonly seedInstallation?: boolean;
    },
  ) => Promise<FakeServerSocket>;
  readonly sendSync: (fake: FakeServerSocket, interestId: string, repo: string, target: unknown) => Promise<void>;
  readonly sendWebhook: (event: string, deliveryId: string, payload: unknown, nowMs?: number, installationId?: number) => Promise<Response>;
}

function createTestDoHarness(options: {
  readonly env?: Partial<Env>;
  readonly fetchImpl?: typeof fetch;
  readonly snapshotFetcher?: GitHubSnapshotFetcher;
  readonly nowMs?: () => number;
}): TestDoHarness {
  const db = new DatabaseSync(":memory:");
  let txDepth = 0;
  let scheduledAlarmMs: number | null = null;
  const acceptedSockets: WebSocket[] = [];
  const waitUntilPromises: Promise<unknown>[] = [];
  const nowFn = options.nowMs ?? (() => BASE_TIME_MS);

  const ctx: RepoHubContextLike = {
    storage: {
      sql: {
        exec(query: string, ...bindings: readonly SqlParam[]): { toArray(): SqlRow[] } {
          const stmt = db.prepare(query);
          const trimmed = query.trimStart().toUpperCase();
          if (trimmed.startsWith("SELECT") || trimmed.startsWith("PRAGMA")) {
            const rawRows = stmt.all(...bindings.map(toSqliteInput));
            const rows: SqlRow[] = rawRows.map((entry) => {
              const obj: Record<string, SqlParam> = {};
              for (const [k, v] of Object.entries(entry)) {
                Object.defineProperty(obj, k, {
                  value: toSqlParam(v),
                  enumerable: true,
                  writable: true,
                  configurable: true,
                });
              }
              return obj;
            });
            return { toArray: () => rows };
          }
          stmt.run(...bindings.map(toSqliteInput));
          return { toArray: () => [] };
        },
      },
      transactionSync<T>(fn: () => T): T {
        const sp = `sp_${String(txDepth)}`;
        txDepth += 1;
        db.exec(`SAVEPOINT ${sp}`);
        try {
          const result = fn();
          db.exec(`RELEASE SAVEPOINT ${sp}`);
          return result;
        } catch (err: unknown) {
          db.exec(`ROLLBACK TO SAVEPOINT ${sp}`);
          db.exec(`RELEASE SAVEPOINT ${sp}`);
          throw err;
        } finally {
          txDepth -= 1;
        }
      },
      getAlarm: async () => scheduledAlarmMs,
      setAlarm: async (timestampMs: number) => {
        scheduledAlarmMs = timestampMs;
      },
      deleteAlarm: async () => {
        scheduledAlarmMs = null;
      },
    },
    getWebSockets: () => acceptedSockets,
    acceptWebSocket: (ws: WebSocket) => {
      acceptedSockets.push(ws);
    },
    waitUntil: (promise: Promise<unknown>) => {
      waitUntilPromises.push(promise);
    },
  };

  const fullEnv: Env = {
    REPO_HUB: {
      getByName: () => ({ fetch: async () => Response.json({ status: "ok" }) }),
    },
    ...options.env,
  };

  const hub = new RepoHubDO(ctx, fullEnv, {
    ...(options.fetchImpl !== undefined ? { fetchImpl: options.fetchImpl } : {}),
    ...(options.snapshotFetcher !== undefined
      ? { snapshotFetcher: options.snapshotFetcher }
      : {}),
    nowMs: nowFn,
  });

  async function flushWaitUntil(): Promise<void> {
    while (waitUntilPromises.length > 0) {
      const batch = waitUntilPromises.splice(0, waitUntilPromises.length);
      await Promise.all(batch);
    }
  }

  async function connectSocket(
    socketId: string,
    opts?: {
      readonly repo?: string;
      readonly installationId?: number;
      readonly seedInstallation?: boolean;
    },
  ): Promise<FakeServerSocket> {
    const repo = opts?.repo ?? "acme/app";
    const installationId = opts?.installationId ?? 101;
    const seedInstallation = opts?.seedInstallation ?? true;
    const serverFake = createFakeServerSocket();
    const clientFake = createFakeServerSocket();

    const originalWebSocketPair = Reflect.get(globalThis, "WebSocketPair");
    const originalResponse = globalThis.Response;

    class TestWebSocketPair {
      public readonly 0 = clientFake.socket;
      public readonly 1 = serverFake.socket;
    }

    function PatchedResponse(body?: BodyInit | null, init?: ResponseInit): Response {
      if (init?.status === 101) {
        return new originalResponse(null, { status: 200 });
      }
      return new originalResponse(body, init);
    }
    PatchedResponse.json = originalResponse.json.bind(originalResponse);
    PatchedResponse.redirect = originalResponse.redirect.bind(originalResponse);
    PatchedResponse.error = originalResponse.error.bind(originalResponse);

    Reflect.set(globalThis, "WebSocketPair", TestWebSocketPair);
    Reflect.set(globalThis, "Response", PatchedResponse);
    try {
      const req = new Request("https://repo-hub.internal/internal/connect", {
        method: "GET",
        headers: {
          "X-Wfg-Socket-Scope": JSON.stringify({
            socketId,
            principalId: `principal_${socketId}`,
            keyId: `mk_${socketId}`,
            ownerLogin: "octocat",
            allowedRepos: [repo],
            allowedInstallations: seedInstallation ? [installationId] : [],
            ...(seedInstallation ? { repoInstallations: { [repo]: [installationId] } } : {}),
          }),
        },
      });
      const res = await hub.fetch(req);
      expect(res.status).toBe(200);
    } finally {
      if (originalWebSocketPair === undefined) {
        Reflect.deleteProperty(globalThis, "WebSocketPair");
      } else {
        Reflect.set(globalThis, "WebSocketPair", originalWebSocketPair);
      }
      Reflect.set(globalThis, "Response", originalResponse);
    }

    return serverFake;
  }

  async function sendSync(
    fake: FakeServerSocket,
    interestId: string,
    repo: string,
    target: unknown,
  ): Promise<void> {
    await hub.webSocketMessage(
      fake.socket,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: interestId,
            repo,
            waitTarget: target,
          },
        ],
      }),
    );
  }

  async function sendWebhook(
    event: string,
    deliveryId: string,
    payload: unknown,
    nowMs: number = BASE_TIME_MS + 1000,
    installationId: number = 101,
  ): Promise<Response> {
    const normalized = normalizeGitHubWebhook({
      deliveryId,
      event,
      payload,
      receivedAt: new Date(nowMs).toISOString(),
    });
    if (!normalized.ok) {
      throw new Error(`Failed to normalize webhook ${event}: ${normalized.message}`);
    }
    return hub.fetch(
      new Request("https://repo-hub.internal/internal/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          repo: normalized.record.event.repo,
          installationId,
          quotaAdmitted: true,
          nowMs,
          record: normalized.record,
        }),
      }),
    );
  }

  return {
    hub,
    ctx,
    waitUntilPromises,
    getAlarm: () => ctx.storage.getAlarm(),
    flushWaitUntil,
    connectSocket,
    sendSync,
    sendWebhook,
  };
}

function makeGreenGitHubFetch(options?: {
  readonly prHeadSha?: string;
  readonly prUpdatedAt?: string;
  readonly checkStatus?: string;
  readonly checkConclusion?: string | null;
  readonly checkUpdatedAt?: string;
  readonly graphqlHandler?: (body: unknown) => Response;
  readonly pullsDelay?: Deferred<void>;
  readonly counters?: {
    installationLookups: number;
    tokenMints: number;
    pullRequests: number;
  };
}): typeof fetch {
  const headSha = options?.prHeadSha ?? SHA_A;
  const prUpdatedAt = options?.prUpdatedAt ?? BASE_ISO;
  const checkStatus = options?.checkStatus ?? "completed";
  const checkConclusion = options?.checkConclusion === undefined ? "success" : options.checkConclusion;
  const checkUpdatedAt = options?.checkUpdatedAt ?? BASE_ISO;

  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(urlStr);

    if (url.pathname === "/repos/acme/app/installation") {
      if (options?.counters) {
        options.counters.installationLookups += 1;
      }
      return Response.json({ id: 101 });
    }
    if (url.pathname === "/app/installations/101/access_tokens") {
      if (options?.counters) {
        options.counters.tokenMints += 1;
      }
      return Response.json({
        token: "ghs_readonly_test_token_123456",
        expires_at: TOKEN_EXPIRES_ISO,
        permissions: {
          metadata: "read",
          checks: "read",
          pull_requests: "read",
          statuses: "read",
          issues: "read",
          actions: "read",
        },
      });
    }
    if (url.pathname === "/repos/acme/app/pulls/42") {
      if (options?.counters) {
        options.counters.pullRequests += 1;
      }
      if (options?.pullsDelay !== undefined) {
        await options.pullsDelay.promise;
      }
      return Response.json({
        number: 42,
        state: "open",
        draft: false,
        merged: false,
        mergeable: true,
        mergeable_state: "clean",
        updated_at: prUpdatedAt,
        html_url: "https://github.com/acme/app/pull/42",
        labels: [],
        head: { sha: headSha },
        base: { ref: "main" },
      });
    }
    if (url.pathname === `/repos/acme/app/commits/${headSha}/check-runs`) {
      return Response.json({
        total_count: 1,
        check_runs: [
          {
            id: 5001,
            name: "ci / test",
            head_sha: headSha,
            status: checkStatus,
            conclusion: checkConclusion,
            started_at: OLDER_ISO,
            completed_at: checkStatus === "completed" ? checkUpdatedAt : null,
            run_attempt: 1,
            html_url: "https://github.com/acme/app/actions/runs/9001/job/5001",
            app: { slug: "github-actions" },
          },
        ],
      });
    }
    if (url.pathname === `/repos/acme/app/commits/${headSha}/status`) {
      return Response.json({
        total_count: 0,
        statuses: [],
      });
    }
    if (url.pathname === "/repos/acme/app/pulls/42/reviews") {
      return Response.json([]);
    }
    if (url.pathname === "/graphql") {
      if (options?.graphqlHandler !== undefined) {
        const bodyRaw = typeof init?.body === "string" ? init.body : "{}";
        return options.graphqlHandler(JSON.parse(bodyRaw));
      }
      return Response.json({
        data: {
          repository: {
            pullRequest: {
              reviewThreads: {
                totalCount: 0,
                pageInfo: { hasNextPage: false, endCursor: null },
                nodes: [],
              },
            },
          },
        },
      });
    }
    return Response.json({ message: "not found" }, { status: 404 });
  };
}

function makePullRequestWebhookPayload(overrides: {
  readonly action: string;
  readonly headSha: string;
  readonly updatedAt: string;
  readonly mergeable?: boolean | null;
}): unknown {
  return {
    action: overrides.action,
    number: 42,
    repository: { full_name: "acme/app" },
    sender: { login: "octocat", type: "User" },
    pull_request: {
      number: 42,
      state: "open",
      draft: false,
      merged: false,
      mergeable: overrides.mergeable === undefined ? true : overrides.mergeable,
      updated_at: overrides.updatedAt,
      html_url: "https://github.com/acme/app/pull/42",
      labels: [],
      head: { sha: overrides.headSha },
      base: { ref: "main" },
    },
  };
}

function makeCheckRunWebhookPayload(overrides: {
  readonly action: string;
  readonly id: number;
  readonly name: string;
  readonly headSha: string;
  readonly status: string;
  readonly conclusion: string | null;
  readonly updatedAt: string;
}): unknown {
  return {
    action: overrides.action,
    repository: { full_name: "acme/app" },
    sender: { login: "github-actions[bot]", type: "Bot" },
    check_run: {
      id: overrides.id,
      name: overrides.name,
      head_sha: overrides.headSha,
      status: overrides.status,
      conclusion: overrides.conclusion,
      started_at: OLDER_ISO,
      completed_at: overrides.status === "completed" ? overrides.updatedAt : null,
      updated_at: overrides.updatedAt,
      html_url: "https://github.com/acme/app/actions/runs/9001/job/5001",
      pull_requests: [{ number: 42 }],
      app: { slug: "github-actions" },
    },
  };
}

describe("GitHub App installation auth and snapshot seeding", () => {
  it("parses PKCS#8, PKCS#1, and escaped single-line PEMs, rejects weak 1024-bit keys, signs valid RS256 JWTs, caches tokens, and refuses write permissions", async () => {
    const parsedPkcs8 = parseRsaPrivateKeyPem(RSA_2048_PKCS8_PEM);
    expect(parsedPkcs8.modulusBits).toBe(2048);

    const parsedPkcs1 = parseRsaPrivateKeyPem(RSA_2048_NATIVE_PKCS1.privateKey);
    expect(parsedPkcs1.modulusBits).toBe(2048);

    const escapedSingleLine = RSA_2048_NATIVE_PKCS1.privateKey.replace(/\n/g, "\\n");
    const parsedEscaped = parseRsaPrivateKeyPem(escapedSingleLine);
    expect(parsedEscaped.modulusBits).toBe(2048);

    expect(() => parseRsaPrivateKeyPem(RSA_1024.privateKey)).toThrow(/below minimum 2048/);
    expect(() => parseRsaPrivateKeyPem("-----BEGIN EC PRIVATE KEY-----\nabcd\n-----END EC PRIVATE KEY-----")).toThrow(
      /Unsupported RSA private key PEM/,
    );

    let nowMs = BASE_TIME_MS;
    let lookupCalls = 0;
    let mintCalls = 0;
    let lastMintBody: unknown = null;
    let returnWritePermission = false;

    const client = createGitHubAppInstallationClient({
      appId: "123456",
      privateKeyPem: escapedSingleLine,
      nowMs: () => nowMs,
      fetchImpl: async (input, init) => {
        const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        const url = new URL(urlStr);
        if (url.pathname === "/repos/acme/app/installation") {
          lookupCalls += 1;
          return Response.json({ id: 777 });
        }
        if (url.pathname === "/app/installations/777/access_tokens") {
          mintCalls += 1;
          lastMintBody = typeof init?.body === "string" ? JSON.parse(init.body) : null;
          return Response.json({
            token: "ghs_secret_write_token_must_not_leak",
            expires_at: new Date(nowMs + 60 * 60_000).toISOString(),
            permissions: returnWritePermission
              ? { metadata: "write", checks: "read" }
              : { metadata: "read", checks: "read", pull_requests: "read" },
          });
        }
        return Response.json({ message: "not found" }, { status: 404 });
      },
    });

    const jwt = await client.signAppJwt(BASE_TIME_MS);
    const verified = await verifyRs256Jwt(jwt, RSA_2048_NATIVE_PKCS1.publicKey);
    expect(verified.valid).toBe(true);
    expect(verified.header).toEqual({ alg: "RS256", typ: "JWT" });
    const expectedNowSec = Math.floor(BASE_TIME_MS / 1000);
    expect(verified.payload).toEqual({
      iss: "123456",
      iat: expectedNowSec - APP_JWT_BACKDATE_SEC,
      exp: expectedNowSec + APP_JWT_TTL_SEC,
    });

    const [t1, t2] = await Promise.all([
      client.getRepoInstallationToken("acme/app"),
      client.getRepoInstallationToken("ACME/APP"),
    ]);
    expect(lookupCalls).toBe(1);
    expect(mintCalls).toBe(1);
    expect(lastMintBody).toEqual({ repositories: ["app"] });
    expect(t1.token).toBe(t2.token);
    expect(t1.installationId).toBe(777);

    // Subsequent call within validity window hits LRU cache
    const t3 = await client.getRepoInstallationToken("acme/app");
    expect(mintCalls).toBe(1);
    expect(t3.token).toBe(t1.token);

    // Advance near expiry skew window -> refuses write permission without echoing token
    nowMs = BASE_TIME_MS + 56 * 60_000;
    returnWritePermission = true;
    let writeErrMessage = "";
    try {
      await client.getRepoInstallationToken("acme/app");
    } catch (err: unknown) {
      writeErrMessage = err instanceof Error ? err.message : String(err);
    }
    expect(writeErrMessage).toMatch(/non-read level write/);
    expect(writeErrMessage).not.toContain("ghs_secret_write_token_must_not_leak");
  });

  it("seeds a cold RepoHubDO with an already-green PR and emits READY immediately, while degrading cleanly without private key", async () => {
    const harness = createTestDoHarness({
      env: {
        GITHUB_APP_ID: "123456",
        GITHUB_APP_PRIVATE_KEY: RSA_2048_PKCS8_PEM,
      },
      fetchImpl: makeGreenGitHubFetch(),
    });
    const sock = await harness.connectSocket("s1");
    await harness.sendSync(sock, "wait-1", "acme/app", {
      kind: "pr_ready",
      prNumber: 42,
    });
    await harness.flushWaitUntil();

    expect(sock.sent.length).toBeGreaterThanOrEqual(2);
    const armed = ArmedFrameSchema.parse(JSON.parse(sock.sent[0] ?? "{}"));
    const verdict = VerdictFrameSchema.parse(JSON.parse(sock.sent[1] ?? "{}"));
    expect(armed.interestIds).toEqual(["wait-1"]);
    expect(verdict.interestId).toBe("wait-1");
    expect(verdict.verdict.verdict).toBe("READY");
    expect(verdict.verdict.exitCode).toBe(0);
    expect(verdict.verdict.headSha).toBe(SHA_A);
    expect(verdict.verdict.unresolvedThreads).toBe(0);

    // Without GITHUB_APP_PRIVATE_KEY: degrades cleanly with no error frame
    const noKeyHarness = createTestDoHarness({ env: {} });
    const noKeySock = await noKeyHarness.connectSocket("s2");
    await noKeyHarness.sendSync(noKeySock, "wait-2", "acme/app", {
      kind: "pr_ready",
      prNumber: 42,
    });
    await noKeyHarness.flushWaitUntil();
    expect(noKeySock.sent.length).toBe(1);
    expect(ArmedFrameSchema.parse(JSON.parse(noKeySock.sent[0] ?? "{}")).interestIds).toEqual([
      "wait-2",
    ]);
  });

  it("handles unresolved GraphQL threads, truncated totalCount fail-safe, real GraphQL errors, and 404 REST-only mocks", async () => {
    // Case A: 1 unresolved GraphQL review thread -> THREADS_OPEN (exitCode 3)
    const openThreadHarness = createTestDoHarness({
      env: { GITHUB_APP_ID: "123456", GITHUB_APP_PRIVATE_KEY: RSA_2048_PKCS8_PEM },
      fetchImpl: makeGreenGitHubFetch({
        graphqlHandler: () =>
          Response.json({
            data: {
              repository: {
                pullRequest: {
                  reviewThreads: {
                    totalCount: 1,
                    pageInfo: { hasNextPage: false, endCursor: null },
                    nodes: [
                      {
                        id: "thread-1",
                        isResolved: false,
                        comments: { nodes: [{ updatedAt: BASE_ISO }] },
                      },
                    ],
                  },
                },
              },
            },
          }),
      }),
    });
    const sockA = await openThreadHarness.connectSocket("sa");
    await openThreadHarness.sendSync(sockA, "wa", "acme/app", { kind: "pr_ready", prNumber: 42 });
    await openThreadHarness.flushWaitUntil();
    const verdictA = VerdictFrameSchema.parse(JSON.parse(sockA.sent[1] ?? "{}"));
    expect(verdictA.verdict.verdict).toBe("THREADS_OPEN");
    expect(verdictA.verdict.exitCode).toBe(3);
    expect(verdictA.verdict.unresolvedThreads).toBe(1);

    // Case B: 100 resolved nodes with totalCount 150 -> conservative unresolvedThreads >= 1
    const hundredResolved = Array.from({ length: 100 }, (_, i) => ({
      id: `resolved-${String(i)}`,
      isResolved: true,
      comments: { nodes: [{ updatedAt: BASE_ISO }] },
    }));
    const truncatedHarness = createTestDoHarness({
      env: { GITHUB_APP_ID: "123456", GITHUB_APP_PRIVATE_KEY: RSA_2048_PKCS8_PEM },
      fetchImpl: makeGreenGitHubFetch({
        graphqlHandler: () =>
          Response.json({
            data: {
              repository: {
                pullRequest: {
                  reviewThreads: {
                    totalCount: 150,
                    pageInfo: { hasNextPage: false, endCursor: null },
                    nodes: hundredResolved,
                  },
                },
              },
            },
          }),
      }),
    });
    const sockB = await truncatedHarness.connectSocket("sb");
    await truncatedHarness.sendSync(sockB, "wb", "acme/app", { kind: "pr_ready", prNumber: 42 });
    await truncatedHarness.flushWaitUntil();
    const verdictB = VerdictFrameSchema.parse(JSON.parse(sockB.sent[1] ?? "{}"));
    expect(verdictB.verdict.verdict).toBe("THREADS_OPEN");
    expect(verdictB.verdict.exitCode).toBe(3);
    expect(verdictB.verdict.unresolvedThreads).toBe(50);

    // Case C: Real GraphQL 500 or errors array -> fails safe, never emits READY
    const errorHarness500 = createTestDoHarness({
      env: { GITHUB_APP_ID: "123456", GITHUB_APP_PRIVATE_KEY: RSA_2048_PKCS8_PEM },
      fetchImpl: makeGreenGitHubFetch({
        graphqlHandler: () => Response.json({ message: "boom" }, { status: 500 }),
      }),
    });
    const sockC1 = await errorHarness500.connectSocket("sc1");
    await errorHarness500.sendSync(sockC1, "wc1", "acme/app", { kind: "pr_ready", prNumber: 42 });
    await errorHarness500.flushWaitUntil();
    expect(sockC1.sent.length).toBe(1);

    const errorHarnessGql = createTestDoHarness({
      env: { GITHUB_APP_ID: "123456", GITHUB_APP_PRIVATE_KEY: RSA_2048_PKCS8_PEM },
      fetchImpl: makeGreenGitHubFetch({
        graphqlHandler: () =>
          Response.json({
            data: null,
            errors: [{ message: "Internal error" }],
          }),
      }),
    });
    const sockC2 = await errorHarnessGql.connectSocket("sc2");
    await errorHarnessGql.sendSync(sockC2, "wc2", "acme/app", { kind: "pr_ready", prNumber: 42 });
    await errorHarnessGql.flushWaitUntil();
    expect(sockC2.sent.length).toBe(1);

    // Case B2: pagination exhausted after 3 pages with hasNextPage: true -> conservative unresolvedThreads >= 1
    const pagedAppClient = createGitHubAppInstallationClient({
      appId: "123456",
      privateKeyPem: RSA_2048_PKCS8_PEM,
      fetchImpl: makeGreenGitHubFetch(),
      nowMs: () => BASE_TIME_MS,
    });
    let gqlPage = 0;
    const pagedFetcher = createGitHubSnapshotFetcher({
      installationClient: pagedAppClient,
      fetchImpl: makeGreenGitHubFetch({
        graphqlHandler: () => {
          gqlPage += 1;
          return Response.json({
            data: {
              repository: {
                pullRequest: {
                  reviewThreads: {
                    totalCount: 3,
                    pageInfo: { hasNextPage: true, endCursor: `cursor-${String(gqlPage)}` },
                    nodes: [
                      {
                        id: `paged-resolved-${String(gqlPage)}`,
                        isResolved: true,
                        comments: { nodes: [{ updatedAt: BASE_ISO }] },
                      },
                    ],
                  },
                },
              },
            },
          });
        },
      }),
      nowMs: () => BASE_TIME_MS,
    });
    const pagedSnapshot = await pagedFetcher.fetchSnapshot("acme/app", { prNumbers: [42] });
    expect(gqlPage).toBe(3);
    expect(pagedSnapshot.pullRequests?.[0]?.unresolvedThreads).toBeGreaterThanOrEqual(1);

    // Case D: Minimal REST-only mock returning 404 on /graphql -> degrades gracefully
    const appClient = createGitHubAppInstallationClient({
      appId: "123456",
      privateKeyPem: RSA_2048_PKCS8_PEM,
      fetchImpl: makeGreenGitHubFetch({
        graphqlHandler: () => Response.json({ message: "not found" }, { status: 404 }),
      }),
      nowMs: () => BASE_TIME_MS,
    });
    const snapshotFetcher = createGitHubSnapshotFetcher({
      installationClient: appClient,
      fetchImpl: makeGreenGitHubFetch({
        graphqlHandler: () => Response.json({ message: "not found" }, { status: 404 }),
      }),
      nowMs: () => BASE_TIME_MS,
    });
    const snapshot = await snapshotFetcher.fetchSnapshot("acme/app", { prNumbers: [42] });
    expect(snapshot.pullRequests?.length).toBe(1);
    expect(snapshot.pullRequests?.[0]?.threads).toBeUndefined();
    expect(snapshot.pullRequests?.[0]?.unresolvedThreads).toBeUndefined();
  });

  it("preserves monotonic state when webhooks race in-flight snapshots", async () => {
    // Unit test mergeRepoSnapshot guards
    const baseState: RepoState = createRepoState("acme/app", {
      repo: "acme/app",
      capturedAt: NEWER_ISO,
      pullRequests: [
        {
          number: 42,
          state: "MERGED",
          draft: false,
          merged: true,
          mergeable: "MERGEABLE",
          headSha: SHA_B,
          labels: ["shipped"],
          lastPushAt: NEWER_ISO,
          unresolvedThreads: 3,
          updatedAt: NEWER_ISO,
          threads: [
            { id: "t1", isResolved: false, updatedAt: NEWER_ISO },
          ],
        },
      ],
      checkRuns: [
        {
          id: 5001,
          name: "ci / test",
          headSha: SHA_B,
          status: "completed",
          conclusion: "failure",
          runAttempt: 2,
          updatedAt: NEWER_ISO,
        },
      ],
    });

    const staleMerged = mergeRepoSnapshot(baseState, {
      repo: "acme/app",
      capturedAt: OLDER_ISO,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "UNKNOWN",
          headSha: SHA_A,
          labels: [],
          lastPushAt: OLDER_ISO,
          unresolvedThreads: 0,
          updatedAt: OLDER_ISO,
          threads: [],
        },
      ],
      checkRuns: [
        {
          id: 5001,
          name: "ci / test",
          headSha: SHA_B,
          status: "in_progress",
          conclusion: null,
          runAttempt: 1,
          updatedAt: NEWER_ISO,
        },
        {
          id: 5001,
          name: "ci / test",
          headSha: SHA_B,
          status: "in_progress",
          conclusion: null,
          runAttempt: 2,
          updatedAt: NEWER_ISO,
        },
      ],
    });

    const prAfter = dictGet(staleMerged.pullRequests, "42");
    expect(prAfter?.headSha).toBe(SHA_B);
    expect(prAfter?.merged).toBe(true);
    expect(prAfter?.state).toBe("MERGED");
    expect(prAfter?.mergeable).toBe("MERGEABLE");
    expect(prAfter?.unresolvedThreadsCount).toBe(3);

    const checkAfter = dictGet(staleMerged.checkRuns, `${SHA_B}:5001`);
    expect(checkAfter?.runAttempt).toBe(2);
    expect(checkAfter?.status).toBe("completed");
    expect(checkAfter?.conclusion).toBe("failure");

    // Full RepoHubDO race 1: push webhook to SHA_B arrives while green snapshot for SHA_A is paused
    const gatePush = createDeferred<void>();
    const pushRaceHarness = createTestDoHarness({
      env: { GITHUB_APP_ID: "123456", GITHUB_APP_PRIVATE_KEY: RSA_2048_PKCS8_PEM },
      fetchImpl: makeGreenGitHubFetch({
        prHeadSha: SHA_A,
        prUpdatedAt: OLDER_ISO,
        checkUpdatedAt: OLDER_ISO,
        pullsDelay: gatePush,
      }),
    });
    const pushSock = await pushRaceHarness.connectSocket("spush");
    await pushRaceHarness.sendSync(pushSock, "wpush", "acme/app", { kind: "pr_ready", prNumber: 42 });

    const pushRes = await pushRaceHarness.sendWebhook(
      "pull_request",
      "del-sync-b",
      makePullRequestWebhookPayload({
        action: "synchronize",
        headSha: SHA_B,
        updatedAt: NEWER_ISO,
      }),
      BASE_TIME_MS + 30_000,
    );
    expect(pushRes.status).toBe(200);

    gatePush.resolve();
    await pushRaceHarness.flushWaitUntil();

    // Must NOT emit false READY for stale SHA_A
    expect(pushSock.sent.length).toBe(1);

    // Full RepoHubDO race 2: check_run failure webhook arrives while green snapshot for SHA_A is paused
    const gateFail = createDeferred<void>();
    const failRaceHarness = createTestDoHarness({
      env: { GITHUB_APP_ID: "123456", GITHUB_APP_PRIVATE_KEY: RSA_2048_PKCS8_PEM },
      fetchImpl: makeGreenGitHubFetch({
        prHeadSha: SHA_A,
        prUpdatedAt: OLDER_ISO,
        checkStatus: "completed",
        checkConclusion: "success",
        checkUpdatedAt: OLDER_ISO,
        pullsDelay: gateFail,
      }),
    });
    const failSock = await failRaceHarness.connectSocket("sfail");
    await failRaceHarness.sendSync(failSock, "wfail", "acme/app", { kind: "pr_ready", prNumber: 42 });

    const failWebhookRes = await failRaceHarness.sendWebhook(
      "check_run",
      "del-check-fail",
      makeCheckRunWebhookPayload({
        action: "completed",
        id: 5001,
        name: "ci / test",
        headSha: SHA_A,
        status: "completed",
        conclusion: "failure",
        updatedAt: NEWER_ISO,
      }),
      BASE_TIME_MS + 30_000,
    );
    expect(failWebhookRes.status).toBe(200);

    gateFail.resolve();
    await failRaceHarness.flushWaitUntil();

    const failVerdicts = failSock.sent
      .map((raw) => VerdictFrameSchema.safeParse(JSON.parse(raw)))
      .filter((parsed) => parsed.success)
      .map((parsed) => parsed.data);
    expect(failVerdicts.some((v) => v.verdict.verdict === "READY")).toBe(false);
    expect(failVerdicts.some((v) => v.verdict.failingChecks.includes("ci / test"))).toBe(true);
  });

  it("coalesces 5 concurrent subscribers into one lookup, one token mint, and one PR fetch, and invalidates seed cache on webhook", async () => {
    const counters = {
      installationLookups: 0,
      tokenMints: 0,
      pullRequests: 0,
    };
    const gate = createDeferred<void>();
    let nowMs = BASE_TIME_MS;

    const harness = createTestDoHarness({
      env: { GITHUB_APP_ID: "123456", GITHUB_APP_PRIVATE_KEY: RSA_2048_PKCS8_PEM },
      fetchImpl: makeGreenGitHubFetch({
        counters,
        pullsDelay: gate,
      }),
      nowMs: () => nowMs,
    });

    const sockets: FakeServerSocket[] = [];
    for (let i = 0; i < 5; i += 1) {
      const sock = await harness.connectSocket(`c${String(i)}`, { seedInstallation: false });
      sockets.push(sock);
      await harness.sendSync(sock, `wait-${String(i)}`, "acme/app", {
        kind: "pr_ready",
        prNumber: 42,
      });
    }

    gate.resolve();
    await harness.flushWaitUntil();

    expect(counters.installationLookups).toBe(1);
    expect(counters.tokenMints).toBe(1);
    expect(counters.pullRequests).toBe(1);

    for (let i = 0; i < 5; i += 1) {
      const sock = sockets[i];
      expect(sock).toBeDefined();
      const verdict = VerdictFrameSchema.parse(JSON.parse(sock?.sent[1] ?? "{}"));
      expect(verdict.interestId).toBe(`wait-${String(i)}`);
      expect(verdict.verdict.verdict).toBe("READY");
      expect(verdict.verdict.exitCode).toBe(0);
    }

    // Webhook arrival invalidates the 15s seed cache
    nowMs = BASE_TIME_MS + 1_000;
    const syncRes = await harness.sendWebhook(
      "pull_request",
      "del-invalidate-cache",
      makePullRequestWebhookPayload({
        action: "synchronize",
        headSha: SHA_B,
        updatedAt: new Date(nowMs).toISOString(),
      }),
      nowMs,
    );
    expect(syncRes.status).toBe(200);

    const afterWebhookSock = await harness.connectSocket("c-after", { seedInstallation: true });
    await harness.sendSync(afterWebhookSock, "wait-after", "acme/app", {
      kind: "pr_ready",
      prNumber: 42,
    });
    await harness.flushWaitUntil();
    expect(counters.pullRequests).toBe(2);
  });

  it("holds premature READY on partial webhook state until GraphQL review threads are seeded", async () => {
    const harness = createTestDoHarness({
      env: { GITHUB_APP_ID: "123456", GITHUB_APP_PRIVATE_KEY: RSA_2048_PKCS8_PEM },
      fetchImpl: makeGreenGitHubFetch({
        graphqlHandler: () =>
          Response.json({
            data: {
              repository: {
                pullRequest: {
                  reviewThreads: {
                    totalCount: 1,
                    pageInfo: { hasNextPage: false, endCursor: null },
                    nodes: [
                      {
                        id: "preexisting-thread-1",
                        isResolved: false,
                        comments: { nodes: [{ updatedAt: OLDER_ISO }] },
                      },
                    ],
                  },
                },
              },
            },
          }),
      }),
    });

    // Partial webhook state: PR mergeable + passing check_run, zero GraphQL thread data yet.
    expect(
      (
        await harness.sendWebhook(
          "pull_request",
          "del-partial-pr",
          makePullRequestWebhookPayload({
            action: "opened",
            headSha: SHA_A,
            updatedAt: BASE_ISO,
            mergeable: true,
          }),
          BASE_TIME_MS,
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await harness.sendWebhook(
          "check_run",
          "del-partial-check",
          makeCheckRunWebhookPayload({
            action: "completed",
            id: 5001,
            name: "ci / test",
            headSha: SHA_A,
            status: "completed",
            conclusion: "success",
            updatedAt: BASE_ISO,
          }),
          BASE_TIME_MS,
        )
      ).status,
    ).toBe(200);

    const sock = await harness.connectSocket("s-partial");
    await harness.sendSync(sock, "w-partial", "acme/app", { kind: "pr_ready", prNumber: 42 });
    // Before seed resolves, must hold (no premature READY verdict frame yet).
    expect(sock.sent.length).toBe(1);

    await harness.flushWaitUntil();
    expect(sock.sent.length).toBe(2);
    const verdict = VerdictFrameSchema.parse(JSON.parse(sock.sent[1] ?? "{}"));
    expect(verdict.verdict.verdict).toBe("THREADS_OPEN");
    expect(verdict.verdict.exitCode).toBe(3);
    expect(verdict.verdict.unresolvedThreads).toBe(1);
  });

  it("preserves live webhook state on same-second timestamp ties, clears completed run pending deployments, and refuses contents read tokens", async () => {
    // Same-second tie monotonicity in mergeRepoSnapshot
    const liveState: RepoState = createRepoState("acme/app", {
      repo: "acme/app",
      capturedAt: BASE_ISO,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "UNKNOWN",
          headSha: SHA_B,
          labels: ["live"],
          lastPushAt: BASE_ISO,
          updatedAt: BASE_ISO,
          threads: [{ id: "t-tie", isResolved: true, updatedAt: BASE_ISO }],
          unresolvedThreads: 0,
        },
      ],
      checkRuns: [
        {
          id: 5001,
          name: "ci / test",
          headSha: SHA_B,
          status: "completed",
          conclusion: "failure",
          runAttempt: 1,
          updatedAt: BASE_ISO,
        },
      ],
      statuses: [
        {
          context: "gate",
          state: "failure",
          headSha: SHA_B,
          updatedAt: BASE_ISO,
        },
      ],
      workflowRuns: [
        {
          id: 9001,
          name: "CI",
          triggerEvent: "pull_request",
          headSha: SHA_B,
          status: "in_progress",
          conclusion: null,
          createdAt: OLDER_ISO,
          updatedAt: OLDER_ISO,
          runAttempt: 1,
          pendingDeployments: [{ environment: "prod", state: "waiting" }],
        },
      ],
    });

    const merged = mergeRepoSnapshot(liveState, {
      repo: "acme/app",
      capturedAt: BASE_ISO,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "MERGEABLE",
          headSha: SHA_A,
          labels: [],
          updatedAt: BASE_ISO,
          threads: [{ id: "t-tie", isResolved: false, updatedAt: BASE_ISO }],
          unresolvedThreads: 1,
        },
      ],
      checkRuns: [
        {
          id: 5001,
          name: "ci / test",
          headSha: SHA_B,
          status: "completed",
          conclusion: "success",
          runAttempt: 1,
          updatedAt: BASE_ISO,
        },
      ],
      statuses: [
        {
          context: "gate",
          state: "success",
          headSha: SHA_B,
          updatedAt: BASE_ISO,
        },
      ],
      workflowRuns: [
        {
          id: 9001,
          name: "CI",
          triggerEvent: "pull_request",
          headSha: SHA_B,
          status: "completed",
          conclusion: "success",
          createdAt: OLDER_ISO,
          updatedAt: NEWER_ISO,
          runAttempt: 1,
        },
      ],
    });

    const prAfter = dictGet(merged.pullRequests, "42");
    expect(prAfter?.headSha).toBe(SHA_B);
    expect(prAfter?.threads["t-tie"]?.isResolved).toBe(true);
    expect(dictGet(merged.checkRuns, `${SHA_B}:5001`)?.conclusion).toBe("failure");
    expect(dictGet(merged.commitStatuses, `${SHA_B}:gate`)?.state).toBe("failure");
    // Completed workflow run snapshot clears prior pendingDeployments
    expect(Object.keys(merged.pendingDeployments).length).toBe(0);
    expect(dictGet(merged.workflowRuns, "9001")?.pendingDeployments.length).toBe(0);

    // Token with contents: read is refused outside the read-only allowlist
    const strictClient = createGitHubAppInstallationClient({
      appId: "123456",
      privateKeyPem: RSA_2048_PKCS8_PEM,
      nowMs: () => BASE_TIME_MS,
      fetchImpl: async () =>
        Response.json({
          token: "ghs_contents_read_refused_123456",
          expires_at: TOKEN_EXPIRES_ISO,
          permissions: { contents: "read", checks: "read" },
        }),
    });
    await expect(strictClient.getRepoInstallationToken("acme/app", 101)).rejects.toThrow(
      /outside read-only allowlist/,
    );
  });

  it("self-heals stale installation IDs, seeds workflow runs by headSha, and fails safe on truncated check-runs", async () => {
    let resolvedId = 0;
    let mintAttempts = 0;
    const healingClient = createGitHubAppInstallationClient({
      appId: "123456",
      privateKeyPem: RSA_2048_PKCS8_PEM,
      nowMs: () => BASE_TIME_MS,
      onInstallationResolved: (_repo, id) => {
        resolvedId = id;
      },
      fetchImpl: async (input) => {
        const url = new URL(
          typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url,
        );
        if (url.pathname === "/app/installations/101/access_tokens") {
          mintAttempts += 1;
          return Response.json({ message: "not found" }, { status: 404 });
        }
        if (url.pathname === "/repos/acme/app/installation") {
          return Response.json({ id: 202 });
        }
        if (url.pathname === "/app/installations/202/access_tokens") {
          mintAttempts += 1;
          return Response.json({
            token: "ghs_healed_readonly_token_123456",
            expires_at: TOKEN_EXPIRES_ISO,
            permissions: { metadata: "read", actions: "read", checks: "read" },
          });
        }
        return Response.json({ message: "not found" }, { status: 404 });
      },
    });
    const healed = await healingClient.getRepoInstallationToken("acme/app", 101);
    expect(healed.installationId).toBe(202);
    expect(resolvedId).toBe(202);
    expect(mintAttempts).toBe(2);

    // Seed { kind: "run", headSha } via /actions/runs?head_sha=...
    const runHarness = createTestDoHarness({
      env: { GITHUB_APP_ID: "123456", GITHUB_APP_PRIVATE_KEY: RSA_2048_PKCS8_PEM },
      fetchImpl: async (input) => {
        const url = new URL(
          typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url,
        );
        if (url.pathname === "/app/installations/101/access_tokens") {
          return Response.json({
            token: "ghs_readonly_test_token_123456",
            expires_at: TOKEN_EXPIRES_ISO,
            permissions: { metadata: "read", actions: "read", checks: "read", statuses: "read" },
          });
        }
        if (url.pathname === `/repos/acme/app/commits/${SHA_A}/check-runs`) {
          return Response.json({ total_count: 0, check_runs: [] });
        }
        if (url.pathname === `/repos/acme/app/commits/${SHA_A}/status`) {
          return Response.json({ total_count: 0, statuses: [] });
        }
        if (url.pathname === "/repos/acme/app/actions/runs" && url.searchParams.get("head_sha") === SHA_A) {
          return Response.json({
            total_count: 1,
            workflow_runs: [
              {
                id: 9501,
                workflow_id: 77,
                name: "CI",
                event: "push",
                head_sha: SHA_A,
                head_branch: "main",
                status: "completed",
                conclusion: "success",
                created_at: OLDER_ISO,
                updated_at: BASE_ISO,
                run_attempt: 1,
                html_url: "https://github.com/acme/app/actions/runs/9501",
              },
            ],
          });
        }
        return Response.json({ message: "not found" }, { status: 404 });
      },
    });
    const runSock = await runHarness.connectSocket("s-run");
    await runHarness.sendSync(runSock, "w-run", "acme/app", {
      kind: "run",
      headSha: SHA_A,
    });
    await runHarness.flushWaitUntil();
    const runVerdict = VerdictFrameSchema.parse(JSON.parse(runSock.sent[1] ?? "{}"));
    expect(runVerdict.verdict.verdict).toBe("COMPLETE");
    expect(runVerdict.verdict.exitCode).toBe(0);

    // Truncated check-runs response throws fail-safe error
    const truncClient = createGitHubAppInstallationClient({
      appId: "123456",
      privateKeyPem: RSA_2048_PKCS8_PEM,
      nowMs: () => BASE_TIME_MS,
      fetchImpl: makeGreenGitHubFetch(),
    });
    const truncFetcher = createGitHubSnapshotFetcher({
      installationClient: truncClient,
      maxPages: 1,
      nowMs: () => BASE_TIME_MS,
      fetchImpl: async (input) => {
        const url = new URL(
          typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url,
        );
        if (url.pathname === `/repos/acme/app/commits/${SHA_A}/check-runs`) {
          return Response.json(
            {
              total_count: 250,
              check_runs: [
                {
                  id: 1,
                  name: "job-1",
                  head_sha: SHA_A,
                  status: "completed",
                  conclusion: "success",
                  completed_at: BASE_ISO,
                },
              ],
            },
            { headers: { Link: '<https://api.github.com/next>; rel="next"' } },
          );
        }
        return Response.json({ message: "not found" }, { status: 404 });
      },
    });
    await expect(
      truncFetcher.fetchSnapshot("acme/app", { headShas: [SHA_A] }),
    ).rejects.toThrow(/truncated at page limit/);
  });

  it("drains queued snapshot seeds past the concurrency cap without stalling waiters", async () => {
    const harness = createTestDoHarness({
      env: { GITHUB_APP_ID: "123456", GITHUB_APP_PRIVATE_KEY: RSA_2048_PKCS8_PEM },
      fetchImpl: async (input) => {
        const url = new URL(
          typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url,
        );
        if (url.pathname === "/app/installations/101/access_tokens") {
          return Response.json({
            token: "ghs_readonly_test_token_123456",
            expires_at: TOKEN_EXPIRES_ISO,
            permissions: { metadata: "read", checks: "read", pull_requests: "read", statuses: "read" },
          });
        }
        const prMatch = /^\/repos\/acme\/app\/pulls\/(\d+)$/.exec(url.pathname);
        if (prMatch !== null) {
          const prNum = Number(prMatch[1]);
          return Response.json({
            number: prNum,
            state: "open",
            draft: false,
            merged: false,
            mergeable: true,
            mergeable_state: "clean",
            updated_at: BASE_ISO,
            labels: [],
            head: { sha: SHA_A },
            base: { ref: "main" },
          });
        }
        if (url.pathname === `/repos/acme/app/commits/${SHA_A}/check-runs`) {
          return Response.json({
            total_count: 1,
            check_runs: [
              {
                id: 5001,
                name: "ci / test",
                head_sha: SHA_A,
                status: "completed",
                conclusion: "success",
                completed_at: BASE_ISO,
              },
            ],
          });
        }
        if (url.pathname === `/repos/acme/app/commits/${SHA_A}/status`) {
          return Response.json({ total_count: 0, statuses: [] });
        }
        if (/^\/repos\/acme\/app\/pulls\/\d+\/reviews$/.test(url.pathname)) {
          return Response.json([]);
        }
        if (url.pathname === "/graphql") {
          return Response.json({
            data: {
              repository: {
                pullRequest: {
                  reviewThreads: {
                    totalCount: 0,
                    pageInfo: { hasNextPage: false, endCursor: null },
                    nodes: [],
                  },
                },
              },
            },
          });
        }
        return Response.json({ message: "not found" }, { status: 404 });
      },
    });

    const sock = await harness.connectSocket("s-queue");
    await harness.hub.webSocketMessage(
      sock.socket,
      JSON.stringify({
        type: "interest.sync",
        interests: Array.from({ length: 8 }, (_, idx) => ({
          id: `w-q-${String(idx + 1)}`,
          repo: "acme/app",
          waitTarget: { kind: "pr_ready", prNumber: 100 + idx },
        })),
      }),
    );
    await harness.flushWaitUntil();

    const verdicts = sock.sent
      .map((raw) => VerdictFrameSchema.safeParse(JSON.parse(raw)))
      .filter((parsed) => parsed.success)
      .map((parsed) => parsed.data);
    expect(verdicts.length).toBe(8);
    expect(verdicts.every((v) => v.verdict.verdict === "READY" && v.verdict.exitCode === 0)).toBe(
      true,
    );
  });

  it("seeds a cold RepoHubDO synchronously on GET /internal/state?repo=...&pr=42 and returns populated pr explanation", async () => {
    const harness = createTestDoHarness({
      env: {
        GITHUB_APP_ID: "123456",
        GITHUB_APP_PRIVATE_KEY: RSA_2048_PKCS8_PEM,
      },
      fetchImpl: makeGreenGitHubFetch(),
    });
    const resp = await harness.hub.fetch(
      new Request("https://repo-hub.internal/internal/state?repo=acme/app&pr=42", {
        method: "GET",
      }),
    );
    expect(resp.status).toBe(200);
    const body: unknown = await resp.json();
    const parsed = z
      .object({
        repo: z.string(),
        seeded: z.boolean(),
        pr: z.object({
          number: z.number().int().positive(),
          state: z.string(),
          headSha: z.string(),
          evaluatedVerdict: z.string(),
          reason: z.string(),
          pendingChecks: z.array(z.string()),
          failingChecks: z.array(z.string()),
          failureHints: z.array(z.unknown()),
        }),
      })
      .parse(body);
    expect(parsed.repo).toBe("acme/app");
    expect(parsed.seeded).toBe(true);
    expect(parsed.pr.number).toBe(42);
    expect(parsed.pr.state).toBe("OPEN");
    expect(parsed.pr.headSha).toBe(SHA_A);
    expect(parsed.pr.evaluatedVerdict).toBe("READY");
  });

  it("coalesces concurrent GET /internal/state?pr=42 cold seeds into a single snapshot fetch", async () => {
    let fetchCalls = 0;
    const gate = createDeferred<void>();
    const harness = createTestDoHarness({
      snapshotFetcher: {
        fetchSnapshot: async (repo) => {
          fetchCalls += 1;
          await gate.promise;
          return {
            repo,
            capturedAt: BASE_ISO,
            pullRequests: [
              {
                number: 42,
                state: "OPEN",
                draft: false,
                merged: false,
                mergeable: "MERGEABLE",
                headSha: SHA_A,
                labels: [],
                unresolvedThreads: 0,
                updatedAt: BASE_ISO,
              },
            ],
            checkRuns: [
              {
                id: 1,
                name: "ci",
                headSha: SHA_A,
                status: "completed",
                conclusion: "success",
                updatedAt: BASE_ISO,
              },
            ],
          };
        },
      },
    });

    const p1 = harness.hub.fetch(
      new Request("https://repo-hub.internal/internal/state?repo=acme/app&pr=42", {
        method: "GET",
      }),
    );
    const p2 = harness.hub.fetch(
      new Request("https://repo-hub.internal/internal/state?repo=acme/app&pr=42", {
        method: "GET",
      }),
    );
    gate.resolve();
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(fetchCalls).toBe(1);
    const b1: unknown = await r1.json();
    const b2: unknown = await r2.json();
    const schema = z.object({ seeded: z.boolean(), pr: z.object({ evaluatedVerdict: z.string() }) });
    expect(schema.parse(b1)).toEqual({ seeded: true, pr: { evaluatedVerdict: "READY" } });
    expect(schema.parse(b2)).toEqual({ seeded: true, pr: { evaluatedVerdict: "READY" } });
  });

  it("keeps a bounded retry alarm scheduled when pr_quiet placeholder snapshot seeding fails", async () => {
    let now = BASE_TIME_MS;
    const harness = createTestDoHarness({
      nowMs: () => now,
      snapshotFetcher: {
        fetchSnapshot: async () => {
          throw new Error("transient upstream outage");
        },
      },
    });
    const sock = await harness.connectSocket("s-quiet-retry");
    // Create placeholder PR via a comment webhook before arming pr_quiet.
    const whResp = await harness.sendWebhook(
      "issue_comment",
      "del-placeholder-comment",
      {
        action: "created",
        repository: { full_name: "acme/app" },
        sender: { login: "octocat", type: "User" },
        issue: {
          number: 42,
          pull_request: { url: "https://api.github.com/repos/acme/app/pulls/42" },
        },
        comment: {
          id: 7001,
          user: { login: "octocat", type: "User" },
          created_at: OLDER_ISO,
          updated_at: OLDER_ISO,
          body: "hello",
        },
      },
      now,
    );
    expect(whResp.status).toBe(200);

    await harness.sendSync(sock, "w-quiet-retry", "acme/app", {
      kind: "pr_quiet",
      prNumber: 42,
      quiet: [{ stream: "comments", seconds: 10 }],
    });
    await harness.flushWaitUntil();

    // Advance past quiet deadline so alarm triggers AWAITING_SNAPSHOT_SEED while seed fails.
    now += 10_000;
    await harness.hub.alarm();
    await harness.flushWaitUntil();

    // Retry alarm must remain scheduled instead of dropping waitTargetCheckAtMs.
    const nextAlarm = await harness.getAlarm();
    expect(nextAlarm).toBe(now + 5_000);
  });

  it("extracts all referenced PR numbers and headShas from composite targets", () => {
    const hints = extractSnapshotHints({
      kind: "composite",
      version: 1,
      headSha: SHA_A,
      expr: {
        op: "allOf",
        children: [
          {
            op: "leaf",
            id: "pr10_merged",
            prNumber: 10,
            headSha: SHA_B,
            spec: { predicate: "merged" },
          },
          {
            op: "leaf",
            id: "pr11_mergeable",
            prNumber: 11,
            spec: { predicate: "mergeable" },
          },
        ],
      },
    });
    expect(hints.prNumbers).toEqual([10, 11]);
    expect(hints.headShas).toEqual([SHA_A, SHA_B]);
  });

  it("checks leaf-aware needsSnapshotSeeding for composite targets and withholds evaluation before seeding", async () => {
    const barePrState = createRepoState("acme/app", {
      repo: "acme/app",
      capturedAt: BASE_ISO,
      pullRequests: [
        {
          number: 42,
          state: "OPEN",
          draft: false,
          merged: false,
          mergeable: "UNKNOWN",
          headSha: SHA_A,
          labels: [],
          updatedAt: BASE_ISO,
          reviews: [],
          threads: [],
          comments: [],
        },
      ],
    });
    expect(
      needsSnapshotSeeding(barePrState, {
        kind: "composite",
        version: 1,
        expr: { op: "leaf", id: "l1", prNumber: 42, spec: { predicate: "ci_green" } },
      }),
    ).toBe(true);
    expect(
      needsSnapshotSeeding(barePrState, {
        kind: "composite",
        version: 1,
        expr: { op: "leaf", id: "l2", prNumber: 42, spec: { predicate: "threads_resolved" } },
      }),
    ).toBe(true);
    expect(
      needsSnapshotSeeding(barePrState, {
        kind: "composite",
        version: 1,
        expr: { op: "leaf", id: "l3", prNumber: 42, spec: { predicate: "mergeable" } },
      }),
    ).toBe(true);
    expect(
      needsSnapshotSeeding(barePrState, {
        kind: "composite",
        version: 1,
        expr: { op: "leaf", id: "l4", prNumber: 42, spec: { predicate: "review_approved" } },
      }),
    ).toBe(true);

    // Ensure RepoHubDO withholds sequence state mutation while waiting for initial snapshot seed.
    const now = BASE_TIME_MS;
    const seedGate = createDeferred<void>();
    const harness = createTestDoHarness({
      nowMs: () => now,
      snapshotFetcher: {
        fetchSnapshot: async () => {
          await seedGate.promise;
          return {
            repo: "acme/app",
            capturedAt: BASE_ISO,
            pullRequests: [
              {
                number: 42,
                state: "OPEN",
                draft: false,
                merged: false,
                mergeable: "MERGEABLE",
                headSha: SHA_A,
                labels: [],
                unresolvedThreads: 0,
                updatedAt: BASE_ISO,
                reviews: [],
                threads: [],
                comments: [],
              },
            ],
            checkRuns: [
              {
                id: 1,
                name: "ci",
                headSha: SHA_A,
                status: "completed",
                conclusion: "success",
                updatedAt: BASE_ISO,
              },
            ],
          };
        },
      },
    });
    const sock = await harness.connectSocket("s-seq-seed");
    await harness.sendSync(sock, "w-seq-seed", "acme/app", {
      kind: "composite",
      version: 1,
      expr: {
        op: "sequence",
        stages: [
          { op: "leaf", id: "s1", prNumber: 42, spec: { predicate: "ci_green" } },
          { op: "leaf", id: "s2", prNumber: 42, spec: { predicate: "comment_new" } },
        ],
      },
    });
    const rowsBefore = harness.ctx.storage.sql
      .exec(
        "SELECT composite_state_json FROM repo_hub_socket_interests WHERE socket_id = ? AND interest_id = ?",
        "s-seq-seed",
        "w-seq-seed",
      )
      .toArray();
    expect(rowsBefore.length).toBe(1);
    const rawState = String(rowsBefore[0]?.["composite_state_json"] ?? "{}");
    const parsedBefore = z
      .object({ sequences: z.record(z.string(), z.unknown()) })
      .parse(JSON.parse(rawState));
    expect(Object.keys(parsedBefore.sequences).length).toBe(0);

    seedGate.resolve();
    await harness.flushWaitUntil();
  });
});
