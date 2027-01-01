/// <reference types="node" />

import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
  InMemoryMachineKeyStore,
  createOAuthLoginChallenge,
  mintMachineKey,
  type GitHubAuthClient,
} from "./auth/index.js";
import type { HibernatableSocketLike, SocketAttachment, SqlParam, SqlRow } from "./do/index.js";
import {
  InMemoryOAuthChallengeStore,
  InMemoryRelayChallengeStore,
  LocalGatewayHub,
  MAX_KEYS_PER_OWNER,
  OAUTH_SESSION_COOKIE_NAME,
  RepoInstallationRegistry,
  createGatewayHandler,
} from "./hub-runtime.js";
import worker, {
  ControlPlaneDO,
  RepoHubDO,
  buildRelayTargetId,
  createWorkerFetch,
  repoOwnerShard,
} from "./index.js";
import { RemoteControlPlaneClient } from "./registry/index.js";
import { GATEWAY_ROUTES } from "./routes.js";
import { normalizeGitHubWebhook } from "./webhooks/index.js";

const WEBHOOK_SECRET = "test-webhook-secret-key-12345";
const SHA_A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

function makeFakeSocket(): {
  readonly socket: HibernatableSocketLike;
  readonly sent: string[];
  readonly isClosed: () => boolean;
  readonly closeCode: () => number | undefined;
} {
  const sent: string[] = [];
  let attachment: unknown = null;
  let closed = false;
  let lastCloseCode: number | undefined;
  return {
    sent,
    isClosed: () => closed,
    closeCode: () => lastCloseCode,
    socket: {
      send(message: string): void {
        sent.push(message);
      },
      close(code?: number): void {
        closed = true;
        lastCloseCode = code;
      },
      serializeAttachment(next: SocketAttachment): void {
        attachment = next;
      },
      deserializeAttachment(): unknown {
        return attachment;
      },
    },
  };
}

async function signGitHubBody(secret: string, rawBody: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(rawBody));
  const hex = Array.from(new Uint8Array(sig))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
  return `sha256=${hex}`;
}

function createTestHarness() {
  const keyStore = new InMemoryMachineKeyStore();
  const installationRegistry = new RepoInstallationRegistry();
  const oauthChallenges = new InMemoryOAuthChallengeStore();
  const relayChallenges = new InMemoryRelayChallengeStore();
  let lastIssuedToken = "";
  const hub = new LocalGatewayHub(installationRegistry);
  const github: GitHubAuthClient = {
    getAuthenticatedUser: async (token) => {
      if (token !== "ghu_valid_test_token_123456") {
        throw new Error("bad token");
      }
      return { id: 42, login: "octocat" };
    },
    listUserInstallations: async () => ({
      total_count: 1,
      installations: [{ id: 101, account: { login: "acme" } }],
    }),
    listInstallationRepositories: async (_token, installationId) => {
      if (installationId !== 101) {
        return { total_count: 0, repositories: [] };
      }
      return {
        total_count: 1,
        repositories: [{ id: 1, full_name: "acme/app" }],
      };
    },
  };

  const handler = createGatewayHandler({
    webhookSecret: WEBHOOK_SECRET,
    keyStore,
    installationRegistry,
    github,
    oauthChallenges,
    relayChallenges,
    onKeyRevoked: (keyId) => hub.revokeKey(keyId),
    dispatchWebhook: async (repo, record, nowMs) => {
      const res = await hub.ingestWebhook(repo, record, nowMs);
      return {
        seq: res.outcome.appendResult.event.seq,
        cursor: res.outcome.appendResult.cursor,
        deduplicated: res.outcome.appendResult.deduplicated,
      };
    },
    queryRepoState: async (repo, target, nowMs, explain) =>
      hub.queryState(repo, target, nowMs, explain),
    handleWebSocketUpgrade: async () => new Response(null, { status: 204 }),
    relayFetchImpl: async () => new Response(lastIssuedToken, { status: 200 }),
  });

  return {
    keyStore,
    installationRegistry,
    oauthChallenges,
    relayChallenges,
    hub,
    handler,
    setServedRelayToken: (tok: string) => {
      lastIssuedToken = tok;
    },
  };
}

describe("@wfg/gateway trunk routing", () => {
  it("exposes explicit closed route table and answers /healthz", async () => {
    expect(GATEWAY_ROUTES.length).toBeGreaterThan(0);
    const res = await worker.fetch(new Request("https://waitforgit.dev/healthz"), {
      REPO_HUB: {
        getByName: () => ({
          fetch: async () => Response.json({ status: "ok" }),
        }),
      },
    });
    expect(res.status).toBe(200);
  });

  it("verifies webhook secret, signature, size, and ignores unsupported events", async () => {
    const missingSecretHandler = createGatewayHandler({
      keyStore: new InMemoryMachineKeyStore(),
      installationRegistry: new RepoInstallationRegistry(),
      dispatchWebhook: async () => ({ seq: 1, cursor: "seq_1", deduplicated: false }),
      queryRepoState: async (repo) => ({
        repo,
        seq: 0,
        cursor: "seq_0",
        stateSummary: {
          lastSeq: 0,
          pullRequests: 0,
          issues: 0,
          checkRuns: 0,
          workflowRuns: 0,
          commitStatuses: 0,
          deployments: 0,
          pendingDeployments: 0,
          releases: 0,
          advisories: 0,
        },
      }),
      handleWebSocketUpgrade: async () => new Response(null, { status: 204 }),
    });

    const failClosed = await missingSecretHandler(
      new Request("https://api.waitforgit.dev/webhooks/github", { method: "POST", body: "{}" }),
    );
    expect(failClosed.status).toBe(503);

    const { handler } = createTestHarness();
    const badSig = await handler(
      new Request("https://api.waitforgit.dev/webhooks/github", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-GitHub-Event": "status",
          "X-GitHub-Delivery": "del-bad-sig",
          "X-Hub-Signature-256": `sha256=${"0".repeat(64)}`,
        },
        body: "{}",
      }),
    );
    expect(badSig.status).toBe(401);
    expect(badSig.headers.get("Cache-Control")).toBe("no-store");

    const unsupportedBody = JSON.stringify({ repository: { full_name: "acme/app" } });
    const unsupportedSig = await signGitHubBody(WEBHOOK_SECRET, unsupportedBody);
    const unsupportedRes = await handler(
      new Request("https://api.waitforgit.dev/webhooks/github", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-GitHub-Event": "star",
          "X-GitHub-Delivery": "del-star",
          "X-Hub-Signature-256": unsupportedSig,
        },
        body: unsupportedBody,
      }),
    );
    expect(unsupportedRes.status).toBe(202);
    expect(await unsupportedRes.json()).toEqual({
      accepted: true,
      ignored: true,
      reason: "unsupported_event",
    });

    const statusPayload = JSON.stringify({
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sha: SHA_A,
      context: "ci/unit",
      state: "success",
      sender: { login: "ci[bot]", type: "Bot" },
    });
    const statusSig = await signGitHubBody(WEBHOOK_SECRET, statusPayload);
    const acceptedRes = await handler(
      new Request("https://api.waitforgit.dev/webhooks/github", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-GitHub-Event": "status",
          "X-GitHub-Delivery": "del-status-1",
          "X-Hub-Signature-256": statusSig,
        },
        body: statusPayload,
      }),
    );
    expect(acceptedRes.status).toBe(202);
    expect(await acceptedRes.json()).toEqual({
      accepted: true,
      seq: 1,
      cursor: "seq_1",
      deliveryId: "del-status-1",
      deduplicated: false,
    });
  });

  it("handles cookie-bound OAuth callback, auth exchange, key scoping, server-issued relay challenge, state, and connect guards", async () => {
    const { handler, oauthChallenges, keyStore, setServedRelayToken } = createTestHarness();

    const challenge = await createOAuthLoginChallenge();
    const sessionId = "sess_opaque_cookie_12345";
    oauthChallenges.set(sessionId, challenge);

    const noCookieCallback = await handler(
      new Request(
        `https://api.waitforgit.dev/v1/auth/github/callback?code=abc&state=${encodeURIComponent(challenge.state)}`,
      ),
    );
    expect(noCookieCallback.status).toBe(400);
    expect(await noCookieCallback.json()).toEqual({ error: "missing_oauth_session" });

    const badStateCallback = await handler(
      new Request("https://api.waitforgit.dev/v1/auth/github/callback?code=abc&state=wrong", {
        headers: { Cookie: `${OAUTH_SESSION_COOKIE_NAME}=${sessionId}` },
      }),
    );
    expect(badStateCallback.status).toBe(400);
    expect(badStateCallback.headers.get("Cache-Control")).toBe("no-store");

    // Re-seed session (consumed on mismatch above) and verify matching cookie+state succeeds once.
    oauthChallenges.set(sessionId, challenge);
    const okCallback = await handler(
      new Request(
        `https://api.waitforgit.dev/v1/auth/github/callback?code=abc&state=${encodeURIComponent(challenge.state)}`,
        { headers: { Cookie: `${OAUTH_SESSION_COOKIE_NAME}=${sessionId}` } },
      ),
    );
    expect(okCallback.status).toBe(200);
    expect(okCallback.headers.get("Set-Cookie")).toContain("Max-Age=0");

    const replayCallback = await handler(
      new Request(
        `https://api.waitforgit.dev/v1/auth/github/callback?code=abc&state=${encodeURIComponent(challenge.state)}`,
        { headers: { Cookie: `${OAUTH_SESSION_COOKIE_NAME}=${sessionId}` } },
      ),
    );
    expect(replayCallback.status).toBe(400);

    const exchangeRes = await handler(
      new Request("https://api.waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ githubAccessToken: "ghu_valid_test_token_123456" }),
      }),
    );
    expect(exchangeRes.status).toBe(201);
    const exchanged = z.object({ token: z.string() }).parse(await exchangeRes.json());
    const token = exchanged.token;
    expect(token.startsWith("wfg_")).toBe(true);

    const listRes = await handler(
      new Request("https://api.waitforgit.dev/v1/keys", {
        headers: { Authorization: `Bearer ${token}` },
      }),
    );
    expect(listRes.status).toBe(200);
    expect(await listRes.text()).not.toContain("tokenHash");

    const escalateRes = await handler(
      new Request("https://api.waitforgit.dev/v1/keys", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ label: "evil", repos: ["other/secret"] }),
      }),
    );
    expect(escalateRes.status).toBe(403);

    const scopedCreate = await handler(
      new Request("https://api.waitforgit.dev/v1/keys", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ label: "narrow", repos: ["acme/app"], installationIds: [101] }),
      }),
    );
    expect(scopedCreate.status).toBe(201);
    const createdBody = z
      .object({ key: z.object({ id: z.string() }) })
      .parse(await scopedCreate.json());
    const createdId = createdBody.key.id;

    const deleteRes = await handler(
      new Request(`https://api.waitforgit.dev/v1/keys?id=${encodeURIComponent(createdId)}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` },
      }),
    );
    expect(deleteRes.status).toBe(200);

    // Reject client-supplied expectedToken on /v1/relay/verify.
    const forgedRelay = await handler(
      new Request("https://api.waitforgit.dev/v1/relay/verify", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          targetUrl: "https://relay.example.org/hook",
          expectedToken: "client-forged-token",
        }),
      }),
    );
    expect(forgedRelay.status).toBe(400);

    const issueRelay = await handler(
      new Request("https://api.waitforgit.dev/v1/relay/verify", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          action: "challenge",
          targetUrl: "https://relay.example.org/hook",
        }),
      }),
    );
    expect(issueRelay.status).toBe(201);
    const issued = z
      .object({ challengeToken: z.string().min(10), host: z.string() })
      .parse(await issueRelay.json());
    setServedRelayToken(issued.challengeToken);

    const verifyRelay = await handler(
      new Request("https://api.waitforgit.dev/v1/relay/verify", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ targetUrl: "https://relay.example.org/hook" }),
      }),
    );
    expect(verifyRelay.status).toBe(200);

    const replayRelay = await handler(
      new Request("https://api.waitforgit.dev/v1/relay/verify", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ targetUrl: "https://relay.example.org/hook" }),
      }),
    );
    expect(replayRelay.status).toBe(404);

    const okState = await handler(
      new Request("https://api.waitforgit.dev/v1/state?repo=acme/app", {
        headers: { Authorization: `Bearer ${token}` },
      }),
    );
    expect(okState.status).toBe(200);

    const deniedState = await handler(
      new Request("https://api.waitforgit.dev/v1/state?repo=other/secret-repo", {
        headers: { Authorization: `Bearer ${token}` },
      }),
    );
    expect(deniedState.status).toBe(403);

    const noUpgrade = await handler(
      new Request("https://api.waitforgit.dev/v1/connect", {
        headers: { Authorization: `Bearer ${token}` },
      }),
    );
    expect(noUpgrade.status).toBe(426);

    const unauthWs = await handler(
      new Request("https://api.waitforgit.dev/v1/connect", {
        headers: { Upgrade: "websocket" },
      }),
    );
    expect(unauthWs.status).toBe(401);

    const otherKey = await mintMachineKey({
      ownerUserId: 99,
      ownerLogin: "stranger",
      allowedInstallations: [999],
      allowedRepos: ["stranger/repo"],
      label: "other",
    });
    await keyStore.put(otherKey.record);
    const crossOwnerDelete = await handler(
      new Request(`https://api.waitforgit.dev/v1/keys?id=${encodeURIComponent(createdId)}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${otherKey.token}` },
      }),
    );
    expect(crossOwnerDelete.status).toBe(404);
  });

  it("isolates digest subscriptions across keys sharing the same owner and interest id", async () => {
    const registry = new RepoInstallationRegistry();
    registry.record("acme/secret", 101);
    registry.record("acme/public", 101);
    const hub = new LocalGatewayHub(registry);

    const secretKey = await mintMachineKey({
      ownerUserId: 7,
      ownerLogin: "octocat",
      allowedInstallations: [101],
      allowedRepos: ["acme/secret"],
      label: "secret",
    });
    const publicKey = await mintMachineKey({
      ownerUserId: 7,
      ownerLogin: "octocat",
      allowedInstallations: [101],
      allowedRepos: ["acme/public"],
      label: "public",
    });

    const sockSecret = makeFakeSocket();
    const sockPublic = makeFakeSocket();
    await hub.attachSocket(sockSecret.socket, { socketId: "s-secret" }, secretKey.record);
    await hub.attachSocket(sockPublic.socket, { socketId: "s-public" }, publicKey.record);

    await hub.handleClientMessage(
      sockSecret.socket,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "watch-1",
            repo: "acme/secret",
            mode: "digest",
            window: "5m",
            urgentOn: ["pr.conflicting"],
          },
        ],
      }),
    );
    await hub.handleClientMessage(
      sockPublic.socket,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "watch-1",
            repo: "acme/public",
            mode: "digest",
            window: "5m",
            urgentOn: ["pr.conflicting"],
          },
        ],
      }),
    );

    const conflictNorm = normalizeGitHubWebhook({
      deliveryId: "del-secret-conflict",
      event: "pull_request",
      receivedAt: "2026-12-26T12:00:00Z",
      payload: {
        action: "edited",
        repository: { full_name: "acme/secret" },
        sender: { login: "octocat", type: "User" },
        pull_request: {
          number: 9,
          state: "open",
          draft: false,
          merged: false,
          mergeable: false,
          head: { sha: SHA_A, ref: "feat" },
          base: { ref: "main" },
          labels: [],
          updated_at: "2026-12-26T12:00:00Z",
        },
      },
    });
    expect(conflictNorm.ok).toBe(true);
    if (!conflictNorm.ok) {
      return;
    }

    await hub.ingestWebhook("acme/secret", conflictNorm.record, Date.parse("2026-12-26T12:00:00Z"));
    expect(sockSecret.sent.some((msg) => msg.includes('"type":"digest"'))).toBe(true);
    expect(sockPublic.sent.some((msg) => msg.includes("acme/secret"))).toBe(false);
    expect(sockPublic.sent.some((msg) => msg.includes('"type":"digest"'))).toBe(false);
  });

  it("emits terminal waitTarget verdicts exactly once and cleans up on detach", async () => {
    const registry = new RepoInstallationRegistry();
    registry.record("acme/app", 101);
    const hub = new LocalGatewayHub(registry);
    const key = await mintMachineKey({
      ownerUserId: 10,
      ownerLogin: "dev",
      allowedInstallations: [101],
      allowedRepos: ["acme/app"],
      label: "dev",
    });

    const sock = makeFakeSocket();
    await hub.attachSocket(sock.socket, { socketId: "sock-once" }, key.record);
    await hub.handleClientMessage(
      sock.socket,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "wait-pr-42",
            repo: "acme/app",
            mode: "realtime",
            waitTarget: { kind: "pr_ready", prNumber: 42 },
          },
        ],
      }),
      1_000,
    );

    const openPr = normalizeGitHubWebhook({
      deliveryId: "del-once-open",
      event: "pull_request",
      receivedAt: "2026-12-26T12:00:00Z",
      payload: {
        action: "opened",
        repository: { full_name: "acme/app" },
        pull_request: {
          number: 42,
          state: "open",
          draft: false,
          merged: false,
          mergeable: true,
          head: { sha: SHA_A },
          updated_at: "2026-12-26T12:00:00Z",
        },
      },
    });
    const okCheck1 = normalizeGitHubWebhook({
      deliveryId: "del-once-ci-1",
      event: "check_run",
      receivedAt: "2026-12-26T12:00:05Z",
      payload: {
        action: "completed",
        repository: { full_name: "acme/app" },
        check_run: {
          id: 1,
          name: "CI",
          head_sha: SHA_A,
          status: "completed",
          conclusion: "success",
          updated_at: "2026-12-26T12:00:05Z",
          pull_requests: [{ number: 42 }],
        },
      },
    });
    const okCheck2 = normalizeGitHubWebhook({
      deliveryId: "del-once-ci-2",
      event: "check_run",
      receivedAt: "2026-12-26T12:00:10Z",
      payload: {
        action: "completed",
        repository: { full_name: "acme/app" },
        check_run: {
          id: 2,
          name: "Lint",
          head_sha: SHA_A,
          status: "completed",
          conclusion: "success",
          updated_at: "2026-12-26T12:00:10Z",
          pull_requests: [{ number: 42 }],
        },
      },
    });
    if (!openPr.ok || !okCheck1.ok || !okCheck2.ok) {
      throw new Error("fixture normalize failed");
    }

    await hub.ingestWebhook("acme/app", openPr.record, Date.parse("2026-12-26T12:00:00Z"));
    await hub.ingestWebhook("acme/app", okCheck1.record, Date.parse("2026-12-26T12:00:05Z"));
    await hub.ingestWebhook("acme/app", okCheck2.record, Date.parse("2026-12-26T12:00:10Z"));
    await hub.onAlarm(Date.parse("2026-12-26T12:05:00Z"));

    const verdictFrames = sock.sent.filter((msg) => msg.includes('"type":"verdict"'));
    expect(verdictFrames.length).toBe(1);

    // Detaching clears pending interests and scheduled waitTarget checks.
    const sock2 = makeFakeSocket();
    await hub.attachSocket(sock2.socket, { socketId: "sock-detach" }, key.record);
    await hub.handleClientMessage(
      sock2.socket,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "wait-detach",
            repo: "acme/app",
            mode: "realtime",
            waitTarget: { kind: "pr_ready", prNumber: 99 },
          },
        ],
      }),
      Date.parse("2026-12-26T12:00:00Z"),
    );
    hub.detachSocket(sock2.socket, "sock-detach");
    const closedCheck = normalizeGitHubWebhook({
      deliveryId: "del-detach-pr99",
      event: "pull_request",
      receivedAt: "2026-12-26T12:00:12Z",
      payload: {
        action: "closed",
        repository: { full_name: "acme/app" },
        pull_request: {
          number: 99,
          state: "closed",
          draft: false,
          merged: true,
          head: { sha: SHA_A },
          updated_at: "2026-12-26T12:00:12Z",
        },
      },
    });
    if (!closedCheck.ok) {
      throw new Error("fixture normalize failed");
    }
    await hub.ingestWebhook("acme/app", closedCheck.record, Date.parse("2026-12-26T12:00:12Z"));
    expect(sock2.sent.filter((msg) => msg.includes('"type":"verdict"')).length).toBe(0);
  });

  it("enforces /v1/keys subset isolation, per-owner cap, active WS revocation, and authoritative installation overwrite", async () => {
    const { handler, keyStore, hub, installationRegistry } = createTestHarness();
    installationRegistry.record("acme/public", 101);
    installationRegistry.record("acme/private", 101);

    const broadKey = await mintMachineKey({
      ownerUserId: 50,
      ownerLogin: "owner",
      allowedInstallations: [101],
      allowedRepos: ["acme/public", "acme/private"],
      label: "broad",
    });
    const narrowKey = await mintMachineKey({
      ownerUserId: 50,
      ownerLogin: "owner",
      allowedInstallations: [101],
      allowedRepos: ["acme/public"],
      label: "narrow",
    });
    await keyStore.put(broadKey.record);
    await keyStore.put(narrowKey.record);

    const narrowListRes = await handler(
      new Request("https://api.waitforgit.dev/v1/keys", {
        headers: { Authorization: `Bearer ${narrowKey.token}` },
      }),
    );
    expect(narrowListRes.status).toBe(200);
    const narrowListText = await narrowListRes.text();
    expect(narrowListText).toContain(narrowKey.record.id);
    expect(narrowListText).not.toContain(broadKey.record.id);
    expect(narrowListText).not.toContain("acme/private");

    const narrowRevokeBroad = await handler(
      new Request(`https://api.waitforgit.dev/v1/keys?id=${encodeURIComponent(broadKey.record.id)}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${narrowKey.token}` },
      }),
    );
    expect(narrowRevokeBroad.status).toBe(404);

    // Revoking a key immediately closes its live WebSocket and blocks subsequent frames.
    const sock = makeFakeSocket();
    await hub.attachSocket(sock.socket, { socketId: "sock-revoked" }, narrowKey.record);
    const revokeNarrow = await handler(
      new Request(`https://api.waitforgit.dev/v1/keys?id=${encodeURIComponent(narrowKey.record.id)}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${broadKey.token}` },
      }),
    );
    expect(revokeNarrow.status).toBe(200);
    expect(sock.isClosed()).toBe(true);
    expect(sock.closeCode()).toBe(1008);

    // Verify per-owner active key cap (MAX_KEYS_PER_OWNER).
    for (let i = 0; i < MAX_KEYS_PER_OWNER; i += 1) {
      const filler = await mintMachineKey({
        ownerUserId: 50,
        ownerLogin: "owner",
        allowedInstallations: [101],
        allowedRepos: ["acme/public"],
        label: `filler-${String(i)}`,
      });
      await keyStore.put(filler.record);
    }
    const cappedRes = await handler(
      new Request("https://api.waitforgit.dev/v1/keys", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${broadKey.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ label: "overflow" }),
      }),
    );
    expect(cappedRes.status).toBe(429);

    // Verify authoritative installationId overwrite denies keys scoped only to old installation.
    installationRegistry.record("acme/app", 101);
    const oldInstallKey = await mintMachineKey({
      ownerUserId: 77,
      ownerLogin: "migrator",
      allowedInstallations: [101],
      allowedRepos: ["acme/app"],
      label: "old-install",
    });
    await keyStore.put(oldInstallKey.record);
    expect(
      (
        await handler(
          new Request("https://api.waitforgit.dev/v1/state?repo=acme/app", {
            headers: { Authorization: `Bearer ${oldInstallKey.token}` },
          }),
        )
      ).status,
    ).toBe(200);

    const movedBody = JSON.stringify({
      installation: { id: 202 },
      repository: { full_name: "acme/app" },
      sha: SHA_A,
      context: "ci/migrated",
      state: "success",
    });
    const movedSig = await signGitHubBody(WEBHOOK_SECRET, movedBody);
    const movedWebhook = await handler(
      new Request("https://api.waitforgit.dev/webhooks/github", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-GitHub-Event": "status",
          "X-GitHub-Delivery": "del-moved-202",
          "X-Hub-Signature-256": movedSig,
        },
        body: movedBody,
      }),
    );
    expect(movedWebhook.status).toBe(202);
    expect(
      (
        await handler(
          new Request("https://api.waitforgit.dev/v1/state?repo=acme/app", {
            headers: { Authorization: `Bearer ${oldInstallKey.token}` },
          }),
        )
      ).status,
    ).toBe(403);
  });

  it("returns 404 for unknown paths in RepoHubDO.fetch", async () => {
    const fakeCtx = {
      storage: {
        sql: {
          exec: () => ({ toArray: () => [] }),
        },
        transactionSync: <T>(fn: () => T): T => fn(),
        getAlarm: async () => null,
        setAlarm: async () => undefined,
        deleteAlarm: async () => undefined,
      },
      getWebSockets: () => [],
      acceptWebSocket: () => undefined,
    };
    const doInstance = new RepoHubDO(fakeCtx, {
      REPO_HUB: {
        getByName: () => ({ fetch: async () => Response.json({ status: "ok" }) }),
      },
    });
    const res = await doInstance.fetch(new Request("https://repo-hub.internal/unknown-path"));
    expect(res.status).toBe(404);
  });

  it("persists keys, installations, OAuth single-use consume, relay targets, quota cap, and circuit breaker across Worker/DO restarts", async () => {
    const db = new DatabaseSync(":memory:");
    let txDepth = 0;

    const toParam = (value: unknown): SqlParam => {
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
    };

    const execRows = (query: string, ...bindings: readonly SqlParam[]): SqlRow[] => {
      const stmt = db.prepare(query);
      const args = bindings.map((item) =>
        item instanceof ArrayBuffer ? new Uint8Array(item) : item,
      );
      if (/^\s*(SELECT|PRAGMA|WITH)\b/i.test(query) || /\bRETURNING\b/i.test(query)) {
        return stmt.all(...args).map((raw) => {
          const row: SqlRow = {};
          if (typeof raw === "object" && raw !== null) {
            for (const [k, v] of Object.entries(raw)) {
              Object.defineProperty(row, k, {
                value: toParam(v),
                enumerable: true,
                configurable: true,
                writable: true,
              });
            }
          }
          return row;
        });
      }
      stmt.run(...args);
      return [];
    };

    const createControlPlane = () =>
      new ControlPlaneDO(
        {
          storage: {
            sql: {
              exec: (query: string, ...bindings: readonly SqlParam[]) => {
                const rows = execRows(query, ...bindings);
                return { toArray: () => rows };
              },
            },
            transactionSync: <T>(fn: () => T): T => {
              const isOuter = txDepth === 0;
              const sp = `sp_${String(txDepth)}`;
              db.exec(isOuter ? "BEGIN IMMEDIATE" : `SAVEPOINT ${sp}`);
              txDepth += 1;
              try {
                const out = fn();
                txDepth -= 1;
                db.exec(isOuter ? "COMMIT" : `RELEASE SAVEPOINT ${sp}`);
                return out;
              } catch (err: unknown) {
                txDepth -= 1;
                db.exec(isOuter ? "ROLLBACK" : `ROLLBACK TO SAVEPOINT ${sp}; RELEASE SAVEPOINT ${sp}`);
                throw err;
              }
            },
          },
        },
        {},
      );

    const makeRepoHubBinding = () => ({
      getByName: () => ({
        fetch: async (input: RequestInfo | URL, init?: RequestInit) => {
          const req = new Request(input, init);
          const u = new URL(req.url);
          if (u.pathname === "/internal/webhook") {
            return Response.json({ seq: 1, cursor: "seq_1", deduplicated: false });
          }
          return Response.json({
            repo: "acme/app",
            seq: 1,
            cursor: "seq_1",
            stateSummary: {
              lastSeq: 1,
              pullRequests: 0,
              issues: 0,
              checkRuns: 0,
              workflowRuns: 0,
              commitStatuses: 1,
              deployments: 0,
              pendingDeployments: 0,
              releases: 0,
              advisories: 0,
            },
          });
        },
      }),
    });

    const cp1 = createControlPlane();
    const cpClient1 = new RemoteControlPlaneClient({
      fetch: (input, init) => cp1.fetch(new Request(input, init)),
    });

    const seededKey = await mintMachineKey({
      ownerUserId: 42,
      ownerLogin: "octocat",
      allowedInstallations: [101],
      allowedRepos: ["acme/app"],
      label: "persisted",
    });
    await cpClient1.put(seededKey.record);
    await cpClient1.record("acme/app", 101);

    // Atomic single-use OAuth callback replay fails closed through ControlPlaneDO.
    const fixedNow = Date.parse("2026-12-26T12:00:00.000Z");
    const oauthChallenge = await createOAuthLoginChallenge({ nowMs: fixedNow, ttlMs: 60_000 });
    await cpClient1.set("sess_cp_1", oauthChallenge, fixedNow);

    let challengeToken = "";
    const relayCalls: { readonly headers: Headers; readonly body: string }[] = [];
    let relayResponseStatus = 200;

    const worker1 = createWorkerFetch({
      nowMs: () => fixedNow,
      relayFetchImpl: async (input, init) => {
        const reqUrl = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        if (reqUrl.includes("/.well-known/wfg-challenge")) {
          return new Response(challengeToken, { status: 200 });
        }
        const headers = new Headers(init?.headers);
        const bodyText =
          init?.body instanceof Uint8Array
            ? new TextDecoder().decode(init.body)
            : typeof init?.body === "string"
              ? init.body
              : "";
        relayCalls.push({ headers, body: bodyText });
        return new Response("ok", { status: relayResponseStatus });
      },
    });

    const env1 = {
      REPO_HUB: makeRepoHubBinding(),
      CONTROL_PLANE: {
        getByName: () => ({
          fetch: (input: RequestInfo | URL, init?: RequestInit) => cp1.fetch(new Request(input, init)),
        }),
      },
      GITHUB_WEBHOOK_SECRET: WEBHOOK_SECRET,
      RELAY_SIGNING_SECRET: "relay-hmac-secret-xyz",
      RELAY_DEFAULT_MONTHLY_LIMIT: "6",
    };

    const callbackResults = await Promise.all([
      worker1(
        new Request(
          `https://api.waitforgit.dev/v1/auth/github/callback?code=c1&state=${encodeURIComponent(oauthChallenge.state)}`,
          { headers: { Cookie: `${OAUTH_SESSION_COOKIE_NAME}=sess_cp_1` } },
        ),
        env1,
      ),
      worker1(
        new Request(
          `https://api.waitforgit.dev/v1/auth/github/callback?code=c1&state=${encodeURIComponent(oauthChallenge.state)}`,
          { headers: { Cookie: `${OAUTH_SESSION_COOKIE_NAME}=sess_cp_1` } },
        ),
        env1,
      ),
    ]);
    expect(callbackResults.filter((r) => r.status === 200).length).toBe(1);
    expect(callbackResults.filter((r) => r.status === 400).length).toBe(1);

    // Mint a second key and verify a relay domain in isolate 1.
    const mintRes = await worker1(
      new Request("https://api.waitforgit.dev/v1/keys", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${seededKey.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ label: "child-key", repos: ["acme/app"] }),
      }),
      env1,
    );
    expect(mintRes.status).toBe(201);
    const childToken = z.object({ token: z.string() }).parse(await mintRes.json()).token;

    const issueRes = await worker1(
      new Request("https://api.waitforgit.dev/v1/relay/verify", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${childToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ action: "challenge", targetUrl: "https://relay.example.org/hook" }),
      }),
      env1,
    );
    expect(issueRes.status).toBe(201);
    challengeToken = z.object({ challengeToken: z.string() }).parse(await issueRes.json()).challengeToken;

    const verifyRes = await worker1(
      new Request("https://api.waitforgit.dev/v1/relay/verify", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${childToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ targetUrl: "https://relay.example.org/hook", repo: "acme/app" }),
      }),
      env1,
    );
    expect(verifyRes.status).toBe(200);

    // Simulate full Worker + ControlPlaneDO restart over the same SQLite DB.
    const cp2 = createControlPlane();
    const worker2 = createWorkerFetch({
      nowMs: () => fixedNow + 1000,
      relayFetchImpl: async (_input, init) => {
        const headers = new Headers(init?.headers);
        const bodyText =
          init?.body instanceof Uint8Array ? new TextDecoder().decode(init.body) : "";
        relayCalls.push({ headers, body: bodyText });
        return new Response("resp", { status: relayResponseStatus });
      },
    });
    const env2 = {
      ...env1,
      CONTROL_PLANE: {
        getByName: () => ({
          fetch: (input: RequestInfo | URL, init?: RequestInit) => cp2.fetch(new Request(input, init)),
        }),
      },
    };

    // Child key still authenticates after restart.
    expect(
      (
        await worker2(
          new Request("https://api.waitforgit.dev/v1/state?repo=acme/app", {
            headers: { Authorization: `Bearer ${childToken}` },
          }),
          env2,
        )
      ).status,
    ).toBe(200);

    const sendStatusWebhook = async (deliveryId: string, instId: number) => {
      const payload = JSON.stringify({
        installation: { id: instId },
        repository: { full_name: "acme/app" },
        sha: SHA_A,
        context: "ci/relay",
        state: "success",
      });
      const sig = await signGitHubBody(WEBHOOK_SECRET, payload);
      return worker2(
        new Request("https://api.waitforgit.dev/webhooks/github", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-GitHub-Event": "status",
            "X-GitHub-Delivery": deliveryId,
            "X-Hub-Signature-256": sig,
          },
          body: payload,
        }),
        env2,
      );
    };

    // First webhook delivers via Official App Relay with HMAC headers.
    expect((await sendStatusWebhook("del-relay-1", 101)).status).toBe(202);
    expect(relayCalls.length).toBe(1);
    expect(relayCalls[0]?.headers.get("X-Wfg-Relay-Signature")).toMatch(/^sha256=[0-9a-f]{64}$/);
    expect(relayCalls[0]?.headers.get("X-Wfg-Relay-Timestamp")).toBeTruthy();

    // 5 consecutive 500s open the durable circuit breaker.
    relayResponseStatus = 500;
    for (let i = 2; i <= 6; i += 1) {
      expect((await sendStatusWebhook(`del-relay-${String(i)}`, 101)).status).toBe(202);
    }
    expect(relayCalls.length).toBe(6);

    // 7th webhook is blocked by open circuit (and would also hit quota cap 6).
    const cp3 = createControlPlane();
    const env3 = {
      ...env2,
      CONTROL_PLANE: {
        getByName: () => ({
          fetch: (input: RequestInfo | URL, init?: RequestInit) => cp3.fetch(new Request(input, init)),
        }),
      },
    };
    const payload7 = JSON.stringify({
      installation: { id: 202 },
      repository: { full_name: "acme/app" },
      sha: SHA_A,
      context: "ci/migrated",
      state: "success",
    });
    const sig7 = await signGitHubBody(WEBHOOK_SECRET, payload7);
    expect(
      (
        await worker2(
          new Request("https://api.waitforgit.dev/webhooks/github", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-GitHub-Event": "status",
              "X-GitHub-Delivery": "del-relay-7",
              "X-Hub-Signature-256": sig7,
            },
            body: payload7,
          }),
          env3,
        )
      ).status,
    ).toBe(202);
    expect(relayCalls.length).toBe(6);

    // Authoritative installation overwrite persisted to 202, denying old key scoped to 101.
    expect(
      (
        await worker2(
          new Request("https://api.waitforgit.dev/v1/state?repo=acme/app", {
            headers: { Authorization: `Bearer ${seededKey.token}` },
          }),
          env3,
        )
      ).status,
    ).toBe(403);

    // Repo-restricted key cannot escalate to installation-only relay binding.
    const escalateRelay = await worker2(
      new Request("https://api.waitforgit.dev/v1/relay/verify", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${childToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          targetUrl: "https://relay.example.org/hook",
          installationId: 101,
        }),
      }),
      env3,
    );
    expect(escalateRelay.status).toBe(403);

    // Omitted scope after repo migration fails closed with 403.
    const staleOmittedScope = await worker2(
      new Request("https://api.waitforgit.dev/v1/relay/verify", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${childToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ targetUrl: "https://relay.example.org/hook" }),
      }),
      env3,
    );
    expect(staleOmittedScope.status).toBe(403);

    // Repo-scoped relay binding created before migration retained installationId pin 101.
    const cpClient3 = new RemoteControlPlaneClient({
      fetch: (input, init) => cp3.fetch(new Request(input, init)),
    });
    const boundTargets = await cpClient3.listRelayTargetsByOwner(42);
    expect(boundTargets.length).toBe(1);
    expect(boundTargets[0]?.repo).toBe("acme/app");
    expect(boundTargets[0]?.installationId).toBe(101);
    expect(
      await cpClient3.lookupRelayTargets({ repo: "acme/app", installationId: 202 }),
    ).toEqual([]);

    // Secret-bearing label on POST /v1/keys returns 400.
    const secretLabelRes = await worker2(
      new Request("https://api.waitforgit.dev/v1/keys", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${seededKey.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ label: "bad ghu_1234567890abcdef" }),
      }),
      env3,
    );
    expect(secretLabelRes.status).toBe(400);

    // buildRelayTargetId produces fixed-length safe IDs for 200-char repos and IPv6 hosts.
    const longRepo = `${"a".repeat(99)}/${"b".repeat(100)}`;
    const idLong = await buildRelayTargetId(42, "relay.example.org", longRepo, 101);
    const idIpv6 = await buildRelayTargetId(42, "2001:db8::1", "acme/app", 101);
    expect(idLong).toMatch(/^relay_[0-9a-f]{64}$/);
    expect(idIpv6).toMatch(/^relay_[0-9a-f]{64}$/);
    expect(idLong.length).toBeLessThan(256);

    db.close();
  });

  it("returns 429 key_limit_exceeded on POST /v1/auth/exchange when owner cap is reached", async () => {
    const keyStore = new InMemoryMachineKeyStore();
    const { handler } = createTestHarness();
    const limitedKeyStore = {
      put: async () => {
        const err = new Error("limit reached");
        Object.defineProperty(err, "code", { value: "key_limit_exceeded" });
        throw err;
      },
      findByHash: (h: string) => keyStore.findByHash(h),
      listByOwner: (o: number) => keyStore.listByOwner(o),
      revoke: (id: string, o: number, at: string) => keyStore.revoke(id, o, at),
      touchLastUsed: (id: string, at: string) => keyStore.touchLastUsed(id, at),
    };
    const exchangeHandler = createGatewayHandler({
      keyStore: limitedKeyStore,
      installationRegistry: new RepoInstallationRegistry(),
      github: {
        getAuthenticatedUser: async () => ({ id: 42, login: "octocat" }),
        listUserInstallations: async () => ({
          total_count: 1,
          installations: [{ id: 101 }],
        }),
        listInstallationRepositories: async () => ({
          total_count: 1,
          repositories: [{ id: 1, full_name: "acme/app" }],
        }),
      },
      dispatchWebhook: async () => ({ seq: 1, cursor: "seq_1", deduplicated: false }),
      queryRepoState: async (repo) => ({
        repo,
        seq: 0,
        cursor: "seq_0",
        stateSummary: {
          lastSeq: 0,
          pullRequests: 0,
          issues: 0,
          checkRuns: 0,
          workflowRuns: 0,
          commitStatuses: 0,
          deployments: 0,
          pendingDeployments: 0,
          releases: 0,
          advisories: 0,
        },
      }),
      handleWebSocketUpgrade: async () => new Response(null, { status: 204 }),
    });
    const res = await exchangeHandler(
      new Request("https://api.waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ githubAccessToken: "ghu_valid_test_token_123456" }),
      }),
    );
    expect(res.status).toBe(429);
    expect(await res.json()).toEqual({ error: "key_limit_exceeded" });
    expect(handler).toBeDefined();
  });

  it("persists RepoState and revoked keys across RepoHubDO eviction and closes live sockets on revoke", async () => {
    const db = new DatabaseSync(":memory:");
    let txDepth = 0;

    const toParam = (value: unknown): SqlParam => {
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
    };

    const execRows = (query: string, ...bindings: readonly SqlParam[]): SqlRow[] => {
      const stmt = db.prepare(query);
      const args = bindings.map((item) =>
        item instanceof ArrayBuffer ? new Uint8Array(item) : item,
      );
      if (/^\s*(SELECT|PRAGMA|WITH)\b/i.test(query) || /\bRETURNING\b/i.test(query)) {
        return stmt.all(...args).map((raw) => {
          const row: SqlRow = {};
          if (typeof raw === "object" && raw !== null) {
            for (const [k, v] of Object.entries(raw)) {
              Object.defineProperty(row, k, {
                value: toParam(v),
                enumerable: true,
                configurable: true,
                writable: true,
              });
            }
          }
          return row;
        });
      }
      stmt.run(...args);
      return [];
    };

    const liveSockets: {
      readonly ws: WebSocket;
      readonly getClose: () => { readonly code?: number; readonly reason?: string } | null;
      readonly getSent: () => readonly string[];
    }[] = [];

    const makeMockWebSocket = () => {
      let attachment: unknown = null;
      let closeInfo: { readonly code?: number; readonly reason?: string } | null = null;
      const sent: string[] = [];
      const fakeWs: WebSocket = {
        CONNECTING: 0,
        OPEN: 1,
        CLOSING: 2,
        CLOSED: 3,
        readyState: 1,
        bufferedAmount: 0,
        url: "wss://api.waitforgit.dev/v1/connect",
        protocol: "",
        extensions: "",
        binaryType: "arraybuffer",
        onopen: null,
        onmessage: null,
        onclose: null,
        onerror: null,
        accept: () => undefined,
        send(message: ArrayBuffer | ArrayBufferView | Blob | string): void {
          if (typeof message === "string") {
            sent.push(message);
          }
        },
        close(code?: number, reason?: string): void {
          closeInfo = {
            ...(code !== undefined ? { code } : {}),
            ...(reason !== undefined ? { reason } : {}),
          };
        },
        serializeAttachment(next: unknown): void {
          attachment = next;
        },
        deserializeAttachment(): unknown {
          return attachment;
        },
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
        dispatchEvent: () => true,
      };
      return {
        ws: fakeWs,
        getClose: () => closeInfo,
        getSent: () => sent,
      };
    };

    const makeHub = () =>
      new RepoHubDO(
        {
          storage: {
            sql: {
              exec: (query: string, ...bindings: readonly SqlParam[]) => {
                const rows = execRows(query, ...bindings);
                return { toArray: () => rows };
              },
            },
            transactionSync: <T>(fn: () => T): T => {
              const isOuter = txDepth === 0;
              const sp = `sp_${String(txDepth)}`;
              db.exec(isOuter ? "BEGIN IMMEDIATE" : `SAVEPOINT ${sp}`);
              txDepth += 1;
              try {
                const out = fn();
                txDepth -= 1;
                db.exec(isOuter ? "COMMIT" : `RELEASE SAVEPOINT ${sp}`);
                return out;
              } catch (err: unknown) {
                txDepth -= 1;
                db.exec(isOuter ? "ROLLBACK" : `ROLLBACK TO SAVEPOINT ${sp}; RELEASE SAVEPOINT ${sp}`);
                throw err;
              }
            },
            getAlarm: async () => null,
            setAlarm: async () => undefined,
            deleteAlarm: async () => undefined,
          },
          getWebSockets: () => liveSockets.map((s) => s.ws),
          acceptWebSocket: (ws: WebSocket) => {
            const existing = liveSockets.find((s) => s.ws === ws);
            if (!existing) {
              liveSockets.push({ ws, getClose: () => null, getSent: () => [] });
            }
          },
        },
        { REPO_HUB: { getByName: () => ({ fetch: async () => Response.json({ ok: true }) }) } },
      );

    const statusNorm = normalizeGitHubWebhook({
      deliveryId: "del-persist-1",
      event: "status",
      payload: {
        repository: { full_name: "acme/alpha" },
        sha: SHA_A,
        context: "ci/build",
        state: "success",
      },
      receivedAt: "2026-12-26T12:00:00.000Z",
    });
    expect(statusNorm.ok).toBe(true);
    if (!statusNorm.ok) {
      db.close();
      return;
    }

    const hub1 = makeHub();
    const webhookRes = await hub1.fetch(
      new Request("https://repo-hub.internal/internal/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          repo: "acme/alpha",
          installationId: 101,
          nowMs: 1_700_000_000_000,
          record: statusNorm.record,
        }),
      }),
    );
    expect(webhookRes.status).toBe(200);

    const sockEntry = makeMockWebSocket();
    sockEntry.ws.serializeAttachment({
      socketId: "sock-live-1",
      principalId: "key:mk_live_1",
      keyId: "mk_live_1",
      connectedAtMs: 1_700_000_000_000,
      rotateAtMs: 1_700_003_000_000,
      maxAgeAtMs: 1_700_003_600_000,
      lastCursor: "seq_1",
      allowedRepos: ["acme/alpha"],
      allowedInstallations: [101],
    });
    liveSockets.push(sockEntry);

    // Simulate full DO eviction/wakeup with a fresh RepoHubDO over the same SQLite DB.
    const hub2 = makeHub();
    const target = { kind: "status", ref: SHA_A, context: "ci/build" };
    const stateRes = await hub2.fetch(
      new Request(
        `https://repo-hub.internal/internal/state?repo=acme/alpha&target=${encodeURIComponent(JSON.stringify(target))}`,
      ),
    );
    expect(stateRes.status).toBe(200);
    const stateBody = z
      .object({
        repo: z.string(),
        stateSummary: z.object({ commitStatuses: z.number(), lastSeq: z.number() }),
        evaluation: z.object({
          status: z.string(),
          output: z.object({ verdict: z.string() }).optional(),
        }),
      })
      .parse(await stateRes.json());
    expect(stateBody.repo).toBe("acme/alpha");
    expect(stateBody.stateSummary.commitStatuses).toBe(1);
    expect(stateBody.stateSummary.lastSeq).toBe(1);
    expect(stateBody.evaluation.status).toBe("terminal");
    expect(stateBody.evaluation.output?.verdict).toBe("GREEN");

    // Revoke key on woken DO and verify live socket closes immediately with 1008 / key_revoked.
    const revokeRes = await hub2.fetch(
      new Request("https://repo-hub.internal/internal/revoke-key", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ keyId: "mk_live_1", nowMs: 1_700_000_050_000 }),
      }),
    );
    expect(revokeRes.status).toBe(200);
    expect(await revokeRes.json()).toEqual({ ok: true, closedSockets: 1 });
    expect(sockEntry.getClose()).toEqual({ code: 1008, reason: "key_revoked" });

    // Wake a third DO instance and verify the revoked key is rejected on /internal/connect.
    const hub3 = makeHub();
    const reconnectRes = await hub3.fetch(
      new Request("https://repo-hub.internal/internal/connect", {
        method: "GET",
        headers: {
          Upgrade: "websocket",
          "X-Wfg-Socket-Scope": JSON.stringify({
            socketId: "sock-live-2",
            principalId: "key:mk_live_1",
            keyId: "mk_live_1",
            allowedRepos: ["acme/alpha"],
            allowedInstallations: [101],
          }),
        },
      }),
    );
    expect(reconnectRes.status).toBe(403);
    expect(await reconnectRes.json()).toEqual({ error: "key_revoked" });

    // After eviction, revoked key cannot subscribe over a hibernated socket either.
    const nowMs = Date.now();
    const syncBlocked = makeMockWebSocket();
    syncBlocked.ws.serializeAttachment({
      socketId: "sock-hib-1",
      principalId: "key:mk_live_1",
      keyId: "mk_live_1",
      connectedAtMs: nowMs,
      rotateAtMs: nowMs + 3_000_000,
      maxAgeAtMs: nowMs + 3_600_000,
      lastCursor: "seq_1",
      allowedRepos: ["acme/alpha"],
      allowedInstallations: [101],
    });
    liveSockets.push(syncBlocked);
    await hub3.webSocketMessage(
      syncBlocked.ws,
      JSON.stringify({
        type: "interest.sync",
        interests: [{ id: "int-1", repo: "acme/alpha" }],
      }),
    );
    expect(syncBlocked.getSent().some((msg) => msg.includes("repo_forbidden"))).toBe(true);

    db.close();
  });

  it("routes by owner:<owner> shard, seeds installation-scoped upgrades, fans out revocations, and wires github auth", async () => {
    expect(repoOwnerShard("Acme/Alpha")).toBe("owner:acme");
    expect(() => repoOwnerShard("invalid")).toThrow();

    const db = new DatabaseSync(":memory:");
    let txDepth = 0;
    const toParam = (value: unknown): SqlParam => {
      if (value === null || typeof value === "string" || typeof value === "number") {
        return value;
      }
      if (typeof value === "bigint") {
        return Number(value);
      }
      return null;
    };
    const cp = new ControlPlaneDO(
      {
        storage: {
          sql: {
            exec: (query: string, ...bindings: readonly SqlParam[]) => ({
              toArray: () => {
                const stmt = db.prepare(query);
                const args = bindings.map((item) =>
                  item instanceof ArrayBuffer ? new Uint8Array(item) : item,
                );
                if (/^\s*(SELECT|PRAGMA|WITH)\b/i.test(query) || /\bRETURNING\b/i.test(query)) {
                  return stmt.all(...args).map((raw) => {
                    const row: SqlRow = {};
                    if (typeof raw === "object" && raw !== null) {
                      for (const [k, v] of Object.entries(raw)) {
                        Object.defineProperty(row, k, {
                          value: toParam(v),
                          enumerable: true,
                          configurable: true,
                          writable: true,
                        });
                      }
                    }
                    return row;
                  });
                }
                stmt.run(...args);
                return [];
              },
            }),
          },
          transactionSync: <T>(fn: () => T): T => {
            const isOuter = txDepth === 0;
            const sp = `sp_${String(txDepth)}`;
            db.exec(isOuter ? "BEGIN IMMEDIATE" : `SAVEPOINT ${sp}`);
            txDepth += 1;
            try {
              const out = fn();
              txDepth -= 1;
              db.exec(isOuter ? "COMMIT" : `RELEASE SAVEPOINT ${sp}`);
              return out;
            } catch (err: unknown) {
              txDepth -= 1;
              db.exec(isOuter ? "ROLLBACK" : `ROLLBACK TO SAVEPOINT ${sp}; RELEASE SAVEPOINT ${sp}`);
              throw err;
            }
          },
        },
      },
      {},
    );

    const cpClient = new RemoteControlPlaneClient({
      fetch: (input, init) => cp.fetch(new Request(input, init)),
    });
    await cpClient.record("acme/alpha", 101);
    await cpClient.record("acme/beta", 101);
    await cpClient.record("other/gamma", 202);

    const instKey = await mintMachineKey({
      ownerUserId: 99,
      ownerLogin: "devuser",
      allowedInstallations: [101, 202],
      allowedRepos: [],
      label: "inst-scoped",
    });
    const repoKey = await mintMachineKey({
      ownerUserId: 99,
      ownerLogin: "devuser",
      allowedInstallations: [101],
      allowedRepos: ["acme/alpha"],
      label: "repo-scoped",
    });
    await cpClient.put(instKey.record);
    await cpClient.put(repoKey.record);

    const shardCalls: { readonly shard: string; readonly path: string; readonly scopeHeader: string | null; readonly body: string }[] = [];
    const env = {
      GITHUB_WEBHOOK_SECRET: WEBHOOK_SECRET,
      CONTROL_PLANE: {
        getByName: () => ({
          fetch: (input: RequestInfo | URL, init?: RequestInit) => cp.fetch(new Request(input, init)),
        }),
      },
      REPO_HUB: {
        getByName: (shard: string) => ({
          fetch: async (input: RequestInfo | URL, init?: RequestInit) => {
            const req = new Request(input, init);
            const u = new URL(req.url);
            const bodyText = req.method === "POST" ? await req.text() : "";
            shardCalls.push({
              shard,
              path: u.pathname,
              scopeHeader: req.headers.get("X-Wfg-Socket-Scope"),
              body: bodyText,
            });
            if (u.pathname === "/internal/webhook") {
              return Response.json({ seq: 1, cursor: "seq_1", deduplicated: false });
            }
            if (u.pathname === "/internal/revoke-key") {
              return Response.json({ ok: true, closedSockets: 0 });
            }
            if (u.pathname === "/internal/connect") {
              return new Response(null, { status: 204 });
            }
            return Response.json({
              repo: u.searchParams.get("repo") ?? "acme/alpha",
              seq: 1,
              cursor: "seq_1",
              stateSummary: {
                lastSeq: 1,
                pullRequests: 0,
                issues: 0,
                checkRuns: 0,
                workflowRuns: 0,
                commitStatuses: 1,
                deployments: 0,
                pendingDeployments: 0,
                releases: 0,
                advisories: 0,
              },
            });
          },
        }),
      },
    };

    const workerFn = createWorkerFetch({
      github: {
        getAuthenticatedUser: async () => ({ id: 99, login: "devuser" }),
        listUserInstallations: async () => ({ total_count: 1, installations: [{ id: 101 }] }),
        listInstallationRepositories: async () => ({
          total_count: 1,
          repositories: [{ id: 1, full_name: "acme/alpha" }],
        }),
      },
    });

    // Invalid GITHUB_API_BASE_URL leaves /healthz healthy and fails closed with 503 on /v1/auth/exchange.
    const misconfiguredEnv = { ...env, GITHUB_API_BASE_URL: "http://evil.example.com" };
    const defaultWorkerFn = createWorkerFetch();
    expect(
      (await defaultWorkerFn(new Request("https://api.waitforgit.dev/healthz"), misconfiguredEnv))
        .status,
    ).toBe(200);
    const badExchangeRes = await defaultWorkerFn(
      new Request("https://api.waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ githubAccessToken: "ghu_valid_test_token_123456" }),
      }),
      misconfiguredEnv,
    );
    expect(badExchangeRes.status).toBe(503);
    expect(badExchangeRes.headers.get("Cache-Control")).toBe("no-store");
    expect(await badExchangeRes.json()).toEqual({ error: "github_auth_client_misconfigured" });

    // /v1/auth/exchange works via wired github option.
    const exchangeRes = await workerFn(
      new Request("https://api.waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ githubAccessToken: "ghu_valid_test_token_123456" }),
      }),
      env,
    );
    expect(exchangeRes.status).toBe(201);

    // Same-owner webhooks share owner:acme; other org routes to owner:other.
    for (const repo of ["acme/alpha", "acme/beta", "other/gamma"]) {
      const payload = JSON.stringify({
        repository: { full_name: repo },
        sha: SHA_A,
        context: "ci/test",
        state: "success",
      });
      const sig = await signGitHubBody(WEBHOOK_SECRET, payload);
      expect(
        (
          await workerFn(
            new Request("https://api.waitforgit.dev/webhooks/github", {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                "X-GitHub-Event": "status",
                "X-GitHub-Delivery": `d-${repo}`,
                "X-Hub-Signature-256": sig,
              },
              body: payload,
            }),
            env,
          )
        ).status,
      ).toBe(202);
    }
    const webhookShards = shardCalls.filter((c) => c.path === "/internal/webhook").map((c) => c.shard);
    expect(webhookShards).toEqual(["owner:acme", "owner:acme", "owner:other"]);

    // /v1/state queries route to owner:<owner>.
    expect(
      (
        await workerFn(
          new Request("https://api.waitforgit.dev/v1/state?repo=acme/beta", {
            headers: { Authorization: `Bearer ${instKey.token}` },
          }),
          env,
        )
      ).status,
    ).toBe(200);
    expect(shardCalls[shardCalls.length - 1]?.shard).toBe("owner:acme");

    // Installation-scoped key upgrade with ?owner=other seeds only other/* mappings.
    expect(
      (
        await workerFn(
          new Request("https://api.waitforgit.dev/v1/connect?owner=other", {
            headers: {
              Authorization: `Bearer ${instKey.token}`,
              Upgrade: "websocket",
            },
          }),
          env,
        )
      ).status,
    ).toBe(204);
    const otherConnect = shardCalls[shardCalls.length - 1];
    expect(otherConnect?.shard).toBe("owner:other");
    const otherScope = z
      .object({ repoInstallations: z.record(z.string(), z.array(z.number())) })
      .parse(JSON.parse(otherConnect?.scopeHeader ?? "{}"));
    expect(otherScope.repoInstallations).toEqual({ "other/gamma": [202] });

    // Installation-scoped key default owner derivation picks sorted first repo owner (acme).
    expect(
      (
        await workerFn(
          new Request("https://api.waitforgit.dev/v1/connect", {
            headers: {
              Authorization: `Bearer ${instKey.token}`,
              Upgrade: "websocket",
            },
          }),
          env,
        )
      ).status,
    ).toBe(204);
    const defaultConnect = shardCalls[shardCalls.length - 1];
    expect(defaultConnect?.shard).toBe("owner:acme");
    const defaultScope = z
      .object({ repoInstallations: z.record(z.string(), z.array(z.number())) })
      .parse(JSON.parse(defaultConnect?.scopeHeader ?? "{}"));
    expect(defaultScope.repoInstallations).toEqual({
      "acme/alpha": [101],
      "acme/beta": [101],
    });

    // Validation & fail-closed checks on /v1/connect.
    expect(
      (
        await workerFn(
          new Request("https://api.waitforgit.dev/v1/connect?owner=..", {
            headers: { Authorization: `Bearer ${instKey.token}`, Upgrade: "websocket" },
          }),
          env,
        )
      ).status,
    ).toBe(400);
    expect(
      (
        await workerFn(
          new Request("https://api.waitforgit.dev/v1/connect?repo=bad", {
            headers: { Authorization: `Bearer ${instKey.token}`, Upgrade: "websocket" },
          }),
          env,
        )
      ).status,
    ).toBe(400);
    expect(
      (
        await workerFn(
          new Request("https://api.waitforgit.dev/v1/connect?owner=acme&repo=other/gamma", {
            headers: { Authorization: `Bearer ${instKey.token}`, Upgrade: "websocket" },
          }),
          env,
        )
      ).status,
    ).toBe(400);
    expect(
      (
        await workerFn(
          new Request("https://api.waitforgit.dev/v1/connect?repo=other/gamma", {
            headers: { Authorization: `Bearer ${repoKey.token}`, Upgrade: "websocket" },
          }),
          env,
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await workerFn(
          new Request("https://api.waitforgit.dev/v1/connect?owner=other", {
            headers: { Authorization: `Bearer ${repoKey.token}`, Upgrade: "websocket" },
          }),
          env,
        )
      ).status,
    ).toBe(403);

    // DELETE /v1/keys fans out /internal/revoke-key to acme, other, and devuser shards.
    const deleteRes = await workerFn(
      new Request(`https://api.waitforgit.dev/v1/keys?id=${encodeURIComponent(instKey.record.id)}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${instKey.token}` },
      }),
      env,
    );
    expect(deleteRes.status).toBe(200);
    const revokeShards = new Set(
      shardCalls.filter((c) => c.path === "/internal/revoke-key").map((c) => c.shard),
    );
    expect(revokeShards).toEqual(new Set(["owner:acme", "owner:other", "owner:devuser"]));

    // Installation-scoped key with unauthorized ?owner= fails closed with 403.
    const instKey2 = await mintMachineKey({
      ownerUserId: 99,
      ownerLogin: "devuser",
      allowedInstallations: [101],
      allowedRepos: [],
      label: "inst-only-101",
    });
    await cpClient.put(instKey2.record);
    expect(
      (
        await workerFn(
          new Request("https://api.waitforgit.dev/v1/connect?owner=other", {
            headers: { Authorization: `Bearer ${instKey2.token}`, Upgrade: "websocket" },
          }),
          env,
        )
      ).status,
    ).toBe(403);

    // Empty-scope key fails closed with 403 on /v1/connect.
    const emptyKey = await mintMachineKey({
      ownerUserId: 99,
      ownerLogin: "devuser",
      allowedInstallations: [],
      allowedRepos: [],
      label: "empty",
    });
    await cpClient.put(emptyKey.record);
    expect(
      (
        await workerFn(
          new Request("https://api.waitforgit.dev/v1/connect", {
            headers: { Authorization: `Bearer ${emptyKey.token}`, Upgrade: "websocket" },
          }),
          env,
        )
      ).status,
    ).toBe(403);

    // Multi-org repo-restricted key only sends targetOwner's allowedRepos to owner:<targetOwner>.
    const multiOrgKey = await mintMachineKey({
      ownerUserId: 99,
      ownerLogin: "devuser",
      allowedInstallations: [101, 202],
      allowedRepos: ["acme/alpha", "other/gamma"],
      label: "multi-org",
    });
    await cpClient.put(multiOrgKey.record);
    expect(
      (
        await workerFn(
          new Request("https://api.waitforgit.dev/v1/connect?owner=acme", {
            headers: { Authorization: `Bearer ${multiOrgKey.token}`, Upgrade: "websocket" },
          }),
          env,
        )
      ).status,
    ).toBe(204);
    const filteredScope = z
      .object({ allowedRepos: z.array(z.string()) })
      .parse(JSON.parse(shardCalls[shardCalls.length - 1]?.scopeHeader ?? "{}"));
    expect(filteredScope.allowedRepos).toEqual(["acme/alpha"]);

    // ?repo= is prioritized first when an org has >200 mapped repositories.
    for (let i = 0; i < 205; i += 1) {
      await cpClient.record(`bigorg/repo-${String(i).padStart(3, "0")}`, 303);
    }
    const bigOrgKey = await mintMachineKey({
      ownerUserId: 99,
      ownerLogin: "biguser",
      allowedInstallations: [303],
      allowedRepos: [],
      label: "big-org",
    });
    await cpClient.put(bigOrgKey.record);
    expect(
      (
        await workerFn(
          new Request("https://api.waitforgit.dev/v1/connect?repo=bigorg/repo-204", {
            headers: { Authorization: `Bearer ${bigOrgKey.token}`, Upgrade: "websocket" },
          }),
          env,
        )
      ).status,
    ).toBe(204);
    const bigScope = z
      .object({ repoInstallations: z.record(z.string(), z.array(z.number())) })
      .parse(JSON.parse(shardCalls[shardCalls.length - 1]?.scopeHeader ?? "{}"));
    expect(Object.keys(bigScope.repoInstallations).length).toBe(200);
    expect(bigScope.repoInstallations["bigorg/repo-204"]).toEqual([303]);

    // Single-shard revocation failure does not turn DELETE /v1/keys into 500.
    const flakyEnv = {
      ...env,
      REPO_HUB: {
        getByName: (shard: string) => ({
          fetch: async (input: RequestInfo | URL, init?: RequestInit) => {
            if (shard === "owner:other" && new URL(new Request(input, init).url).pathname === "/internal/revoke-key") {
              throw new Error("transient shard error");
            }
            return Response.json({ ok: true, closedSockets: 0 });
          },
        }),
      },
    };
    expect(
      (
        await workerFn(
          new Request(`https://api.waitforgit.dev/v1/keys?id=${encodeURIComponent(multiOrgKey.record.id)}`, {
            method: "DELETE",
            headers: { Authorization: `Bearer ${multiOrgKey.token}` },
          }),
          flakyEnv,
        )
      ).status,
    ).toBe(200);

    db.close();
  });

  it("unifies shard sequences, persists waitTarget alarms, prevents seed rollback, re-authorizes live sockets, and compacts RepoState", async () => {
    const db = new DatabaseSync(":memory:");
    let txDepth = 0;
    let scheduledAlarmMs: number | null = null;

    const toParam = (value: unknown): SqlParam => {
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
    };

    const execRows = (query: string, ...bindings: readonly SqlParam[]): SqlRow[] => {
      const stmt = db.prepare(query);
      const args = bindings.map((item) =>
        item instanceof ArrayBuffer ? new Uint8Array(item) : item,
      );
      if (/^\s*(SELECT|PRAGMA|WITH)\b/i.test(query) || /\bRETURNING\b/i.test(query)) {
        return stmt.all(...args).map((raw) => {
          const row: SqlRow = {};
          if (typeof raw === "object" && raw !== null) {
            for (const [k, v] of Object.entries(raw)) {
              Object.defineProperty(row, k, {
                value: toParam(v),
                enumerable: true,
                configurable: true,
                writable: true,
              });
            }
          }
          return row;
        });
      }
      stmt.run(...args);
      return [];
    };

    const liveSockets: {
      readonly ws: WebSocket;
      readonly getSent: () => readonly string[];
    }[] = [];
    const makeWs = () => {
      let attachment: unknown = null;
      const sent: string[] = [];
      const ws: WebSocket = {
        CONNECTING: 0,
        OPEN: 1,
        CLOSING: 2,
        CLOSED: 3,
        readyState: 1,
        bufferedAmount: 0,
        url: "wss://api.waitforgit.dev/v1/connect",
        protocol: "",
        extensions: "",
        binaryType: "arraybuffer",
        onopen: null,
        onmessage: null,
        onclose: null,
        onerror: null,
        accept: () => undefined,
        send(message: ArrayBuffer | ArrayBufferView | Blob | string): void {
          if (typeof message === "string") {
            sent.push(message);
          }
        },
        close: () => undefined,
        serializeAttachment(next: unknown): void {
          attachment = next;
        },
        deserializeAttachment(): unknown {
          return attachment;
        },
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
        dispatchEvent: () => true,
      };
      return { ws, getSent: () => sent };
    };

    const makeHub = () =>
      new RepoHubDO(
        {
          storage: {
            sql: {
              exec: (query: string, ...bindings: readonly SqlParam[]) => {
                const rows = execRows(query, ...bindings);
                return { toArray: () => rows };
              },
            },
            transactionSync: <T>(fn: () => T): T => {
              const isOuter = txDepth === 0;
              const sp = `sp_${String(txDepth)}`;
              db.exec(isOuter ? "BEGIN IMMEDIATE" : `SAVEPOINT ${sp}`);
              txDepth += 1;
              try {
                const out = fn();
                txDepth -= 1;
                db.exec(isOuter ? "COMMIT" : `RELEASE SAVEPOINT ${sp}`);
                return out;
              } catch (err: unknown) {
                txDepth -= 1;
                db.exec(isOuter ? "ROLLBACK" : `ROLLBACK TO SAVEPOINT ${sp}; RELEASE SAVEPOINT ${sp}`);
                throw err;
              }
            },
            getAlarm: async () => scheduledAlarmMs,
            setAlarm: async (ts: number) => {
              scheduledAlarmMs = ts;
            },
            deleteAlarm: async () => {
              scheduledAlarmMs = null;
            },
          },
          getWebSockets: () => liveSockets.map((s) => s.ws),
          acceptWebSocket: () => undefined,
        },
        { REPO_HUB: { getByName: () => ({ fetch: async () => Response.json({ ok: true }) }) } },
      );

    // 1. Unified shard sequence space across acme/alpha and acme/beta.
    const hub1 = makeHub();
    const mkStatus = (repo: string, deliveryId: string, context: string) => {
      const res = normalizeGitHubWebhook({
        deliveryId,
        event: "status",
        payload: { repository: { full_name: repo }, sha: SHA_A, context, state: "success" },
        receivedAt: "2026-12-26T12:00:00.000Z",
      });
      if (!res.ok) {
        throw new Error("expected valid status");
      }
      return res.record;
    };

    const r1 = await hub1.fetch(
      new Request("https://repo-hub.internal/internal/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          repo: "acme/alpha",
          installationId: 101,
          nowMs: 1000,
          record: mkStatus("acme/alpha", "d-1", "ci/a"),
        }),
      }),
    );
    expect(await r1.json()).toEqual({ seq: 1, cursor: "seq_1", deduplicated: false });

    const r2 = await hub1.fetch(
      new Request("https://repo-hub.internal/internal/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          repo: "acme/beta",
          installationId: 101,
          nowMs: 2000,
          record: mkStatus("acme/beta", "d-2", "ci/b"),
        }),
      }),
    );
    expect(await r2.json()).toEqual({ seq: 2, cursor: "seq_2", deduplicated: false });

    const betaState = z
      .object({ stateSummary: z.object({ lastSeq: z.number() }), seq: z.number() })
      .parse(
        await (
          await hub1.fetch(new Request("https://repo-hub.internal/internal/state?repo=acme/beta"))
        ).json(),
      );
    expect(betaState.seq).toBe(2);
    expect(betaState.stateSummary.lastSeq).toBe(2);

    // Malformed webhook JSON returns 400 invalid_json.
    const badJson = await hub1.fetch(
      new Request("https://repo-hub.internal/internal/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{bad",
      }),
    );
    expect(badJson.status).toBe(400);
    expect(await badJson.json()).toEqual({ error: "invalid_json" });

    // 2. Hibernated waitTarget check timer persists in SQLite and re-authorizes on migration.
    const nowMs = Date.now();
    const mkPrOpened = (repo: string, deliveryId: string, prNumber: number, tsMs: number) => {
      const iso = new Date(tsMs).toISOString();
      const res = normalizeGitHubWebhook({
        deliveryId,
        event: "pull_request",
        payload: {
          action: "opened",
          number: prNumber,
          repository: { full_name: repo },
          pull_request: {
            number: prNumber,
            state: "open",
            draft: false,
            merged: false,
            mergeable: true,
            head: { sha: SHA_A },
            base: { ref: "main" },
            labels: [],
            updated_at: iso,
            created_at: iso,
          },
        },
        receivedAt: iso,
      });
      if (!res.ok) {
        throw new Error("expected valid pull_request");
      }
      return res.record;
    };

    await hub1.fetch(
      new Request("https://repo-hub.internal/internal/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          repo: "acme/alpha",
          installationId: 101,
          nowMs,
          record: mkPrOpened("acme/alpha", "d-pr-1", 7, nowMs),
        }),
      }),
    );

    const sock = makeWs();
    sock.ws.serializeAttachment({
      socketId: "sock-mig-1",
      principalId: "key:mk_mig_1",
      keyId: "mk_mig_1",
      connectedAtMs: nowMs,
      rotateAtMs: nowMs + 3_000_000,
      maxAgeAtMs: nowMs + 3_600_000,
      lastCursor: "seq_3",
    });
    liveSockets.push(sock);
    db.prepare(
      "INSERT INTO repo_hub_socket_scopes (socket_id, key_id, allowed_repos_json, allowed_installations_json) VALUES (?, ?, ?, ?)",
    ).run("sock-mig-1", "mk_mig_1", JSON.stringify(["acme/alpha"]), JSON.stringify([101]));

    await hub1.webSocketMessage(
      sock.ws,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "rt-1",
            repo: "acme/alpha",
            mode: "realtime",
          },
          {
            id: "wt-1",
            repo: "acme/alpha",
            mode: "realtime",
            waitTarget: {
              kind: "pr_ci",
              prNumber: 7,
              startupGraceMs: 60_000,
            },
          },
        ],
      }),
    );
    const waitCheckRows = db
      .prepare("SELECT socket_id, interest_id, check_at_ms FROM repo_hub_wait_checks")
      .all();
    expect(waitCheckRows.length).toBe(1);

    // Wake fresh DO after eviction and migrate acme/alpha from inst 101 -> inst 202.
    const hub2 = makeHub();
    await hub2.fetch(
      new Request("https://repo-hub.internal/internal/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          repo: "acme/alpha",
          installationId: 202,
          nowMs: nowMs + 1000,
          record: mkStatus("acme/alpha", "d-3", "ci/migrated"),
        }),
      }),
    );
    // Socket scoped to inst 101 must NOT receive the post-migration realtime event or verdict, and its interests are removed.
    expect(sock.getSent().some((m) => m.includes("ci/migrated") || m.includes('"type":"event"'))).toBe(
      false,
    );
    const remainingInterests = db
      .prepare("SELECT interest_id FROM repo_hub_socket_interests WHERE socket_id = ?")
      .all("sock-mig-1");
    expect(remainingInterests.length).toBe(0);
    const instRow = db
      .prepare("SELECT installation_id FROM repo_hub_installations WHERE repo = ?")
      .get("acme/alpha");
    expect(instRow).toEqual({ installation_id: 202 });

    // 3. compactRepoStateForStorage trims oversized RepoState while keeping it valid.
    const { compactRepoStateForStorage, createRepoState, applyWebhookEvent, parseRepoState } =
      await import("./engine/index.js");
    let bigState = createRepoState("acme/big");
    for (let i = 0; i < 60; i += 1) {
      bigState = applyWebhookEvent(
        bigState,
        mkStatus("acme/big", `big-${String(i)}`, `ci/check-${String(i)}`),
      );
    }
    const compacted = compactRepoStateForStorage(bigState, 2_000);
    expect(new TextEncoder().encode(compacted.json).byteLength).toBeLessThanOrEqual(2_000);
    expect(parseRepoState(JSON.parse(compacted.json))).not.toBeNull();

    // 4. Hibernated waitTarget check fires alarm after eviction.
    const sock2 = makeWs();
    sock2.ws.serializeAttachment({
      socketId: "sock-wt-2",
      principalId: "key:mk_wt_2",
      keyId: "mk_wt_2",
      connectedAtMs: nowMs,
      rotateAtMs: nowMs + 3_000_000,
      maxAgeAtMs: nowMs + 3_600_000,
      lastCursor: "seq_4",
    });
    liveSockets.push(sock2);
    db.prepare(
      "INSERT INTO repo_hub_socket_scopes (socket_id, key_id, allowed_repos_json, allowed_installations_json) VALUES (?, ?, ?, ?)",
    ).run("sock-wt-2", "mk_wt_2", JSON.stringify(["acme/gamma"]), JSON.stringify([202]));
    const hub3 = makeHub();
    const gammaNowMs = Date.now();
    await hub3.fetch(
      new Request("https://repo-hub.internal/internal/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          repo: "acme/gamma",
          installationId: 202,
          nowMs: gammaNowMs,
          record: mkPrOpened("acme/gamma", "d-gamma-pr-1", 9, gammaNowMs),
        }),
      }),
    );
    await hub3.webSocketMessage(
      sock2.ws,
      JSON.stringify({
        type: "interest.sync",
        interests: [
          {
            id: "wt-2",
            repo: "acme/gamma",
            mode: "realtime",
            waitTarget: {
              kind: "pr_ci",
              prNumber: 9,
              startupGraceMs: 25,
            },
          },
        ],
      }),
    );
    await new Promise((resolve) => setTimeout(resolve, 40));
    const hub4 = makeHub();
    await hub4.alarm();
    expect(sock2.getSent().some((m) => m.includes('"type":"verdict"'))).toBe(true);

    // 5. Verify INSERT OR IGNORE seed does not clobber fresher installation 202.
    db.prepare(
      "INSERT OR IGNORE INTO repo_hub_installations (repo, installation_id) VALUES (?, ?)",
    ).run("acme/alpha", 101);
    const afterSeed = db
      .prepare("SELECT installation_id FROM repo_hub_installations WHERE repo = ?")
      .get("acme/alpha");
    expect(afterSeed).toEqual({ installation_id: 202 });

    db.close();
  });

  it("rejects traversal raw paths with 404 and non-JSON POST bodies with 415", async () => {
    const { handler, keyStore } = createTestHarness();
    const minted = await mintMachineKey({
      ownerUserId: 1,
      ownerLogin: "alice",
      allowedRepos: ["acme/app"],
      allowedInstallations: [101],
      label: "defense-test",
    });
    await keyStore.put(minted.record);

    for (const badPath of [
      "https://api.waitforgit.dev/v1/../healthz",
      "https://api.waitforgit.dev\\..\\healthz",
      "https://api.waitforgit.dev/./healthz",
      "https://api.waitforgit.dev/v1//state",
      "https://api.waitforgit.dev/v1/state\\extra",
      "https://api.waitforgit.dev/v1/%2e%2e/healthz",
      "https://api.waitforgit.dev/v1/%252e%252e/healthz",
      "https://api.waitforgit.dev/v1/state%2fextra",
      "https://api.waitforgit.dev/v1/state%5cextra",
      "https://api.waitforgit.dev/v1/state%00",
    ]) {
      const req = new Request("https://api.waitforgit.dev/healthz", { method: "GET" });
      Object.defineProperty(req, "url", { value: badPath });
      const res = await handler(req);
      expect(res.status, badPath).toBe(404);
      expect(res.headers.get("Cache-Control")).toBe("no-store");
    }

    const notFound404 = await handler(new Request("https://api.waitforgit.dev/unknown-path"));
    expect(notFound404.status).toBe(404);
    expect(notFound404.headers.get("Cache-Control")).toBe("no-store");

    const method405 = await handler(
      new Request("https://api.waitforgit.dev/healthz", { method: "DELETE" }),
    );
    expect(method405.status).toBe(405);
    expect(method405.headers.get("Cache-Control")).toBe("no-store");

    const cpDb = new DatabaseSync(":memory:");
    const cp = new ControlPlaneDO(
      {
        storage: {
          sql: {
            exec: (query: string, ...bindings: readonly SqlParam[]) => {
              const args = bindings.map((b) => (b instanceof ArrayBuffer ? new Uint8Array(b) : b));
              const stmt = cpDb.prepare(query);
              const isReader = stmt.columns().length > 0;
              if (isReader) {
                const rawRows = stmt.all(...args);
                const rows: SqlRow[] = rawRows.map((raw) => {
                  const row: SqlRow = {};
                  if (raw !== null && typeof raw === "object") {
                    for (const [k, v] of Object.entries(raw)) {
                      Object.defineProperty(row, k, {
                        value:
                          typeof v === "string" || typeof v === "number" || v === null
                            ? v
                            : v instanceof Uint8Array
                              ? v.slice().buffer
                              : null,
                        enumerable: true,
                        writable: true,
                        configurable: true,
                      });
                    }
                  }
                  return row;
                });
                return { toArray: () => rows };
              }
              stmt.run(...args);
              return { toArray: () => [] };
            },
          },
          transactionSync: <T>(fn: () => T): T => fn(),
        },
      },
      {},
    );
    const cpClient = new RemoteControlPlaneClient({
      fetch: (input, init) => cp.fetch(new Request(input, init)),
    });
    await cpClient.put(minted.record);
    const workerFn = createWorkerFetch();
    const fakeEnv = {
      CONTROL_PLANE: {
        getByName: () => ({
          fetch: (input: RequestInfo | URL, init?: RequestInit) => cp.fetch(new Request(input, init)),
        }),
      },
      REPO_HUB: {
        getByName: () => ({
          fetch: async () => new Response("unexpected", { status: 500 }),
        }),
      },
    };
    const badUpgrade400 = await workerFn(
      new Request("https://api.waitforgit.dev/v1/connect?repo=bad", {
        method: "GET",
        headers: {
          Authorization: `Bearer ${minted.token}`,
          Upgrade: "websocket",
        },
      }),
      fakeEnv,
    );
    expect(badUpgrade400.status).toBe(400);
    expect(badUpgrade400.headers.get("Cache-Control")).toBe("no-store");

    const badUpgrade403 = await workerFn(
      new Request("https://api.waitforgit.dev/v1/connect?repo=other/secret", {
        method: "GET",
        headers: {
          Authorization: `Bearer ${minted.token}`,
          Upgrade: "websocket",
        },
      }),
      fakeEnv,
    );
    expect(badUpgrade403.status).toBe(403);
    expect(badUpgrade403.headers.get("Cache-Control")).toBe("no-store");
    cpDb.close();

    const wh415 = await handler(
      new Request("https://api.waitforgit.dev/webhooks/github", {
        method: "POST",
        headers: { "Content-Type": "text/plain" },
        body: "{}",
      }),
    );
    expect(wh415.status).toBe(415);
    expect(wh415.headers.get("Cache-Control")).toBe("no-store");

    const keys415 = await handler(
      new Request("https://api.waitforgit.dev/v1/keys", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${minted.token}`,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: "label=bad",
      }),
    );
    expect(keys415.status).toBe(415);
    expect(keys415.headers.get("Cache-Control")).toBe("no-store");

    const relay415 = await handler(
      new Request("https://api.waitforgit.dev/v1/relay/verify", {
        method: "POST",
        headers: { Authorization: `Bearer ${minted.token}` },
        body: "{}",
      }),
    );
    expect(relay415.status).toBe(415);
    expect(relay415.headers.get("Cache-Control")).toBe("no-store");
  });

  it("deduplicates single/zero-marker events in repo_hub_states and rehydrates them on cold wake", async () => {
    const db = new DatabaseSync(":memory:");
    let txDepth = 0;

    const toParam = (value: unknown): SqlParam => {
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
    };

    const execRows = (query: string, ...bindings: readonly SqlParam[]): SqlRow[] => {
      const stmt = db.prepare(query);
      const args = bindings.map((item) =>
        item instanceof ArrayBuffer ? new Uint8Array(item) : item,
      );
      if (/^\s*(SELECT|PRAGMA|WITH)\b/i.test(query) || /\bRETURNING\b/i.test(query)) {
        return stmt.all(...args).map((raw) => {
          const row: SqlRow = {};
          if (typeof raw === "object" && raw !== null) {
            for (const [k, v] of Object.entries(raw)) {
              Object.defineProperty(row, k, {
                value: toParam(v),
                enumerable: true,
                configurable: true,
                writable: true,
              });
            }
          }
          return row;
        });
      }
      stmt.run(...args);
      return [];
    };

    const makeHub = () =>
      new RepoHubDO(
        {
          storage: {
            sql: {
              exec: (query: string, ...bindings: readonly SqlParam[]) => {
                const rows = execRows(query, ...bindings);
                return { toArray: () => rows };
              },
            },
            transactionSync: <T>(fn: () => T): T => {
              const isOuter = txDepth === 0;
              const sp = `sp_${String(txDepth)}`;
              db.exec(isOuter ? "BEGIN IMMEDIATE" : `SAVEPOINT ${sp}`);
              txDepth += 1;
              try {
                const out = fn();
                txDepth -= 1;
                db.exec(isOuter ? "COMMIT" : `RELEASE SAVEPOINT ${sp}`);
                return out;
              } catch (err: unknown) {
                txDepth -= 1;
                db.exec(isOuter ? "ROLLBACK" : `ROLLBACK TO SAVEPOINT ${sp}; RELEASE SAVEPOINT ${sp}`);
                throw err;
              }
            },
            getAlarm: async () => null,
            setAlarm: async () => undefined,
            deleteAlarm: async () => undefined,
          },
          getWebSockets: () => [],
          acceptWebSocket: () => undefined,
        },
        { REPO_HUB: { getByName: () => ({ fetch: async () => Response.json({ ok: true }) }) } },
      );

    const dispatch = async (hub: RepoHubDO, record: ReturnType<typeof normalizeGitHubWebhook>, nowMs: number) => {
      if (!record.ok) {
        throw new Error("expected normalized webhook");
      }
      const res = await hub.fetch(
        new Request("https://repo-hub.internal/internal/webhook", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            repo: "acme/dedup",
            installationId: 77,
            nowMs,
            record: record.record,
          }),
        }),
      );
      expect(res.status).toBe(200);
    };

    const queryEventTarget = async (hub: RepoHubDO, target: Record<string, unknown>) => {
      const u = new URL("https://repo-hub.internal/internal/state");
      u.searchParams.set("repo", "acme/dedup");
      u.searchParams.set("target", JSON.stringify(target));
      const res = await hub.fetch(new Request(u.toString()));
      expect(res.status).toBe(200);
      return z
        .object({
          evaluation: z.object({
            status: z.string(),
            output: z.object({ verdict: z.string() }).optional(),
          }),
        })
        .parse(await res.json());
    };

    const hub1 = makeHub();
    // 0-marker status webhook
    await dispatch(
      hub1,
      normalizeGitHubWebhook({
        deliveryId: "dedup-0m",
        event: "status",
        payload: { repository: { full_name: "acme/dedup" }, sha: SHA_A, context: "ci/base", state: "success" },
        receivedAt: "2026-12-27T10:00:00.000Z",
      }),
      1_000,
    );
    // 1-marker comment webhook
    await dispatch(
      hub1,
      normalizeGitHubWebhook({
        deliveryId: "dedup-1m",
        event: "issue_comment",
        payload: {
          action: "created",
          repository: { full_name: "acme/dedup" },
          issue: { number: 10 },
          comment: {
            id: 501,
            user: { login: "alice", type: "User" },
            created_at: "2026-12-27T10:01:00.000Z",
            updated_at: "2026-12-27T10:01:00.000Z",
            body: "note <!-- single-tag -->",
          },
        },
        receivedAt: "2026-12-27T10:01:00.000Z",
      }),
      2_000,
    );

    const stateRowBefore = db
      .prepare("SELECT state_json FROM repo_hub_states WHERE repo = ?")
      .get("acme/dedup");
    const jsonBefore = z.object({ state_json: z.string() }).parse(stateRowBefore).state_json;
    expect(jsonBefore).toContain('"events":[]');

    // Multi-marker comment webhook
    await dispatch(
      hub1,
      normalizeGitHubWebhook({
        deliveryId: "dedup-2m",
        event: "issue_comment",
        payload: {
          action: "created",
          repository: { full_name: "acme/dedup" },
          issue: { number: 11 },
          comment: {
            id: 502,
            user: { login: "bob", type: "User" },
            created_at: "2026-12-27T10:02:00.000Z",
            updated_at: "2026-12-27T10:02:00.000Z",
            body: "<!-- first-tag --> and <!-- second-tag -->",
          },
        },
        receivedAt: "2026-12-27T10:02:00.000Z",
      }),
      3_000,
    );

    const stateRowAfter = db
      .prepare("SELECT state_json FROM repo_hub_states WHERE repo = ?")
      .get("acme/dedup");
    const parsedPersisted = z
      .object({ events: z.array(z.object({ deliveryId: z.string(), markers: z.array(z.string()) })) })
      .parse(JSON.parse(z.object({ state_json: z.string() }).parse(stateRowAfter).state_json));
    expect(parsedPersisted.events).toHaveLength(1);
    expect(parsedPersisted.events[0]).toMatchObject({
      deliveryId: "dedup-2m",
      markers: ["first-tag", "second-tag"],
    });

    // Cold DO re-instantiation against the same SQLite DB.
    const coldHub = makeHub();
    expect(
      await queryEventTarget(coldHub, { kind: "event", eventType: "status" }),
    ).toMatchObject({ evaluation: { status: "terminal", output: { verdict: "EVENT_MATCHED" } } });
    expect(
      await queryEventTarget(coldHub, {
        kind: "event",
        eventType: "issue_comment",
        action: "created",
        marker: "single-tag",
      }),
    ).toMatchObject({ evaluation: { status: "terminal", output: { verdict: "EVENT_MATCHED" } } });
    expect(
      await queryEventTarget(coldHub, {
        kind: "event",
        eventType: "issue_comment",
        action: "created",
        marker: "first-tag",
      }),
    ).toMatchObject({ evaluation: { status: "terminal", output: { verdict: "EVENT_MATCHED" } } });
    expect(
      await queryEventTarget(coldHub, {
        kind: "event",
        eventType: "issue_comment",
        action: "created",
        marker: "second-tag",
      }),
    ).toMatchObject({ evaluation: { status: "terminal", output: { verdict: "EVENT_MATCHED" } } });

    db.close();
  });

  it("enforces emergency pause, 10s global trip cache, per-owner webhook quota before writes, waitUntil relay, and socket caps", async () => {
    const db = new DatabaseSync(":memory:");
    const execRows = (query: string, ...bindings: readonly SqlParam[]): SqlRow[] => {
      const stmt = db.prepare(query);
      const args = bindings.map((b) => (b instanceof ArrayBuffer ? new Uint8Array(b) : b));
      if (/^\s*(SELECT|PRAGMA|WITH)\b/i.test(query) || /\bRETURNING\b/i.test(query)) {
        return stmt.all(...args).map((raw) => {
          const row: SqlRow = {};
          if (raw !== null && typeof raw === "object") {
            for (const [k, v] of Object.entries(raw)) {
              Object.defineProperty(row, k, {
                value:
                  typeof v === "string" || typeof v === "number" || v === null
                    ? v
                    : typeof v === "bigint"
                      ? Number(v)
                      : null,
                enumerable: true,
                writable: true,
                configurable: true,
              });
            }
          }
          return row;
        });
      }
      stmt.run(...args);
      return [];
    };

    const cp = new ControlPlaneDO(
      {
        storage: {
          sql: {
            exec: (query: string, ...bindings: readonly SqlParam[]) => {
              const rows = execRows(query, ...bindings);
              return { toArray: () => rows };
            },
          },
          transactionSync: <T>(fn: () => T): T => fn(),
        },
      },
      {},
    );

    const cpCalls: string[] = [];
    let currentNowMs = Date.UTC(2026, 11, 28, 12, 0, 0);
    let resolveRelay!: () => void;
    let relayStarted = false;
    const waitUntilPromises: Promise<unknown>[] = [];

    const workerFn = createWorkerFetch({
      nowMs: () => currentNowMs,
      relayFetchImpl: async () => {
        relayStarted = true;
        await new Promise<void>((resolve) => {
          resolveRelay = resolve;
        });
        return new Response("ok", { status: 200 });
      },
      github: {
        getAuthenticatedUser: async () => ({ id: 88, login: "pause-user" }),
        listUserInstallations: async () => ({ total_count: 1, installations: [{ id: 101 }] }),
        listInstallationRepositories: async () => ({
          total_count: 1,
          repositories: [{ id: 1, full_name: "acme/limits" }],
        }),
      },
    });

    const cpClient = new RemoteControlPlaneClient({
      fetch: (input, init) => cp.fetch(new Request(input, init)),
    });
    const minted = await mintMachineKey({
      ownerUserId: 88,
      ownerLogin: "pause-user",
      allowedInstallations: [101],
      allowedRepos: ["acme/limits"],
      label: "limits",
    });
    await cpClient.put(minted.record);
    await cpClient.upsertRelayTarget({
      targetId: "relay-wu",
      ownerUserId: 88,
      repo: "acme/limits",
      targetUrl: "https://wu.example.org/hook",
      verifiedHost: "wu.example.org",
      monthlyLimit: 10,
      verifiedAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });

    const envBase = {
      GITHUB_WEBHOOK_SECRET: WEBHOOK_SECRET,
      RELAY_SIGNING_SECRET: "relay-wu-secret",
      WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY: "1",
      CONTROL_PLANE: {
        getByName: () => ({
          fetch: (input: RequestInfo | URL, init?: RequestInit) => {
            cpCalls.push(new URL(new Request(input, init).url).pathname);
            return cp.fetch(new Request(input, init));
          },
        }),
      },
      REPO_HUB: {
        getByName: () => ({
          fetch: async () => Response.json({ seq: 1, cursor: "seq_1", deduplicated: false }),
        }),
      },
    };

    const makeStatusReq = async (deliveryId: string) => {
      const payload = JSON.stringify({
        installation: { id: 101 },
        repository: { full_name: "acme/limits" },
        sha: SHA_A,
        context: "ci/limits",
        state: "success",
      });
      const sig = await signGitHubBody(WEBHOOK_SECRET, payload);
      return new Request("https://api.waitforgit.dev/webhooks/github", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-GitHub-Event": "status",
          "X-GitHub-Delivery": deliveryId,
          "X-Hub-Signature-256": sig,
        },
        body: payload,
      });
    };

    // 1. Emergency pause returns 503 service_paused on webhooks and auth exchange.
    const pausedWebhook = await workerFn(await makeStatusReq("del-paused"), {
      ...envBase,
      WFG_GLOBAL_INGEST_PAUSED: "true",
    });
    expect(pausedWebhook.status).toBe(503);
    expect(pausedWebhook.headers.get("Retry-After")).toBe("300");
    expect(await pausedWebhook.json()).toEqual({ error: "service_paused" });

    const pausedExchange = await workerFn(
      new Request("https://api.waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ githubAccessToken: "ghu_valid_test_token_123456" }),
      }),
      { ...envBase, WFG_GLOBAL_INGEST_PAUSED: "true" },
    );
    expect(pausedExchange.status).toBe(503);
    expect(pausedExchange.headers.get("Retry-After")).toBe("300");

    // 2. ctx.waitUntil returns 202 immediately without blocking on slow relay HTTP fetch.
    const okRes = await workerFn(await makeStatusReq("del-wu-1"), envBase, {
      waitUntil: (promise) => {
        waitUntilPromises.push(promise);
      },
    });
    expect(okRes.status).toBe(202);
    expect(waitUntilPromises.length).toBe(1);
    expect(cpCalls.filter((p) => p === "/internal/webhooks/admit").length).toBe(1);
    expect(cpCalls.filter((p) => p === "/internal/relay/targets/lookup").length).toBe(0);
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(relayStarted).toBe(true);
    resolveRelay();
    await Promise.all(waitUntilPromises);

    // 3. Global daily webhook budget trips and 10s isolate trip cache short-circuits DO calls.
    cpCalls.length = 0;
    const tripped1 = await workerFn(await makeStatusReq("del-trip-1"), envBase);
    expect(tripped1.status).toBe(429);
    expect(tripped1.headers.get("Retry-After")).toBeTruthy();
    expect(await tripped1.json()).toEqual({ error: "global_daily_budget_exceeded" });
    expect(cpCalls.length).toBe(1);

    cpCalls.length = 0;
    currentNowMs += 5_000;
    const trippedCached = await workerFn(await makeStatusReq("del-trip-2"), envBase);
    expect(trippedCached.status).toBe(429);
    expect(cpCalls.length).toBe(0);

    // 4. Per-owner webhook quota in RepoHubDO rejects before writing installations or events.
    const hubDb = new DatabaseSync(":memory:");
    const hubSqlExec = (query: string, ...bindings: readonly SqlParam[]): SqlRow[] => {
      const stmt = hubDb.prepare(query);
      const args = bindings.map((b) => (b instanceof ArrayBuffer ? new Uint8Array(b) : b));
      if (/^\s*(SELECT|PRAGMA|WITH)\b/i.test(query) || /\bRETURNING\b/i.test(query)) {
        return stmt.all(...args).map((raw) => {
          const row: SqlRow = {};
          if (raw !== null && typeof raw === "object") {
            for (const [k, v] of Object.entries(raw)) {
              Object.defineProperty(row, k, {
                value:
                  typeof v === "string" || typeof v === "number" || v === null
                    ? v
                    : typeof v === "bigint"
                      ? Number(v)
                      : null,
                enumerable: true,
                writable: true,
                configurable: true,
              });
            }
          }
          return row;
        });
      }
      stmt.run(...args);
      return [];
    };

    const quotaHub = new RepoHubDO(
      {
        storage: {
          sql: {
            exec: (query: string, ...bindings: readonly SqlParam[]) => {
              const rows = hubSqlExec(query, ...bindings);
              return { toArray: () => rows };
            },
          },
          transactionSync: <T>(fn: () => T): T => fn(),
          getAlarm: async () => null,
          setAlarm: async () => undefined,
          deleteAlarm: async () => undefined,
        },
        getWebSockets: () => [],
        acceptWebSocket: () => undefined,
      },
      {
        REPO_HUB: { getByName: () => ({ fetch: async () => Response.json({ ok: true }) }) },
        WFG_MAX_WEBHOOKS_PER_OWNER_PER_DAY: "1",
      },
    );

    const makeNorm = (id: string, repo: string) => {
      const res = normalizeGitHubWebhook({
        deliveryId: id,
        event: "status",
        payload: { repository: { full_name: repo }, sha: SHA_A, context: "ci/q", state: "success" },
        receivedAt: "2026-12-28T12:00:00.000Z",
      });
      if (!res.ok) {
        throw new Error("fixture failed");
      }
      return res.record;
    };

    const wh1 = await quotaHub.fetch(
      new Request("https://repo-hub.internal/internal/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          repo: "acme/q1",
          installationId: 101,
          nowMs: currentNowMs,
          record: makeNorm("q-1", "acme/q1"),
        }),
      }),
    );
    expect(wh1.status).toBe(200);

    const wh2 = await quotaHub.fetch(
      new Request("https://repo-hub.internal/internal/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          repo: "acme/q2",
          installationId: 202,
          nowMs: currentNowMs,
          record: makeNorm("q-2", "acme/q2"),
        }),
      }),
    );
    expect(wh2.status).toBe(429);
    expect(wh2.headers.get("Retry-After")).toBeTruthy();
    expect(await wh2.json()).toMatchObject({
      error: "owner_webhook_quota_exceeded",
      scope: "day",
    });
    expect(
      hubDb.prepare("SELECT installation_id FROM repo_hub_installations WHERE repo = ?").get("acme/q2"),
    ).toBeUndefined();

    // 5. RepoHubDO /internal/connect enforces 8-per-key concurrent socket limit with 429.
    const fullKeySockets: WebSocket[] = [];
    for (let i = 0; i < 8; i += 1) {
      let attachment: unknown = {
        socketId: `ws-cap-${String(i)}`,
        principalId: "key:mk_cap",
        keyId: "mk_cap",
        connectedAtMs: Date.now(),
        rotateAtMs: Date.now() + 3_000_000,
        maxAgeAtMs: Date.now() + 3_600_000,
        lastCursor: "seq_0",
      };
      const ws: WebSocket = {
        CONNECTING: 0,
        OPEN: 1,
        CLOSING: 2,
        CLOSED: 3,
        readyState: 1,
        bufferedAmount: 0,
        url: "wss://api.waitforgit.dev/v1/connect",
        protocol: "",
        extensions: "",
        binaryType: "arraybuffer",
        onopen: null,
        onmessage: null,
        onclose: null,
        onerror: null,
        accept: () => undefined,
        send: () => undefined,
        close: () => undefined,
        serializeAttachment: (next: unknown) => {
          attachment = next;
        },
        deserializeAttachment: () => attachment,
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
        dispatchEvent: () => true,
      };
      fullKeySockets.push(ws);
    }

    const cappedHub = new RepoHubDO(
      {
        storage: {
          sql: {
            exec: (query: string, ...bindings: readonly SqlParam[]) => {
              const rows = hubSqlExec(query, ...bindings);
              return { toArray: () => rows };
            },
          },
          transactionSync: <T>(fn: () => T): T => fn(),
          getAlarm: async () => null,
          setAlarm: async () => undefined,
          deleteAlarm: async () => undefined,
        },
        getWebSockets: () => fullKeySockets,
        acceptWebSocket: () => undefined,
      },
      { REPO_HUB: { getByName: () => ({ fetch: async () => Response.json({ ok: true }) }) } },
    );

    const cappedWsRes = await cappedHub.fetch(
      new Request("https://repo-hub.internal/internal/connect", {
        method: "GET",
        headers: {
          Upgrade: "websocket",
          "X-Wfg-Socket-Scope": JSON.stringify({
            socketId: "ws-overflow",
            principalId: "key:mk_cap",
            keyId: "mk_cap",
            allowedRepos: ["acme/q1"],
            allowedInstallations: [101],
          }),
        },
      }),
    );
    expect(cappedWsRes.status).toBe(429);
    expect(await cappedWsRes.json()).toEqual({ error: "socket_limit_exceeded", scope: "key" });

    hubDb.close();
    db.close();
  });

  it("prevents throttled owner webhooks from starving healthy owners via global:webhooks and blocks unauth exchange budget burn", async () => {
    const db = new DatabaseSync(":memory:");
    const execRows = (query: string, ...bindings: readonly SqlParam[]): SqlRow[] => {
      const stmt = db.prepare(query);
      const args = bindings.map((b) => (b instanceof ArrayBuffer ? new Uint8Array(b) : b));
      if (/^\s*(SELECT|PRAGMA|WITH)\b/i.test(query) || /\bRETURNING\b/i.test(query)) {
        return stmt.all(...args).map((raw) => {
          const row: SqlRow = {};
          if (raw !== null && typeof raw === "object") {
            for (const [k, v] of Object.entries(raw)) {
              Object.defineProperty(row, k, {
                value:
                  typeof v === "string" || typeof v === "number" || v === null
                    ? v
                    : typeof v === "bigint"
                      ? Number(v)
                      : null,
                enumerable: true,
                writable: true,
                configurable: true,
              });
            }
          }
          return row;
        });
      }
      stmt.run(...args);
      return [];
    };

    const cp = new ControlPlaneDO(
      {
        storage: {
          sql: {
            exec: (query: string, ...bindings: readonly SqlParam[]) => {
              const rows = execRows(query, ...bindings);
              return { toArray: () => rows };
            },
          },
          transactionSync: <T>(fn: () => T): T => fn(),
        },
      },
      {},
    );

    const nowMs = Date.UTC(2026, 11, 28, 12, 0, 0);
    let authFail = true;
    const workerFn = createWorkerFetch({
      nowMs: () => nowMs,
      github: {
        getAuthenticatedUser: async () => {
          if (authFail) {
            throw new Error("bad token");
          }
          return { id: 91, login: "valid-user" };
        },
        listUserInstallations: async () => ({ total_count: 1, installations: [{ id: 101 }] }),
        listInstallationRepositories: async () => ({
          total_count: 1,
          repositories: [{ id: 1, full_name: "acme/allowed" }],
        }),
      },
    });

    const hubCalls: string[] = [];
    const env = {
      GITHUB_WEBHOOK_SECRET: WEBHOOK_SECRET,
      WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY: "1",
      WFG_MAX_GLOBAL_AUTH_EXCHANGES_PER_DAY: "1",
      CONTROL_PLANE: {
        getByName: () => ({
          fetch: (input: RequestInfo | URL, init?: RequestInit) =>
            cp.fetch(new Request(input, init)),
        }),
      },
      REPO_HUB: {
        getByName: (name: string) => ({
          fetch: async () => {
            hubCalls.push(name);
            return Response.json({ seq: 1, cursor: "seq_1", deduplicated: false });
          },
        }),
      },
    };

    const makeHook = async (repo: string, deliveryId: string) => {
      const payload = JSON.stringify({
        installation: { id: 101 },
        repository: { full_name: repo },
        sha: SHA_A,
        context: "ci/test",
        state: "success",
      });
      const sig = await signGitHubBody(WEBHOOK_SECRET, payload);
      return new Request("https://api.waitforgit.dev/webhooks/github", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-GitHub-Event": "status",
          "X-GitHub-Delivery": deliveryId,
          "X-Hub-Signature-256": sig,
        },
        body: payload,
      });
    };

    // Exhaust owner:noisy daily webhook counter in ControlPlaneDO so admission rejects before RepoHubDO.
    db.prepare(
      "INSERT INTO cp_rate_counters (bucket_key, window_id, count, expires_at_ms) VALUES (?, ?, ?, ?)",
    ).run("owner:noisy:webhooks_day", "2026-12-28", 10_000, Date.UTC(2026, 11, 29, 0, 0, 0));

    // Noisy owner hits 429 BEFORE global:webhooks is incremented or RepoHubDO is invoked.
    const noisyRes = await workerFn(await makeHook("noisy/app", "d-noisy"), env);
    expect(noisyRes.status).toBe(429);
    expect(await noisyRes.json()).toMatchObject({
      error: "owner_webhook_quota_exceeded",
      scope: "day",
    });
    expect(hubCalls).toEqual([]);

    // Healthy owner still succeeds with global daily webhook budget of 1.
    const healthyRes = await workerFn(await makeHook("healthy/app", "d-healthy"), env);
    expect(healthyRes.status).toBe(202);
    expect(hubCalls).toEqual(["owner:healthy"]);

    // Unauth / bad-JSON auth exchanges consume 0 global:auth_exchanges quota.
    const badJsonRes = await workerFn(
      new Request("https://api.waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{bad",
      }),
      env,
    );
    expect(badJsonRes.status).toBe(400);

    const badTokenRes = await workerFn(
      new Request("https://api.waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ githubAccessToken: "ghu_invalid_token_123456" }),
      }),
      env,
    );
    expect(badTokenRes.status).toBe(401);

    // Valid user failing repo_scope_denied still consumes global:auth_exchanges (1/1) & owner budget.
    authFail = false;
    const deniedRes = await workerFn(
      new Request("https://api.waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          githubAccessToken: "ghu_valid_token_12345678",
          repos: ["acme/not-allowed"],
        }),
      }),
      env,
    );
    expect(deniedRes.status).toBe(403);

    // Next valid user exchange hits global daily auth exchange budget 429.
    const trippedRes = await workerFn(
      new Request("https://api.waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ githubAccessToken: "ghu_valid_token_12345678" }),
      }),
      env,
    );
    expect(trippedRes.status).toBe(429);
    expect(await trippedRes.json()).toEqual({ error: "global_daily_budget_exceeded" });

    db.close();
  });

  it("stops owner auth-exchange overflow from burning global:auth_exchanges and isolates a second user", async () => {
    const db = new DatabaseSync(":memory:");
    const execRows = (query: string, ...bindings: readonly SqlParam[]): SqlRow[] => {
      const stmt = db.prepare(query);
      const args = bindings.map((b) => (b instanceof ArrayBuffer ? new Uint8Array(b) : b));
      if (/^\s*(SELECT|PRAGMA|WITH)\b/i.test(query) || /\bRETURNING\b/i.test(query)) {
        return stmt.all(...args).map((raw) => {
          const row: SqlRow = {};
          if (raw !== null && typeof raw === "object") {
            for (const [k, v] of Object.entries(raw)) {
              Object.defineProperty(row, k, {
                value:
                  typeof v === "string" || typeof v === "number" || v === null
                    ? v
                    : typeof v === "bigint"
                      ? Number(v)
                      : null,
                enumerable: true,
                writable: true,
                configurable: true,
              });
            }
          }
          return row;
        });
      }
      stmt.run(...args);
      return [];
    };

    const cp = new ControlPlaneDO(
      {
        storage: {
          sql: {
            exec: (query: string, ...bindings: readonly SqlParam[]) => {
              const rows = execRows(query, ...bindings);
              return { toArray: () => rows };
            },
          },
          transactionSync: <T>(fn: () => T): T => fn(),
        },
      },
      {},
    );

    const nowMs = Date.UTC(2026, 11, 28, 12, 0, 0);
    const workerFn = createWorkerFetch({
      nowMs: () => nowMs,
      github: {
        getAuthenticatedUser: async (token) => {
          if (token.startsWith("ghu_user_a_")) {
            return { id: 1001, login: "user-a" };
          }
          return { id: 1002, login: "user-b" };
        },
        listUserInstallations: async (token) => ({
          total_count: 1,
          installations: [{ id: token.startsWith("ghu_user_a_") ? 101 : 202 }],
        }),
        listInstallationRepositories: async (_token, instId) => ({
          total_count: 1,
          repositories: [
            { id: instId, full_name: instId === 101 ? "user-a/repo" : "user-b/repo" },
          ],
        }),
      },
    });

    const env = {
      WFG_MAX_GLOBAL_AUTH_EXCHANGES_PER_DAY: "21",
      CONTROL_PLANE: {
        getByName: () => ({
          fetch: (input: RequestInfo | URL, init?: RequestInit) =>
            cp.fetch(new Request(input, init)),
        }),
      },
      REPO_HUB: {
        getByName: () => ({
          fetch: async () => Response.json({ ok: true }),
        }),
      },
    };

    const readGlobalAuthCount = (): number => {
      const row = db
        .prepare("SELECT count FROM cp_rate_counters WHERE bucket_key = ?")
        .get("global:auth_exchanges");
      if (row === undefined || typeof row !== "object" || row === null || !("count" in row)) {
        return 0;
      }
      return typeof row.count === "number" ? row.count : 0;
    };

    for (let i = 0; i < 20; i += 1) {
      const res = await workerFn(
        new Request("https://api.waitforgit.dev/v1/auth/exchange", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ githubAccessToken: `ghu_user_a_token_${String(i)}` }),
        }),
        env,
      );
      expect(res.status).toBe(201);
    }
    expect(readGlobalAuthCount()).toBe(20);

    // User A attempts 21 and 22 hit owner cap without incrementing global:auth_exchanges.
    for (let extra = 0; extra < 2; extra += 1) {
      const blocked = await workerFn(
        new Request("https://api.waitforgit.dev/v1/auth/exchange", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ githubAccessToken: `ghu_user_a_extra_${String(extra)}` }),
        }),
        env,
      );
      expect(blocked.status).toBe(429);
      expect(blocked.headers.get("Retry-After")).toBeTruthy();
      expect(await blocked.json()).toEqual({ error: "auth_exchange_rate_exceeded" });
      expect(readGlobalAuthCount()).toBe(20);
    }

    // User B still succeeds using the untouched 21st global slot.
    const userBRes = await workerFn(
      new Request("https://api.waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ githubAccessToken: "ghu_user_b_token_123456" }),
      }),
      env,
    );
    expect(userBRes.status).toBe(201);
    expect(readGlobalAuthCount()).toBe(21);

    db.close();
  });

  it("rejects webhooks at ControlPlaneDO before RepoHubDO mutation so global cap preserves seq and noisy owners spare global budget", async () => {
    const makeSqlite = () => {
      const db = new DatabaseSync(":memory:");
      let depth = 0;
      const execRows = (query: string, ...bindings: readonly SqlParam[]): SqlRow[] => {
        const stmt = db.prepare(query);
        const args = bindings.map((b) => (b instanceof ArrayBuffer ? new Uint8Array(b) : b));
        if (/^\s*(SELECT|PRAGMA|WITH)\b/i.test(query) || /\bRETURNING\b/i.test(query)) {
          return stmt.all(...args).map((raw) => {
            const row: SqlRow = {};
            if (raw !== null && typeof raw === "object") {
              for (const [k, v] of Object.entries(raw)) {
                Object.defineProperty(row, k, {
                  value:
                    typeof v === "string" || typeof v === "number" || v === null
                      ? v
                      : typeof v === "bigint"
                        ? Number(v)
                        : null,
                  enumerable: true,
                  writable: true,
                  configurable: true,
                });
              }
            }
            return row;
          });
        }
        stmt.run(...args);
        return [];
      };
      const transactionSync = <T>(fn: () => T): T => {
        const isOuter = depth === 0;
        const sp = `sp_${String(depth)}`;
        db.exec(isOuter ? "BEGIN IMMEDIATE" : `SAVEPOINT ${sp}`);
        depth += 1;
        try {
          const out = fn();
          depth -= 1;
          db.exec(isOuter ? "COMMIT" : `RELEASE SAVEPOINT ${sp}`);
          return out;
        } catch (err: unknown) {
          depth -= 1;
          db.exec(isOuter ? "ROLLBACK" : `ROLLBACK TO SAVEPOINT ${sp}; RELEASE SAVEPOINT ${sp}`);
          throw err;
        }
      };
      return { db, execRows, transactionSync };
    };

    const cpStore = makeSqlite();
    const cp = new ControlPlaneDO(
      {
        storage: {
          sql: {
            exec: (query: string, ...bindings: readonly SqlParam[]) => {
              const rows = cpStore.execRows(query, ...bindings);
              return { toArray: () => rows };
            },
          },
          transactionSync: cpStore.transactionSync,
        },
      },
      {},
    );
    const hubs = new Map<string, RepoHubDO>();
    const hubDbs: DatabaseSync[] = [];
    const hubWebhookPayloads: Record<string, unknown>[] = [];
    const getHub = (name: string): RepoHubDO => {
      const existing = hubs.get(name);
      if (existing !== undefined) {
        return existing;
      }
      const shardStore = makeSqlite();
      hubDbs.push(shardStore.db);
      const created = new RepoHubDO(
        {
          storage: {
            sql: {
              exec: (query: string, ...bindings: readonly SqlParam[]) => {
                const rows = shardStore.execRows(query, ...bindings);
                return { toArray: () => rows };
              },
            },
            transactionSync: shardStore.transactionSync,
            getAlarm: async () => null,
            setAlarm: async () => undefined,
            deleteAlarm: async () => undefined,
          },
          getWebSockets: () => [],
          acceptWebSocket: () => undefined,
        },
        { REPO_HUB: { getByName: () => ({ fetch: async () => Response.json({ ok: true }) }) } },
      );
      hubs.set(name, created);
      return created;
    };

    const nowMs = Date.UTC(2026, 11, 28, 12, 0, 0);
    const workerFn = createWorkerFetch({ nowMs: () => nowMs });
    const env = {
      GITHUB_WEBHOOK_SECRET: WEBHOOK_SECRET,
      WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY: "2",
      WFG_MAX_WEBHOOKS_PER_OWNER_PER_DAY: "1",
      CONTROL_PLANE: {
        getByName: () => ({
          fetch: (input: RequestInfo | URL, init?: RequestInit) =>
            cp.fetch(new Request(input, init)),
        }),
      },
      REPO_HUB: {
        getByName: (name: string) => ({
          fetch: async (input: RequestInfo | URL, init?: RequestInit) => {
            const req = new Request(input, init);
            if (new URL(req.url).pathname === "/internal/webhook") {
              const cloneBody: unknown = await req.clone().json();
              if (typeof cloneBody === "object" && cloneBody !== null) {
                hubWebhookPayloads.push(Object.fromEntries(Object.entries(cloneBody)));
              }
            }
            return getHub(name).fetch(req);
          },
        }),
      },
    };

    const makeHook = async (repo: string, deliveryId: string) => {
      const payload = JSON.stringify({
        installation: { id: 101 },
        repository: { full_name: repo },
        sha: SHA_A,
        context: "ci/gate",
        state: "success",
      });
      const sig = await signGitHubBody(WEBHOOK_SECRET, payload);
      return new Request("https://api.waitforgit.dev/webhooks/github", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-GitHub-Event": "status",
          "X-GitHub-Delivery": deliveryId,
          "X-Hub-Signature-256": sig,
        },
        body: payload,
      });
    };

    const readGlobalWebhookCount = (): number => {
      const row = cpStore.db
        .prepare("SELECT count FROM cp_rate_counters WHERE bucket_key = ?")
        .get("global:webhooks");
      if (row === undefined || typeof row !== "object" || row === null || !("count" in row)) {
        return 0;
      }
      return typeof row.count === "number" ? row.count : 0;
    };

    // Noisy owner webhook 1 succeeds (owner_day 1/1, global 1/2) and sends quotaAdmitted: true.
    const noisy1 = await workerFn(await makeHook("noisy/app", "w-noisy-1"), env);
    expect(noisy1.status).toBe(202);
    expect(readGlobalWebhookCount()).toBe(1);
    expect(hubWebhookPayloads).toHaveLength(1);
    expect(hubWebhookPayloads[0]?.["quotaAdmitted"]).toBe(true);

    // Noisy owner webhook 2 is rejected at ControlPlaneDO without invoking RepoHubDO or burning global budget.
    const noisy2 = await workerFn(await makeHook("noisy/app", "w-noisy-2"), env);
    expect(noisy2.status).toBe(429);
    expect(await noisy2.json()).toMatchObject({
      error: "owner_webhook_quota_exceeded",
      scope: "day",
    });
    expect(readGlobalWebhookCount()).toBe(1);
    expect(hubWebhookPayloads).toHaveLength(1);

    // Healthy owner webhook succeeds (global 2/2).
    const healthy1 = await workerFn(await makeHook("healthy/app", "w-healthy-1"), env);
    expect(healthy1.status).toBe(202);
    expect(readGlobalWebhookCount()).toBe(2);
    expect(hubWebhookPayloads).toHaveLength(2);

    const healthyStateBefore = await getHub("owner:healthy").fetch(
      new Request("https://repo-hub.internal/internal/state?repo=healthy/app"),
    );
    const seqBefore = z.object({ seq: z.number() }).parse(await healthyStateBefore.json()).seq;

    // Boundary webhook from a third owner hits global:webhooks cap BEFORE RepoHubDO; seq remains unchanged.
    const globalRejected = await workerFn(await makeHook("third/app", "w-third-1"), env);
    expect(globalRejected.status).toBe(429);
    expect(await globalRejected.json()).toEqual({ error: "global_daily_budget_exceeded" });
    expect(hubWebhookPayloads).toHaveLength(2);

    const thirdStateAfter = await getHub("owner:third").fetch(
      new Request("https://repo-hub.internal/internal/state?repo=third/app"),
    );
    expect(z.object({ seq: z.number() }).parse(await thirdStateAfter.json()).seq).toBe(0);

    const healthyStateAfter = await getHub("owner:healthy").fetch(
      new Request("https://repo-hub.internal/internal/state?repo=healthy/app"),
    );
    const seqAfter = z.object({ seq: z.number() }).parse(await healthyStateAfter.json()).seq;
    expect(seqAfter).toBe(seqBefore);

    cpStore.db.close();
    for (const shardDb of hubDbs) {
      shardDb.close();
    }
  });
});
