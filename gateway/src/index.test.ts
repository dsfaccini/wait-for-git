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
import worker, { ControlPlaneDO, RepoHubDO, buildRelayTargetId, createWorkerFetch } from "./index.js";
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
    queryRepoState: async (repo, target, nowMs) => hub.queryState(repo, target, nowMs),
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
          "X-GitHub-Event": "status",
          "X-GitHub-Delivery": "del-bad-sig",
          "X-Hub-Signature-256": `sha256=${"0".repeat(64)}`,
        },
        body: "{}",
      }),
    );
    expect(badSig.status).toBe(401);

    const unsupportedBody = JSON.stringify({ repository: { full_name: "acme/app" } });
    const unsupportedSig = await signGitHubBody(WEBHOOK_SECRET, unsupportedBody);
    const unsupportedRes = await handler(
      new Request("https://api.waitforgit.dev/webhooks/github", {
        method: "POST",
        headers: {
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
              exec: (query: string, ...bindings: readonly SqlParam[]) => ({
                toArray: () => execRows(query, ...bindings),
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
});
