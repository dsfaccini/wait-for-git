import { describe, expect, it } from "vitest";
import {
  InMemoryMachineKeyStore,
  createOAuthLoginChallenge,
  mintMachineKey,
  type GitHubAuthClient,
} from "./auth/index.js";
import {
  InMemoryOAuthChallengeStore,
  LocalGatewayHub,
  RepoInstallationRegistry,
  createGatewayHandler,
} from "./hub-runtime.js";
import worker from "./index.js";
import { GATEWAY_ROUTES } from "./routes.js";

const WEBHOOK_SECRET = "test-webhook-secret-key-12345";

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
    relayFetchImpl: async () => new Response("expected-challenge-token", { status: 200 }),
  });

  return { keyStore, installationRegistry, oauthChallenges, hub, handler };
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
      sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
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

  it("handles OAuth callback, auth exchange, key scoping, relay verify, state, and connect guards", async () => {
    const { handler, oauthChallenges, keyStore } = createTestHarness();

    const challenge = await createOAuthLoginChallenge();
    oauthChallenges.set(challenge);

    const badCallback = await handler(
      new Request("https://api.waitforgit.dev/v1/auth/github/callback?code=abc&state=wrong"),
    );
    expect(badCallback.status).toBe(400);
    expect(badCallback.headers.get("Cache-Control")).toBe("no-store");

    const okCallback = await handler(
      new Request(
        `https://api.waitforgit.dev/v1/auth/github/callback?code=abc&state=${encodeURIComponent(challenge.state)}`,
      ),
    );
    expect(okCallback.status).toBe(200);

    const exchangeRes = await handler(
      new Request("https://api.waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ githubAccessToken: "ghu_valid_test_token_123456" }),
      }),
    );
    expect(exchangeRes.status).toBe(201);
    const exchanged: unknown = await exchangeRes.json();
    expect(typeof exchanged).toBe("object");
    const token =
      exchanged !== null && typeof exchanged === "object" && "token" in exchanged
        ? String(exchanged.token)
        : "";
    expect(token.startsWith("wfg_")).toBe(true);

    const listRes = await handler(
      new Request("https://api.waitforgit.dev/v1/keys", {
        headers: { Authorization: `Bearer ${token}` },
      }),
    );
    expect(listRes.status).toBe(200);
    const listText = await listRes.text();
    expect(listText).not.toContain("tokenHash");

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
    const createdBody: unknown = await scopedCreate.json();
    const createdId =
      createdBody !== null &&
      typeof createdBody === "object" &&
      "key" in createdBody &&
      createdBody.key !== null &&
      typeof createdBody.key === "object" &&
      "id" in createdBody.key
        ? String(createdBody.key.id)
        : "";

    const deleteRes = await handler(
      new Request(`https://api.waitforgit.dev/v1/keys?id=${encodeURIComponent(createdId)}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` },
      }),
    );
    expect(deleteRes.status).toBe(200);

    const relayRes = await handler(
      new Request("https://api.waitforgit.dev/v1/relay/verify", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          targetUrl: "https://relay.example.org/hook",
          expectedToken: "expected-challenge-token",
        }),
      }),
    );
    expect(relayRes.status).toBe(200);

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
});
