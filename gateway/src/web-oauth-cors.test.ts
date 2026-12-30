/// <reference types="node" />

import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import {
  createOAuthLoginChallenge,
  exchangeGitHubOAuthCode,
  mintMachineKey,
  type GitHubAuthClient,
} from "./auth/index.js";
import type { SqlParam, SqlRow, SqlStorageAdapter } from "./do/index.js";
import { createWorkerFetch, type Env } from "./index.js";
import {
  ControlPlaneDO,
  OAuthChallengeLimitError,
  RemoteControlPlaneClient,
  SqlOAuthChallengeStore,
  type ControlPlaneContextLike,
} from "./registry/index.js";

const NOW_MS = Date.parse("2026-12-26T15:00:00.000Z");
const TEST_GHU_TOKEN = "ghu_ephemeralTestTokenDoNotPersist123456";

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

function toSqlRow(raw: unknown): SqlRow {
  const row: SqlRow = {};
  if (typeof raw === "object" && raw !== null) {
    for (const [key, val] of Object.entries(raw)) {
      Object.defineProperty(row, key, {
        value: toSqlParam(val),
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
  }
  return row;
}

function createSqliteControlPlane(): {
  readonly db: DatabaseSync;
  readonly sql: SqlStorageAdapter;
  readonly controlPlane: ControlPlaneDO;
  readonly env: Env;
} {
  const db = new DatabaseSync(":memory:");
  let txDepth = 0;

  const execRows = (query: string, ...bindings: readonly SqlParam[]): SqlRow[] => {
    const stmt = db.prepare(query);
    const normalizedBindings = bindings.map((item) =>
      item instanceof ArrayBuffer ? new Uint8Array(item) : item,
    );
    const returnsRows =
      /^\s*(SELECT|PRAGMA|WITH)\b/i.test(query) || /\bRETURNING\b/i.test(query);
    if (returnsRows) {
      return stmt.all(...normalizedBindings).map(toSqlRow);
    }
    stmt.run(...normalizedBindings);
    return [];
  };

  const transactionSync = <T>(fn: () => T): T => {
    const isOuter = txDepth === 0;
    const savepoint = `sp_${String(txDepth)}`;
    db.exec(isOuter ? "BEGIN IMMEDIATE" : `SAVEPOINT ${savepoint}`);
    txDepth += 1;
    try {
      const result = fn();
      txDepth -= 1;
      db.exec(isOuter ? "COMMIT" : `RELEASE SAVEPOINT ${savepoint}`);
      return result;
    } catch (error) {
      txDepth -= 1;
      db.exec(isOuter ? "ROLLBACK" : `ROLLBACK TO SAVEPOINT ${savepoint}`);
      if (!isOuter) {
        db.exec(`RELEASE SAVEPOINT ${savepoint}`);
      }
      throw error;
    }
  };

  const sql: SqlStorageAdapter = {
    exec: execRows,
    transactionSync,
  };

  const ctx: ControlPlaneContextLike = {
    storage: {
      sql: {
        exec: (query, ...bindings) => ({
          toArray: () => execRows(query, ...bindings),
        }),
      },
      transactionSync,
    },
  };

  const controlPlane = new ControlPlaneDO(ctx, {});
  const env: Env = {
    REPO_HUB: {
      getByName: () => ({
        fetch: async () => Response.json({ error: "unused" }, { status: 500 }),
      }),
    },
    CONTROL_PLANE: {
      getByName: () => ({
        fetch: (input, init) => controlPlane.fetch(new Request(input, init)),
      }),
    },
  };

  return { db, sql, controlPlane, env };
}

function createFakeGitHubClient(): GitHubAuthClient {
  return {
    getAuthenticatedUser: async () => ({ id: 4242, login: "octo-dev" }),
    listUserInstallations: async () => ({
      total_count: 1,
      installations: [{ id: 9001, account: { login: "octo-org" } }],
    }),
    listInstallationRepositories: async (_token, installationId) => ({
      total_count: installationId === 9001 ? 1 : 0,
      repositories: installationId === 9001 ? [{ id: 1, full_name: "octo-org/demo-repo" }] : [],
    }),
  };
}

function extractCookiePair(setCookie: string | null): string {
  if (setCookie === null) {
    throw new Error("Expected Set-Cookie header");
  }
  const first = setCookie.split(";", 1)[0];
  if (first === undefined || first.length === 0) {
    throw new Error("Malformed Set-Cookie header");
  }
  return first;
}

describe("CORS allowlist, Web OAuth flow, manifest redirect, and daily stats", () => {
  it("enforces strict CORS allowlist on OPTIONS preflights and non-OPTIONS responses", async () => {
    const { env, db } = createSqliteControlPlane();
    try {
      const workerFetch = createWorkerFetch({ nowMs: () => NOW_MS });
      const customConsole = "https://console.example.dev";
      const configuredEnv: Env = { ...env, CONSOLE_ORIGIN: customConsole };

      const allowedPreflight = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/keys", {
          method: "OPTIONS",
          headers: { Origin: "https://waitforgit.dev" },
        }),
        configuredEnv,
      );
      expect(allowedPreflight.status).toBe(204);
      expect(allowedPreflight.headers.get("Access-Control-Allow-Origin")).toBe(
        "https://waitforgit.dev",
      );
      expect(allowedPreflight.headers.get("Access-Control-Allow-Methods")).toBe(
        "GET, POST, DELETE, OPTIONS",
      );
      expect(allowedPreflight.headers.get("Access-Control-Allow-Headers")).toBe(
        "Authorization, Content-Type",
      );
      expect(allowedPreflight.headers.get("Vary")).toBe("Origin");

      const customPreflight = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/state", {
          method: "OPTIONS",
          headers: { Origin: customConsole },
        }),
        configuredEnv,
      );
      expect(customPreflight.status).toBe(204);
      expect(customPreflight.headers.get("Access-Control-Allow-Origin")).toBe(customConsole);

      const deniedPreflight = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/keys", {
          method: "OPTIONS",
          headers: { Origin: "https://evil.example.com" },
        }),
        configuredEnv,
      );
      expect(deniedPreflight.status).toBe(403);
      expect(deniedPreflight.headers.get("Access-Control-Allow-Origin")).toBeNull();
      expect(deniedPreflight.headers.get("Vary")).toBe("Origin");

      const missingOriginPreflight = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/keys", {
          method: "OPTIONS",
        }),
        configuredEnv,
      );
      expect(missingOriginPreflight.status).toBe(403);
      expect(missingOriginPreflight.headers.get("Access-Control-Allow-Origin")).toBeNull();

      const invalidOriginConfigEnv: Env = { ...env, CONSOLE_ORIGIN: "http://insecure.example.com" };
      const fallbackPreflight = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/relay/verify", {
          method: "OPTIONS",
          headers: { Origin: "http://insecure.example.com" },
        }),
        invalidOriginConfigEnv,
      );
      expect(fallbackPreflight.status).toBe(403);

      const nonOptionsAllowed = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/keys", {
          method: "GET",
          headers: { Origin: "https://waitforgit.dev" },
        }),
        configuredEnv,
      );
      expect(nonOptionsAllowed.status).toBe(401);
      expect(nonOptionsAllowed.headers.get("Vary")).toBe("Origin");
      expect(nonOptionsAllowed.headers.get("Access-Control-Allow-Origin")).toBe(
        "https://waitforgit.dev",
      );

      const nonOptionsDenied = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/keys", {
          method: "GET",
          headers: { Origin: "https://evil.example.com" },
        }),
        configuredEnv,
      );
      expect(nonOptionsDenied.status).toBe(401);
      expect(nonOptionsDenied.headers.get("Vary")).toBe("Origin");
      expect(nonOptionsDenied.headers.get("Access-Control-Allow-Origin")).toBeNull();
    } finally {
      db.close();
    }
  });

  it("fails closed on GET /v1/auth/github/start when secret is missing, paused, or return_origin is untrusted", async () => {
    const { env, db } = createSqliteControlPlane();
    try {
      const workerFetch = createWorkerFetch({ nowMs: () => NOW_MS });

      const unconfigured = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/auth/github/start"),
        env,
      );
      expect(unconfigured.status).toBe(503);
      expect(await unconfigured.json()).toEqual({ error: "web_oauth_not_configured" });

      const configuredEnv: Env = { ...env, GITHUB_CLIENT_SECRET: "test-client-secret" };

      const paused = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/auth/github/start"),
        { ...configuredEnv, WFG_GLOBAL_INGEST_PAUSED: "true" },
      );
      expect(paused.status).toBe(503);
      expect(paused.headers.get("Retry-After")).toBe("300");

      const badOrigin = await workerFetch(
        new Request(
          "https://api.waitforgit.dev/v1/auth/github/start?return_origin=https%3A%2F%2Fevil.example.com",
        ),
        configuredEnv,
      );
      expect(badOrigin.status).toBe(400);
      expect(await badOrigin.json()).toEqual({ error: "invalid_return_origin" });

      const badMode = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/auth/github/start?mode=iframe"),
        configuredEnv,
      );
      expect(badMode.status).toBe(400);
      expect(await badMode.json()).toEqual({ error: "invalid_mode" });
    } finally {
      db.close();
    }
  });

  it("runs complete Web OAuth start -> callback flow, discards ghu_ token, and pins postMessage targetOrigin", async () => {
    const { env, db } = createSqliteControlPlane();
    try {
      const customConsole = "https://console.example.dev";
      let capturedVerifier = "";
      let capturedRedirectUri = "";

      const workerFetch = createWorkerFetch({
        github: createFakeGitHubClient(),
        oauthCodeExchanger: async (input) => {
          capturedVerifier = input.codeVerifier;
          capturedRedirectUri = input.redirectUri;
          return { ok: true, accessToken: TEST_GHU_TOKEN };
        },
        nowMs: () => NOW_MS,
      });

      const configuredEnv: Env = {
        ...env,
        GITHUB_CLIENT_SECRET: "test-client-secret",
        CONSOLE_ORIGIN: customConsole,
      };

      const startRes = await workerFetch(
        new Request(
          `https://api.waitforgit.dev/v1/auth/github/start?mode=popup&return_origin=${encodeURIComponent(customConsole)}`,
        ),
        configuredEnv,
      );
      expect(startRes.status).toBe(302);
      expect(startRes.headers.get("Cache-Control")).toBe("no-store");
      expect(startRes.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");
      expect(startRes.headers.get("Referrer-Policy")).toBe("no-referrer");

      const setCookie = startRes.headers.get("Set-Cookie");
      expect(setCookie).toContain("__Host-wfg_oauth=");
      expect(setCookie).toContain("HttpOnly");
      expect(setCookie).toContain("Secure");
      expect(setCookie).toContain("SameSite=Lax");
      const cookiePair = extractCookiePair(setCookie);

      const location = startRes.headers.get("Location");
      expect(location).not.toBeNull();
      const authorizeUrl = new URL(location ?? "https://invalid.example");
      expect(authorizeUrl.origin).toBe("https://github.com");
      expect(authorizeUrl.pathname).toBe("/login/oauth/authorize");
      expect(authorizeUrl.searchParams.get("client_id")).toBe("Iv23ligue05Cj4yzMH3I");
      expect(authorizeUrl.searchParams.get("code_challenge_method")).toBe("S256");
      const state = authorizeUrl.searchParams.get("state") ?? "";
      expect(state.length).toBe(43);

      const callbackRes = await workerFetch(
        new Request(
          `https://api.waitforgit.dev/v1/auth/github/callback?code=oauth_code_12345&state=${encodeURIComponent(state)}`,
          {
            headers: {
              Accept: "text/html,application/xhtml+xml",
              Cookie: cookiePair,
            },
          },
        ),
        configuredEnv,
      );
      expect(callbackRes.status).toBe(200);
      expect(callbackRes.headers.get("Content-Type")).toBe("text/html; charset=utf-8");
      expect(callbackRes.headers.get("Cache-Control")).toBe("no-store");
      expect(callbackRes.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");
      expect(callbackRes.headers.get("Referrer-Policy")).toBe("no-referrer");
      expect(callbackRes.headers.get("Set-Cookie")).toContain("Max-Age=0");
      const csp = callbackRes.headers.get("Content-Security-Policy") ?? "";
      expect(csp).toMatch(/script-src 'nonce-[0-9a-f]{32}'/);
      expect(csp).toMatch(/style-src 'nonce-[0-9a-f]{32}'/);
      expect(csp).not.toContain("unsafe-inline");

      expect(capturedVerifier.length).toBe(43);
      expect(capturedRedirectUri).toBe("https://api.waitforgit.dev/v1/auth/github/callback");

      const html = await callbackRes.text();
      expect(html).not.toContain(TEST_GHU_TOKEN);
      expect(html).toContain(customConsole);
      expect(html).toContain("wfg:oauth-complete");
      expect(html).toContain("postMessage");
      expect(html).toContain("scro run -- wfg");
      expect(html).toContain("wfg_");
      expect(html).not.toContain('style="');

      // Verify raw ghu_ token never landed in SQLite tables.
      const keysDump = JSON.stringify(db.prepare("SELECT * FROM cp_machine_keys").all());
      const challengesDump = JSON.stringify(
        db.prepare("SELECT * FROM cp_oauth_challenges").all(),
      );
      expect(keysDump).not.toContain(TEST_GHU_TOKEN);
      expect(challengesDump).not.toContain(TEST_GHU_TOKEN);
      expect(keysDump).toContain("Web Console");

      // Replaying consumed cookie fails closed with 400 HTML error page.
      const replayRes = await workerFetch(
        new Request(
          `https://api.waitforgit.dev/v1/auth/github/callback?code=oauth_code_12345&state=${encodeURIComponent(state)}`,
          {
            headers: {
              Accept: "text/html",
              Cookie: cookiePair,
            },
          },
        ),
        configuredEnv,
      );
      expect(replayRes.status).toBe(400);
      expect(replayRes.headers.get("Content-Type")).toBe("text/html; charset=utf-8");

      // Oversized __Host-wfg_oauth cookie fails closed with 400 and clears cookie without hitting ControlPlaneDO.
      let cpFetchCalls = 0;
      const countedEnv: Env = {
        ...configuredEnv,
        CONTROL_PLANE: {
          getByName: () => ({
            fetch: (input, init) => {
              cpFetchCalls += 1;
              return env.CONTROL_PLANE?.getByName("global").fetch(input, init) ??
                Promise.resolve(Response.json({ error: "missing" }, { status: 500 }));
            },
          }),
        },
      };
      const oversizedCookie = `__Host-wfg_oauth=${"a".repeat(300)}`;
      const oversizedJson = await workerFetch(
        new Request(
          `https://api.waitforgit.dev/v1/auth/github/callback?code=oauth_code_12345&state=${encodeURIComponent(state)}`,
          {
            headers: { Cookie: oversizedCookie },
          },
        ),
        countedEnv,
      );
      expect(oversizedJson.status).toBe(400);
      expect(oversizedJson.headers.get("Set-Cookie")).toContain("Max-Age=0");
      expect(oversizedJson.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(await oversizedJson.json()).toEqual({ error: "invalid_state" });

      const oversizedHtml = await workerFetch(
        new Request(
          `https://api.waitforgit.dev/v1/auth/github/callback?code=oauth_code_12345&state=${encodeURIComponent(state)}`,
          {
            headers: { Accept: "text/html", Cookie: oversizedCookie },
          },
        ),
        countedEnv,
      );
      expect(oversizedHtml.status).toBe(400);
      expect(oversizedHtml.headers.get("Set-Cookie")).toContain("Max-Age=0");

      const oversizedErr = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/auth/github/callback?error=access_denied", {
          headers: { Cookie: oversizedCookie },
        }),
        countedEnv,
      );
      expect(oversizedErr.status).toBe(400);
      expect(oversizedErr.headers.get("Set-Cookie")).toContain("Max-Age=0");
      expect(cpFetchCalls).toBe(0);
    } finally {
      db.close();
    }
  });

  it("renders zero-side-effect Sovereign App manifest page for HTML redirect without state and keeps JSON 400 missing_state", async () => {
    const { env, db } = createSqliteControlPlane();
    try {
      const workerFetch = createWorkerFetch({ nowMs: () => NOW_MS });

      const htmlManifestRes = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/auth/github/callback?code=manifest_code_12345", {
          headers: { Accept: "text/html" },
        }),
        env,
      );
      expect(htmlManifestRes.status).toBe(200);
      expect(htmlManifestRes.headers.get("Content-Type")).toBe("text/html; charset=utf-8");
      const csp = htmlManifestRes.headers.get("Content-Security-Policy") ?? "";
      expect(csp).toContain("connect-src https://api.github.com");
      expect(csp).toMatch(/script-src 'nonce-[0-9a-f]{32}'/);
      expect(csp).not.toContain("unsafe-inline");
      const html = await htmlManifestRes.text();
      expect(html).toContain("Complete Sovereign GitHub App Setup");
      expect(html).toContain("Convert Manifest &amp; Reveal App Credentials");
      expect(html).toContain("wrangler secret put GITHUB_WEBHOOK_SECRET");
      expect(html).toContain("wfg setup --self-hosted --own-app --gateway-url");
      expect(html).not.toContain('style="');

      const badManifestCodeRes = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/auth/github/callback?code=bad", {
          headers: { Accept: "text/html" },
        }),
        env,
      );
      expect(badManifestCodeRes.status).toBe(400);

      const apiMissingStateRes = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/auth/github/callback?code=manifest_code_12345"),
        env,
      );
      expect(apiMissingStateRes.status).toBe(400);
      expect(await apiMissingStateRes.json()).toEqual({ error: "missing_state" });

      const deniedHtmlRes = await workerFetch(
        new Request(
          "https://api.waitforgit.dev/v1/auth/github/callback?error=access_denied&error_description=%3Cscript%3Ealert(1)%3C/script%3E",
          {
            headers: {
              Accept: "text/html",
              Cookie: "__Host-wfg_oauth=stale-session",
            },
          },
        ),
        env,
      );
      expect(deniedHtmlRes.status).toBe(400);
      expect(deniedHtmlRes.headers.get("Cache-Control")).toBe("no-store");
      expect(deniedHtmlRes.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");
      expect(deniedHtmlRes.headers.get("Set-Cookie")).toContain("Max-Age=0");
      const deniedHtml = await deniedHtmlRes.text();
      expect(deniedHtml).not.toContain("<script>alert(1)</script>");
      expect(deniedHtml).toContain("GitHub authorization was canceled");
    } finally {
      db.close();
    }
  });

  it("persists returnOrigin, enforces active challenge cap, and reports aggregate daily stats without PII", async () => {
    const { sql, controlPlane, db } = createSqliteControlPlane();
    try {
      const store = new SqlOAuthChallengeStore(sql, { maxActiveChallenges: 2 });
      const ch1 = await createOAuthLoginChallenge({
        nowMs: NOW_MS,
        returnOrigin: "https://waitforgit.dev",
      });
      await store.set("sess-1", ch1, NOW_MS);
      const loaded = await store.get("sess-1", NOW_MS);
      expect(loaded?.returnOrigin).toBe("https://waitforgit.dev");

      const ch2 = await createOAuthLoginChallenge({ nowMs: NOW_MS });
      await store.set("sess-2", ch2, NOW_MS);
      const ch3 = await createOAuthLoginChallenge({ nowMs: NOW_MS });
      await expect(store.set("sess-3", ch3, NOW_MS)).rejects.toBeInstanceOf(
        OAuthChallengeLimitError,
      );

      // Seed active keys and counters for daily stats check.
      const mintedA = await mintMachineKey({
        ownerUserId: 10,
        ownerLogin: "owner-a",
        allowedInstallations: [1],
        allowedRepos: ["owner-a/repo"],
        label: "a",
        nowIso: new Date(NOW_MS).toISOString(),
      });
      const mintedB = await mintMachineKey({
        ownerUserId: 20,
        ownerLogin: "owner-b",
        allowedInstallations: [2],
        allowedRepos: ["owner-b/repo"],
        label: "b",
        nowIso: new Date(NOW_MS).toISOString(),
      });
      await controlPlane.keys.put(mintedA.record);
      await controlPlane.keys.put(mintedB.record);
      controlPlane.rateBudgets.consume("global:webhooks", "utc_day", 100, NOW_MS);
      controlPlane.rateBudgets.consume("global:webhooks", "utc_day", 100, NOW_MS);
      controlPlane.rateBudgets.consume("global:auth_exchanges", "utc_day", 100, NOW_MS);
      controlPlane.rateBudgets.consume("global:relay_deliveries", "utc_day", 100, NOW_MS);

      const client = new RemoteControlPlaneClient({
        fetch: (input, init) => controlPlane.fetch(new Request(input, init)),
      });
      const stats = await client.getDailyStats(NOW_MS);
      expect(stats).toEqual({
        utcDay: "2026-12-26",
        webhooksToday: 2,
        authExchangesToday: 1,
        relayDeliveriesToday: 1,
        registeredOwners: 2,
      });
      const serialized = JSON.stringify(stats);
      expect(serialized).not.toContain("owner-a");
      expect(serialized).not.toContain(mintedA.record.tokenHash);
    } finally {
      db.close();
    }
  });

  it("rejects redirects and hides secrets in exchangeGitHubOAuthCode", async () => {
    const redirectRes = await exchangeGitHubOAuthCode({
      clientId: "cid",
      clientSecret: "super-secret-value",
      code: "code123",
      codeVerifier: "verifier123",
      redirectUri: "https://api.waitforgit.dev/v1/auth/github/callback",
      fetchImpl: async () => new Response(null, { status: 302 }),
    });
    expect(redirectRes).toEqual({ ok: false, error: "oauth_exchange_redirect_rejected" });

    const errorRes = await exchangeGitHubOAuthCode({
      clientId: "cid",
      clientSecret: "super-secret-value",
      code: "code123",
      codeVerifier: "verifier123",
      redirectUri: "https://api.waitforgit.dev/v1/auth/github/callback",
      fetchImpl: async () =>
        Response.json({ error: "bad_verification_code", error_description: "super-secret-value" }),
    });
    expect(errorRes).toEqual({ ok: false, error: "oauth_code_rejected" });

    const okRes = await exchangeGitHubOAuthCode({
      clientId: "cid",
      clientSecret: "super-secret-value",
      code: "code123",
      codeVerifier: "verifier123",
      redirectUri: "https://api.waitforgit.dev/v1/auth/github/callback",
      fetchImpl: async () => Response.json({ access_token: TEST_GHU_TOKEN, token_type: "bearer" }),
    });
    expect(okRes).toEqual({ ok: true, accessToken: TEST_GHU_TOKEN });
  });
});
