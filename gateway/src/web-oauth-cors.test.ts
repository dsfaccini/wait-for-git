/// <reference types="node" />

import { DatabaseSync } from "node:sqlite";
import vm from "node:vm";
import { describe, expect, it } from "vitest";
import {
  SOVEREIGN_APP_PERMISSIONS,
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
  it("enforces authoritative CONSOLE_ORIGIN allowlist, comma-separated lists, and fail-closed invalid config", async () => {
    const { env, db } = createSqliteControlPlane();
    try {
      const workerFetch = createWorkerFetch({ nowMs: () => NOW_MS });
      const customConsole = "https://console.example.dev";

      // Healthz carries defense-in-depth no-store headers.
      const healthz = await workerFetch(new Request("https://api.waitforgit.dev/healthz"), env);
      expect(healthz.status).toBe(200);
      expect(healthz.headers.get("Cache-Control")).toBe("no-store");
      expect(healthz.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(healthz.headers.get("Referrer-Policy")).toBe("no-referrer");
      expect(healthz.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");

      // Unset / blank CONSOLE_ORIGIN allows https://waitforgit.dev only.
      const defaultPreflight = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/keys", {
          method: "OPTIONS",
          headers: { Origin: "https://waitforgit.dev" },
        }),
        { ...env, CONSOLE_ORIGIN: "   " },
      );
      expect(defaultPreflight.status).toBe(204);
      expect(defaultPreflight.headers.get("Access-Control-Allow-Origin")).toBe(
        "https://waitforgit.dev",
      );
      expect(defaultPreflight.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(defaultPreflight.headers.get("Referrer-Policy")).toBe("no-referrer");
      expect(defaultPreflight.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");

      // Single custom CONSOLE_ORIGIN is authoritative: allows custom and DENIES https://waitforgit.dev.
      const singleCustomEnv: Env = {
        ...env,
        GITHUB_CLIENT_SECRET: "test-client-secret",
        CONSOLE_ORIGIN: customConsole,
      };
      const customPreflight = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/state", {
          method: "OPTIONS",
          headers: { Origin: customConsole },
        }),
        singleCustomEnv,
      );
      expect(customPreflight.status).toBe(204);
      expect(customPreflight.headers.get("Access-Control-Allow-Origin")).toBe(customConsole);

      const defaultDeniedUnderCustom = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/keys", {
          method: "OPTIONS",
          headers: { Origin: "https://waitforgit.dev" },
        }),
        singleCustomEnv,
      );
      expect(defaultDeniedUnderCustom.status).toBe(403);
      expect(defaultDeniedUnderCustom.headers.get("Access-Control-Allow-Origin")).toBeNull();
      expect(defaultDeniedUnderCustom.headers.get("Vary")).toBe("Origin");

      const defaultStartDenied = await workerFetch(
        new Request(
          "https://api.waitforgit.dev/v1/auth/github/start?return_origin=https%3A%2F%2Fwaitforgit.dev",
        ),
        singleCustomEnv,
      );
      expect(defaultStartDenied.status).toBe(400);
      expect(await defaultStartDenied.json()).toEqual({ error: "invalid_return_origin" });

      // Comma-separated CONSOLE_ORIGIN allows all listed entries, primary is first, unlisted denied.
      const multiConsoleEnv: Env = {
        ...env,
        GITHUB_CLIENT_SECRET: "test-client-secret",
        CONSOLE_ORIGIN: `${customConsole}, https://waitforgit.dev`,
      };
      for (const origin of [customConsole, "https://waitforgit.dev"]) {
        const res = await workerFetch(
          new Request("https://api.waitforgit.dev/v1/keys", {
            method: "OPTIONS",
            headers: { Origin: origin },
          }),
          multiConsoleEnv,
        );
        expect(res.status).toBe(204);
        expect(res.headers.get("Access-Control-Allow-Origin")).toBe(origin);
        expect(res.headers.get("Access-Control-Allow-Methods")).toBe(
          "GET, POST, DELETE, OPTIONS",
        );
        expect(res.headers.get("Access-Control-Allow-Headers")).toBe(
          "Authorization, Content-Type",
        );
        expect(res.headers.get("Vary")).toBe("Origin");
      }

      const deniedPreflight = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/keys", {
          method: "OPTIONS",
          headers: { Origin: "https://evil.example.com" },
        }),
        multiConsoleEnv,
      );
      expect(deniedPreflight.status).toBe(403);
      expect(deniedPreflight.headers.get("Access-Control-Allow-Origin")).toBeNull();
      expect(deniedPreflight.headers.get("Vary")).toBe("Origin");

      const missingOriginPreflight = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/keys", {
          method: "OPTIONS",
        }),
        multiConsoleEnv,
      );
      expect(missingOriginPreflight.status).toBe(403);
      expect(missingOriginPreflight.headers.get("Access-Control-Allow-Origin")).toBeNull();

      // Invalid CONSOLE_ORIGIN configs fail closed everywhere (CORS denied + 503 web_oauth_misconfigured).
      for (const badConfig of [
        "http://insecure.example.com",
        `${customConsole}, http://insecure.example.com`,
        `${customConsole},`,
      ]) {
        const badEnv: Env = {
          ...env,
          GITHUB_CLIENT_SECRET: "test-client-secret",
          CONSOLE_ORIGIN: badConfig,
        };
        for (const probeOrigin of [customConsole, "https://waitforgit.dev", "http://insecure.example.com"]) {
          const preflight = await workerFetch(
            new Request("https://api.waitforgit.dev/v1/relay/verify", {
              method: "OPTIONS",
              headers: { Origin: probeOrigin },
            }),
            badEnv,
          );
          expect(preflight.status).toBe(403);
          expect(preflight.headers.get("Access-Control-Allow-Origin")).toBeNull();
        }
        const startFail = await workerFetch(
          new Request("https://api.waitforgit.dev/v1/auth/github/start"),
          badEnv,
        );
        expect(startFail.status).toBe(503);
        expect(await startFail.json()).toEqual({ error: "web_oauth_misconfigured" });
        const startFailHtml = await workerFetch(
          new Request("https://api.waitforgit.dev/v1/auth/github/start", {
            headers: { Accept: "text/html" },
          }),
          badEnv,
        );
        expect(startFailHtml.status).toBe(503);
        expect(startFailHtml.headers.get("X-Frame-Options")).toBe("DENY");
        expect(startFailHtml.headers.get("Permissions-Policy")).toBe(
          "camera=(), microphone=(), geolocation=(), payment=()",
        );
        expect(startFailHtml.headers.get("Cross-Origin-Resource-Policy")).toBe("same-origin");
        expect(startFailHtml.headers.get("Cross-Origin-Opener-Policy")).toBeNull();
      }

      const nonOptionsAllowed = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/keys", {
          method: "GET",
          headers: { Origin: "https://waitforgit.dev" },
        }),
        multiConsoleEnv,
      );
      expect(nonOptionsAllowed.status).toBe(401);
      expect(nonOptionsAllowed.headers.get("Vary")).toBe("Origin");
      expect(nonOptionsAllowed.headers.get("Access-Control-Allow-Origin")).toBe(
        "https://waitforgit.dev",
      );
      expect(nonOptionsAllowed.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(nonOptionsAllowed.headers.get("Referrer-Policy")).toBe("no-referrer");
      expect(nonOptionsAllowed.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");

      const nonOptionsDenied = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/keys", {
          method: "GET",
          headers: { Origin: "https://evil.example.com" },
        }),
        multiConsoleEnv,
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
      expect(callbackRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(callbackRes.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");
      expect(callbackRes.headers.get("Referrer-Policy")).toBe("no-referrer");
      expect(callbackRes.headers.get("X-Frame-Options")).toBe("DENY");
      expect(callbackRes.headers.get("Permissions-Policy")).toBe(
        "camera=(), microphone=(), geolocation=(), payment=()",
      );
      expect(callbackRes.headers.get("Cross-Origin-Resource-Policy")).toBe("same-origin");
      expect(callbackRes.headers.get("Cross-Origin-Opener-Policy")).toBeNull();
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
      expect(html).toContain('"mode":"popup"');
      expect(html).toContain("wfg:oauth-complete");
      expect(html).toContain("postMessage");
      expect(html).toContain("replaceState");
      expect(html).toContain("pagehide");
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
      expect(html).toContain("Done &#8212; hide credentials");
      expect(html).toContain('id="wfg-manifest-ready"');
      expect(html).toContain('id="wfg-manifest-cleared"');
      expect(html).toContain("replaceState");
      expect(html).toContain("pagehide");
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
      expect(loaded?.mode).toBe("popup");

      const ch2 = await createOAuthLoginChallenge({ nowMs: NOW_MS, mode: "redirect" });
      await store.set("sess-2", ch2, NOW_MS);
      const loadedRedirect = await store.get("sess-2", NOW_MS);
      expect(loadedRedirect?.mode).toBe("redirect");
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

  it("migrates legacy cp_oauth_challenges without mode column to default popup and gates OAuth callback script on mode", async () => {
    const { sql, env, db } = createSqliteControlPlane();
    try {
      // Simulate legacy schema before mode column existed.
      db.exec("DROP TABLE IF EXISTS cp_oauth_challenges");
      db.exec(
        "CREATE TABLE cp_oauth_challenges (session_id TEXT PRIMARY KEY, state TEXT NOT NULL, code_verifier TEXT NOT NULL, code_challenge TEXT NOT NULL, created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, return_origin TEXT)",
      );
      const legacy = await createOAuthLoginChallenge({ nowMs: NOW_MS });
      db.prepare(
        "INSERT INTO cp_oauth_challenges (session_id, state, code_verifier, code_challenge, created_at_ms, expires_at_ms, return_origin) VALUES (?, ?, ?, ?, ?, ?, ?)",
      ).run(
        "legacy-sess",
        legacy.state,
        legacy.codeVerifier,
        legacy.codeChallenge,
        legacy.createdAtMs,
        legacy.expiresAtMs,
        null,
      );

      const migratedStore = new SqlOAuthChallengeStore(sql);
      const loadedLegacy = await migratedStore.get("legacy-sess", NOW_MS);
      expect(loadedLegacy?.mode).toBe("popup");

      // Run mode=redirect end-to-end and execute OAUTH_COMPLETE_SCRIPT in VM.
      const workerFetch = createWorkerFetch({
        github: createFakeGitHubClient(),
        oauthCodeExchanger: async () => ({ ok: true, accessToken: TEST_GHU_TOKEN }),
        nowMs: () => NOW_MS,
      });
      const configuredEnv: Env = {
        ...env,
        GITHUB_CLIENT_SECRET: "test-client-secret",
      };
      const redirectStart = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/auth/github/start?mode=redirect"),
        configuredEnv,
      );
      expect(redirectStart.status).toBe(302);
      const redirectCookie = extractCookiePair(redirectStart.headers.get("Set-Cookie"));
      const redirectState =
        new URL(redirectStart.headers.get("Location") ?? "https://invalid.example").searchParams.get(
          "state",
        ) ?? "";

      const redirectCb = await workerFetch(
        new Request(
          `https://api.waitforgit.dev/v1/auth/github/callback?code=oauth_code_redir&state=${encodeURIComponent(redirectState)}`,
          {
            headers: { Accept: "text/html", Cookie: redirectCookie },
          },
        ),
        configuredEnv,
      );
      expect(redirectCb.status).toBe(200);
      const redirectHtml = await redirectCb.text();
      const jsonMatch = /<script id="wfg-oauth-result"[^>]*>([\s\S]*?)<\/script>/.exec(redirectHtml);
      const scriptMatch = /<script nonce="[0-9a-f]{32}">([\s\S]*?)<\/script>\s*<\/body>/.exec(
        redirectHtml,
      );
      expect(jsonMatch?.[1]).toBeDefined();
      expect(scriptMatch?.[1]).toBeDefined();
      expect(jsonMatch?.[1]).toContain('"mode":"redirect"');
      expect(jsonMatch?.[1]).not.toContain('"payload"');

      const postedMessages: unknown[] = [];
      const historyCalls: unknown[] = [];
      const runOAuthScript = (jsonText: string) => {
        let removed = false;
        const winListeners = new Map<string, (() => void)[]>();
        const dataNode = {
          textContent: jsonText,
          parentNode: {
            removeChild(): void {
              removed = true;
            },
          },
        };
        const keyNode = { textContent: "wfg_secret_value" };
        const banner = {
          removedHidden: false,
          classList: {
            remove(cls: string): void {
              if (cls === "hidden") banner.removedHidden = true;
            },
          },
        };
        const elements = new Map<string, Record<string, unknown>>([
          ["wfg-oauth-result", dataNode],
          ["wfg-machine-key", keyNode],
          ["wfg-popup-banner", banner],
        ]);
        vm.runInNewContext(scriptMatch?.[1] ?? "", {
          JSON,
          window: {
            opener: {
              postMessage(payload: unknown, targetOrigin: unknown): void {
                postedMessages.push({ payload, targetOrigin });
              },
            },
            history: {
              replaceState(state: unknown, title: unknown, url: unknown): void {
                historyCalls.push({ state, title, url });
              },
            },
            addEventListener(type: string, cb: () => void): void {
              const list = winListeners.get(type) ?? [];
              list.push(cb);
              winListeners.set(type, list);
            },
          },
          document: {
            getElementById(id: string): Record<string, unknown> | null {
              return elements.get(id) ?? null;
            },
          },
          navigator: {},
        });
        for (const cb of winListeners.get("pagehide") ?? []) {
          cb();
        }
        return { removed, keyTextAfterPagehide: keyNode.textContent, bannerShown: banner.removedHidden };
      };

      const redirectRun = runOAuthScript(jsonMatch?.[1] ?? "{}");
      expect(redirectRun.removed).toBe(true);
      expect(redirectRun.keyTextAfterPagehide).toBe("");
      expect(redirectRun.bannerShown).toBe(false);
      expect(postedMessages).toHaveLength(0);
      expect(historyCalls).toEqual([{ state: null, title: "", url: "/v1/auth/github/callback" }]);

      const popupRun = runOAuthScript(
        JSON.stringify({
          mode: "popup",
          targetOrigin: "https://waitforgit.dev",
          payload: { type: "wfg:oauth-complete", machineKey: "wfg_abc" },
        }),
      );
      expect(popupRun.removed).toBe(true);
      expect(popupRun.bannerShown).toBe(true);
      expect(popupRun.keyTextAfterPagehide).toBe("");
      expect(postedMessages).toHaveLength(1);
    } finally {
      db.close();
    }
  });

  it("enforces 9-permission allowlist, DOM/history scrub, clear button, and pagehide scrub in MANIFEST_CONVERSION_SCRIPT", async () => {
    const { env, db } = createSqliteControlPlane();
    try {
      const workerFetch = createWorkerFetch({ nowMs: () => NOW_MS });
      const res = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/auth/github/callback?code=manifest_code_12345", {
          headers: { Accept: "text/html" },
        }),
        env,
      );
      const html = await res.text();
      const jsonMatch = /<script id="wfg-manifest-data"[^>]*>([\s\S]*?)<\/script>/.exec(html);
      const scriptMatch = /<script nonce="[0-9a-f]{32}">([\s\S]*?)<\/script>\s*<\/body>/.exec(html);
      expect(jsonMatch?.[1]).toBeDefined();
      expect(scriptMatch?.[1]).toBeDefined();

      const createFakeNode = (initialText = "") => {
        const classes = new Set<string>();
        const listeners = new Map<string, (() => void)[]>();
        const children: unknown[] = [];
        const parentHolder: { parentNode: { removeChild(): void } | null } = {
          parentNode: null,
        };
        return {
          textContent: initialText,
          className: "",
          disabled: false,
          type: "",
          children,
          get parentNode(): { removeChild(): void } | null {
            return parentHolder.parentNode;
          },
          set parentNode(next: { removeChild(): void } | null) {
            parentHolder.parentNode = next;
          },
          classList: {
            add(cls: string): void {
              classes.add(cls);
            },
            remove(cls: string): void {
              classes.delete(cls);
            },
            contains(cls: string): boolean {
              return classes.has(cls);
            },
          },
          appendChild(child: unknown): void {
            children.push(child);
          },
          addEventListener(type: string, cb: () => void): void {
            const list = listeners.get(type) ?? [];
            list.push(cb);
            listeners.set(type, list);
          },
          async click(): Promise<void> {
            for (const cb of listeners.get("click") ?? []) {
              cb();
            }
            await new Promise((resolve) => setTimeout(resolve, 10));
          },
        };
      };

      const runWithPermissions = async (permissions: Record<string, string>) => {
        let removedDataNode = false;
        const historyCalls: unknown[] = [];
        const winListeners = new Map<string, (() => void)[]>();
        const dataNode = createFakeNode(jsonMatch?.[1] ?? "{}");
        dataNode.parentNode = {
          removeChild(): void {
            removedDataNode = true;
          },
        };
        const convertBtn = createFakeNode();
        const statusEl = createFakeNode();
        statusEl.classList.add("hidden");
        const resultCard = createFakeNode();
        resultCard.classList.add("hidden");
        const readyEl = createFakeNode();
        const fieldsEl = createFakeNode();
        const commandsEl = createFakeNode();
        const clearBtn = createFakeNode();
        const clearedEl = createFakeNode();
        clearedEl.classList.add("hidden");

        const els = new Map<string, ReturnType<typeof createFakeNode>>([
          ["wfg-manifest-data", dataNode],
          ["wfg-convert-btn", convertBtn],
          ["wfg-manifest-status", statusEl],
          ["wfg-manifest-result", resultCard],
          ["wfg-manifest-ready", readyEl],
          ["wfg-manifest-fields", fieldsEl],
          ["wfg-manifest-commands", commandsEl],
          ["wfg-manifest-clear-btn", clearBtn],
          ["wfg-manifest-cleared", clearedEl],
        ]);

        vm.runInNewContext(scriptMatch?.[1] ?? "", {
          JSON,
          Object,
          Array,
          Error,
          String,
          RegExp,
          encodeURIComponent,
          fetch: async () => ({
            ok: true,
            status: 201,
            json: async () => ({
              client_id: "Iv1.testclientid1234",
              webhook_secret: "whsec_test_1234",
              pem: "-----BEGIN RSA PRIVATE KEY-----\ntest\n-----END RSA PRIVATE KEY-----",
              permissions,
            }),
          }),
          window: {
            history: {
              replaceState(state: unknown, title: unknown, url: unknown): void {
                historyCalls.push({ state, title, url });
              },
            },
            setTimeout: () => 0,
            addEventListener(type: string, cb: () => void): void {
              const list = winListeners.get(type) ?? [];
              list.push(cb);
              winListeners.set(type, list);
            },
          },
          document: {
            getElementById(id: string) {
              return els.get(id) ?? null;
            },
            createElement() {
              return createFakeNode();
            },
          },
          navigator: {},
        });

        expect(removedDataNode).toBe(true);
        expect(historyCalls).toEqual([{ state: null, title: "", url: "/v1/auth/github/callback" }]);

        await convertBtn.click();
        return {
          statusText: statusEl.textContent,
          statusClass: statusEl.className,
          fieldsCount: fieldsEl.children.length,
          readyHidden: readyEl.classList.contains("hidden"),
          clearedHidden: clearedEl.classList.contains("hidden"),
          clearBtn,
          readyEl,
          clearedEl,
          fieldsEl,
          commandsEl,
          statusEl,
          firePagehide(): void {
            for (const cb of winListeners.get("pagehide") ?? []) {
              cb();
            }
          },
        };
      };

      const unexpectedPerm = await runWithPermissions({
        ...SOVEREIGN_APP_PERMISSIONS,
        administration: "read",
      });
      expect(unexpectedPerm.statusText).toContain("unexpected permission administration");
      expect(unexpectedPerm.fieldsCount).toBe(0);

      const nonReadPerm = await runWithPermissions({
        ...SOVEREIGN_APP_PERMISSIONS,
        pull_requests: "write",
      });
      expect(nonReadPerm.statusText).toContain("non-read permission pull_requests");
      expect(nonReadPerm.fieldsCount).toBe(0);

      const contentsPerm = await runWithPermissions({
        ...SOVEREIGN_APP_PERMISSIONS,
        contents: "read",
      });
      expect(contentsPerm.statusText).toContain("contents permission");
      expect(contentsPerm.fieldsCount).toBe(0);

      const okRun = await runWithPermissions({ ...SOVEREIGN_APP_PERMISSIONS });
      expect(okRun.fieldsCount).toBe(3);
      expect(okRun.readyHidden).toBe(false);
      expect(okRun.clearedHidden).toBe(true);

      await okRun.clearBtn.click();
      expect(okRun.fieldsEl.textContent).toBe("");
      expect(okRun.commandsEl.textContent).toBe("");
      expect(okRun.readyEl.classList.contains("hidden")).toBe(true);
      expect(okRun.clearedEl.classList.contains("hidden")).toBe(false);
      expect(okRun.clearedEl.textContent).toBe("Credentials cleared from this page.");
      expect(okRun.statusEl.classList.contains("hidden")).toBe(true);

      const pagehideRun = await runWithPermissions({ ...SOVEREIGN_APP_PERMISSIONS });
      expect(pagehideRun.fieldsCount).toBe(3);
      pagehideRun.firePagehide();
      expect(pagehideRun.fieldsEl.textContent).toBe("");
      expect(pagehideRun.commandsEl.textContent).toBe("");
      expect(pagehideRun.readyEl.classList.contains("hidden")).toBe(true);
      expect(pagehideRun.clearedEl.classList.contains("hidden")).toBe(false);

      // In-flight conversion must not render credentials if pagehide fires before fetch resolves.
      const fetchGate: { release: (() => void) | null } = { release: null };
      const pendingFetchPromise = new Promise<void>((resolve) => {
        fetchGate.release = resolve;
      });
      const raceListeners = new Map<string, (() => void)[]>();
      const raceDataNode = createFakeNode(jsonMatch?.[1] ?? "{}");
      raceDataNode.parentNode = { removeChild(): void {} };
      const raceConvertBtn = createFakeNode();
      const raceStatusEl = createFakeNode();
      raceStatusEl.classList.add("hidden");
      const raceResultCard = createFakeNode();
      raceResultCard.classList.add("hidden");
      const raceReadyEl = createFakeNode();
      const raceFieldsEl = createFakeNode();
      const raceCommandsEl = createFakeNode();
      const raceClearBtn = createFakeNode();
      const raceClearedEl = createFakeNode();
      raceClearedEl.classList.add("hidden");
      const raceEls = new Map<string, ReturnType<typeof createFakeNode>>([
        ["wfg-manifest-data", raceDataNode],
        ["wfg-convert-btn", raceConvertBtn],
        ["wfg-manifest-status", raceStatusEl],
        ["wfg-manifest-result", raceResultCard],
        ["wfg-manifest-ready", raceReadyEl],
        ["wfg-manifest-fields", raceFieldsEl],
        ["wfg-manifest-commands", raceCommandsEl],
        ["wfg-manifest-clear-btn", raceClearBtn],
        ["wfg-manifest-cleared", raceClearedEl],
      ]);
      vm.runInNewContext(scriptMatch?.[1] ?? "", {
        JSON,
        Object,
        Array,
        Error,
        String,
        RegExp,
        encodeURIComponent,
        fetch: async () => {
          await pendingFetchPromise;
          return {
            ok: true,
            status: 201,
            json: async () => ({
              client_id: "Iv1.testclientid1234",
              webhook_secret: "whsec_test_1234",
              pem: "-----BEGIN RSA PRIVATE KEY-----\ntest\n-----END RSA PRIVATE KEY-----",
              permissions: { ...SOVEREIGN_APP_PERMISSIONS },
            }),
          };
        },
        window: {
          history: { replaceState(): void {} },
          setTimeout: () => 0,
          addEventListener(type: string, cb: () => void): void {
            const list = raceListeners.get(type) ?? [];
            list.push(cb);
            raceListeners.set(type, list);
          },
        },
        document: {
          getElementById(id: string) {
            return raceEls.get(id) ?? null;
          },
          createElement() {
            return createFakeNode();
          },
        },
        navigator: {},
      });
      const clickPromise = raceConvertBtn.click();
      for (const cb of raceListeners.get("pagehide") ?? []) {
        cb();
      }
      if (fetchGate.release !== null) {
        fetchGate.release();
      }
      await clickPromise;
      await new Promise((resolve) => setTimeout(resolve, 10));
      expect(raceFieldsEl.children.length).toBe(0);
      expect(raceFieldsEl.textContent).toBe("");
      expect(raceResultCard.classList.contains("hidden")).toBe(true);
    } finally {
      db.close();
    }
  });

  it("fails closed on callback and non-OPTIONS CORS when CONSOLE_ORIGIN is invalid", async () => {
    const { env, db } = createSqliteControlPlane();
    try {
      let exchangeCalls = 0;
      const workerFetch = createWorkerFetch({
        github: createFakeGitHubClient(),
        oauthCodeExchanger: async () => {
          exchangeCalls += 1;
          return { ok: true, accessToken: TEST_GHU_TOKEN };
        },
        nowMs: () => NOW_MS,
      });

      const validEnv: Env = { ...env, GITHUB_CLIENT_SECRET: "test-client-secret" };
      const startRes = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/auth/github/start?mode=popup"),
        validEnv,
      );
      expect(startRes.status).toBe(302);
      const cookiePair = extractCookiePair(startRes.headers.get("Set-Cookie"));
      const state =
        new URL(startRes.headers.get("Location") ?? "https://invalid.example").searchParams.get(
          "state",
        ) ?? "";

      const invalidEnv: Env = {
        ...validEnv,
        CONSOLE_ORIGIN: "https://console.example.dev,http://bad.example.com",
      };

      const nonOptionsRes = await workerFetch(
        new Request("https://api.waitforgit.dev/v1/keys", {
          method: "GET",
          headers: { Origin: "https://waitforgit.dev" },
        }),
        invalidEnv,
      );
      expect(nonOptionsRes.status).toBe(401);
      expect(nonOptionsRes.headers.get("Access-Control-Allow-Origin")).toBeNull();

      const cbRes = await workerFetch(
        new Request(
          `https://api.waitforgit.dev/v1/auth/github/callback?code=oauth_code_123&state=${encodeURIComponent(state)}`,
          {
            headers: { Accept: "text/html", Cookie: cookiePair },
          },
        ),
        invalidEnv,
      );
      expect(cbRes.status).toBe(503);
      expect(cbRes.headers.get("Set-Cookie")).toContain("Max-Age=0");
      expect(exchangeCalls).toBe(0);
    } finally {
      db.close();
    }
  });
});
