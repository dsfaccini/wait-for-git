import { beforeEach, describe, expect, it } from "vitest";
import {
  CF_ACCESS_JWT_HEADER,
  InMemoryMachineKeyStore,
  MAX_AUTH_EXCHANGE_BODY_BYTES,
  MAX_UNNARROWED_INSTALLATIONS,
  SOVEREIGN_APP_EVENTS,
  SOVEREIGN_APP_PERMISSIONS,
  base64UrlToBytes,
  buildGitHubAuthorizeUrl,
  buildSovereignAppManifest,
  bytesToBase64Url,
  canSubscribeRepo,
  clearAccessJwksCache,
  constantTimeEqual,
  convertAppManifestCode,
  createOAuthLoginChallenge,
  handleAuthExchange,
  isForbiddenHost,
  mintMachineKey,
  parseBearerMachineKey,
  requireCloudflareAccessJwt,
  rsaModulusBitLength,
  sha256Hex,
  utf8ToBytes,
  verifyCloudflareAccessJwt,
  verifyMachineKey,
  verifyOAuthCallback,
  verifyPkceVerifier,
} from "./index.js";
import type { AccessJwk, GitHubAuthClient } from "./index.js";

const NOW_ISO = "2026-12-26T12:00:00.000Z";
const NOW_MS = Date.parse(NOW_ISO);
const NOW_SEC = Math.floor(NOW_MS / 1000);
const TEST_ISSUER = "https://example-team.cloudflareaccess.com";
const TEST_AUDIENCE = "0123456789abcdef0123456789abcdef";

function toPublicAccessJwk(
  raw: JsonWebKey,
  kid: string,
  alg?: string,
  extra?: Partial<Pick<AccessJwk, "use" | "key_ops">>,
): AccessJwk {
  if (raw.kty === "RSA" && raw.n !== undefined && raw.e !== undefined) {
    return {
      kty: "RSA",
      kid,
      use: extra?.use ?? "sig",
      n: raw.n,
      e: raw.e,
      ...(alg !== undefined ? { alg } : {}),
      ...(extra?.key_ops !== undefined ? { key_ops: extra.key_ops } : {}),
    };
  }
  if (
    raw.kty === "EC" &&
    raw.crv !== undefined &&
    raw.x !== undefined &&
    raw.y !== undefined
  ) {
    return {
      kty: "EC",
      kid,
      use: extra?.use ?? "sig",
      crv: raw.crv,
      x: raw.x,
      y: raw.y,
      ...(alg !== undefined ? { alg } : {}),
      ...(extra?.key_ops !== undefined ? { key_ops: extra.key_ops } : {}),
    };
  }
  throw new Error("Unexpected exported key type in test");
}

function encodeJsonBase64Url(value: unknown): string {
  return bytesToBase64Url(utf8ToBytes(JSON.stringify(value)));
}

async function signTestJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
  signAlgorithm: AlgorithmIdentifier | EcdsaParams,
): Promise<string> {
  const headerSegment = encodeJsonBase64Url(header);
  const payloadSegment = encodeJsonBase64Url(payload);
  const signingInput = utf8ToBytes(`${headerSegment}.${payloadSegment}`);
  const signature = await crypto.subtle.sign(signAlgorithm, privateKey, signingInput);
  const signatureSegment = bytesToBase64Url(new Uint8Array(signature));
  return `${headerSegment}.${payloadSegment}.${signatureSegment}`;
}

function jsonExchangeRequest(body: unknown, extraHeaders?: Record<string, string>): Request {
  return new Request("https://waitforgit.dev/v1/auth/exchange", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...extraHeaders,
    },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

describe("Machine Keys and Base64URL helpers", () => {
  it("decodes canonical base64url and rejects non-canonical or malformed inputs", () => {
    const sample = new Uint8Array([0, 1, 2, 250, 251, 255]);
    const encoded = bytesToBase64Url(sample);
    expect(base64UrlToBytes(encoded)).toEqual(sample);
    expect(base64UrlToBytes("")).toBeNull();
    expect(base64UrlToBytes("a")).toBeNull();
    expect(base64UrlToBytes("abc=")).toBeNull();
    expect(base64UrlToBytes("ab cd")).toBeNull();
    expect(base64UrlToBytes("AB")).toBeNull();
  });

  it("mints 256-bit CSPRNG tokens and omits raw tokens from stored records", async () => {
    const minted = await mintMachineKey({
      ownerUserId: 42,
      ownerLogin: "octocat",
      allowedInstallations: [101, 101],
      allowedRepos: ["Owner/Repo", "owner/repo"],
      label: "dev-laptop",
      nowIso: NOW_ISO,
    });

    expect(minted.token).toMatch(/^wfg_[A-Za-z0-9_-]{43}$/);
    expect(minted.token.length).toBe(47);
    expect(minted.record.id).toMatch(/^mk_[A-Za-z0-9_-]{24}$/);
    expect(minted.record.prefix).toBe(minted.token.slice(0, 10));
    expect(minted.record.tokenHash).toBe(await sha256Hex(minted.token));
    expect(minted.record.allowedInstallations).toEqual([101]);
    expect(minted.record.allowedRepos).toEqual(["owner/repo"]);
    expect(minted.record.revoked).toBe(false);
    expect(minted.record.revokedAt).toBeNull();
    expect(minted.record.lastUsedAt).toBeNull();
    expect(JSON.stringify(minted.record)).not.toContain(minted.token);
  });

  it("compares strings in constant time across equal, mismatch, and varying lengths", () => {
    expect(constantTimeEqual("same-value", "same-value")).toBe(true);
    expect(constantTimeEqual("same-value", "same-valuf")).toBe(false);
    expect(constantTimeEqual("short", "short-extended")).toBe(false);
    expect(constantTimeEqual("extended-value", "ext")).toBe(false);
  });

  it("parses Bearer Machine Keys strictly and rejects uppercase WFG_ prefix", async () => {
    const { token } = await mintMachineKey({
      ownerUserId: 1,
      ownerLogin: "alice",
      allowedRepos: ["alice/demo"],
      label: "ci",
      nowIso: NOW_ISO,
    });

    expect(parseBearerMachineKey(`Bearer ${token}`)).toBe(token);
    expect(parseBearerMachineKey(`bearer ${token}`)).toBe(token);
    expect(parseBearerMachineKey(`Bearer WFG_${token.slice(4)}`)).toBeNull();
    expect(parseBearerMachineKey(null)).toBeNull();
    expect(parseBearerMachineKey(`Token ${token}`)).toBeNull();
    expect(parseBearerMachineKey(`Bearer  ${token}`)).toBeNull();
    expect(parseBearerMachineKey(` Bearer ${token}`)).toBeNull();
    expect(parseBearerMachineKey(`Bearer ${token} `)).toBeNull();
    expect(parseBearerMachineKey(`Bearer\t${token}`)).toBeNull();
    expect(parseBearerMachineKey("Bearer ghu_1234567890")).toBeNull();
    expect(parseBearerMachineKey(`Bearer ${token.slice(0, -1)}`)).toBeNull();
  });

  it("verifies active keys, cleans stale hash index on replace, and rejects revokedAt-only records", async () => {
    const store = new InMemoryMachineKeyStore();
    const minted = await mintMachineKey({
      ownerUserId: 7,
      ownerLogin: "builder",
      allowedRepos: ["acme/service"],
      label: "workstation",
      nowIso: NOW_ISO,
    });
    await store.put(minted.record);

    const missing = await verifyMachineKey(null, store);
    expect(missing).toEqual({ ok: false, reason: "missing_or_malformed" });

    const other = await mintMachineKey({
      ownerUserId: 7,
      ownerLogin: "builder",
      allowedRepos: ["acme/service"],
      label: "other",
      nowIso: NOW_ISO,
    });
    const unknown = await verifyMachineKey(`Bearer ${other.token}`, store);
    expect(unknown).toEqual({ ok: false, reason: "unknown_key" });

    const usedIso = "2026-12-26T12:05:00.000Z";
    const okResult = await verifyMachineKey(`Bearer ${minted.token}`, store, usedIso);
    expect(okResult.ok).toBe(true);
    if (okResult.ok) {
      expect(okResult.record.lastUsedAt).toBe(usedIso);
    }

    const oldHash = minted.record.tokenHash;
    const replacementHash = await sha256Hex("replacement-hash-source");
    await store.put({ ...minted.record, tokenHash: replacementHash });
    expect(await store.findByHash(oldHash)).toBeNull();
    expect(await store.findByHash(replacementHash)).not.toBeNull();

    const partialRevoked = await mintMachineKey({
      ownerUserId: 7,
      ownerLogin: "builder",
      allowedRepos: ["acme/service"],
      label: "partial-revoke",
      nowIso: NOW_ISO,
    });
    await store.put({ ...partialRevoked.record, revoked: false, revokedAt: NOW_ISO });
    expect(await verifyMachineKey(`Bearer ${partialRevoked.token}`, store)).toEqual({
      ok: false,
      reason: "revoked",
    });

    const revoked = await store.revoke(minted.record.id, 7, "2026-12-26T12:10:00.000Z");
    expect(revoked?.revoked).toBe(true);
  });

  it("coalesces touchLastUsed writes within a 15-minute interval", async () => {
    const baseStore = new InMemoryMachineKeyStore();
    const touches: string[] = [];
    const spyingStore = {
      put: (r: Parameters<typeof baseStore.put>[0]) => baseStore.put(r),
      findByHash: (h: string) => baseStore.findByHash(h),
      listByOwner: (o: number) => baseStore.listByOwner(o),
      revoke: (id: string, o: number, at: string) => baseStore.revoke(id, o, at),
      touchLastUsed: async (id: string, lastUsedAt: string) => {
        touches.push(lastUsedAt);
        await baseStore.touchLastUsed(id, lastUsedAt);
      },
    };
    const minted = await mintMachineKey({
      ownerUserId: 12,
      ownerLogin: "coalesce",
      allowedRepos: ["acme/service"],
      label: "coalesce-key",
      nowIso: NOW_ISO,
    });
    await spyingStore.put(minted.record);

    const t0 = "2026-12-26T12:00:00.000Z";
    const t5m = "2026-12-26T12:05:00.000Z";
    const t14m59s = "2026-12-26T12:14:59.000Z";
    const t15m = "2026-12-26T12:15:00.000Z";
    const tBackwards = "2026-12-26T12:10:00.000Z";

    expect((await verifyMachineKey(`Bearer ${minted.token}`, spyingStore, t0)).ok).toBe(true);
    expect(touches).toEqual([t0]);

    const skipped5m = await verifyMachineKey(`Bearer ${minted.token}`, spyingStore, t5m);
    expect(skipped5m.ok).toBe(true);
    if (skipped5m.ok) {
      expect(skipped5m.record.lastUsedAt).toBe(t0);
    }
    expect(touches).toEqual([t0]);

    expect((await verifyMachineKey(`Bearer ${minted.token}`, spyingStore, t14m59s)).ok).toBe(true);
    expect(touches).toEqual([t0]);

    const touched15m = await verifyMachineKey(`Bearer ${minted.token}`, spyingStore, t15m);
    expect(touched15m.ok).toBe(true);
    if (touched15m.ok) {
      expect(touched15m.record.lastUsedAt).toBe(t15m);
    }
    expect(touches).toEqual([t0, t15m]);

    const backwardsRes = await verifyMachineKey(`Bearer ${minted.token}`, spyingStore, tBackwards);
    expect(backwardsRes.ok).toBe(true);
    if (backwardsRes.ok) {
      expect(backwardsRes.record.lastUsedAt).toBe(t15m);
    }
    expect(touches).toEqual([t0, t15m]);
  });

  it("enforces fail-closed repo, wildcard, and installationId checks in canSubscribeRepo", async () => {
    const repoOnly = (
      await mintMachineKey({
        ownerUserId: 1,
        ownerLogin: "u",
        allowedRepos: ["Acme/Web"],
        label: "repo-only",
        nowIso: NOW_ISO,
      })
    ).record;
    expect(canSubscribeRepo(repoOnly, { repo: "acme/web" })).toBe(true);
    expect(canSubscribeRepo(repoOnly, { repo: "ACME/WEB", installationId: 999 })).toBe(true);
    expect(canSubscribeRepo(repoOnly, { repo: "acme/api" })).toBe(false);
    expect(canSubscribeRepo(repoOnly, { repo: "acme/*" })).toBe(false);
    expect(canSubscribeRepo(repoOnly, { repo: "*/*" })).toBe(false);
    expect(canSubscribeRepo(repoOnly, { repo: "bad/../repo" })).toBe(false);
    expect(canSubscribeRepo(repoOnly, { repo: "acme/web", installationId: 0 })).toBe(false);
    expect(canSubscribeRepo(repoOnly, { repo: "acme/web", installationId: -1 })).toBe(false);
    expect(canSubscribeRepo(repoOnly, { repo: "acme/web", installationId: 1.5 })).toBe(false);
    expect(canSubscribeRepo(repoOnly, { repo: "acme/web", installationId: Number.NaN })).toBe(
      false,
    );

    const installationOnly = (
      await mintMachineKey({
        ownerUserId: 1,
        ownerLogin: "u",
        allowedInstallations: [55],
        label: "inst-only",
        nowIso: NOW_ISO,
      })
    ).record;
    expect(canSubscribeRepo(installationOnly, { repo: "acme/service", installationId: 55 })).toBe(
      true,
    );
    expect(canSubscribeRepo(installationOnly, { repo: "acme/other" })).toBe(false);
    expect(canSubscribeRepo(installationOnly, { repo: "acme/other", installationId: 56 })).toBe(
      false,
    );

    const combined = (
      await mintMachineKey({
        ownerUserId: 1,
        ownerLogin: "u",
        allowedInstallations: [55],
        allowedRepos: ["acme/web"],
        label: "combined",
        nowIso: NOW_ISO,
      })
    ).record;
    expect(canSubscribeRepo(combined, { repo: "acme/web", installationId: 55 })).toBe(true);
    expect(canSubscribeRepo(combined, { repo: "acme/web" })).toBe(false);
    expect(canSubscribeRepo(combined, { repo: "acme/web", installationId: 56 })).toBe(false);
    expect(canSubscribeRepo(combined, { repo: "acme/api", installationId: 55 })).toBe(false);

    const empty = (
      await mintMachineKey({
        ownerUserId: 1,
        ownerLogin: "u",
        label: "empty",
        nowIso: NOW_ISO,
      })
    ).record;
    expect(canSubscribeRepo(empty, { repo: "acme/web", installationId: 55 })).toBe(false);

    const revoked = { ...combined, revoked: true, revokedAt: NOW_ISO };
    expect(canSubscribeRepo(revoked, { repo: "acme/web", installationId: 55 })).toBe(false);
  });
});

describe("GitHub OAuth Device Flow and /v1/auth/exchange", () => {
  it("supports PKCE S256 round-trips and validates authorize URL and callback state strictly", async () => {
    const challenge = await createOAuthLoginChallenge({ nowMs: NOW_MS });
    expect(
      await verifyPkceVerifier({
        codeVerifier: challenge.codeVerifier,
        expectedCodeChallenge: challenge.codeChallenge,
      }),
    ).toBe(true);
    const mutatedVerifier = `${challenge.codeVerifier.slice(0, -1)}${challenge.codeVerifier.endsWith("A") ? "B" : "A"}`;
    expect(
      await verifyPkceVerifier({
        codeVerifier: mutatedVerifier,
        expectedCodeChallenge: challenge.codeChallenge,
      }),
    ).toBe(false);

    const authUrl = new URL(
      buildGitHubAuthorizeUrl({
        clientId: "Iv1.testclient",
        redirectUri: "https://waitforgit.dev/v1/auth/github/callback",
        state: challenge.state,
        codeChallenge: challenge.codeChallenge,
      }),
    );
    expect(authUrl.origin).toBe("https://github.com");
    expect(authUrl.pathname).toBe("/login/oauth/authorize");
    expect(authUrl.searchParams.get("response_type")).toBe("code");
    expect(authUrl.searchParams.get("code_challenge_method")).toBe("S256");
    expect(authUrl.searchParams.get("state")).toBe(challenge.state);

    const badRedirects = [
      "http://waitforgit.dev/v1/auth/github/callback",
      "https://user:pass@waitforgit.dev/callback",
      "https://waitforgit.dev/callback#frag",
      "https://waitforgit.dev/callback?x=1",
      "https://waitforgit.dev:8443/callback",
      "https://localhost/callback",
      "https://127.0.0.1/callback",
    ];
    for (const redirectUri of badRedirects) {
      expect(() =>
        buildGitHubAuthorizeUrl({
          clientId: "Iv1.testclient",
          redirectUri,
          state: challenge.state,
          codeChallenge: challenge.codeChallenge,
        }),
      ).toThrow();
    }

    expect(
      verifyOAuthCallback({
        challenge,
        receivedState: challenge.state,
        nowMs: NOW_MS + 1000,
      }),
    ).toEqual({ ok: true });
    expect(
      verifyOAuthCallback({
        challenge,
        receivedState: challenge.state,
        nowMs: Number.NaN,
      }),
    ).toEqual({ ok: false, reason: "invalid_timestamp" });
    expect(
      verifyOAuthCallback({
        challenge,
        receivedState: null,
        nowMs: NOW_MS + 1000,
      }),
    ).toEqual({ ok: false, reason: "missing_state" });
    expect(
      verifyOAuthCallback({
        challenge,
        receivedState: "oversized-invalid-state-value-not-base64url-43",
        nowMs: NOW_MS + 1000,
      }),
    ).toEqual({ ok: false, reason: "state_mismatch" });
    const mutatedState = `${challenge.state.slice(0, -1)}${challenge.state.endsWith("Z") ? "Y" : "Z"}`;
    expect(
      verifyOAuthCallback({
        challenge,
        receivedState: mutatedState,
        nowMs: NOW_MS + 1000,
      }),
    ).toEqual({ ok: false, reason: "state_mismatch" });
    expect(
      verifyOAuthCallback({
        challenge,
        receivedState: challenge.state,
        nowMs: challenge.expiresAtMs,
      }),
    ).toEqual({ ok: false, reason: "expired" });

    await expect(createOAuthLoginChallenge({ ttlMs: 16 * 60 * 1000 })).rejects.toThrow();
  });

  it("hardens HTTP validation, narrows installations, and fails closed on truncation", async () => {
    const rawGitHubToken = "ghu_superSecretTestTokenValue123456";
    const store = new InMemoryMachineKeyStore();
    const multiOrgClient: GitHubAuthClient = {
      getAuthenticatedUser: async () => ({ id: 99, login: "octocat" }),
      listUserInstallations: async () => ({
        total_count: 2,
        installations: [
          { id: 500, account: { login: "acme" } },
          { id: 600, account: { login: "beta-org" } },
        ],
      }),
      listInstallationRepositories: async (_token, installationId) => {
        if (installationId === 500) {
          return {
            total_count: 2,
            repositories: [{ full_name: "acme/alpha" }, { full_name: "acme/beta" }],
          };
        }
        return {
          total_count: 1,
          repositories: [{ full_name: "beta-org/gamma" }],
        };
      },
    };

    const getResponse = await handleAuthExchange(
      new Request("https://waitforgit.dev/v1/auth/exchange", { method: "GET" }),
      { github: multiOrgClient, store, nowIso: NOW_ISO },
    );
    expect(getResponse.status).toBe(405);
    expect(getResponse.headers.get("Allow")).toBe("POST");

    const plainTextResponse = await handleAuthExchange(
      new Request("https://waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "text/plain" },
        body: JSON.stringify({ githubAccessToken: rawGitHubToken }),
      }),
      { github: multiOrgClient, store, nowIso: NOW_ISO },
    );
    expect(plainTextResponse.status).toBe(415);

    const badJsonResponse = await handleAuthExchange(
      jsonExchangeRequest("{not-valid-json"),
      { github: multiOrgClient, store, nowIso: NOW_ISO },
    );
    expect(badJsonResponse.status).toBe(400);

    const oversizedResponse = await handleAuthExchange(
      jsonExchangeRequest("x".repeat(MAX_AUTH_EXCHANGE_BODY_BYTES + 1)),
      { github: multiOrgClient, store, nowIso: NOW_ISO },
    );
    expect(oversizedResponse.status).toBe(413);

    const emptyRepos = await handleAuthExchange(
      jsonExchangeRequest({ githubAccessToken: rawGitHubToken, repos: [] }),
      { github: multiOrgClient, store, nowIso: NOW_ISO },
    );
    expect(emptyRepos.status).toBe(400);

    const emptyInstallations = await handleAuthExchange(
      jsonExchangeRequest({ githubAccessToken: rawGitHubToken, installationIds: [] }),
      { github: multiOrgClient, store, nowIso: NOW_ISO },
    );
    expect(emptyInstallations.status).toBe(400);

    const controlCharToken = await handleAuthExchange(
      jsonExchangeRequest({ githubAccessToken: "ghu_bad token\nwith-ctrl" }),
      { github: multiOrgClient, store, nowIso: NOW_ISO },
    );
    expect(controlCharToken.status).toBe(400);

    const okResponse = await handleAuthExchange(
      jsonExchangeRequest({
        githubAccessToken: rawGitHubToken,
        label: "agent-box",
        repos: ["Acme/Alpha"],
      }),
      { github: multiOrgClient, store, nowIso: NOW_ISO },
    );
    expect(okResponse.status).toBe(201);
    expect(okResponse.headers.get("Cache-Control")).toBe("no-store");
    expect(okResponse.headers.get("Pragma")).toBe("no-cache");

    const okText = await okResponse.text();
    expect(okText).not.toContain(rawGitHubToken);
    const storedRecords = await store.listByOwner(99);
    expect(storedRecords.length).toBe(1);
    expect(JSON.stringify(storedRecords)).not.toContain(rawGitHubToken);
    expect(storedRecords[0]?.allowedRepos).toEqual(["acme/alpha"]);
    expect(storedRecords[0]?.allowedInstallations).toEqual([500]);

    const charsetOk = await handleAuthExchange(
      jsonExchangeRequest(
        { githubAccessToken: rawGitHubToken, repos: ["beta-org/gamma"] },
        { "Content-Type": "application/json; charset=utf-8" },
      ),
      { github: multiOrgClient, store, nowIso: NOW_ISO },
    );
    expect(charsetOk.status).toBe(201);

    const escalatedRepo = await handleAuthExchange(
      jsonExchangeRequest({
        githubAccessToken: rawGitHubToken,
        repos: ["other-org/private-repo"],
      }),
      { github: multiOrgClient, store, nowIso: NOW_ISO },
    );
    expect(escalatedRepo.status).toBe(403);

    const escalatedInstallation = await handleAuthExchange(
      jsonExchangeRequest({
        githubAccessToken: rawGitHubToken,
        installationIds: [9999],
      }),
      { github: multiOrgClient, store, nowIso: NOW_ISO },
    );
    expect(escalatedInstallation.status).toBe(403);

    const truncatedInstallationsClient: GitHubAuthClient = {
      getAuthenticatedUser: async () => ({ id: 99, login: "octocat" }),
      listUserInstallations: async () => ({
        total_count: 10,
        installations: [{ id: 500 }],
      }),
      listInstallationRepositories: async () => ({ repositories: [] }),
    };
    const truncatedInstRes = await handleAuthExchange(
      jsonExchangeRequest({ githubAccessToken: rawGitHubToken }),
      { github: truncatedInstallationsClient, store, nowIso: NOW_ISO },
    );
    expect(truncatedInstRes.status).toBe(502);

    const truncatedReposClient: GitHubAuthClient = {
      getAuthenticatedUser: async () => ({ id: 99, login: "octocat" }),
      listUserInstallations: async () => ({ total_count: 1, installations: [{ id: 500 }] }),
      listInstallationRepositories: async () => ({
        total_count: 150,
        repositories: [{ full_name: "acme/alpha" }],
      }),
    };
    const truncatedReposRes = await handleAuthExchange(
      jsonExchangeRequest({ githubAccessToken: rawGitHubToken }),
      { github: truncatedReposClient, store, nowIso: NOW_ISO },
    );
    expect(truncatedReposRes.status).toBe(502);

    const tooManyClient: GitHubAuthClient = {
      getAuthenticatedUser: async () => ({ id: 99, login: "octocat" }),
      listUserInstallations: async () => ({
        total_count: MAX_UNNARROWED_INSTALLATIONS + 1,
        installations: Array.from({ length: MAX_UNNARROWED_INSTALLATIONS + 1 }, (_v, idx) => ({
          id: idx + 1,
        })),
      }),
      listInstallationRepositories: async () => ({ total_count: 0, repositories: [] }),
    };
    const tooManyRes = await handleAuthExchange(
      jsonExchangeRequest({ githubAccessToken: rawGitHubToken }),
      { github: tooManyClient, store, nowIso: NOW_ISO },
    );
    expect(tooManyRes.status).toBe(400);

    const leakingClient: GitHubAuthClient = {
      getAuthenticatedUser: async () => {
        throw new Error(`upstream failed for token ${rawGitHubToken}`);
      },
      listUserInstallations: async () => ({ installations: [] }),
      listInstallationRepositories: async () => ({ repositories: [] }),
    };
    const errorResponse = await handleAuthExchange(
      jsonExchangeRequest({ githubAccessToken: rawGitHubToken }),
      { github: leakingClient, store, nowIso: NOW_ISO },
    );
    expect(errorResponse.status).toBe(401);
    expect(await errorResponse.text()).not.toContain(rawGitHubToken);

    let globalChecks = 0;
    let ownerChecks = 0;
    let listInstallsCalls = 0;
    let listReposCalls = 0;
    const unauthBudgetClient: GitHubAuthClient = {
      getAuthenticatedUser: async () => {
        throw new Error("unauthorized");
      },
      listUserInstallations: async () => {
        listInstallsCalls += 1;
        return { total_count: 1, installations: [{ id: 500 }] };
      },
      listInstallationRepositories: async () => {
        listReposCalls += 1;
        return { total_count: 1, repositories: [{ full_name: "acme/alpha" }] };
      },
    };
    const badJsonBudgetRes = await handleAuthExchange(
      new Request("https://waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{bad-json",
      }),
      {
        github: unauthBudgetClient,
        store,
        nowIso: NOW_ISO,
        checkGlobalBudget: async () => {
          globalChecks += 1;
          return { allowed: true, retryAfterSeconds: 60 };
        },
        checkOwnerBudget: async () => {
          ownerChecks += 1;
          return { allowed: true, retryAfterSeconds: 60 };
        },
      },
    );
    expect(badJsonBudgetRes.status).toBe(400);
    const failedAuthBudgetRes = await handleAuthExchange(
      jsonExchangeRequest({ githubAccessToken: rawGitHubToken }),
      {
        github: unauthBudgetClient,
        store,
        nowIso: NOW_ISO,
        checkGlobalBudget: async () => {
          globalChecks += 1;
          return { allowed: true, retryAfterSeconds: 60 };
        },
        checkOwnerBudget: async () => {
          ownerChecks += 1;
          return { allowed: true, retryAfterSeconds: 60 };
        },
      },
    );
    expect(failedAuthBudgetRes.status).toBe(401);
    expect(globalChecks).toBe(0);
    expect(ownerChecks).toBe(0);
    expect(listInstallsCalls).toBe(0);
    expect(listReposCalls).toBe(0);

    const deniedBudgetRes = await handleAuthExchange(
      jsonExchangeRequest({
        githubAccessToken: rawGitHubToken,
        repos: ["acme/forbidden"],
      }),
      {
        github: {
          getAuthenticatedUser: async () => ({ id: 77, login: "budget-user" }),
          listUserInstallations: async () => {
            listInstallsCalls += 1;
            return { total_count: 1, installations: [{ id: 500 }] };
          },
          listInstallationRepositories: async () => {
            listReposCalls += 1;
            return { total_count: 1, repositories: [{ full_name: "acme/alpha" }] };
          },
        },
        store,
        nowIso: NOW_ISO,
        checkGlobalBudget: async () => {
          globalChecks += 1;
          return { allowed: true, retryAfterSeconds: 60 };
        },
        checkOwnerBudget: async (ownerId) => {
          expect(ownerId).toBe(77);
          ownerChecks += 1;
          return { allowed: true, retryAfterSeconds: 60 };
        },
      },
    );
    expect(deniedBudgetRes.status).toBe(403);
    expect(globalChecks).toBe(1);
    expect(ownerChecks).toBe(1);
    expect(listInstallsCalls).toBe(1);
    expect(listReposCalls).toBe(1);

    let fanoutInstalls = 0;
    let fanoutRepos = 0;
    const ownerLimitedRes = await handleAuthExchange(
      jsonExchangeRequest({ githubAccessToken: rawGitHubToken }),
      {
        github: {
          getAuthenticatedUser: async () => ({ id: 77, login: "budget-user" }),
          listUserInstallations: async () => {
            fanoutInstalls += 1;
            return { total_count: 1, installations: [{ id: 500 }] };
          },
          listInstallationRepositories: async () => {
            fanoutRepos += 1;
            return { total_count: 1, repositories: [{ full_name: "acme/alpha" }] };
          },
        },
        store,
        nowIso: NOW_ISO,
        checkOwnerBudget: async () => ({ allowed: false, retryAfterSeconds: 120 }),
      },
    );
    expect(ownerLimitedRes.status).toBe(429);
    expect(ownerLimitedRes.headers.get("Retry-After")).toBe("120");
    expect(fanoutInstalls).toBe(0);
    expect(fanoutRepos).toBe(0);

    expect(MAX_UNNARROWED_INSTALLATIONS).toBe(15);
    const sixteenInstalls = await handleAuthExchange(
      jsonExchangeRequest({
        githubAccessToken: rawGitHubToken,
        installationIds: Array.from({ length: 16 }, (_v, idx) => idx + 1),
      }),
      { github: multiOrgClient, store, nowIso: NOW_ISO },
    );
    expect(sixteenInstalls.status).toBe(400);

    const ownerBudgetDenied = await handleAuthExchange(
      jsonExchangeRequest({ githubAccessToken: rawGitHubToken, repos: ["Acme/Alpha"] }),
      {
        github: multiOrgClient,
        store,
        nowIso: NOW_ISO,
        checkOwnerBudget: async () => ({
          allowed: false,
          retryAfterSeconds: 120,
        }),
      },
    );
    expect(ownerBudgetDenied.status).toBe(429);
    expect(ownerBudgetDenied.headers.get("Retry-After")).toBe("120");
    expect(await ownerBudgetDenied.json()).toEqual({ error: "auth_exchange_rate_exceeded" });

    let fallbackGlobalCalls = 0;
    const ownerBeforeGlobal = await handleAuthExchange(
      jsonExchangeRequest({ githubAccessToken: rawGitHubToken, repos: ["Acme/Alpha"] }),
      {
        github: multiOrgClient,
        store,
        nowIso: NOW_ISO,
        checkOwnerBudget: async () => ({
          allowed: false,
          retryAfterSeconds: 90,
        }),
        checkGlobalBudget: async () => {
          fallbackGlobalCalls += 1;
          return { allowed: true, retryAfterSeconds: 90 };
        },
      },
    );
    expect(ownerBeforeGlobal.status).toBe(429);
    expect(fallbackGlobalCalls).toBe(0);

    const atomicGlobalDenied = await handleAuthExchange(
      jsonExchangeRequest({ githubAccessToken: rawGitHubToken, repos: ["Acme/Alpha"] }),
      {
        github: multiOrgClient,
        store,
        nowIso: NOW_ISO,
        admitAuthExchange: async () => ({
          allowed: false,
          reason: "global_budget_exceeded",
          retryAfterSeconds: 45,
        }),
      },
    );
    expect(atomicGlobalDenied.status).toBe(429);
    expect(atomicGlobalDenied.headers.get("Retry-After")).toBe("45");
    expect(await atomicGlobalDenied.json()).toEqual({ error: "global_daily_budget_exceeded" });
  });
});

describe("Sovereign App Manifest", () => {
  it("builds a minimal read-only manifest with zero contents or write permissions", () => {
    const manifest = buildSovereignAppManifest({
      gatewayOrigin: "https://wfg.example.dev",
    });

    expect(manifest.public).toBe(false);
    expect(manifest.url).toBe("https://wfg.example.dev");
    expect(manifest.hook_attributes).toEqual({
      url: "https://wfg.example.dev/webhooks/github",
      active: true,
    });
    expect(manifest.redirect_url).toBe("https://wfg.example.dev/v1/auth/github/callback");
    expect(manifest.default_permissions).toEqual(SOVEREIGN_APP_PERMISSIONS);
    expect(Object.keys(manifest.default_permissions)).toHaveLength(9);
    expect(manifest.default_permissions.merge_queues).toBe("read");
    expect(manifest.default_permissions.repository_advisories).toBe("read");
    expect("contents" in manifest.default_permissions).toBe(false);
    for (const level of Object.values(manifest.default_permissions)) {
      expect(level).toBe("read");
    }
    expect(manifest.default_events).toEqual(SOVEREIGN_APP_EVENTS);
    expect(manifest.default_events).toHaveLength(14);
    expect(manifest.default_events).not.toContain("release");
  });

  it("rejects SSRF hosts, trailing/leading dots, octal/hex IPv4, RFC 6890 ranges, IPv6, and ports", () => {
    const forbiddenHosts = [
      "localhost",
      "localhost.",
      "localhost..",
      "127.0.0.1..",
      ".example.com",
      "0177.0.0.1",
      "0x7f.0.0.1",
      "127.1",
      "100.64.0.1",
      "198.18.0.1",
      "192.0.2.1",
      "198.51.100.1",
      "203.0.113.1",
      "192.0.0.1",
      "[::]",
      "[fe80::1]",
      "[fc00::1]",
      "[::ffff:127.0.0.1]",
      "gateway.local",
      "service.internal",
      "metadata.google.internal",
      "2130706433",
    ];
    for (const host of forbiddenHosts) {
      expect(isForbiddenHost(host), `expected ${host} to be forbidden`).toBe(true);
    }

    const rejectedOrigins = [
      "http://wfg.example.dev",
      "https://wfg.example.dev:8443",
      "https://user:pass@wfg.example.dev",
      "https://wfg.example.dev/path",
      "https://wfg.example.dev?query=1",
      "https://wfg.example.dev#hash",
      "https://@api.example.com?#",
      "https://@api.example.com",
      "https://api.example.com?",
      "https://api.example.com#",
      "https://api.example.com\n",
      "https://\tapi.example.com",
      "https://api.example.com\\",
      "https://localhost.",
      "https://100.64.0.1",
      "https://198.18.0.1",
      "https://192.0.2.1",
      "https://[::]",
      "https://[fe80::1]",
      "https://[fc00::1]",
      "https://[::ffff:127.0.0.1]",
      "https://0177.0.0.1",
      "https://0x7f.0.0.1",
      "https://127.1",
    ];
    for (const origin of rejectedOrigins) {
      expect(() => buildSovereignAppManifest({ gatewayOrigin: origin })).toThrow();
    }

    const badRedirectPaths = ["//evil.com", "/\\evil.com", "/cb?x=1", "/cb#frag"];
    for (const redirectPath of badRedirectPaths) {
      expect(() =>
        buildSovereignAppManifest({
          gatewayOrigin: "https://wfg.example.dev",
          redirectPath,
        }),
      ).toThrow();
    }
  });

  it("enforces exact permission allowlist in manifest conversion responses", async () => {
    const validConversion = await convertAppManifestCode({
      code: "valid_code_123456",
      fetchImpl: async () =>
        Response.json({
          id: 1234,
          slug: "wfg-sovereign",
          name: "wfg-sovereign",
          owner: { login: "acme", id: 10 },
          client_id: "Iv1.abc",
          client_secret: "secret_value",
          webhook_secret: "webhook_value",
          pem: "pem-data",
          permissions: {
            checks: "read",
            metadata: "read",
          },
        }),
    });
    expect(validConversion.slug).toBe("wfg-sovereign");

    const disallowedPermissionSets: Record<string, string>[] = [
      {},
      { checks: "read", contents: "read" },
      { Contents: "read" },
      { single_file: "read" },
      { secrets: "read" },
      { organization_secrets: "read" },
      { pull_requests: "write" },
    ];
    for (const permissions of disallowedPermissionSets) {
      await expect(
        convertAppManifestCode({
          code: "valid_code_123456",
          fetchImpl: async () =>
            Response.json({
              id: 1234,
              slug: "wfg-bad",
              name: "wfg-bad",
              owner: { login: "acme" },
              client_id: "Iv1.abc",
              client_secret: "secret_value",
              webhook_secret: "webhook_value",
              pem: "pem-data",
              permissions,
            }),
        }),
      ).rejects.toThrow();
    }

    await expect(
      convertAppManifestCode({
        code: "bad",
        fetchImpl: async () => Response.json({}),
      }),
    ).rejects.toThrow();
  });
});

describe("Cloudflare Access JWT verification", () => {
  beforeEach(() => {
    clearAccessJwksCache();
  });

  it("verifies RS256 (RSA-3072), ES384 (P-384), and defaults allowLegacyEs256 to false", async () => {
    const rsa3072 = await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 3072,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
    const rsaJwk = toPublicAccessJwk(
      await crypto.subtle.exportKey("jwk", rsa3072.publicKey),
      "rsa-3072-kid",
      "RS256",
    );
    const rsaToken = await signTestJwt(
      { alg: "RS256", kid: "rsa-3072-kid", typ: "JWT" },
      {
        iss: `${TEST_ISSUER}/`,
        aud: [TEST_AUDIENCE],
        exp: NOW_SEC + 300,
        nbf: NOW_SEC - 10,
        iat: NOW_SEC - 10,
        sub: "user-1",
      },
      rsa3072.privateKey,
      { name: "RSASSA-PKCS1-v1_5" },
    );
    const rsaRes = await verifyCloudflareAccessJwt(rsaToken, {
      issuer: TEST_ISSUER,
      audience: TEST_AUDIENCE,
      jwks: { keys: [rsaJwk] },
      nowSec: NOW_SEC,
    });
    expect(rsaRes.ok).toBe(true);

    const p384 = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-384" },
      true,
      ["sign", "verify"],
    );
    const p384Jwk = toPublicAccessJwk(
      await crypto.subtle.exportKey("jwk", p384.publicKey),
      "ec-384-kid",
      "ES384",
    );
    const p384Token = await signTestJwt(
      { alg: "ES384", kid: "ec-384-kid", typ: "JWT" },
      { iss: TEST_ISSUER, aud: TEST_AUDIENCE, exp: NOW_SEC + 300, iat: NOW_SEC },
      p384.privateKey,
      { name: "ECDSA", hash: { name: "SHA-384" } },
    );
    expect(
      (
        await verifyCloudflareAccessJwt(p384Token, {
          issuer: TEST_ISSUER,
          audience: TEST_AUDIENCE,
          jwks: { keys: [p384Jwk] },
          nowSec: NOW_SEC,
        })
      ).ok,
    ).toBe(true);

    const p256 = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const p256Jwk = toPublicAccessJwk(
      await crypto.subtle.exportKey("jwk", p256.publicKey),
      "ec-256-kid",
      "ES256",
    );
    const p256Token = await signTestJwt(
      { alg: "ES256", kid: "ec-256-kid", typ: "JWT" },
      { iss: TEST_ISSUER, aud: TEST_AUDIENCE, exp: NOW_SEC + 300 },
      p256.privateKey,
      { name: "ECDSA", hash: { name: "SHA-256" } },
    );
    expect(
      await verifyCloudflareAccessJwt(p256Token, {
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE,
        jwks: { keys: [p256Jwk] },
        nowSec: NOW_SEC,
      }),
    ).toEqual({ ok: false, reason: "unsupported_alg" });

    expect(
      (
        await verifyCloudflareAccessJwt(p256Token, {
          issuer: TEST_ISSUER,
          audience: TEST_AUDIENCE,
          jwks: { keys: [p256Jwk] },
          nowSec: NOW_SEC,
          allowLegacyEs256: true,
        })
      ).ok,
    ).toBe(true);
  });

  it("enforces leading-zero RSA bit count, crit header, JWK constraints, duplicate kid, and signature-first order", async () => {
    const padded2048 = new Uint8Array(384);
    padded2048[128] = 0x80;
    expect(rsaModulusBitLength(bytesToBase64Url(padded2048))).toBe(2048);

    const p384 = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-384" },
      true,
      ["sign", "verify"],
    );
    const rawP384 = await crypto.subtle.exportKey("jwk", p384.publicKey);
    const encJwk = toPublicAccessJwk(rawP384, "dup-kid", "ES384", { use: "enc" });
    const badOpsJwk = toPublicAccessJwk(rawP384, "dup-kid", "ES384", { key_ops: ["encrypt"] });
    const sigJwk = toPublicAccessJwk(rawP384, "dup-kid", "ES384", {
      use: "sig",
      key_ops: ["verify"],
    });
    const wrongCurveJwk: AccessJwk = {
      ...sigJwk,
      kid: "wrong-curve",
      crv: "P-256",
    };

    const validToken = await signTestJwt(
      { alg: "ES384", kid: "dup-kid" },
      { iss: TEST_ISSUER, aud: TEST_AUDIENCE, exp: NOW_SEC + 300 },
      p384.privateKey,
      { name: "ECDSA", hash: { name: "SHA-384" } },
    );

    const dupResult = await verifyCloudflareAccessJwt(validToken, {
      issuer: TEST_ISSUER,
      audience: TEST_AUDIENCE,
      jwks: { keys: [encJwk, badOpsJwk, sigJwk] },
      nowSec: NOW_SEC,
    });
    expect(dupResult.ok).toBe(true);

    expect(
      await verifyCloudflareAccessJwt(validToken, {
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE,
        jwks: { keys: [encJwk] },
        nowSec: NOW_SEC,
      }),
    ).toEqual({ ok: false, reason: "invalid_jwk" });

    expect(
      await verifyCloudflareAccessJwt(validToken, {
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE,
        jwks: { keys: [badOpsJwk] },
        nowSec: NOW_SEC,
      }),
    ).toEqual({ ok: false, reason: "invalid_jwk" });

    const wrongCurveToken = await signTestJwt(
      { alg: "ES384", kid: "wrong-curve" },
      { iss: TEST_ISSUER, aud: TEST_AUDIENCE, exp: NOW_SEC + 300 },
      p384.privateKey,
      { name: "ECDSA", hash: { name: "SHA-384" } },
    );
    expect(
      await verifyCloudflareAccessJwt(wrongCurveToken, {
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE,
        jwks: { keys: [wrongCurveJwk] },
        nowSec: NOW_SEC,
      }),
    ).toEqual({ ok: false, reason: "invalid_jwk" });

    const critToken = await signTestJwt(
      { alg: "ES384", kid: "dup-kid", crit: ["exp"] },
      { iss: TEST_ISSUER, aud: TEST_AUDIENCE, exp: NOW_SEC + 300 },
      p384.privateKey,
      { name: "ECDSA", hash: { name: "SHA-384" } },
    );
    expect(
      await verifyCloudflareAccessJwt(critToken, {
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE,
        jwks: { keys: [sigJwk] },
        nowSec: NOW_SEC,
      }),
    ).toEqual({ ok: false, reason: "malformed_token" });

    for (const alg of ["none", "HS256", "EdDSA", "PS256"]) {
      const badAlgToken = `${encodeJsonBase64Url({ alg, kid: "dup-kid" })}.${encodeJsonBase64Url({
        iss: TEST_ISSUER,
        aud: TEST_AUDIENCE,
        exp: NOW_SEC + 300,
      })}.${bytesToBase64Url(utf8ToBytes("signature-bytes"))}`;
      expect(
        await verifyCloudflareAccessJwt(badAlgToken, {
          issuer: TEST_ISSUER,
          audience: TEST_AUDIENCE,
          jwks: { keys: [sigJwk] },
          nowSec: NOW_SEC,
        }),
      ).toEqual({ ok: false, reason: "unsupported_alg" });
    }

    const parts = validToken.split(".");
    const tamperedMalformedPayload = `${parts[0] ?? ""}.${bytesToBase64Url(
      utf8ToBytes("{not-json"),
    )}.${parts[2] ?? ""}`;
    expect(
      await verifyCloudflareAccessJwt(tamperedMalformedPayload, {
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE,
        jwks: { keys: [sigJwk] },
        nowSec: NOW_SEC,
      }),
    ).toEqual({ ok: false, reason: "invalid_signature" });

    const futureIatToken = await signTestJwt(
      { alg: "ES384", kid: "dup-kid" },
      { iss: TEST_ISSUER, aud: TEST_AUDIENCE, exp: NOW_SEC + 300, iat: NOW_SEC + 31 },
      p384.privateKey,
      { name: "ECDSA", hash: { name: "SHA-384" } },
    );
    expect(
      await verifyCloudflareAccessJwt(futureIatToken, {
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE,
        jwks: { keys: [sigJwk] },
        nowSec: NOW_SEC,
      }),
    ).toEqual({ ok: false, reason: "token_issued_in_future" });

    const boundaryExpiredToken = await signTestJwt(
      { alg: "ES384", kid: "dup-kid" },
      { iss: TEST_ISSUER, aud: TEST_AUDIENCE, exp: NOW_SEC - 30 },
      p384.privateKey,
      { name: "ECDSA", hash: { name: "SHA-384" } },
    );
    expect(
      await verifyCloudflareAccessJwt(boundaryExpiredToken, {
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE,
        jwks: { keys: [sigJwk] },
        nowSec: NOW_SEC,
        clockSkewSec: 30,
      }),
    ).toEqual({ ok: false, reason: "token_expired" });

    const boundaryValidToken = await signTestJwt(
      { alg: "ES384", kid: "dup-kid" },
      { iss: TEST_ISSUER, aud: TEST_AUDIENCE, exp: NOW_SEC - 29 },
      p384.privateKey,
      { name: "ECDSA", hash: { name: "SHA-384" } },
    );
    expect(
      (
        await verifyCloudflareAccessJwt(boundaryValidToken, {
          issuer: TEST_ISSUER,
          audience: TEST_AUDIENCE,
          jwks: { keys: [sigJwk] },
          nowSec: NOW_SEC,
          clockSkewSec: 30,
        })
      ).ok,
    ).toBe(true);

    await expect(
      verifyCloudflareAccessJwt(validToken, {
        issuer: "",
        audience: TEST_AUDIENCE,
        jwks: { keys: [sigJwk] },
        nowSec: NOW_SEC,
      }),
    ).rejects.toThrow();
    await expect(
      verifyCloudflareAccessJwt(validToken, {
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE,
        jwks: { keys: [sigJwk] },
        nowSec: Number.NaN,
      }),
    ).rejects.toThrow();
    await expect(
      verifyCloudflareAccessJwt(validToken, {
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE,
        jwks: { keys: [sigJwk] },
        nowSec: NOW_SEC,
        clockSkewSec: 61,
      }),
    ).rejects.toThrow();
    await expect(
      verifyCloudflareAccessJwt(validToken, {
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE,
        jwks: { keys: [sigJwk] },
        nowSec: NOW_SEC,
        minRsaModulusBits: Number.NaN,
      }),
    ).rejects.toThrow();

    for (const badJwksUrl of [
      "not-a-url",
      "http://example-team.cloudflareaccess.com/certs",
      "https://example-team.cloudflareaccess.com:8443/certs",
      "https://127.0.0.1/certs",
    ]) {
      const res = await requireCloudflareAccessJwt(
        new Request("https://waitforgit.dev/admin", {
          headers: { [CF_ACCESS_JWT_HEADER]: validToken },
        }),
        {
          issuer: TEST_ISSUER,
          audience: TEST_AUDIENCE,
          jwksUrl: badJwksUrl,
          nowSec: NOW_SEC,
        },
      );
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.response.status).toBe(403);
      }
    }
  });

  it("throttles repeated unknown-kid forced JWKS refreshes with a 30s cooldown", async () => {
    const key = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-384" },
      true,
      ["sign", "verify"],
    );
    const oldJwk = toPublicAccessJwk(
      await crypto.subtle.exportKey("jwk", key.publicKey),
      "cached-kid",
      "ES384",
    );
    const unknownToken1 = await signTestJwt(
      { alg: "ES384", kid: "missing-kid-1" },
      { iss: TEST_ISSUER, aud: TEST_AUDIENCE, exp: NOW_SEC + 300 },
      key.privateKey,
      { name: "ECDSA", hash: { name: "SHA-384" } },
    );
    const unknownToken2 = await signTestJwt(
      { alg: "ES384", kid: "missing-kid-2" },
      { iss: TEST_ISSUER, aud: TEST_AUDIENCE, exp: NOW_SEC + 300 },
      key.privateKey,
      { name: "ECDSA", hash: { name: "SHA-384" } },
    );

    let fetchCount = 0;
    const fetchImpl: typeof fetch = async () => {
      fetchCount += 1;
      return Response.json({ keys: [oldJwk] });
    };

    const jwksUrl = `${TEST_ISSUER}/cdn-cgi/access/certs`;
    const first = await verifyCloudflareAccessJwt(unknownToken1, {
      issuer: TEST_ISSUER,
      audience: TEST_AUDIENCE,
      jwksUrl,
      fetchImpl,
      nowSec: NOW_SEC,
    });
    expect(first).toEqual({ ok: false, reason: "unknown_kid" });
    expect(fetchCount).toBe(2);

    const second = await verifyCloudflareAccessJwt(unknownToken2, {
      issuer: TEST_ISSUER,
      audience: TEST_AUDIENCE,
      jwksUrl,
      fetchImpl,
      nowSec: NOW_SEC + 10,
    });
    expect(second).toEqual({ ok: false, reason: "unknown_kid" });
    expect(fetchCount).toBe(2);

    const afterCooldown = await verifyCloudflareAccessJwt(unknownToken2, {
      issuer: TEST_ISSUER,
      audience: TEST_AUDIENCE,
      jwksUrl,
      fetchImpl,
      nowSec: NOW_SEC + 31,
    });
    expect(afterCooldown).toEqual({ ok: false, reason: "unknown_kid" });
    expect(fetchCount).toBe(3);
  });

  it("uses redirect: manual and rejects 3xx/opaqueredirect in convertAppManifestCode and JWKS fetch", async () => {
    const manifestRedirects: (RequestRedirect | undefined)[] = [];
    let manifestCanceled = false;
    await expect(
      convertAppManifestCode({
        code: "valid_code_123456",
        fetchImpl: async (_input, init) => {
          manifestRedirects.push(init?.redirect);
          return new Response(
            new ReadableStream<Uint8Array>({
              cancel() {
                manifestCanceled = true;
              },
            }),
            { status: 302, headers: { Location: "https://evil.example/" } },
          );
        },
      }),
    ).rejects.toThrow("redirect response 302 rejected");
    expect(manifestRedirects[0]).toBe("manual");
    expect(manifestCanceled).toBe(true);

    let opaqueCanceled = false;
    const opaqueRes = new Response(
      new ReadableStream<Uint8Array>({
        cancel() {
          opaqueCanceled = true;
        },
      }),
      { status: 200 },
    );
    Object.defineProperty(opaqueRes, "type", { value: "opaqueredirect" });
    Object.defineProperty(opaqueRes, "status", { value: 0 });
    await expect(
      convertAppManifestCode({
        code: "valid_code_123456",
        fetchImpl: async (_input, init) => {
          manifestRedirects.push(init?.redirect);
          return opaqueRes;
        },
      }),
    ).rejects.toThrow("redirect response 0 rejected");
    expect(manifestRedirects[1]).toBe("manual");
    expect(opaqueCanceled).toBe(true);

    // Sovereign App manifest includes issues, deployment_protection_rule, and repository_advisory,
    // and excludes release by default (requiring post-creation Contents opt-in).
    for (const ev of ["issues", "deployment_protection_rule", "repository_advisory"]) {
      expect(SOVEREIGN_APP_EVENTS).toContain(ev);
    }
    expect(SOVEREIGN_APP_EVENTS).not.toContain("release");

    // JWKS fetch uses redirect: manual and rejects 3xx and opaqueredirect.
    const key = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-384" },
      true,
      ["sign", "verify"],
    );
    const token = await signTestJwt(
      { alg: "ES384", kid: "kid-redir" },
      { iss: TEST_ISSUER, aud: TEST_AUDIENCE, exp: NOW_SEC + 300 },
      key.privateKey,
      { name: "ECDSA", hash: { name: "SHA-384" } },
    );
    let jwksCanceled = false;
    const jwksRedirects: (RequestRedirect | undefined)[] = [];
    const jwksRes = await verifyCloudflareAccessJwt(token, {
      issuer: TEST_ISSUER,
      audience: TEST_AUDIENCE,
      jwksUrl: `${TEST_ISSUER}/cdn-cgi/access/certs`,
      fetchImpl: async (_input, init) => {
        jwksRedirects.push(init?.redirect);
        return new Response(
          new ReadableStream<Uint8Array>({
            cancel() {
              jwksCanceled = true;
            },
          }),
          { status: 302, headers: { Location: "https://evil.example/jwks" } },
        );
      },
      nowSec: NOW_SEC,
    });
    expect(jwksRes).toEqual({ ok: false, reason: "jwks_unavailable" });
    expect(jwksRedirects[0]).toBe("manual");
    expect(jwksCanceled).toBe(true);

    clearAccessJwksCache();
    let jwksOpaqueCanceled = false;
    const jwksOpaqueRes = new Response(
      new ReadableStream<Uint8Array>({
        cancel() {
          jwksOpaqueCanceled = true;
        },
      }),
      { status: 200 },
    );
    Object.defineProperty(jwksOpaqueRes, "type", { value: "opaqueredirect" });
    Object.defineProperty(jwksOpaqueRes, "status", { value: 0 });
    const jwksOpaqueOut = await verifyCloudflareAccessJwt(token, {
      issuer: TEST_ISSUER,
      audience: TEST_AUDIENCE,
      jwksUrl: `${TEST_ISSUER}/cdn-cgi/access/certs`,
      fetchImpl: async (_input, init) => {
        jwksRedirects.push(init?.redirect);
        return jwksOpaqueRes;
      },
      nowSec: NOW_SEC,
    });
    expect(jwksOpaqueOut).toEqual({ ok: false, reason: "jwks_unavailable" });
    expect(jwksRedirects[1]).toBe("manual");
    expect(jwksOpaqueCanceled).toBe(true);
  });
});
