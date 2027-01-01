import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createAdminFetch, type AdminEnv } from "./admin.js";
import {
  CF_ACCESS_JWT_HEADER,
  bytesToBase64Url,
  clearAccessJwksCache,
  utf8ToBytes,
  type AccessJwk,
  type AccessJwks,
} from "./auth/index.js";

const TEST_TEAM_DOMAIN = "example-team.cloudflareaccess.com";
const TEST_ISSUER = `https://${TEST_TEAM_DOMAIN}`;
const TEST_AUDIENCE = "0123456789abcdef0123456789abcdef";
const NOW_SEC = Math.floor(Date.parse("2026-12-26T12:00:00.000Z") / 1000);

function encodeJsonBase64Url(value: unknown): string {
  return bytesToBase64Url(utf8ToBytes(JSON.stringify(value)));
}

async function signJwt(
  privateKey: CryptoKey,
  kid: string,
  payload: Record<string, unknown>,
): Promise<string> {
  const headerSegment = encodeJsonBase64Url({ alg: "ES384", kid });
  const payloadSegment = encodeJsonBase64Url(payload);
  const input = utf8ToBytes(`${headerSegment}.${payloadSegment}`);
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: { name: "SHA-384" } },
    privateKey,
    input,
  );
  return `${headerSegment}.${payloadSegment}.${bytesToBase64Url(new Uint8Array(signature))}`;
}

function toPublicEcJwk(raw: JsonWebKey, kid: string): AccessJwk {
  if (
    raw.kty !== "EC" ||
    raw.crv === undefined ||
    raw.x === undefined ||
    raw.y === undefined
  ) {
    throw new Error("Expected EC public JWK");
  }
  return {
    kty: "EC",
    kid,
    use: "sig",
    alg: "ES384",
    crv: raw.crv,
    x: raw.x,
    y: raw.y,
  };
}

function toPublicRsaJwk(raw: JsonWebKey, kid: string): AccessJwk {
  if (raw.kty !== "RSA" || raw.n === undefined || raw.e === undefined) {
    throw new Error("Expected RSA public JWK");
  }
  return {
    kty: "RSA",
    kid,
    use: "sig",
    alg: "RS256",
    n: raw.n,
    e: raw.e,
  };
}

async function signRs256Jwt(
  privateKey: CryptoKey,
  kid: string,
  payload: Record<string, unknown>,
): Promise<string> {
  const headerSegment = encodeJsonBase64Url({ alg: "RS256", kid, typ: "JWT" });
  const payloadSegment = encodeJsonBase64Url(payload);
  const input = utf8ToBytes(`${headerSegment}.${payloadSegment}`);
  const signature = await crypto.subtle.sign(
    { name: "RSASSA-PKCS1-v1_5" },
    privateKey,
    input,
  );
  return `${headerSegment}.${payloadSegment}.${bytesToBase64Url(new Uint8Array(signature))}`;
}

describe("admin Worker fetch handler", () => {
  let privateKey: CryptoKey;
  let jwks: AccessJwks;
  const kid = "admin-test-kid-1";
  const validEnv: AdminEnv = {
    ACCESS_AUD: TEST_AUDIENCE,
    ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN,
  };

  beforeAll(async () => {
    const keyPair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-384" },
      true,
      ["sign", "verify"],
    );
    privateKey = keyPair.privateKey;
    const exported = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
    jwks = { keys: [toPublicEcJwk(exported, kid)] };
  });

  beforeEach(() => {
    clearAccessJwksCache();
  });

  it("returns 503 with no-store when ACCESS_AUD or ACCESS_TEAM_DOMAIN is missing or invalid", async () => {
    const handler = createAdminFetch({ jwks, nowSec: () => NOW_SEC });
    const badEnvs: readonly AdminEnv[] = [
      {},
      { ACCESS_AUD: "   ", ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN },
      { ACCESS_AUD: TEST_AUDIENCE, ACCESS_TEAM_DOMAIN: "" },
      { ACCESS_AUD: TEST_AUDIENCE, ACCESS_TEAM_DOMAIN: "not-access.example.com" },
      { ACCESS_AUD: TEST_AUDIENCE, ACCESS_TEAM_DOMAIN: "https://example-team.cloudflareaccess.com" },
    ];

    for (const env of badEnvs) {
      const response = await handler(
        new Request("https://admin.waitforgit.dev/healthz"),
        env,
      );
      expect(response.status).toBe(503);
      expect(response.headers.get("Cache-Control")).toBe("no-store");
      expect(response.headers.get("Cross-Origin-Opener-Policy")).toBe("same-origin");
      expect(response.headers.get("Cross-Origin-Resource-Policy")).toBe("same-origin");
      expect(await response.json()).toEqual({ error: "admin_access_not_configured" });
    }
  });

  it("returns 403 when Cf-Access-Jwt-Assertion is missing or invalid", async () => {
    const handler = createAdminFetch({ jwks, nowSec: () => NOW_SEC });

    const missingResponse = await handler(
      new Request("https://admin.waitforgit.dev/healthz"),
      validEnv,
    );
    expect(missingResponse.status).toBe(403);
    expect(missingResponse.headers.get("Cache-Control")).toBe("no-store");

    const wrongAudToken = await signJwt(privateKey, kid, {
      iss: TEST_ISSUER,
      aud: "wrong-audience",
      exp: NOW_SEC + 300,
    });
    const wrongAudResponse = await handler(
      new Request("https://admin.waitforgit.dev/v1/admin/session", {
        headers: { [CF_ACCESS_JWT_HEADER]: wrongAudToken },
      }),
      validEnv,
    );
    expect(wrongAudResponse.status).toBe(403);
    expect(wrongAudResponse.headers.get("Cache-Control")).toBe("no-store");

    const expiredToken = await signJwt(privateKey, kid, {
      iss: TEST_ISSUER,
      aud: TEST_AUDIENCE,
      exp: NOW_SEC - 120,
    });
    const expiredResponse = await handler(
      new Request("https://admin.waitforgit.dev/healthz", {
        headers: { [CF_ACCESS_JWT_HEADER]: expiredToken },
      }),
      validEnv,
    );
    expect(expiredResponse.status).toBe(403);
    expect(expiredResponse.headers.get("Cache-Control")).toBe("no-store");
  });

  it("serves /healthz and /v1/admin/session with a valid JWT and no-store headers", async () => {
    const handler = createAdminFetch({ jwks, nowSec: () => NOW_SEC });
    const token = await signJwt(privateKey, kid, {
      iss: TEST_ISSUER,
      aud: TEST_AUDIENCE,
      exp: NOW_SEC + 300,
      email: "operator@example.com",
      sub: "user-123",
    });

    const healthResponse = await handler(
      new Request("https://admin.waitforgit.dev/healthz", {
        headers: { [CF_ACCESS_JWT_HEADER]: token },
      }),
      validEnv,
    );
    expect(healthResponse.status).toBe(200);
    expect(healthResponse.headers.get("Cache-Control")).toBe("no-store");
    expect(healthResponse.headers.get("Cross-Origin-Opener-Policy")).toBe("same-origin");
    expect(healthResponse.headers.get("Cross-Origin-Resource-Policy")).toBe("same-origin");
    expect(await healthResponse.json()).toEqual({ status: "ok" });

    const sessionResponse = await handler(
      new Request("https://admin.waitforgit.dev/v1/admin/session", {
        headers: { [CF_ACCESS_JWT_HEADER]: token },
      }),
      validEnv,
    );
    expect(sessionResponse.status).toBe(200);
    expect(sessionResponse.headers.get("Cache-Control")).toBe("no-store");
    expect(await sessionResponse.json()).toEqual({
      ok: true,
      email: "operator@example.com",
      sub: "user-123",
      aud: TEST_AUDIENCE,
    });

    const minimalToken = await signJwt(privateKey, kid, {
      iss: TEST_ISSUER,
      aud: TEST_AUDIENCE,
      exp: NOW_SEC + 300,
    });
    const minimalSession = await handler(
      new Request("https://admin.waitforgit.dev/v1/admin/session", {
        headers: { [CF_ACCESS_JWT_HEADER]: minimalToken },
      }),
      {
        ACCESS_AUD: ` ${TEST_AUDIENCE} `,
        ACCESS_TEAM_DOMAIN: "EXAMPLE-TEAM.CLOUDFLAREACCESS.COM",
      },
    );
    expect(minimalSession.status).toBe(200);
    expect(await minimalSession.json()).toEqual({
      ok: true,
      email: null,
      sub: null,
      aud: TEST_AUDIENCE,
    });
  });

  it("returns 405 for unsupported methods and 404 for unknown or probe paths", async () => {
    const handler = createAdminFetch({ jwks, nowSec: () => NOW_SEC });
    const token = await signJwt(privateKey, kid, {
      iss: TEST_ISSUER,
      aud: TEST_AUDIENCE,
      exp: NOW_SEC + 300,
    });

    for (const path of ["/healthz", "/v1/admin/session"]) {
      const response = await handler(
        new Request(`https://admin.waitforgit.dev${path}`, {
          method: "POST",
          headers: { [CF_ACCESS_JWT_HEADER]: token },
        }),
        validEnv,
      );
      expect(response.status).toBe(405);
      expect(response.headers.get("Cache-Control")).toBe("no-store");
    }

    const rejectedPaths = [
      "/unknown",
      "/./healthz",
      "/./v1/admin/session",
      "/v1/admin/../healthz",
      "//healthz",
      "/v1/admin/%2e%2e/healthz",
      "/v1/admin/session%2fextra",
      "/v1/admin\\session",
    ];
    for (const path of rejectedPaths) {
      const request = new Request("https://admin.waitforgit.dev/healthz", {
        headers: { [CF_ACCESS_JWT_HEADER]: token },
      });
      Object.defineProperty(request, "url", {
        value: `https://admin.waitforgit.dev${path}`,
        configurable: true,
      });
      const response = await handler(request, validEnv);
      expect(response.status).toBe(404);
      expect(response.headers.get("Cache-Control")).toBe("no-store");
    }

    const queryOnlyReq = new Request("https://admin.waitforgit.dev/healthz", {
      headers: { [CF_ACCESS_JWT_HEADER]: token },
    });
    Object.defineProperty(queryOnlyReq, "url", {
      value: "https://admin.waitforgit.dev?a=/b",
      configurable: true,
    });
    const queryOnlyRes = await handler(queryOnlyReq, validEnv);
    expect(queryOnlyRes.status).toBe(404);
    expect(queryOnlyRes.headers.get("Cache-Control")).toBe("no-store");
  });

  it("accepts 2048-bit RS256 Cloudflare Access JWKS by default and enforces ACCESS_MIN_RSA_MODULUS_BITS overrides", async () => {
    const rsa2048Pair = await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: { name: "SHA-256" },
      },
      true,
      ["sign", "verify"],
    );
    const rsa2048Kid = "cf-access-rsa2048-kid";
    const rsa2048Jwk = toPublicRsaJwk(
      await crypto.subtle.exportKey("jwk", rsa2048Pair.publicKey),
      rsa2048Kid,
    );
    const handler = createAdminFetch({
      jwks: { keys: [rsa2048Jwk] },
      nowSec: () => NOW_SEC,
    });
    const rsa2048Token = await signRs256Jwt(rsa2048Pair.privateKey, rsa2048Kid, {
      iss: TEST_ISSUER,
      aud: TEST_AUDIENCE,
      exp: NOW_SEC + 300,
      email: "operator@example.com",
      sub: "user-rsa-2048",
    });

    const defaultRes = await handler(
      new Request("https://admin.waitforgit.dev/v1/admin/session", {
        headers: { [CF_ACCESS_JWT_HEADER]: rsa2048Token },
      }),
      validEnv,
    );
    expect(defaultRes.status).toBe(200);
    expect(defaultRes.headers.get("Cache-Control")).toBe("no-store");
    expect(await defaultRes.json()).toEqual({
      ok: true,
      email: "operator@example.com",
      sub: "user-rsa-2048",
      aud: TEST_AUDIENCE,
    });

    const strict3072Res = await handler(
      new Request("https://admin.waitforgit.dev/v1/admin/session", {
        headers: { [CF_ACCESS_JWT_HEADER]: rsa2048Token },
      }),
      { ...validEnv, ACCESS_MIN_RSA_MODULUS_BITS: "3072" },
    );
    expect(strict3072Res.status).toBe(403);
    expect(strict3072Res.headers.get("Cache-Control")).toBe("no-store");
    expect(await strict3072Res.json()).toEqual({
      error: "access_denied",
      reason: "weak_rsa_key",
    });

    for (const badMinBits of ["1024", "2047", "02048", "0", "-2048", "abc", "16385", "32768"]) {
      const badEnvRes = await handler(
        new Request("https://admin.waitforgit.dev/healthz", {
          headers: { [CF_ACCESS_JWT_HEADER]: rsa2048Token },
        }),
        { ...validEnv, ACCESS_MIN_RSA_MODULUS_BITS: badMinBits },
      );
      expect(badEnvRes.status).toBe(503);
      expect(badEnvRes.headers.get("Cache-Control")).toBe("no-store");
      expect(badEnvRes.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");
      expect(badEnvRes.headers.get("Referrer-Policy")).toBe("no-referrer");
      expect(badEnvRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(await badEnvRes.json()).toEqual({ error: "admin_access_not_configured" });
    }
  });

  it("protects GET / and GET /robots.txt behind Access JWT and renders security headers on denials", async () => {
    const handler = createAdminFetch({ jwks, nowSec: () => NOW_SEC });
    for (const path of ["/", "/robots.txt"]) {
      const response = await handler(
        new Request(`https://admin.waitforgit.dev${path}`),
        validEnv,
      );
      expect(response.status).toBe(403);
      expect(response.headers.get("Cache-Control")).toBe("no-store");
      expect(response.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");
      expect(response.headers.get("Referrer-Policy")).toBe("no-referrer");
      expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(response.headers.get("Cross-Origin-Opener-Policy")).toBe("same-origin");
      expect(response.headers.get("Cross-Origin-Resource-Policy")).toBe("same-origin");
    }

    const token = await signJwt(privateKey, kid, {
      iss: TEST_ISSUER,
      aud: TEST_AUDIENCE,
      exp: NOW_SEC + 300,
    });
    const robotsRes = await handler(
      new Request("https://admin.waitforgit.dev/robots.txt", {
        headers: { [CF_ACCESS_JWT_HEADER]: token },
      }),
      validEnv,
    );
    expect(robotsRes.status).toBe(200);
    expect(robotsRes.headers.get("Content-Type")).toBe("text/plain; charset=utf-8");
    expect(robotsRes.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");
    expect(robotsRes.headers.get("Cross-Origin-Opener-Policy")).toBe("same-origin");
    expect(robotsRes.headers.get("Cross-Origin-Resource-Policy")).toBe("same-origin");
    expect(await robotsRes.text()).toBe("User-agent: *\nDisallow: /\n");

    const robotsPost = await handler(
      new Request("https://admin.waitforgit.dev/robots.txt", {
        method: "POST",
        headers: { [CF_ACCESS_JWT_HEADER]: token },
      }),
      validEnv,
    );
    expect(robotsPost.status).toBe(405);

    const rootPost = await handler(
      new Request("https://admin.waitforgit.dev/", {
        method: "POST",
        headers: { [CF_ACCESS_JWT_HEADER]: token },
      }),
      validEnv,
    );
    expect(rootPost.status).toBe(405);
  });

  it("renders Signal Amber-Ink HTML status dashboard with and without CONTROL_PLANE binding and escapes claims", async () => {
    const handler = createAdminFetch({ jwks, nowSec: () => NOW_SEC });
    const xssToken = await signJwt(privateKey, kid, {
      iss: TEST_ISSUER,
      aud: TEST_AUDIENCE,
      exp: NOW_SEC + 300,
      email: '<script>alert("x")</script>@example.com',
      sub: 'sub-<img src=x onerror=1>',
    });

    const withoutCp = await handler(
      new Request("https://admin.waitforgit.dev/", {
        headers: { [CF_ACCESS_JWT_HEADER]: xssToken },
      }),
      {
        ...validEnv,
        WFG_GLOBAL_INGEST_PAUSED: "true",
      },
    );
    expect(withoutCp.status).toBe(200);
    expect(withoutCp.headers.get("Content-Type")).toBe("text/html; charset=utf-8");
    expect(withoutCp.headers.get("Cache-Control")).toBe("no-store");
    expect(withoutCp.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");
    expect(withoutCp.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(withoutCp.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(withoutCp.headers.get("X-Frame-Options")).toBe("DENY");
    expect(withoutCp.headers.get("Permissions-Policy")).toBe(
      "camera=(), microphone=(), geolocation=(), payment=()",
    );
    expect(withoutCp.headers.get("Cross-Origin-Opener-Policy")).toBe("same-origin");
    expect(withoutCp.headers.get("Cross-Origin-Resource-Policy")).toBe("same-origin");
    const csp = withoutCp.headers.get("Content-Security-Policy") ?? "";
    expect(csp).toContain("default-src 'none'");
    expect(csp).toMatch(/style-src 'nonce-[0-9a-f]{32}'/);
    expect(csp).not.toContain("unsafe-inline");
    expect(csp).not.toContain("script-src");

    const htmlNoCp = await withoutCp.text();
    expect(htmlNoCp).toContain("Paused");
    expect(htmlNoCp).toContain("unavailable");
    expect(htmlNoCp).not.toContain("<script>alert");
    expect(htmlNoCp).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;@example.com");
    expect(htmlNoCp).toContain("sub-&lt;img src=x onerror=1&gt;");
    expect(htmlNoCp).not.toContain('style="');
    expect(htmlNoCp).toContain("0123456789ab\u2026");

    const withCp = await handler(
      new Request("https://admin.waitforgit.dev/", {
        headers: { [CF_ACCESS_JWT_HEADER]: xssToken },
      }),
      {
        ...validEnv,
        CONTROL_PLANE: {
          getByName: () => ({
            fetch: async () =>
              Response.json({
                utcDay: "2026-12-26",
                webhooksToday: 1234,
                authExchangesToday: 12,
                relayDeliveriesToday: 45,
                registeredOwners: 7,
              }),
          }),
        },
      },
    );
    expect(withCp.status).toBe(200);
    const htmlWithCp = await withCp.text();
    expect(htmlWithCp).toContain("Active");
    expect(htmlWithCp).toContain("2026-12-26");
    expect(htmlWithCp).toContain("1,234 / 250,000");
    expect(htmlWithCp).toContain("12 / 1,000");
    expect(htmlWithCp).toContain("45 / 25,000");
    expect(htmlWithCp).toContain("7 / 5,000");
    expect(htmlWithCp).toContain("<meter");
  });
});
