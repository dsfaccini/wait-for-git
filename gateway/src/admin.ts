import { requireCloudflareAccessJwt, type AccessJwks } from "./auth/index.js";

export const CLOUDFLARE_ACCESS_MANAGED_MIN_RSA_MODULUS_BITS = 2048;
const MAX_CONFIGURED_RSA_MODULUS_BITS = 16384;

export interface AdminEnv {
  readonly ACCESS_AUD?: string;
  readonly ACCESS_TEAM_DOMAIN?: string;
  readonly ACCESS_MIN_RSA_MODULUS_BITS?: string;
}

export interface AdminFetchOptions {
  readonly fetchImpl?: typeof fetch;
  readonly jwks?: AccessJwks;
  readonly nowSec?: () => number;
}

const ACCESS_TEAM_DOMAIN_REGEX =
  /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/i;
const POSITIVE_INT_REGEX = /^[1-9][0-9]*$/;

const NO_STORE_HEADERS: Readonly<Record<string, string>> = {
  "Cache-Control": "no-store",
};

function parseMinRsaModulusBits(raw: string | undefined): number | null {
  const trimmed = raw?.trim() ?? "";
  if (trimmed.length === 0) {
    return CLOUDFLARE_ACCESS_MANAGED_MIN_RSA_MODULUS_BITS;
  }
  if (!POSITIVE_INT_REGEX.test(trimmed)) {
    return null;
  }
  const parsed = Number(trimmed);
  if (
    !Number.isSafeInteger(parsed) ||
    parsed < CLOUDFLARE_ACCESS_MANAGED_MIN_RSA_MODULUS_BITS ||
    parsed > MAX_CONFIGURED_RSA_MODULUS_BITS
  ) {
    return null;
  }
  return parsed;
}

function jsonResponse(body: Record<string, unknown>, status: number): Response {
  return Response.json(body, {
    status,
    headers: NO_STORE_HEADERS,
  });
}

function extractRawPath(rawUrl: string): string {
  const withoutOrigin = rawUrl.replace(/^https?:\/\/[^/?#\\]*/i, "");
  const endIdx = withoutOrigin.search(/[?#]/);
  return endIdx === -1 ? withoutOrigin : withoutOrigin.slice(0, endIdx);
}

function hasPathProbe(path: string): boolean {
  if (
    path.includes("..") ||
    path.includes("//") ||
    path.includes("\\") ||
    path.includes("%")
  ) {
    return true;
  }
  return path.split("/").some((segment) => segment === "." || segment === "..");
}

export function createAdminFetch(
  options?: AdminFetchOptions,
): (request: Request, env: AdminEnv) => Promise<Response> {
  return async (request: Request, env: AdminEnv): Promise<Response> => {
    const rawAud = env.ACCESS_AUD?.trim() ?? "";
    const rawTeamDomain = env.ACCESS_TEAM_DOMAIN?.trim() ?? "";
    const minRsaModulusBits = parseMinRsaModulusBits(env.ACCESS_MIN_RSA_MODULUS_BITS);
    if (
      rawAud.length === 0 ||
      !ACCESS_TEAM_DOMAIN_REGEX.test(rawTeamDomain) ||
      minRsaModulusBits === null
    ) {
      return jsonResponse({ error: "admin_access_not_configured" }, 503);
    }

    const teamDomain = rawTeamDomain.toLowerCase();
    const issuer = `https://${teamDomain}`;
    const jwksUrl = `${issuer}/cdn-cgi/access/certs`;

    const authResult = await requireCloudflareAccessJwt(request, {
      issuer,
      audience: rawAud,
      minRsaModulusBits,
      ...(options?.jwks !== undefined ? { jwks: options.jwks } : { jwksUrl }),
      ...(options?.fetchImpl !== undefined ? { fetchImpl: options.fetchImpl } : {}),
      ...(options?.nowSec !== undefined ? { nowSec: options.nowSec() } : {}),
    });
    if (!authResult.ok) {
      return authResult.response;
    }

    const rawPath = extractRawPath(request.url);
    if (hasPathProbe(rawPath)) {
      return jsonResponse({ error: "not_found" }, 404);
    }

    let pathname: string;
    try {
      pathname = new URL(request.url).pathname;
    } catch {
      return jsonResponse({ error: "not_found" }, 404);
    }
    if (hasPathProbe(pathname) || rawPath !== pathname) {
      return jsonResponse({ error: "not_found" }, 404);
    }

    if (pathname === "/healthz") {
      if (request.method !== "GET") {
        return jsonResponse({ error: "method_not_allowed" }, 405);
      }
      return jsonResponse({ status: "ok" }, 200);
    }

    if (pathname === "/v1/admin/session") {
      if (request.method !== "GET") {
        return jsonResponse({ error: "method_not_allowed" }, 405);
      }
      return jsonResponse(
        {
          ok: true,
          email: authResult.claims.email ?? null,
          sub: authResult.claims.sub ?? null,
          aud: rawAud,
        },
        200,
      );
    }

    return jsonResponse({ error: "not_found" }, 404);
  };
}

export default {
  fetch: createAdminFetch(),
};
