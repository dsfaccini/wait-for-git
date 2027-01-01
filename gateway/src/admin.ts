import { requireCloudflareAccessJwt, type AccessJwks } from "./auth/index.js";
import { escapeHtml, renderSignalPage } from "./html/signal-page.js";
import type { RepoHubBinding } from "./index.js";
import { resolvePlatformLimits } from "./policies/platform-limits.js";
import { RemoteControlPlaneClient, type DailyPlatformStats } from "./registry/index.js";

export const CLOUDFLARE_ACCESS_MANAGED_MIN_RSA_MODULUS_BITS = 2048;
const MAX_CONFIGURED_RSA_MODULUS_BITS = 16384;

export interface AdminEnv {
  readonly ACCESS_AUD?: string;
  readonly ACCESS_TEAM_DOMAIN?: string;
  readonly ACCESS_MIN_RSA_MODULUS_BITS?: string;
  readonly CONTROL_PLANE?: RepoHubBinding;
  readonly WFG_GLOBAL_INGEST_PAUSED?: string;
  readonly RELAY_DEFAULT_MONTHLY_LIMIT?: string;
  readonly WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY?: string;
  readonly WFG_MAX_WEBHOOKS_PER_OWNER_PER_DAY?: string;
  readonly WFG_MAX_GLOBAL_AUTH_EXCHANGES_PER_DAY?: string;
  readonly WFG_MAX_GLOBAL_RELAY_DELIVERIES_PER_DAY?: string;
}

export interface AdminFetchOptions {
  readonly fetchImpl?: typeof fetch;
  readonly jwks?: AccessJwks;
  readonly nowSec?: () => number;
}

const ACCESS_TEAM_DOMAIN_REGEX =
  /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/i;
const POSITIVE_INT_REGEX = /^[1-9][0-9]*$/;

const ADMIN_SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "Cache-Control": "no-store",
  "X-Robots-Tag": "noindex, nofollow",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
};

function withSecurityHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(ADMIN_SECURITY_HEADERS)) {
    headers.set(name, value);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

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
    headers: ADMIN_SECURITY_HEADERS,
  });
}

function renderBudgetMeter(label: string, value: number | null, max: number): string {
  const formattedMax = max.toLocaleString("en-US");
  if (value === null) {
    return `<article class="meter-card">
<div class="meter-head">
<span class="meter-label">${escapeHtml(label)}</span>
<span class="meter-count">unavailable / ${escapeHtml(formattedMax)}</span>
</div>
<p class="meter-sub">CONTROL_PLANE unavailable</p>
</article>`;
  }
  const clampedValue = Math.max(0, Math.min(value, max));
  const pct = max > 0 ? Math.min(100, Math.round((value / max) * 100)) : 0;
  const low = Math.round(max * 0.7);
  const high = Math.round(max * 0.9);
  const formattedValue = value.toLocaleString("en-US");
  return `<article class="meter-card">
<div class="meter-head">
<span class="meter-label">${escapeHtml(label)}</span>
<span class="meter-count">${escapeHtml(formattedValue)} / ${escapeHtml(formattedMax)}</span>
</div>
<meter min="0" max="${String(max)}" low="${String(low)}" high="${String(high)}" optimum="0" value="${String(clampedValue)}" aria-label="${escapeHtml(label)}"></meter>
<p class="meter-sub">${String(pct)}% of platform ceiling</p>
</article>`;
}

function formatAudiencePrefix(aud: string): string {
  if (aud.length <= 12) {
    return aud;
  }
  return `${aud.slice(0, 12)}\u2026`;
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
      return withSecurityHeaders(authResult.response);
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

    if (pathname === "/robots.txt") {
      if (request.method !== "GET") {
        return jsonResponse({ error: "method_not_allowed" }, 405);
      }
      return new Response("User-agent: *\nDisallow: /\n", {
        status: 200,
        headers: {
          ...ADMIN_SECURITY_HEADERS,
          "Content-Type": "text/plain; charset=utf-8",
        },
      });
    }

    if (pathname === "/") {
      if (request.method !== "GET") {
        return jsonResponse({ error: "method_not_allowed" }, 405);
      }
      const limits = resolvePlatformLimits({
        WFG_GLOBAL_INGEST_PAUSED: env.WFG_GLOBAL_INGEST_PAUSED,
        RELAY_DEFAULT_MONTHLY_LIMIT: env.RELAY_DEFAULT_MONTHLY_LIMIT,
        WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY: env.WFG_MAX_GLOBAL_WEBHOOKS_PER_DAY,
        WFG_MAX_WEBHOOKS_PER_OWNER_PER_DAY: env.WFG_MAX_WEBHOOKS_PER_OWNER_PER_DAY,
        WFG_MAX_GLOBAL_AUTH_EXCHANGES_PER_DAY: env.WFG_MAX_GLOBAL_AUTH_EXCHANGES_PER_DAY,
        WFG_MAX_GLOBAL_RELAY_DELIVERIES_PER_DAY: env.WFG_MAX_GLOBAL_RELAY_DELIVERIES_PER_DAY,
      });
      const nowMs = options?.nowSec !== undefined ? options.nowSec() * 1000 : Date.now();
      let stats: DailyPlatformStats | null = null;
      if (env.CONTROL_PLANE !== undefined) {
        try {
          const client = new RemoteControlPlaneClient(env.CONTROL_PLANE.getByName("global"));
          stats = await client.getDailyStats(nowMs);
        } catch {
          stats = null;
        }
      }

      const emailLabel = authResult.claims.email ?? "unavailable";
      const subLabel = authResult.claims.sub ?? "unavailable";
      const audPrefix = formatAudiencePrefix(rawAud);
      const utcDayLabel = stats !== null ? stats.utcDay : "unavailable";
      const badgeTone: "ok" | "warn" = limits.ingestPaused ? "warn" : "ok";
      const badgeLabel = limits.ingestPaused ? "Paused" : "Active";

      const bodyHtml = `<section class="card">
<h2 class="section-title">Operator Identity</h2>
<dl class="kv-list">
<dt class="kv-label">Email</dt>
<dd class="kv-value">${escapeHtml(emailLabel)}</dd>
<dt class="kv-label">Subject</dt>
<dd class="kv-value"><code>${escapeHtml(subLabel)}</code></dd>
<dt class="kv-label">Audience</dt>
<dd class="kv-value"><code>${escapeHtml(audPrefix)}</code></dd>
<dt class="kv-label">Global Ingest</dt>
<dd class="kv-value">${escapeHtml(badgeLabel)}</dd>
<dt class="kv-label">UTC Day</dt>
<dd class="kv-value"><code>${escapeHtml(utcDayLabel)}</code></dd>
</dl>
</section>
<section class="card">
<h2 class="section-title">Daily Platform Budgets</h2>
<div class="meter-grid">
${renderBudgetMeter("Webhooks", stats !== null ? stats.webhooksToday : null, limits.maxGlobalWebhooksPerDay)}
${renderBudgetMeter("Auth Exchanges", stats !== null ? stats.authExchangesToday : null, limits.maxGlobalAuthExchangesPerDay)}
${renderBudgetMeter("Official App Relay Deliveries", stats !== null ? stats.relayDeliveriesToday : null, limits.maxGlobalRelayDeliveriesPerDay)}
${renderBudgetMeter("Registered Owners", stats !== null ? stats.registeredOwners : null, limits.maxGlobalRegisteredOwners)}
</div>
<p class="muted">Aggregate counts only. Zero tokens, zero hashes, and zero repository data displayed.</p>
</section>`;

      return renderSignalPage({
        title: "Operator Status Dashboard",
        subtitle: "Read-only platform status behind Cloudflare Access origin JWT verification.",
        badge: { label: badgeLabel, tone: badgeTone },
        bodyHtml,
        status: 200,
        extraHeaders: {
          "Cross-Origin-Opener-Policy": "same-origin",
        },
      });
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
