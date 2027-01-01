import {
  CreateDetachedWaitRequestSchema,
  InboxActionRequestSchema,
  MAX_QUIET_SECONDS,
  MIN_QUIET_SECONDS,
  PredicateEvaluationSchema,
  QuietStreamSchema,
  WaitTargetSchema,
  type DetachedWaitRecord,
  type DetachedWaitStatus,
  type InboxItemRecord,
  type PredicateEvaluation,
  type QuietReq,
  type WaitTarget,
} from "@wfg/protocol";
import { z } from "zod";
import {
  DEFAULT_OAUTH_CHALLENGE_TTL_MS,
  GitHubInstallationReposResponseSchema,
  SOVEREIGN_APP_PERMISSIONS,
  buildGitHubAuthorizeUrl,
  canSubscribeRepo,
  constantTimeEqual,
  createOAuthLoginChallenge,
  handleAuthExchange,
  mintMachineKey,
  mintMachineKeyFromGitHubToken,
  normalizeRepoSlug,
  randomBase64Url,
  validateGatewayOrigin,
  verifyMachineKey,
  verifyOAuthCallback,
  type ExchangeGitHubOAuthCodeResult,
  type GitHubAuthClient,
  type MachineKeyRecord,
  type MachineKeyStore,
  type OAuthLoginChallenge,
  type OAuthLoginMode,
} from "./auth/index.js";
import { escapeHtml, renderSignalPage } from "./html/signal-page.js";
import {
  InMemoryRepoHubSqlAdapter,
  RepoHubCore,
  type AckInboxItemInput,
  type AckInboxItemResult,
  type AlarmOutcome,
  type AlarmScheduler,
  type AttachSocketOptions,
  type ClaimInboxItemsInput,
  type HibernatableSocketLike,
  type IngestOutcome,
  type Interest,
  type RegisterDetachedWaitInput,
  type RegisterDetachedWaitResult,
  type SocketRegistry,
  type SqlStorageAdapter,
} from "./do/index.js";
import {
  PrExplainSchema,
  applyWebhookEvent,
  createRepoState,
  evaluatePredicate,
  explainPullRequest,
  type PrExplain,
  type RepoState,
} from "./engine/index.js";
import {
  WAKEUP_CHALLENGE_PATH,
  buildChallengeUrl,
  generateChallengeToken,
  generateWakeupChallengeToken,
  validateRelayUrl,
  verifyDomainOwnership,
  type SsrfGuardOptions,
} from "./relay/index.js";
import type { WakeupDestinationStore } from "./registry/sql-stores.js";
import { PLATFORM_LIMITS } from "./policies/platform-limits.js";
import { GATEWAY_ROUTES } from "./routes.js";
import {
  DEFAULT_MAX_WEBHOOK_PAYLOAD_BYTES,
  normalizeGitHubWebhook,
  verifyGitHubWebhook,
  type NormalizedWebhookRecord,
} from "./webhooks/index.js";

const NO_STORE_HEADERS: Readonly<Record<string, string>> = {
  "Cache-Control": "no-store",
  Pragma: "no-cache",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Robots-Tag": "noindex, nofollow",
};

const OAUTH_SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "Cache-Control": "no-store",
  Pragma: "no-cache",
  "X-Content-Type-Options": "nosniff",
  "X-Robots-Tag": "noindex, nofollow",
  "Referrer-Policy": "no-referrer",
};

const MANIFEST_CODE_REGEX = /^[A-Za-z0-9_-]{8,128}$/;
const OAUTH_SESSION_ID_REGEX = /^[\x21-\x7e]{1,256}$/;

export const DEFAULT_CONSOLE_ORIGIN = "https://waitforgit.dev";

export interface ConsoleOriginConfig {
  readonly primaryConsoleOrigin: string;
  readonly allowedConsoleOrigins: ReadonlySet<string>;
  readonly configuredValid: boolean;
}

export function resolveConsoleOriginConfig(rawConsoleOrigin?: string): ConsoleOriginConfig {
  const trimmed = rawConsoleOrigin?.trim() ?? "";
  if (trimmed.length === 0) {
    return {
      primaryConsoleOrigin: DEFAULT_CONSOLE_ORIGIN,
      allowedConsoleOrigins: new Set<string>([DEFAULT_CONSOLE_ORIGIN]),
      configuredValid: true,
    };
  }
  const parts = trimmed.split(",");
  const validatedOrigins: string[] = [];
  for (const part of parts) {
    const candidate = part.trim();
    if (candidate.length === 0) {
      return {
        primaryConsoleOrigin: DEFAULT_CONSOLE_ORIGIN,
        allowedConsoleOrigins: new Set<string>(),
        configuredValid: false,
      };
    }
    try {
      validatedOrigins.push(validateGatewayOrigin(candidate));
    } catch {
      return {
        primaryConsoleOrigin: DEFAULT_CONSOLE_ORIGIN,
        allowedConsoleOrigins: new Set<string>(),
        configuredValid: false,
      };
    }
  }
  const primary = validatedOrigins[0];
  if (primary === undefined) {
    return {
      primaryConsoleOrigin: DEFAULT_CONSOLE_ORIGIN,
      allowedConsoleOrigins: new Set<string>(),
      configuredValid: false,
    };
  }
  return {
    primaryConsoleOrigin: primary,
    allowedConsoleOrigins: new Set<string>(validatedOrigins),
    configuredValid: true,
  };
}

function isHtmlRequest(request: Request): boolean {
  return (request.headers.get("Accept") ?? "").toLowerCase().includes("text/html");
}

function appendVaryOrigin(headers: Headers): void {
  const existing = headers.get("Vary");
  if (existing === null || existing.trim().length === 0) {
    headers.set("Vary", "Origin");
    return;
  }
  const tokens = existing.split(",").map((part) => part.trim().toLowerCase());
  if (!tokens.includes("origin")) {
    headers.set("Vary", `${existing}, Origin`);
  }
}

function applyCorsHeaders(
  response: Response,
  origin: string | null,
  allowedOrigins: ReadonlySet<string>,
  methods: readonly string[],
): Response {
  const headers = new Headers(response.headers);
  appendVaryOrigin(headers);
  if (origin !== null && allowedOrigins.has(origin)) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Access-Control-Allow-Methods", methods.join(", "));
    headers.set("Access-Control-Allow-Headers", "Authorization, Content-Type");
    headers.set("Access-Control-Max-Age", "86400");
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function renderOAuthErrorPage(options: {
  readonly status: number;
  readonly title: string;
  readonly message: string;
  readonly consoleHref: string;
  readonly badgeLabel?: string;
  readonly extraHeaders?: Readonly<Record<string, string>>;
}): Response {
  const bodyHtml = `<section class="card">
<p class="notice notice-danger">${escapeHtml(options.message)}</p>
<div class="actions">
<a class="btn btn-primary" href="${escapeHtml(options.consoleHref)}">Return to Console</a>
</div>
</section>`;
  return renderSignalPage({
    title: options.title,
    badge: { label: options.badgeLabel ?? "Sign-in Error", tone: "danger" },
    bodyHtml,
    status: options.status,
    ...(options.extraHeaders !== undefined ? { extraHeaders: options.extraHeaders } : {}),
  });
}

function mapOAuthErrorCopy(rawError: string): { readonly reason: string; readonly message: string } {
  switch (rawError) {
    case "access_denied":
      return {
        reason: "access_denied",
        message: "GitHub authorization was canceled. No Machine Key was created.",
      };
    case "redirect_uri_mismatch":
      return {
        reason: "redirect_uri_mismatch",
        message: "GitHub rejected the callback URL configuration for this Gateway.",
      };
    default:
      return {
        reason: "oauth_error",
        message: "GitHub returned an authorization error. Please start sign-in again.",
      };
  }
}

const ALLOWED_SOVEREIGN_PERMISSION_KEYS_JSON = JSON.stringify(
  Object.keys(SOVEREIGN_APP_PERMISSIONS),
);

const OAUTH_COMPLETE_SCRIPT = `(function () {
  var dataNode = document.getElementById("wfg-oauth-result");
  var banner = document.getElementById("wfg-popup-banner");
  var closeBtn = document.getElementById("wfg-close-tab");
  var copyBtn = document.getElementById("wfg-copy-key");
  var copyStatus = document.getElementById("wfg-copy-status");
  var keyNode = document.getElementById("wfg-machine-key");

  try {
    if (window.history && typeof window.history.replaceState === "function") {
      window.history.replaceState(null, "", "/v1/auth/github/callback");
    }
  } catch (err) {
    // Ignore history scrub failures.
  }

  if (dataNode) {
    var rawData = dataNode.textContent || "{}";
    if (dataNode.parentNode) {
      dataNode.parentNode.removeChild(dataNode);
    }
    var data = null;
    try {
      data = JSON.parse(rawData);
      if (
        data &&
        data.mode === "popup" &&
        typeof data.targetOrigin === "string" &&
        data.payload &&
        window.opener &&
        typeof window.opener.postMessage === "function"
      ) {
        window.opener.postMessage(data.payload, data.targetOrigin);
        if (banner) {
          banner.classList.remove("hidden");
        }
      }
    } catch (err) {
      if (copyStatus) {
        copyStatus.textContent = "Copy the Machine Key below manually.";
      }
    } finally {
      data = null;
      rawData = "";
    }
  }

  window.addEventListener("pagehide", function () {
    if (keyNode) {
      keyNode.textContent = "";
    }
  });

  if (closeBtn) {
    closeBtn.addEventListener("click", function () {
      window.close();
    });
  }

  if (copyBtn && keyNode) {
    copyBtn.addEventListener("click", function () {
      var value = keyNode.textContent || "";
      if (!navigator.clipboard || !navigator.clipboard.writeText) {
        if (copyStatus) {
          copyStatus.textContent = "Clipboard unavailable. Select and copy manually.";
        }
        return;
      }
      navigator.clipboard.writeText(value).then(
        function () {
          if (copyStatus) {
            copyStatus.textContent = "Copied Machine Key to clipboard.";
          }
        },
        function () {
          if (copyStatus) {
            copyStatus.textContent = "Copy failed. Select and copy manually.";
          }
        }
      );
    });
  }
})();`;

const MANIFEST_CONVERSION_SCRIPT = `(function () {
  var allowedPerms = ${ALLOWED_SOVEREIGN_PERMISSION_KEYS_JSON};
  var dataNode = document.getElementById("wfg-manifest-data");
  var convertBtn = document.getElementById("wfg-convert-btn");
  var statusEl = document.getElementById("wfg-manifest-status");
  var resultCard = document.getElementById("wfg-manifest-result");
  var readyEl = document.getElementById("wfg-manifest-ready");
  var fieldsEl = document.getElementById("wfg-manifest-fields");
  var commandsEl = document.getElementById("wfg-manifest-commands");
  var clearBtn = document.getElementById("wfg-manifest-clear-btn");
  var clearedEl = document.getElementById("wfg-manifest-cleared");
  var hasRendered = false;
  var cleared = false;

  function setStatus(message, tone) {
    if (!statusEl) {
      return;
    }
    statusEl.textContent = message;
    statusEl.className = "notice " + (tone ? "notice-" + tone : "");
    statusEl.classList.remove("hidden");
  }

  function appendCopyField(parent, labelText, valueText) {
    var group = document.createElement("div");
    group.className = "field-group";

    var label = document.createElement("span");
    label.className = "field-label";
    label.textContent = labelText;

    var row = document.createElement("div");
    row.className = "token-row token-row-inline";

    var pre = document.createElement("pre");
    pre.className = "code-block";
    pre.textContent = valueText;

    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn";
    btn.textContent = "Copy";
    btn.addEventListener("click", function () {
      if (!navigator.clipboard || !navigator.clipboard.writeText) {
        setStatus("Clipboard unavailable. Select and copy manually.", "warn");
        return;
      }
      navigator.clipboard.writeText(valueText).then(
        function () {
          btn.textContent = "Copied";
          window.setTimeout(function () {
            btn.textContent = "Copy";
          }, 1500);
        },
        function () {
          setStatus("Copy failed. Select and copy manually.", "warn");
        }
      );
    });

    row.appendChild(pre);
    row.appendChild(btn);
    group.appendChild(label);
    group.appendChild(row);
    parent.appendChild(group);
  }

  if (!dataNode || !convertBtn || !fieldsEl || !commandsEl || !resultCard) {
    return;
  }

  var rawManifestData = dataNode.textContent || "{}";
  if (dataNode.parentNode) {
    dataNode.parentNode.removeChild(dataNode);
  }
  try {
    if (window.history && typeof window.history.replaceState === "function") {
      window.history.replaceState(null, "", "/v1/auth/github/callback");
    }
  } catch (err) {
    // Ignore history scrub failures.
  }

  var data = null;
  try {
    data = JSON.parse(rawManifestData);
  } catch (err) {
    rawManifestData = "";
    setStatus("Manifest conversion payload is invalid.", "danger");
    convertBtn.disabled = true;
    return;
  }
  rawManifestData = "";

  if (!data || typeof data.code !== "string" || typeof data.gatewayOrigin !== "string") {
    data = null;
    setStatus("Manifest conversion payload is missing required fields.", "danger");
    convertBtn.disabled = true;
    return;
  }

  function clearCredentials(fromButton) {
    cleared = true;
    fieldsEl.textContent = "";
    commandsEl.textContent = "";
    data = null;
    convertBtn.disabled = true;
    if (readyEl) {
      readyEl.classList.add("hidden");
    }
    if (clearedEl && (hasRendered || fromButton === true)) {
      clearedEl.textContent = "Credentials cleared from this page.";
      clearedEl.classList.remove("hidden");
      if (statusEl) {
        statusEl.textContent = "";
        statusEl.classList.add("hidden");
      }
      if (fromButton === true && typeof clearedEl.focus === "function") {
        clearedEl.focus();
      }
    }
  }

  if (clearBtn) {
    clearBtn.addEventListener("click", function () {
      clearCredentials(true);
    });
  }

  window.addEventListener("pagehide", function () {
    clearCredentials(false);
  });

  convertBtn.addEventListener("click", function () {
    if (!data || typeof data.code !== "string" || typeof data.gatewayOrigin !== "string") {
      return;
    }
    var conversionCode = data.code;
    var gatewayOrigin = data.gatewayOrigin;
    convertBtn.disabled = true;
    setStatus("Converting manifest directly with GitHub...", "warn");
    var endpoint = "https://api.github.com/app-manifests/" + encodeURIComponent(conversionCode) + "/conversions";
    fetch(endpoint, {
      method: "POST",
      headers: {
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28"
      }
    }).then(
      function (response) {
        if (!response.ok) {
          throw new Error("GitHub rejected manifest conversion with HTTP " + String(response.status));
        }
        return response.json();
      }
    ).then(
      function (payload) {
        if (cleared) {
          return;
        }
        if (!payload || typeof payload !== "object") {
          throw new Error("Unexpected response from GitHub.");
        }
        var clientId = payload.client_id;
        var webhookSecret = payload.webhook_secret;
        var pem = payload.pem;
        var permissions = payload.permissions;
        if (
          typeof clientId !== "string" ||
          clientId.length === 0 ||
          typeof webhookSecret !== "string" ||
          webhookSecret.length === 0 ||
          typeof pem !== "string" ||
          pem.length === 0 ||
          !permissions ||
          typeof permissions !== "object" ||
          Array.isArray(permissions)
        ) {
          throw new Error("Converted App payload is missing required credentials.");
        }
        if (Object.prototype.hasOwnProperty.call(permissions, "contents")) {
          throw new Error("Rejected: converted App unexpectedly includes contents permission.");
        }
        var permKeys = Object.keys(permissions);
        if (permKeys.length === 0) {
          throw new Error("Rejected: converted App permissions map is empty.");
        }
        for (var i = 0; i < permKeys.length; i += 1) {
          var key = permKeys[i];
          if (allowedPerms.indexOf(key) === -1) {
            throw new Error("Rejected: converted App includes unexpected permission " + key + ".");
          }
          if (permissions[key] !== "read") {
            throw new Error("Rejected: converted App includes non-read permission " + key + ".");
          }
        }
        if (!/^[A-Za-z0-9._-]{4,128}$/.test(clientId)) {
          throw new Error("Rejected: converted App client_id format is invalid.");
        }

        fieldsEl.textContent = "";
        commandsEl.textContent = "";

        appendCopyField(fieldsEl, "client_id", clientId);
        appendCopyField(fieldsEl, "webhook_secret", webhookSecret);
        appendCopyField(fieldsEl, "pem (private key)", pem);

        appendCopyField(
          commandsEl,
          "1. Store webhook secret in Gateway Worker",
          "pnpm --filter @wfg/gateway exec wrangler secret put GITHUB_WEBHOOK_SECRET"
        );
        appendCopyField(
          commandsEl,
          "2. Configure CLI against your Sovereign App",
          "WFG_GITHUB_CLIENT_ID=" + clientId + " wfg setup --self-hosted --own-app --gateway-url " + gatewayOrigin
        );

        data = null;
        hasRendered = true;
        if (readyEl) {
          readyEl.classList.remove("hidden");
        }
        if (clearedEl) {
          clearedEl.classList.add("hidden");
        }
        resultCard.classList.remove("hidden");
        setStatus("App credentials retrieved directly in your browser. They never touched Gateway memory.", "ok");
      }
    ).catch(
      function (err) {
        if (cleared) {
          return;
        }
        var msg = err && typeof err.message === "string" ? err.message : "Manifest conversion failed.";
        setStatus(msg, "danger");
        if (data !== null) {
          convertBtn.disabled = false;
        }
      }
    );
  });
})();`;

const MAX_API_BODY_BYTES = 64 * 1024;
export const MAX_KEYS_PER_OWNER = PLATFORM_LIMITS.maxActiveKeysPerOwner;
export const OAUTH_SESSION_COOKIE_NAME = "__Host-wfg_oauth";
export const DEFAULT_RELAY_CHALLENGE_TTL_MS = 10 * 60 * 1000;

const CreateKeyBodySchema = z
  .object({
    label: z.string().trim().min(1).max(100),
    repos: z.array(z.string().trim().min(3).max(200)).min(1).max(200).optional(),
    installationIds: z.array(z.number().int().positive()).min(1).max(100).optional(),
  })
  .strict();

const DeleteKeyBodySchema = z
  .object({
    id: z.string().trim().min(1).max(128),
  })
  .strict();

const RelayVerifyBodySchema = z.union([
  z
    .object({
      action: z.literal("challenge"),
      targetUrl: z.string().trim().min(1).max(2048),
    })
    .strict(),
  z
    .object({
      action: z.literal("verify").optional(),
      targetUrl: z.string().trim().min(1).max(2048),
      repo: z.string().trim().min(3).max(200).optional(),
      installationId: z.number().int().positive().optional(),
    })
    .strict(),
]);

const WebhookInstallationEnvelopeSchema = z.object({
  installation: z
    .object({
      id: z.number().int().positive(),
    })
    .optional(),
});

function jsonNoStore(
  body: unknown,
  status: number,
  extraHeaders?: Readonly<Record<string, string>>,
): Response {
  return Response.json(body, {
    status,
    headers: {
      ...NO_STORE_HEADERS,
      ...(extraHeaders ?? {}),
    },
  });
}

function extractRawPath(rawUrl: string): string {
  const withoutOrigin = rawUrl.replace(/^https?:\/\/[^/?#\\]*/i, "");
  const endIdx = withoutOrigin.search(/[?#]/);
  return endIdx === -1 ? withoutOrigin : withoutOrigin.slice(0, endIdx);
}

function hasForbiddenRawPath(rawUrl: string): boolean {
  const rawPath = extractRawPath(rawUrl);
  if (rawPath.includes("..") || rawPath.includes("//") || rawPath.includes("\\")) {
    return true;
  }
  if (rawPath.split("/").some((segment) => segment === "." || segment === "..")) {
    return true;
  }
  const lowered = rawPath.toLowerCase();
  return (
    lowered.includes("%25") ||
    lowered.includes("%2e") ||
    lowered.includes("%2f") ||
    lowered.includes("%5c") ||
    lowered.includes("%00")
  );
}

function hasJsonContentType(request: Request): boolean {
  const raw = request.headers.get("Content-Type");
  if (raw === null) {
    return false;
  }
  const mediaType = (raw.split(";", 1)[0] ?? "").trim().toLowerCase();
  return mediaType === "application/json";
}

async function readBoundedBytes(
  request: Request,
  maxBytes: number,
): Promise<
  | { readonly ok: true; readonly bytes: Uint8Array<ArrayBuffer> }
  | { readonly ok: false; readonly reason: "too_large" | "read_error" }
> {
  const contentLength = request.headers.get("Content-Length");
  if (contentLength !== null) {
    const parsedLength = Number(contentLength);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      return { ok: false, reason: "too_large" };
    }
  }
  if (request.body === null) {
    return { ok: true, bytes: new Uint8Array(new ArrayBuffer(0)) };
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) {
        break;
      }
      total += next.value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return { ok: false, reason: "too_large" };
      }
      chunks.push(next.value);
    }
  } catch {
    return { ok: false, reason: "read_error" };
  }
  const buffer = new ArrayBuffer(total);
  const merged = new Uint8Array(buffer);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: merged };
}

function sanitizeKeyRecord(record: MachineKeyRecord): {
  readonly id: string;
  readonly prefix: string;
  readonly ownerUserId: number;
  readonly ownerLogin: string;
  readonly allowedInstallations: readonly number[];
  readonly allowedRepos: readonly string[];
  readonly label: string;
  readonly createdAt: string;
  readonly lastUsedAt: string | null;
  readonly revoked: boolean;
  readonly revokedAt: string | null;
} {
  return {
    id: record.id,
    prefix: record.prefix,
    ownerUserId: record.ownerUserId,
    ownerLogin: record.ownerLogin,
    allowedInstallations: record.allowedInstallations,
    allowedRepos: record.allowedRepos,
    label: record.label,
    createdAt: record.createdAt,
    lastUsedAt: record.lastUsedAt,
    revoked: record.revoked,
    revokedAt: record.revokedAt,
  };
}

function parseCookieValue(cookieHeader: string | null, name: string): string | null {
  if (cookieHeader === null) {
    return null;
  }
  const parts = cookieHeader.split(";");
  for (const part of parts) {
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) {
      continue;
    }
    const key = part.slice(0, eqIdx).trim();
    if (key === name) {
      const value = part.slice(eqIdx + 1).trim();
      return value.length > 0 ? value : null;
    }
  }
  return null;
}

export function buildOAuthSessionCookie(sessionId: string, maxAgeSec: number): string {
  return `${OAUTH_SESSION_COOKIE_NAME}=${sessionId}; Path=/; Max-Age=${String(maxAgeSec)}; HttpOnly; Secure; SameSite=Lax`;
}

export function isKeyScopeSubset(candidate: MachineKeyRecord, caller: MachineKeyRecord): boolean {
  if (candidate.ownerUserId !== caller.ownerUserId) {
    return false;
  }
  for (const instId of candidate.allowedInstallations) {
    if (!caller.allowedInstallations.includes(instId)) {
      return false;
    }
  }
  if (caller.allowedRepos.length > 0) {
    if (candidate.allowedRepos.length === 0) {
      return false;
    }
    const callerRepoSet = new Set<string>();
    for (const repo of caller.allowedRepos) {
      const norm = normalizeRepoSlug(repo);
      if (norm !== null) {
        callerRepoSet.add(norm);
      }
    }
    for (const repo of candidate.allowedRepos) {
      const norm = normalizeRepoSlug(repo);
      if (norm === null || !callerRepoSet.has(norm)) {
        return false;
      }
    }
  }
  return true;
}

export class RepoInstallationRegistry {
  private readonly installationsByRepo = new Map<string, number>();

  public record(repo: string, installationId: number): void {
    const normalized = normalizeRepoSlug(repo);
    if (normalized === null || !Number.isSafeInteger(installationId) || installationId <= 0) {
      return;
    }
    // Overwrite stale historical installation IDs with latest authoritative value.
    this.installationsByRepo.set(normalized, installationId);
  }

  public get(repo: string): number | undefined {
    const normalized = normalizeRepoSlug(repo);
    if (normalized === null) {
      return undefined;
    }
    return this.installationsByRepo.get(normalized);
  }

  public getAll(repo: string): readonly number[] {
    const current = this.get(repo);
    return current === undefined ? [] : [current];
  }

  public getByInstallations(
    installationIds: readonly number[],
  ): Record<string, readonly number[]> {
    const wanted = new Set<number>();
    for (const id of installationIds) {
      if (Number.isSafeInteger(id) && id > 0) {
        wanted.add(id);
      }
    }
    const out: Record<string, readonly number[]> = {};
    if (wanted.size === 0) {
      return out;
    }
    for (const [repo, instId] of this.installationsByRepo.entries()) {
      if (wanted.has(instId)) {
        Object.defineProperty(out, repo, {
          value: [instId],
          enumerable: true,
          configurable: true,
          writable: true,
        });
      }
    }
    return out;
  }
}

export interface AsyncRepoInstallationStore {
  record(repo: string, installationId: number): Promise<void> | void;
  getAll(repo: string): Promise<readonly number[]> | readonly number[];
}

export function authorizeMachineKeyRepo(
  record: MachineKeyRecord,
  repo: string,
  registry: RepoInstallationRegistry,
): boolean {
  const normalized = normalizeRepoSlug(repo);
  if (normalized === null) {
    return false;
  }
  const knownInstallations = registry.getAll(normalized);
  if (knownInstallations.length === 0) {
    return canSubscribeRepo(record, { repo: normalized });
  }
  return knownInstallations.some((installationId) =>
    canSubscribeRepo(record, { repo: normalized, installationId }),
  );
}

async function authorizeMachineKeyRepoAsync(
  record: MachineKeyRecord,
  repo: string,
  store: AsyncRepoInstallationStore,
): Promise<boolean> {
  const normalized = normalizeRepoSlug(repo);
  if (normalized === null) {
    return false;
  }
  const knownInstallations = await store.getAll(normalized);
  if (knownInstallations.length === 0) {
    return canSubscribeRepo(record, { repo: normalized });
  }
  return knownInstallations.some((installationId) =>
    canSubscribeRepo(record, { repo: normalized, installationId }),
  );
}

export interface OAuthChallengeStore {
  set?(
    sessionId: string,
    challenge: OAuthLoginChallenge,
    nowMs?: number,
  ): Promise<void> | void;
  get(sessionId: string, nowMs?: number): Promise<OAuthLoginChallenge | null>;
  delete(sessionId: string): Promise<void>;
  consume?(sessionId: string, nowMs: number): Promise<OAuthLoginChallenge | null>;
}

export class InMemoryOAuthChallengeStore implements OAuthChallengeStore {
  private readonly challenges = new Map<string, OAuthLoginChallenge>();

  public set(sessionId: string, challenge: OAuthLoginChallenge): void {
    this.challenges.set(sessionId, challenge);
  }

  public async get(sessionId: string, nowMs?: number): Promise<OAuthLoginChallenge | null> {
    const entry = this.challenges.get(sessionId);
    if (entry === undefined) {
      return null;
    }
    if (nowMs !== undefined && nowMs >= entry.expiresAtMs) {
      this.challenges.delete(sessionId);
      return null;
    }
    return entry;
  }

  public async consume(sessionId: string, nowMs: number): Promise<OAuthLoginChallenge | null> {
    const entry = this.challenges.get(sessionId);
    if (entry === undefined) {
      return null;
    }
    this.challenges.delete(sessionId);
    if (nowMs >= entry.expiresAtMs) {
      return null;
    }
    return entry;
  }

  public async delete(sessionId: string): Promise<void> {
    this.challenges.delete(sessionId);
  }
}

export interface StoredRelayChallenge {
  readonly token: string;
  readonly host: string;
  readonly expiresAtMs: number;
}

export interface RelayChallengeStore {
  set(
    ownerUserId: number,
    host: string,
    challenge: StoredRelayChallenge,
    nowMs?: number,
  ): Promise<void>;
  get(ownerUserId: number, host: string, nowMs: number): Promise<StoredRelayChallenge | null>;
  delete(ownerUserId: number, host: string): Promise<void>;
  consume?(ownerUserId: number, host: string, nowMs: number): Promise<StoredRelayChallenge | null>;
  consumeMatching?(
    ownerUserId: number,
    host: string,
    expectedToken: string,
    nowMs: number,
  ): Promise<boolean>;
}

export class InMemoryRelayChallengeStore implements RelayChallengeStore {
  private readonly challenges = new Map<string, StoredRelayChallenge>();

  private makeKey(ownerUserId: number, host: string): string {
    return `${String(ownerUserId)}\0${host.trim().toLowerCase().replace(/\.+$/, "")}`;
  }

  public async set(
    ownerUserId: number,
    host: string,
    challenge: StoredRelayChallenge,
    _nowMs?: number,
  ): Promise<void> {
    this.challenges.set(this.makeKey(ownerUserId, host), challenge);
  }

  public async get(
    ownerUserId: number,
    host: string,
    nowMs: number,
  ): Promise<StoredRelayChallenge | null> {
    const key = this.makeKey(ownerUserId, host);
    const entry = this.challenges.get(key);
    if (entry === undefined) {
      return null;
    }
    if (nowMs >= entry.expiresAtMs) {
      this.challenges.delete(key);
      return null;
    }
    return entry;
  }

  public async consume(
    ownerUserId: number,
    host: string,
    nowMs: number,
  ): Promise<StoredRelayChallenge | null> {
    const key = this.makeKey(ownerUserId, host);
    const entry = this.challenges.get(key);
    if (entry === undefined) {
      return null;
    }
    this.challenges.delete(key);
    if (nowMs >= entry.expiresAtMs) {
      return null;
    }
    return entry;
  }

  public async consumeMatching(
    ownerUserId: number,
    host: string,
    expectedToken: string,
    nowMs: number,
  ): Promise<boolean> {
    const key = this.makeKey(ownerUserId, host);
    const entry = this.challenges.get(key);
    if (entry === undefined) {
      return false;
    }
    if (nowMs >= entry.expiresAtMs) {
      this.challenges.delete(key);
      return false;
    }
    if (!constantTimeEqual(entry.token, expectedToken)) {
      return false;
    }
    this.challenges.delete(key);
    return true;
  }

  public async delete(ownerUserId: number, host: string): Promise<void> {
    this.challenges.delete(this.makeKey(ownerUserId, host));
  }
}

export interface RepoStateSummary {
  readonly lastSeq: number;
  readonly pullRequests: number;
  readonly issues: number;
  readonly checkRuns: number;
  readonly workflowRuns: number;
  readonly commitStatuses: number;
  readonly deployments: number;
  readonly pendingDeployments: number;
  readonly releases: number;
  readonly advisories: number;
}

export function summarizeRepoState(state: RepoState): RepoStateSummary {
  return {
    lastSeq: state.lastSeq,
    pullRequests: Object.keys(state.pullRequests).length,
    issues: Object.keys(state.issues).length,
    checkRuns: Object.keys(state.checkRuns).length,
    workflowRuns: Object.keys(state.workflowRuns).length,
    commitStatuses: Object.keys(state.commitStatuses).length,
    deployments: Object.keys(state.deployments).length,
    pendingDeployments: Object.keys(state.pendingDeployments).length,
    releases: Object.keys(state.releases).length,
    advisories: Object.keys(state.advisories).length,
  };
}

export interface WebhookDispatchResult {
  readonly seq: number;
  readonly cursor: string;
  readonly deduplicated: boolean;
}

export interface WebhookRelayContext {
  readonly repo: string;
  readonly installationId?: number;
  readonly rawBody: Uint8Array<ArrayBuffer>;
  readonly deliveryId: string;
  readonly event: string;
  readonly signature256: string | null;
}

export interface RepoStateExplainOptions {
  readonly prNumber?: number;
  readonly headSha?: string;
  readonly ignore?: readonly string[];
  readonly quiet?: readonly QuietReq[];
}

export interface RepoStateQueryResult {
  readonly repo: string;
  readonly seq: number;
  readonly cursor: string;
  readonly stateSummary: RepoStateSummary;
  readonly evaluation?: PredicateEvaluation;
  readonly pr?: PrExplain;
  readonly seeded?: boolean;
}

export type ParsedStateExplainParams =
  | { readonly ok: true; readonly explain?: RepoStateExplainOptions }
  | { readonly ok: false; readonly error: "invalid_pr" | "invalid_head" | "invalid_ignore" | "invalid_quiet" };

const POSITIVE_INT_REGEX = /^\d+$/;

export function parseStateExplainQueryParams(
  searchParams: URLSearchParams,
): ParsedStateExplainParams {
  let prNumber: number | undefined;
  const rawPr = searchParams.get("pr");
  if (rawPr !== null) {
    if (!POSITIVE_INT_REGEX.test(rawPr)) {
      return { ok: false, error: "invalid_pr" };
    }
    const parsedPr = Number(rawPr);
    if (!Number.isSafeInteger(parsedPr) || parsedPr <= 0) {
      return { ok: false, error: "invalid_pr" };
    }
    prNumber = parsedPr;
  }

  let headSha: string | undefined;
  const rawHead = searchParams.get("head");
  if (rawHead !== null) {
    if (rawHead.length === 0 || rawHead.length > 128) {
      return { ok: false, error: "invalid_head" };
    }
    headSha = rawHead;
  }

  const rawIgnores = searchParams.getAll("ignore");
  if (rawIgnores.length > 64) {
    return { ok: false, error: "invalid_ignore" };
  }
  const ignore: string[] = [];
  for (const entry of rawIgnores) {
    if (entry.length === 0 || entry.length > 256) {
      return { ok: false, error: "invalid_ignore" };
    }
    ignore.push(entry);
  }

  const rawQuietStream = searchParams.get("quiet_stream");
  const rawQuietSeconds = searchParams.get("quiet_seconds");
  let quiet: QuietReq[] | undefined;
  if (rawQuietStream !== null || rawQuietSeconds !== null) {
    if (rawQuietStream === null || rawQuietSeconds === null) {
      return { ok: false, error: "invalid_quiet" };
    }
    const parsedStream = QuietStreamSchema.safeParse(rawQuietStream);
    if (!parsedStream.success || !POSITIVE_INT_REGEX.test(rawQuietSeconds)) {
      return { ok: false, error: "invalid_quiet" };
    }
    const parsedSeconds = Number(rawQuietSeconds);
    if (
      !Number.isSafeInteger(parsedSeconds) ||
      parsedSeconds < MIN_QUIET_SECONDS ||
      parsedSeconds > MAX_QUIET_SECONDS
    ) {
      return { ok: false, error: "invalid_quiet" };
    }
    quiet = [{ stream: parsedStream.data, seconds: parsedSeconds }];
  }

  if (prNumber === undefined && headSha === undefined && ignore.length === 0 && quiet === undefined) {
    return { ok: true };
  }
  if (prNumber === undefined) {
    return { ok: false, error: "invalid_pr" };
  }
  return {
    ok: true,
    explain: {
      prNumber,
      ...(headSha !== undefined ? { headSha } : {}),
      ...(ignore.length > 0 ? { ignore } : {}),
      ...(quiet !== undefined ? { quiet } : {}),
    },
  };
}

export const RepoStateQueryResultSchema = z.object({
  repo: z.string(),
  seq: z.number().int().nonnegative(),
  cursor: z.string(),
  stateSummary: z.object({
    lastSeq: z.number().int().nonnegative(),
    pullRequests: z.number().int().nonnegative(),
    issues: z.number().int().nonnegative(),
    checkRuns: z.number().int().nonnegative(),
    workflowRuns: z.number().int().nonnegative(),
    commitStatuses: z.number().int().nonnegative(),
    deployments: z.number().int().nonnegative(),
    pendingDeployments: z.number().int().nonnegative(),
    releases: z.number().int().nonnegative(),
    advisories: z.number().int().nonnegative(),
  }),
  evaluation: PredicateEvaluationSchema.optional(),
  pr: PrExplainSchema.optional(),
  seeded: z.boolean().optional(),
});

export function toHubIncomingEvent(record: NormalizedWebhookRecord): Record<string, unknown> {
  const baseEvent =
    record.detail.event === "pull_request" && record.detail.mergeable === "CONFLICTING"
      ? { ...record.event, state: "conflicting" }
      : record.event;
  const { seq: _ignoredSeq, ...incomingEvent } = baseEvent;
  return incomingEvent;
}

export interface ResolvedRelayScope {
  readonly repo?: string;
  readonly installationId?: number;
}

export interface RelayVerifiedContext {
  readonly record: MachineKeyRecord;
  readonly host: string;
  readonly targetUrl: string;
  readonly repo?: string;
  readonly installationId?: number;
  readonly resolvedScopes: readonly ResolvedRelayScope[];
  readonly nowIso: string;
}

export type AuthExchangeAdmitOutcome =
  | {
      readonly allowed: true;
      readonly retryAfterSeconds: number;
      readonly resetAt: string;
    }
  | {
      readonly allowed: false;
      readonly reason: "owner_quota_exceeded" | "global_budget_exceeded";
      readonly retryAfterSeconds: number;
      readonly resetAt: string;
    };

export type WebhookAdmitOutcome =
  | {
      readonly allowed: true;
      readonly retryAfterSeconds: number;
      readonly resetAt: string;
    }
  | {
      readonly allowed: false;
      readonly reason: "owner_quota_exceeded";
      readonly scope: "minute" | "day";
      readonly retryAfterSeconds: number;
      readonly resetAt: string;
    }
  | {
      readonly allowed: false;
      readonly reason: "global_budget_exceeded";
      readonly retryAfterSeconds: number;
      readonly resetAt: string;
    };

export interface BudgetCheckOutcome {
  readonly allowed: boolean;
  readonly retryAfterSeconds: number;
  readonly resetAt: string;
}

export class OwnerWebhookQuotaExceededError extends Error {
  public readonly code: "owner_webhook_quota_exceeded" = "owner_webhook_quota_exceeded";
  public readonly scope: "minute" | "day";
  public readonly retryAfterSeconds: number;

  public constructor(scope: "minute" | "day", retryAfterSeconds: number) {
    super(`Owner webhook ${scope} quota exceeded`);
    this.name = "OwnerWebhookQuotaExceededError";
    this.scope = scope;
    this.retryAfterSeconds = Math.max(1, Math.ceil(retryAfterSeconds));
  }
}

export function isOwnerWebhookQuotaExceededError(
  error: unknown,
): error is OwnerWebhookQuotaExceededError {
  if (error instanceof OwnerWebhookQuotaExceededError) {
    return true;
  }
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "owner_webhook_quota_exceeded" &&
    "scope" in error &&
    (error.scope === "minute" || error.scope === "day") &&
    "retryAfterSeconds" in error &&
    typeof error.retryAfterSeconds === "number"
  );
}

export interface WebOAuthConfig {
  readonly clientId: string;
  readonly oauthBaseUrl?: string;
  readonly allowLoopbackHttp?: boolean;
  readonly exchangeCode: (input: {
    readonly code: string;
    readonly codeVerifier: string;
    readonly redirectUri: string;
  }) => Promise<ExchangeGitHubOAuthCodeResult>;
}

export interface GatewayRuntimeDeps {
  readonly webhookSecret?: string;
  readonly keyStore: MachineKeyStore;
  readonly installationRegistry: RepoInstallationRegistry;
  readonly installationStore?: AsyncRepoInstallationStore;
  readonly github?: GitHubAuthClient;
  readonly webOAuth?: WebOAuthConfig;
  readonly consoleOrigin?: string;
  readonly oauthChallenges?: OAuthChallengeStore;
  readonly checkOAuthStartBudget?: (nowMs: number) => Promise<BudgetCheckOutcome>;
  readonly relayChallenges?: RelayChallengeStore;
  readonly relayChallengeTtlMs?: number;
  readonly relayFetchImpl?: typeof fetch;
  readonly relaySsrfOptions?: SsrfGuardOptions;
  readonly ingestPaused?: boolean;
  readonly isGlobalWebhookTripped?: (nowMs: number) => BudgetCheckOutcome | null;
  readonly isGlobalAuthExchangeTripped?: (nowMs: number) => BudgetCheckOutcome | null;
  readonly admitWebhook?: (input: {
    readonly repo: string;
    readonly installationId?: number;
    readonly nowMs: number;
  }) => Promise<WebhookAdmitOutcome>;
  readonly admitAuthExchange?: (
    ownerUserId: number,
    nowMs: number,
  ) => Promise<AuthExchangeAdmitOutcome>;
  readonly checkGlobalAuthExchangeBudget?: (nowMs: number) => Promise<BudgetCheckOutcome>;
  readonly checkOwnerAuthExchangeBudget?: (
    ownerUserId: number,
    nowMs: number,
  ) => Promise<BudgetCheckOutcome>;
  readonly checkKeyMutationBudget?: (
    ownerUserId: number,
    nowMs: number,
  ) => Promise<BudgetCheckOutcome>;
  readonly checkRelayVerifyBudget?: (
    ownerUserId: number,
    nowMs: number,
  ) => Promise<BudgetCheckOutcome>;
  readonly scheduleBackground?: (promise: Promise<unknown>) => void;
  readonly onKeyRevoked?: (keyId: string, record: MachineKeyRecord) => void | Promise<void>;
  readonly onRelayVerified?: (ctx: RelayVerifiedContext) => Promise<void> | void;
  readonly onWebhookRelay?: (ctx: WebhookRelayContext) => Promise<void>;
  readonly dispatchWebhook: (
    repo: string,
    record: NormalizedWebhookRecord,
    nowMs: number,
    installationId?: number,
  ) => Promise<WebhookDispatchResult>;
  readonly queryRepoState: (
    repo: string,
    target: WaitTarget | undefined,
    nowMs: number,
    explain?: RepoStateExplainOptions,
  ) => Promise<RepoStateQueryResult>;
  readonly handleWebSocketUpgrade: (
    request: Request,
    record: MachineKeyRecord,
    registry: RepoInstallationRegistry,
  ) => Promise<Response>;
  readonly wakeupDestinations?: WakeupDestinationStore;
  readonly registerDetachedWait?: (
    input: RegisterDetachedWaitInput,
    nowMs: number,
  ) => Promise<RegisterDetachedWaitResult>;
  readonly listDetachedWaits?: (
    ownerUserId: number,
    repo: string,
    status: DetachedWaitStatus | "all",
    nowMs: number,
  ) => Promise<readonly DetachedWaitRecord[]>;
  readonly cancelDetachedWait?: (
    ownerUserId: number,
    repo: string,
    waitId: string,
    nowMs: number,
  ) => Promise<DetachedWaitRecord | null>;
  readonly listInboxItems?: (
    ownerUserId: number,
    repo: string,
    includeAcked: boolean,
    nowMs: number,
  ) => Promise<readonly InboxItemRecord[]>;
  readonly claimInboxItems?: (
    input: ClaimInboxItemsInput,
    nowMs: number,
  ) => Promise<readonly InboxItemRecord[]>;
  readonly ackInboxItem?: (
    input: AckInboxItemInput,
    nowMs: number,
  ) => Promise<AckInboxItemResult>;
  readonly nowMs?: () => number;
  readonly maxWebhookPayloadBytes?: number;
}

const DestinationActionRequestSchema = z.discriminatedUnion("action", [
  z
    .object({
      action: z.literal("add"),
      url: z.string().trim().min(1).max(2048),
      label: z.string().trim().min(1).max(200).optional(),
    })
    .strict(),
  z
    .object({
      action: z.literal("challenge"),
      url: z.string().trim().min(1).max(2048),
      label: z.string().trim().min(1).max(200).optional(),
    })
    .strict(),
  z
    .object({
      action: z.literal("verify"),
      destinationId: z.string().trim().min(1).max(128).optional(),
      url: z.string().trim().min(1).max(2048).optional(),
    })
    .strict(),
]);

const WaitDeleteBodySchema = z
  .object({
    repo: z.string().trim().min(3).max(200).optional(),
    waitId: z.string().trim().min(1).max(128).optional(),
    id: z.string().trim().min(1).max(128).optional(),
  })
  .strict();

const DestinationDeleteBodySchema = z
  .object({
    destinationId: z.string().trim().min(1).max(128).optional(),
    id: z.string().trim().min(1).max(128).optional(),
  })
  .strict();

const WaitStatusFilterSchema = z.enum(["active", "completed", "cancelled", "all"]);

function mapVerificationFailure(code: string): { readonly status: number; readonly error: string } {
  switch (code) {
    case "PAYLOAD_TOO_LARGE":
      return { status: 413, error: "payload_too_large" };
    case "INVALID_SECRET":
      return { status: 503, error: "webhook_secret_missing" };
    case "MISSING_DELIVERY_ID":
    case "MISSING_EVENT":
    case "DUPLICATE_HEADER":
      return { status: 400, error: code.toLowerCase() };
    case "INVALID_MAX_PAYLOAD_BYTES":
      return { status: 500, error: code.toLowerCase() };
    default:
      return { status: 401, error: code.toLowerCase() };
  }
}

export function createGatewayHandler(deps: GatewayRuntimeDeps): (request: Request) => Promise<Response> {
  const nowMsFn = deps.nowMs ?? (() => Date.now());
  const maxWebhookBytes = deps.maxWebhookPayloadBytes ?? DEFAULT_MAX_WEBHOOK_PAYLOAD_BYTES;
  const installationStore: AsyncRepoInstallationStore =
    deps.installationStore ?? deps.installationRegistry;
  const consoleConfig = resolveConsoleOriginConfig(deps.consoleOrigin);

  const handleRequest = async (request: Request): Promise<Response> => {
    if (hasForbiddenRawPath(request.url)) {
      return jsonNoStore({ error: "not_found" }, 404);
    }
    const rawPath = extractRawPath(request.url);
    const url = new URL(request.url);
    if (rawPath !== url.pathname) {
      return jsonNoStore({ error: "not_found" }, 404);
    }
    const route = GATEWAY_ROUTES.find((entry) => entry.path === url.pathname);
    if (!route) {
      return jsonNoStore({ error: "not_found" }, 404);
    }
    if (!route.methods.some((method) => method === request.method)) {
      return jsonNoStore(
        { error: "method_not_allowed" },
        405,
        { Allow: route.methods.join(", ") },
      );
    }

    if (route.allowCors === true && request.method === "OPTIONS") {
      const origin = request.headers.get("Origin");
      if (origin === null || !consoleConfig.allowedConsoleOrigins.has(origin)) {
        return jsonNoStore(
          { error: "cors_origin_denied" },
          403,
          { Vary: "Origin" },
        );
      }
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": origin,
          "Access-Control-Allow-Methods": route.methods.join(", "),
          "Access-Control-Allow-Headers": "Authorization, Content-Type",
          "Access-Control-Max-Age": "86400",
          Vary: "Origin",
          ...NO_STORE_HEADERS,
        },
      });
    }

    const nowMs = nowMsFn();
    const nowIso = new Date(nowMs).toISOString();

    switch (url.pathname) {
      case "/healthz": {
        return jsonNoStore({ status: "ok" }, 200);
      }

      case "/webhooks/github": {
        if (deps.ingestPaused === true) {
          return jsonNoStore({ error: "service_paused" }, 503, { "Retry-After": "300" });
        }
        if (deps.webhookSecret === undefined || deps.webhookSecret.length === 0) {
          return jsonNoStore({ error: "webhook_secret_missing" }, 503);
        }

        if (!hasJsonContentType(request)) {
          return jsonNoStore({ error: "unsupported_media_type" }, 415);
        }

        const bodyRead = await readBoundedBytes(request, maxWebhookBytes);
        if (!bodyRead.ok) {
          if (bodyRead.reason === "too_large") {
            return jsonNoStore({ error: "payload_too_large" }, 413);
          }
          return jsonNoStore({ error: "invalid_body" }, 400);
        }

        const verified = await verifyGitHubWebhook({
          secret: deps.webhookSecret,
          headers: request.headers,
          rawBody: bodyRead.bytes,
          maxPayloadBytes: maxWebhookBytes,
        });
        if (!verified.ok) {
          const mapped = mapVerificationFailure(verified.code);
          return jsonNoStore(
            { error: mapped.error, message: verified.message },
            mapped.status,
          );
        }

        let payload: unknown;
        try {
          const text = new TextDecoder("utf-8").decode(verified.payloadBytes);
          payload = JSON.parse(text);
        } catch {
          return jsonNoStore({ error: "invalid_json" }, 400);
        }

        const installationParsed = WebhookInstallationEnvelopeSchema.safeParse(payload);
        const installationId = installationParsed.success
          ? installationParsed.data.installation?.id
          : undefined;

        const normalized = normalizeGitHubWebhook({
          deliveryId: verified.deliveryId,
          event: verified.event,
          payload,
          receivedAt: nowIso,
        });
        if (!normalized.ok) {
          if (normalized.code === "UNSUPPORTED_EVENT") {
            return jsonNoStore(
              { accepted: true, ignored: true, reason: "unsupported_event" },
              202,
            );
          }
          return jsonNoStore(
            { error: "invalid_payload", message: normalized.message },
            400,
          );
        }

        const repo = normalizeRepoSlug(normalized.record.event.repo);
        if (repo === null) {
          return jsonNoStore({ error: "invalid_repo" }, 400);
        }

        if (deps.isGlobalWebhookTripped !== undefined) {
          const tripped = deps.isGlobalWebhookTripped(nowMs);
          if (tripped !== null) {
            return jsonNoStore(
              { error: "global_daily_budget_exceeded" },
              429,
              { "Retry-After": String(Math.max(1, Math.ceil(tripped.retryAfterSeconds))) },
            );
          }
        }

        if (deps.admitWebhook !== undefined) {
          const admitted = await deps.admitWebhook({
            repo,
            ...(installationId !== undefined ? { installationId } : {}),
            nowMs,
          });
          if (!admitted.allowed) {
            if (admitted.reason === "owner_quota_exceeded") {
              return jsonNoStore(
                {
                  error: "owner_webhook_quota_exceeded",
                  scope: admitted.scope,
                  retryAfterSeconds: admitted.retryAfterSeconds,
                },
                429,
                { "Retry-After": String(Math.max(1, Math.ceil(admitted.retryAfterSeconds))) },
              );
            }
            return jsonNoStore(
              { error: "global_daily_budget_exceeded" },
              429,
              { "Retry-After": String(Math.max(1, Math.ceil(admitted.retryAfterSeconds))) },
            );
          }
        }

        let dispatched: WebhookDispatchResult;
        try {
          dispatched = await deps.dispatchWebhook(
            repo,
            normalized.record,
            nowMs,
            installationId,
          );
        } catch (error: unknown) {
          if (isOwnerWebhookQuotaExceededError(error)) {
            return jsonNoStore(
              {
                error: "owner_webhook_quota_exceeded",
                scope: error.scope,
                retryAfterSeconds: error.retryAfterSeconds,
              },
              429,
              { "Retry-After": String(Math.max(1, Math.ceil(error.retryAfterSeconds))) },
            );
          }
          throw error;
        }

        if (deps.admitWebhook === undefined && installationId !== undefined) {
          await installationStore.record(repo, installationId);
        }

        if (deps.onWebhookRelay !== undefined) {
          const relayPromise = deps.onWebhookRelay({
            repo,
            ...(installationId !== undefined ? { installationId } : {}),
            rawBody: verified.payloadBytes,
            deliveryId: verified.deliveryId,
            event: verified.event,
            signature256: request.headers.get("X-Hub-Signature-256"),
          });
          if (deps.scheduleBackground !== undefined) {
            deps.scheduleBackground(relayPromise);
          } else {
            await relayPromise;
          }
        }

        return jsonNoStore(
          {
            accepted: true,
            seq: dispatched.seq,
            cursor: dispatched.cursor,
            deliveryId: verified.deliveryId,
            deduplicated: dispatched.deduplicated,
          },
          202,
        );
      }

      case "/v1/auth/github/start": {
        const isHtml = isHtmlRequest(request);
        const consoleHref = `${consoleConfig.primaryConsoleOrigin}/console/`;
        if (deps.ingestPaused === true) {
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 503,
              title: "Sign-in paused",
              message: "Gateway sign-in is temporarily paused. Please retry in a few minutes.",
              consoleHref,
              badgeLabel: "Paused",
              extraHeaders: { "Retry-After": "300" },
            });
          }
          return jsonNoStore(
            { error: "service_paused" },
            503,
            { ...OAUTH_SECURITY_HEADERS, "Retry-After": "300" },
          );
        }
        if (deps.isGlobalAuthExchangeTripped !== undefined) {
          const tripped = deps.isGlobalAuthExchangeTripped(nowMs);
          if (tripped !== null) {
            const retryAfter = String(Math.max(1, Math.ceil(tripped.retryAfterSeconds)));
            if (isHtml) {
              return renderOAuthErrorPage({
                status: 429,
                title: "Daily sign-in limit reached",
                message: "The daily sign-in budget on this Gateway is exhausted. Please retry later.",
                consoleHref,
                badgeLabel: "Rate Limited",
                extraHeaders: { "Retry-After": retryAfter },
              });
            }
            return jsonNoStore(
              { error: "global_daily_budget_exceeded" },
              429,
              { ...OAUTH_SECURITY_HEADERS, "Retry-After": retryAfter },
            );
          }
        }
        if (
          deps.webOAuth === undefined ||
          deps.oauthChallenges === undefined ||
          deps.oauthChallenges.set === undefined
        ) {
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 503,
              title: "Web sign-in not configured",
              message: "Web OAuth sign-in is not enabled on this Gateway. Use wfg setup from your terminal instead.",
              consoleHref,
              badgeLabel: "Unavailable",
            });
          }
          return jsonNoStore(
            { error: "web_oauth_not_configured" },
            503,
            OAUTH_SECURITY_HEADERS,
          );
        }

        if (!consoleConfig.configuredValid) {
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 503,
              title: "Web sign-in misconfigured",
              message: "Gateway console origin configuration is invalid. Use wfg setup from your terminal instead.",
              consoleHref,
              badgeLabel: "Unavailable",
            });
          }
          return jsonNoStore(
            { error: "web_oauth_misconfigured" },
            503,
            OAUTH_SECURITY_HEADERS,
          );
        }

        const mode = url.searchParams.get("mode");
        if (mode !== null && mode !== "popup" && mode !== "redirect") {
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 400,
              title: "Invalid sign-in mode",
              message: "The requested sign-in mode is unsupported.",
              consoleHref,
            });
          }
          return jsonNoStore(
            { error: "invalid_mode" },
            400,
            OAUTH_SECURITY_HEADERS,
          );
        }
        const oauthMode: OAuthLoginMode = mode === "redirect" ? "redirect" : "popup";

        const rawReturnOrigin = url.searchParams.get("return_origin");
        let validatedReturnOrigin: string | undefined;
        if (rawReturnOrigin !== null) {
          if (!consoleConfig.allowedConsoleOrigins.has(rawReturnOrigin)) {
            if (isHtml) {
              return renderOAuthErrorPage({
                status: 400,
                title: "Invalid return origin",
                message: "The requested return origin is not allowlisted by this Gateway.",
                consoleHref,
              });
            }
            return jsonNoStore(
              { error: "invalid_return_origin" },
              400,
              OAUTH_SECURITY_HEADERS,
            );
          }
          validatedReturnOrigin = rawReturnOrigin;
        }

        if (deps.checkOAuthStartBudget !== undefined) {
          const budget = await deps.checkOAuthStartBudget(nowMs);
          if (!budget.allowed) {
            const retryAfter = String(Math.max(1, Math.ceil(budget.retryAfterSeconds)));
            if (isHtml) {
              return renderOAuthErrorPage({
                status: 429,
                title: "Daily sign-in limit reached",
                message: "The daily sign-in start budget on this Gateway is exhausted. Please retry later.",
                consoleHref,
                badgeLabel: "Rate Limited",
                extraHeaders: { "Retry-After": retryAfter },
              });
            }
            return jsonNoStore(
              { error: "global_daily_budget_exceeded" },
              429,
              { ...OAUTH_SECURITY_HEADERS, "Retry-After": retryAfter },
            );
          }
        }

        const sessionId = randomBase64Url(32);
        const challenge = await createOAuthLoginChallenge({
          nowMs,
          ttlMs: DEFAULT_OAUTH_CHALLENGE_TTL_MS,
          ...(validatedReturnOrigin !== undefined ? { returnOrigin: validatedReturnOrigin } : {}),
          mode: oauthMode,
        });
        try {
          await deps.oauthChallenges.set(sessionId, challenge, nowMs);
        } catch (error: unknown) {
          if (
            typeof error === "object" &&
            error !== null &&
            "code" in error &&
            error.code === "oauth_challenge_limit_exceeded"
          ) {
            if (isHtml) {
              return renderOAuthErrorPage({
                status: 429,
                title: "Too many active sign-ins",
                message: "Too many pending sign-in sessions exist right now. Please retry shortly.",
                consoleHref,
                badgeLabel: "Busy",
              });
            }
            return jsonNoStore(
              { error: "oauth_challenge_limit_exceeded" },
              429,
              OAUTH_SECURITY_HEADERS,
            );
          }
          throw error;
        }

        let authorizeUrl: string;
        try {
          authorizeUrl = buildGitHubAuthorizeUrl({
            clientId: deps.webOAuth.clientId,
            redirectUri: `${url.origin}/v1/auth/github/callback`,
            state: challenge.state,
            codeChallenge: challenge.codeChallenge,
            ...(deps.webOAuth.oauthBaseUrl !== undefined
              ? { oauthBaseUrl: deps.webOAuth.oauthBaseUrl }
              : {}),
            ...(deps.webOAuth.allowLoopbackHttp !== undefined
              ? { allowLoopbackHttp: deps.webOAuth.allowLoopbackHttp }
              : {}),
          });
        } catch {
          await deps.oauthChallenges.delete(sessionId).catch(() => undefined);
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 503,
              title: "Web sign-in misconfigured",
              message: "Gateway OAuth configuration is invalid. Use wfg setup from your terminal instead.",
              consoleHref,
              badgeLabel: "Unavailable",
            });
          }
          return jsonNoStore(
            { error: "web_oauth_misconfigured" },
            503,
            OAUTH_SECURITY_HEADERS,
          );
        }

        return new Response(null, {
          status: 302,
          headers: {
            Location: authorizeUrl,
            "Set-Cookie": buildOAuthSessionCookie(sessionId, 600),
            ...OAUTH_SECURITY_HEADERS,
          },
        });
      }

      case "/v1/auth/github/callback": {
        const isHtml = isHtmlRequest(request);
        const consoleHref = `${consoleConfig.primaryConsoleOrigin}/console/`;
        const manifestHref = `${consoleConfig.primaryConsoleOrigin}/console/#sovereign-manifest`;
        const clearCookie = buildOAuthSessionCookie("", 0);
        const sessionId = parseCookieValue(
          request.headers.get("Cookie"),
          OAUTH_SESSION_COOKIE_NAME,
        );

        const oauthError = url.searchParams.get("error");
        if (oauthError !== null) {
          if (
            sessionId !== null &&
            OAUTH_SESSION_ID_REGEX.test(sessionId) &&
            deps.oauthChallenges !== undefined
          ) {
            await deps.oauthChallenges.delete(sessionId).catch(() => undefined);
          }
          const mapped = mapOAuthErrorCopy(oauthError);
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 400,
              title: "GitHub authorization canceled",
              message: mapped.message,
              consoleHref,
              extraHeaders: { "Set-Cookie": clearCookie },
            });
          }
          return jsonNoStore(
            { error: "oauth_denied", reason: mapped.reason },
            400,
            { ...OAUTH_SECURITY_HEADERS, "Set-Cookie": clearCookie },
          );
        }

        const state = url.searchParams.get("state");
        const code = url.searchParams.get("code");
        if (code === null || code.trim().length === 0) {
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 400,
              title: "Missing authorization code",
              message: "GitHub did not include an authorization code in this callback request.",
              consoleHref,
            });
          }
          return jsonNoStore({ error: "missing_code" }, 400, OAUTH_SECURITY_HEADERS);
        }

        if (state === null || state.length === 0) {
          if (isHtml) {
            if (!MANIFEST_CODE_REGEX.test(code)) {
              return renderOAuthErrorPage({
                status: 400,
                title: "Invalid manifest code",
                message: "The GitHub App manifest conversion code format is invalid.",
                consoleHref: manifestHref,
              });
            }
            const bodyHtml = `<section class="card">
<p>GitHub redirected back with a one-time manifest code. Conversion runs directly in your browser so your App private key and webhook secret never transit Gateway memory.</p>
<div class="actions">
<button id="wfg-convert-btn" type="button" class="btn btn-primary">Convert Manifest &amp; Reveal App Credentials</button>
<a class="btn" href="${escapeHtml(manifestHref)}">Back to Console</a>
</div>
<p id="wfg-manifest-status" class="notice hidden" role="status" aria-live="polite"></p>
</section>
<section id="wfg-manifest-result" class="card hidden">
<div id="wfg-manifest-ready" class="stack">
<h2 class="section-title">Sovereign App Credentials</h2>
<div id="wfg-manifest-fields" class="stack"></div>
<h2 class="section-title">Next Steps</h2>
<div id="wfg-manifest-commands" class="stack"></div>
<div class="actions">
<button id="wfg-manifest-clear-btn" type="button" class="btn">Done &#8212; hide credentials</button>
</div>
</div>
<p id="wfg-manifest-cleared" class="notice hidden" role="status" aria-live="polite" tabindex="-1">Credentials cleared from this page.</p>
</section>`;
            return renderSignalPage({
              title: "Complete Sovereign GitHub App Setup",
              subtitle: "Finish creating your private read-only GitHub App directly from this browser tab.",
              badge: { label: "Sovereign App", tone: "neutral" },
              bodyHtml,
              connectSrc: "https://api.github.com",
              jsonScript: {
                id: "wfg-manifest-data",
                data: {
                  code,
                  gatewayOrigin: url.origin,
                },
              },
              scriptCode: MANIFEST_CONVERSION_SCRIPT,
              status: 200,
            });
          }
          return jsonNoStore({ error: "missing_state" }, 400, OAUTH_SECURITY_HEADERS);
        }

        if (deps.oauthChallenges === undefined) {
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 503,
              title: "OAuth not configured",
              message: "OAuth session storage is not configured on this Gateway.",
              consoleHref,
              badgeLabel: "Unavailable",
            });
          }
          return jsonNoStore(
            { error: "oauth_not_configured" },
            503,
            OAUTH_SECURITY_HEADERS,
          );
        }
        if (sessionId === null) {
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 400,
              title: "Missing sign-in session",
              message: "Your browser did not send the sign-in session cookie. Start sign-in again from the console.",
              consoleHref,
            });
          }
          return jsonNoStore(
            { error: "missing_oauth_session" },
            400,
            OAUTH_SECURITY_HEADERS,
          );
        }
        if (!OAUTH_SESSION_ID_REGEX.test(sessionId)) {
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 400,
              title: "Sign-in session expired",
              message: "This sign-in session cookie is malformed. Start sign-in again from the console.",
              consoleHref,
              extraHeaders: { "Set-Cookie": clearCookie },
            });
          }
          return jsonNoStore(
            { error: "invalid_state" },
            400,
            { ...OAUTH_SECURITY_HEADERS, "Set-Cookie": clearCookie },
          );
        }
        const challenge =
          deps.oauthChallenges.consume !== undefined
            ? await deps.oauthChallenges.consume(sessionId, nowMs)
            : await deps.oauthChallenges.get(sessionId, nowMs);
        if (challenge === null) {
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 400,
              title: "Sign-in session expired",
              message: "This sign-in session expired or was already used. Start sign-in again from the console.",
              consoleHref,
              extraHeaders: { "Set-Cookie": clearCookie },
            });
          }
          return jsonNoStore(
            { error: "invalid_state" },
            400,
            { ...OAUTH_SECURITY_HEADERS, "Set-Cookie": clearCookie },
          );
        }
        const checked = verifyOAuthCallback({
          challenge,
          receivedState: state,
          nowMs,
        });
        if (deps.oauthChallenges.consume === undefined) {
          await deps.oauthChallenges.delete(sessionId);
        }
        if (!checked.ok) {
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 400,
              title: "Sign-in verification failed",
              message: "The OAuth state check did not succeed. Start sign-in again from the console.",
              consoleHref,
              extraHeaders: { "Set-Cookie": clearCookie },
            });
          }
          return jsonNoStore(
            { error: checked.reason },
            400,
            { ...OAUTH_SECURITY_HEADERS, "Set-Cookie": clearCookie },
          );
        }

        if (deps.webOAuth === undefined) {
          if (!isHtml) {
            return jsonNoStore(
              { ok: true, state },
              200,
              { ...OAUTH_SECURITY_HEADERS, "Set-Cookie": clearCookie },
            );
          }
          return renderOAuthErrorPage({
            status: 503,
            title: "Web sign-in not configured",
            message: "Web OAuth sign-in is not configured on this Gateway. Run wfg setup from your terminal to authenticate.",
            consoleHref,
            badgeLabel: "Unavailable",
            extraHeaders: { "Set-Cookie": clearCookie },
          });
        }

        if (!consoleConfig.configuredValid) {
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 503,
              title: "Web sign-in misconfigured",
              message: "Gateway console origin configuration is invalid. Use wfg setup from your terminal instead.",
              consoleHref,
              badgeLabel: "Unavailable",
              extraHeaders: { "Set-Cookie": clearCookie },
            });
          }
          return jsonNoStore(
            { error: "web_oauth_misconfigured" },
            503,
            { ...OAUTH_SECURITY_HEADERS, "Set-Cookie": clearCookie },
          );
        }

        if (deps.ingestPaused === true) {
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 503,
              title: "Sign-in paused",
              message: "Gateway sign-in is temporarily paused. Please retry in a few minutes.",
              consoleHref,
              badgeLabel: "Paused",
              extraHeaders: { "Set-Cookie": clearCookie, "Retry-After": "300" },
            });
          }
          return jsonNoStore(
            { error: "service_paused" },
            503,
            { ...OAUTH_SECURITY_HEADERS, "Set-Cookie": clearCookie, "Retry-After": "300" },
          );
        }

        if (deps.isGlobalAuthExchangeTripped !== undefined) {
          const tripped = deps.isGlobalAuthExchangeTripped(nowMs);
          if (tripped !== null) {
            const retryAfter = String(Math.max(1, Math.ceil(tripped.retryAfterSeconds)));
            if (isHtml) {
              return renderOAuthErrorPage({
                status: 429,
                title: "Daily sign-in limit reached",
                message: "The daily sign-in budget on this Gateway is exhausted. Please retry later.",
                consoleHref,
                badgeLabel: "Rate Limited",
                extraHeaders: { "Set-Cookie": clearCookie, "Retry-After": retryAfter },
              });
            }
            return jsonNoStore(
              { error: "global_daily_budget_exceeded" },
              429,
              { ...OAUTH_SECURITY_HEADERS, "Set-Cookie": clearCookie, "Retry-After": retryAfter },
            );
          }
        }

        if (deps.github === undefined) {
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 503,
              title: "GitHub client unavailable",
              message: "GitHub authentication is not configured on this Gateway.",
              consoleHref,
              badgeLabel: "Unavailable",
              extraHeaders: { "Set-Cookie": clearCookie },
            });
          }
          return jsonNoStore(
            { error: "github_auth_not_configured" },
            503,
            { ...OAUTH_SECURITY_HEADERS, "Set-Cookie": clearCookie },
          );
        }

        const exchanged = await deps.webOAuth.exchangeCode({
          code,
          codeVerifier: challenge.codeVerifier,
          redirectUri: `${url.origin}/v1/auth/github/callback`,
        });
        if (!exchanged.ok) {
          if (isHtml) {
            return renderOAuthErrorPage({
              status: 502,
              title: "GitHub code exchange failed",
              message: "Could not complete sign-in with GitHub. Please start sign-in again.",
              consoleHref,
              extraHeaders: { "Set-Cookie": clearCookie },
            });
          }
          return jsonNoStore(
            { error: exchanged.error },
            502,
            { ...OAUTH_SECURITY_HEADERS, "Set-Cookie": clearCookie },
          );
        }

        const admitAuthExchangeFn = deps.admitAuthExchange;
        let minted: Awaited<ReturnType<typeof mintMachineKeyFromGitHubToken>>;
        try {
          minted = await mintMachineKeyFromGitHubToken({
            github: deps.github,
            store: deps.keyStore,
            githubToken: exchanged.accessToken,
            label: "Web Console",
            nowIso,
            ...(admitAuthExchangeFn !== undefined
              ? {
                  admitAuthExchange: (ownerUserId: number) =>
                    admitAuthExchangeFn(ownerUserId, nowMs),
                }
              : {}),
            ...(deps.checkGlobalAuthExchangeBudget !== undefined
              ? {
                  checkGlobalBudget: () =>
                    deps.checkGlobalAuthExchangeBudget !== undefined
                      ? deps.checkGlobalAuthExchangeBudget(nowMs)
                      : Promise.resolve({
                          allowed: true,
                          retryAfterSeconds: 1,
                          resetAt: nowIso,
                        }),
                }
              : {}),
            ...(deps.checkOwnerAuthExchangeBudget !== undefined
              ? {
                  checkOwnerBudget: (ownerUserId: number) =>
                    deps.checkOwnerAuthExchangeBudget !== undefined
                      ? deps.checkOwnerAuthExchangeBudget(ownerUserId, nowMs)
                      : Promise.resolve({
                          allowed: true,
                          retryAfterSeconds: 1,
                          resetAt: nowIso,
                        }),
                }
              : {}),
          });
        } catch (error: unknown) {
          if (
            typeof error === "object" &&
            error !== null &&
            "code" in error &&
            error.code === "global_owner_limit_exceeded"
          ) {
            if (isHtml) {
              return renderOAuthErrorPage({
                status: 429,
                title: "Owner capacity reached",
                message: "This Gateway reached its registered owner limit. Please retry later.",
                consoleHref,
                badgeLabel: "Rate Limited",
                extraHeaders: { "Set-Cookie": clearCookie, "Retry-After": "300" },
              });
            }
            return jsonNoStore(
              { error: "global_daily_budget_exceeded" },
              429,
              { ...OAUTH_SECURITY_HEADERS, "Set-Cookie": clearCookie, "Retry-After": "300" },
            );
          }
          if (
            typeof error === "object" &&
            error !== null &&
            "code" in error &&
            error.code === "key_limit_exceeded"
          ) {
            if (isHtml) {
              return renderOAuthErrorPage({
                status: 429,
                title: "Machine Key limit reached",
                message: "Revoke an unused Machine Key in the console before creating another.",
                consoleHref,
                badgeLabel: "Limit Reached",
                extraHeaders: { "Set-Cookie": clearCookie },
              });
            }
            return jsonNoStore(
              { error: "key_limit_exceeded" },
              429,
              { ...OAUTH_SECURITY_HEADERS, "Set-Cookie": clearCookie },
            );
          }
          if (
            typeof error === "object" &&
            error !== null &&
            "code" in error &&
            error.code === "custody_violation"
          ) {
            if (isHtml) {
              return renderOAuthErrorPage({
                status: 400,
                title: "Key storage rejected",
                message: "Could not store the minted Machine Key.",
                consoleHref,
                extraHeaders: { "Set-Cookie": clearCookie },
              });
            }
            return jsonNoStore(
              { error: "invalid_request" },
              400,
              { ...OAUTH_SECURITY_HEADERS, "Set-Cookie": clearCookie },
            );
          }
          throw error;
        }

        if (!minted.ok) {
          const extraHeaders: Record<string, string> = {
            "Set-Cookie": clearCookie,
            ...(minted.retryAfterSeconds !== undefined
              ? { "Retry-After": String(minted.retryAfterSeconds) }
              : {}),
          };
          if (isHtml) {
            return renderOAuthErrorPage({
              status: minted.status,
              title: "Could not mint Machine Key",
              message: `GitHub sign-in stopped (${minted.error}). Verify the wait-for-git App is installed on your repositories.`,
              consoleHref,
              extraHeaders,
            });
          }
          return jsonNoStore(
            { error: minted.error },
            minted.status,
            { ...OAUTH_SECURITY_HEADERS, ...extraHeaders },
          );
        }

        for (const mapping of minted.repoInstallations) {
          await installationStore.record(mapping.repo, mapping.installationId);
        }

        const targetOrigin =
          challenge.returnOrigin !== undefined &&
          consoleConfig.allowedConsoleOrigins.has(challenge.returnOrigin)
            ? challenge.returnOrigin
            : consoleConfig.primaryConsoleOrigin;

        if (!isHtml) {
          return jsonNoStore(
            {
              ok: true,
              state,
              token: minted.token,
              key: minted.key,
            },
            200,
            { ...OAUTH_SECURITY_HEADERS, "Set-Cookie": clearCookie },
          );
        }

        const bodyHtml = `<section id="wfg-popup-banner" class="card hidden" role="status" aria-live="polite">
<p class="notice notice-ok">Signed in &#8212; you can close this tab</p>
<div class="actions">
<button id="wfg-close-tab" type="button" class="btn btn-primary">Close tab</button>
</div>
</section>
<section class="card">
<h2 class="section-title">One-Time Machine Key</h2>
<p class="muted">Signed in for <strong>${escapeHtml(minted.key.ownerLogin)}</strong>. Save this key now &#8212; it will not appear again. Your temporary GitHub token has been discarded.</p>
<div class="token-row token-row-inline">
<pre id="wfg-machine-key" class="code-block">${escapeHtml(minted.token)}</pre>
<button id="wfg-copy-key" type="button" class="btn">Copy</button>
</div>
<p id="wfg-copy-status" class="muted" role="status" aria-live="polite"></p>
<p class="notice">Store <code>WFG_API_KEY</code> in your <code>scro</code> vault and run <code>scro run -- wfg ...</code></p>
<div class="actions">
<a class="btn" href="${escapeHtml(`${targetOrigin}/console/`)}">Open Console</a>
</div>
</section>`;

        return renderSignalPage({
          title: "Signed in to wait-for-git",
          subtitle: "Machine Key minted and scoped to your GitHub App installations.",
          badge: { label: "Connected", tone: "ok" },
          bodyHtml,
          jsonScript: {
            id: "wfg-oauth-result",
            data: {
              mode: challenge.mode,
              targetOrigin,
              ...(challenge.mode === "popup"
                ? {
                    payload: {
                      type: "wfg:oauth-complete",
                      machineKey: minted.token,
                      keyId: minted.key.id,
                      keyPrefix: minted.key.prefix,
                      ownerLogin: minted.key.ownerLogin,
                      installations: minted.key.allowedInstallations,
                      repos: minted.key.allowedRepos,
                    },
                  }
                : {}),
            },
          },
          scriptCode: OAUTH_COMPLETE_SCRIPT,
          status: 200,
          extraHeaders: { "Set-Cookie": clearCookie },
        });
      }

      case "/v1/auth/exchange": {
        if (deps.ingestPaused === true) {
          return jsonNoStore({ error: "service_paused" }, 503, { "Retry-After": "300" });
        }
        if (deps.isGlobalAuthExchangeTripped !== undefined) {
          const tripped = deps.isGlobalAuthExchangeTripped(nowMs);
          if (tripped !== null) {
            return jsonNoStore(
              { error: "global_daily_budget_exceeded" },
              429,
              { "Retry-After": String(Math.max(1, Math.ceil(tripped.retryAfterSeconds))) },
            );
          }
        }
        if (deps.github === undefined) {
          return jsonNoStore({ error: "github_auth_not_configured" }, 503);
        }
        const baseGithub = deps.github;
        const candidateMappings: { readonly repo: string; readonly installationId: number }[] = [];
        const trackingGithub: GitHubAuthClient = {
          getAuthenticatedUser: (token) => baseGithub.getAuthenticatedUser(token),
          listUserInstallations: (token) => baseGithub.listUserInstallations(token),
          listInstallationRepositories: async (token, installationId) => {
            const rawRepos = await baseGithub.listInstallationRepositories(token, installationId);
            const parsedRepos = GitHubInstallationReposResponseSchema.safeParse(rawRepos);
            if (parsedRepos.success) {
              for (const repo of parsedRepos.data.repositories) {
                const normalized = normalizeRepoSlug(repo.full_name);
                if (normalized !== null) {
                  candidateMappings.push({ repo: normalized, installationId });
                }
              }
            }
            return rawRepos;
          },
        };

        const admitAuthExchangeFn = deps.admitAuthExchange;
        let response: Response;
        try {
          response = await handleAuthExchange(request, {
            github: trackingGithub,
            store: deps.keyStore,
            nowIso,
            ...(admitAuthExchangeFn !== undefined
              ? {
                  admitAuthExchange: (ownerUserId: number) =>
                    admitAuthExchangeFn(ownerUserId, nowMs),
                }
              : {}),
            ...(deps.checkGlobalAuthExchangeBudget !== undefined
              ? {
                  checkGlobalBudget: () =>
                    deps.checkGlobalAuthExchangeBudget !== undefined
                      ? deps.checkGlobalAuthExchangeBudget(nowMs)
                      : Promise.resolve({
                          allowed: true,
                          retryAfterSeconds: 1,
                          resetAt: nowIso,
                        }),
                }
              : {}),
            ...(deps.checkOwnerAuthExchangeBudget !== undefined
              ? {
                  checkOwnerBudget: (ownerUserId: number) =>
                    deps.checkOwnerAuthExchangeBudget !== undefined
                      ? deps.checkOwnerAuthExchangeBudget(ownerUserId, nowMs)
                      : Promise.resolve({
                          allowed: true,
                          retryAfterSeconds: 1,
                          resetAt: nowIso,
                        }),
                }
              : {}),
          });
        } catch (error: unknown) {
          if (
            typeof error === "object" &&
            error !== null &&
            "code" in error &&
            error.code === "global_owner_limit_exceeded"
          ) {
            return jsonNoStore(
              { error: "global_daily_budget_exceeded" },
              429,
              { "Retry-After": "300" },
            );
          }
          if (
            typeof error === "object" &&
            error !== null &&
            "code" in error &&
            error.code === "key_limit_exceeded"
          ) {
            return jsonNoStore({ error: "key_limit_exceeded" }, 429);
          }
          if (
            typeof error === "object" &&
            error !== null &&
            "code" in error &&
            error.code === "custody_violation"
          ) {
            return jsonNoStore({ error: "invalid_request" }, 400);
          }
          throw error;
        }
        if (response.status === 201) {
          for (const mapping of candidateMappings) {
            await installationStore.record(mapping.repo, mapping.installationId);
          }
        }
        return response;
      }

      case "/v1/keys": {
        const auth = await verifyMachineKey(
          request.headers.get("Authorization"),
          deps.keyStore,
          nowIso,
        );
        if (!auth.ok) {
          return jsonNoStore({ error: auth.reason }, 401);
        }

        if (request.method === "GET") {
          const keys = await deps.keyStore.listByOwner(auth.record.ownerUserId);
          const visible = keys.filter((entry) => isKeyScopeSubset(entry, auth.record));
          return jsonNoStore({ keys: visible.map(sanitizeKeyRecord) }, 200);
        }

        if (request.method === "POST") {
          if (deps.checkKeyMutationBudget !== undefined) {
            const mutBudget = await deps.checkKeyMutationBudget(auth.record.ownerUserId, nowMs);
            if (!mutBudget.allowed) {
              return jsonNoStore(
                { error: "key_mutation_rate_exceeded" },
                429,
                { "Retry-After": String(Math.max(1, Math.ceil(mutBudget.retryAfterSeconds))) },
              );
            }
          }
          const ownerKeys = await deps.keyStore.listByOwner(auth.record.ownerUserId);
          const activeCount = ownerKeys.filter((entry) => !entry.revoked && entry.revokedAt === null).length;
          if (activeCount >= MAX_KEYS_PER_OWNER) {
            return jsonNoStore({ error: "key_limit_exceeded" }, 429);
          }

          if (!hasJsonContentType(request)) {
            return jsonNoStore({ error: "unsupported_media_type" }, 415);
          }

          const bodyRead = await readBoundedBytes(request, MAX_API_BODY_BYTES);
          if (!bodyRead.ok) {
            return jsonNoStore(
              { error: bodyRead.reason === "too_large" ? "payload_too_large" : "invalid_json" },
              bodyRead.reason === "too_large" ? 413 : 400,
            );
          }
          let rawBody: unknown;
          try {
            rawBody = JSON.parse(new TextDecoder("utf-8").decode(bodyRead.bytes));
          } catch {
            return jsonNoStore({ error: "invalid_json" }, 400);
          }
          const parsed = CreateKeyBodySchema.safeParse(rawBody);
          if (!parsed.success) {
            return jsonNoStore({ error: "invalid_request" }, 400);
          }

          let requestedInstallations: readonly number[];
          if (parsed.data.installationIds !== undefined) {
            const uniqueInstalls = Array.from(new Set(parsed.data.installationIds));
            for (const instId of uniqueInstalls) {
              if (!auth.record.allowedInstallations.includes(instId)) {
                return jsonNoStore({ error: "installation_scope_denied" }, 403);
              }
            }
            requestedInstallations = uniqueInstalls;
          } else {
            requestedInstallations = [...auth.record.allowedInstallations];
          }

          let requestedRepos: readonly string[];
          if (parsed.data.repos !== undefined) {
            const normalizedRepos: string[] = [];
            for (const rawRepo of parsed.data.repos) {
              const normalized = normalizeRepoSlug(rawRepo);
              if (normalized === null) {
                return jsonNoStore({ error: "invalid_repo_format" }, 400);
              }
              normalizedRepos.push(normalized);
            }
            const uniqueRepos = Array.from(new Set(normalizedRepos));
            for (const repo of uniqueRepos) {
              if (!(await authorizeMachineKeyRepoAsync(auth.record, repo, installationStore))) {
                return jsonNoStore({ error: "repo_scope_denied" }, 403);
              }
            }
            requestedRepos = uniqueRepos;
          } else {
            requestedRepos = [...auth.record.allowedRepos];
          }

          if (requestedRepos.length === 0 && requestedInstallations.length === 0) {
            return jsonNoStore({ error: "empty_scope" }, 403);
          }

          const minted = await mintMachineKey({
            ownerUserId: auth.record.ownerUserId,
            ownerLogin: auth.record.ownerLogin,
            allowedInstallations: [...requestedInstallations],
            allowedRepos: [...requestedRepos],
            label: parsed.data.label,
            nowIso,
          });
          try {
            await deps.keyStore.put(minted.record);
          } catch (error: unknown) {
            if (
              typeof error === "object" &&
              error !== null &&
              "code" in error &&
              error.code === "key_limit_exceeded"
            ) {
              return jsonNoStore({ error: "key_limit_exceeded" }, 429);
            }
            if (
              typeof error === "object" &&
              error !== null &&
              "code" in error &&
              error.code === "custody_violation"
            ) {
              return jsonNoStore({ error: "invalid_request" }, 400);
            }
            throw error;
          }

          return jsonNoStore(
            {
              token: minted.token,
              key: sanitizeKeyRecord(minted.record),
            },
            201,
          );
        }

        if (deps.checkKeyMutationBudget !== undefined) {
          const mutBudget = await deps.checkKeyMutationBudget(auth.record.ownerUserId, nowMs);
          if (!mutBudget.allowed) {
            return jsonNoStore(
              { error: "key_mutation_rate_exceeded" },
              429,
              { "Retry-After": String(Math.max(1, Math.ceil(mutBudget.retryAfterSeconds))) },
            );
          }
        }

        let targetId = url.searchParams.get("id");
        if (targetId === null || targetId.trim().length === 0) {
          const bodyRead = await readBoundedBytes(request, MAX_API_BODY_BYTES);
          if (!bodyRead.ok) {
            return jsonNoStore(
              { error: bodyRead.reason === "too_large" ? "payload_too_large" : "invalid_json" },
              bodyRead.reason === "too_large" ? 413 : 400,
            );
          }
          let rawBody: unknown;
          try {
            rawBody = JSON.parse(new TextDecoder("utf-8").decode(bodyRead.bytes));
          } catch {
            return jsonNoStore({ error: "missing_key_id" }, 400);
          }
          const parsed = DeleteKeyBodySchema.safeParse(rawBody);
          if (!parsed.success) {
            return jsonNoStore({ error: "missing_key_id" }, 400);
          }
          targetId = parsed.data.id;
        }

        const ownerKeys = await deps.keyStore.listByOwner(auth.record.ownerUserId);
        const targetRecord = ownerKeys.find((entry) => entry.id === targetId.trim());
        if (targetRecord === undefined || !isKeyScopeSubset(targetRecord, auth.record)) {
          return jsonNoStore({ error: "key_not_found" }, 404);
        }
        const revoked = await deps.keyStore.revoke(targetId.trim(), auth.record.ownerUserId, nowIso);
        if (revoked === null) {
          return jsonNoStore({ error: "key_not_found" }, 404);
        }
        if (deps.onKeyRevoked !== undefined) {
          await deps.onKeyRevoked(revoked.id, revoked);
        }
        return jsonNoStore({ revoked: true, key: sanitizeKeyRecord(revoked) }, 200);
      }

      case "/v1/relay/verify": {
        const auth = await verifyMachineKey(
          request.headers.get("Authorization"),
          deps.keyStore,
          nowIso,
        );
        if (!auth.ok) {
          return jsonNoStore({ error: auth.reason }, 401);
        }
        if (deps.relayChallenges === undefined) {
          return jsonNoStore({ error: "relay_challenges_not_configured" }, 503);
        }

        if (!hasJsonContentType(request)) {
          return jsonNoStore({ error: "unsupported_media_type" }, 415);
        }

        const bodyRead = await readBoundedBytes(request, MAX_API_BODY_BYTES);
        if (!bodyRead.ok) {
          return jsonNoStore(
            { error: bodyRead.reason === "too_large" ? "payload_too_large" : "invalid_json" },
            bodyRead.reason === "too_large" ? 413 : 400,
          );
        }
        let rawBody: unknown;
        try {
          rawBody = JSON.parse(new TextDecoder("utf-8").decode(bodyRead.bytes));
        } catch {
          return jsonNoStore({ error: "invalid_json" }, 400);
        }
        const parsed = RelayVerifyBodySchema.safeParse(rawBody);
        if (!parsed.success) {
          return jsonNoStore({ error: "invalid_request" }, 400);
        }

        const built = buildChallengeUrl(parsed.data.targetUrl, deps.relaySsrfOptions);
        if (!built.ok) {
          return jsonNoStore(
            { verified: false, reason: built.reason, detail: built.detail },
            422,
          );
        }

        if (deps.checkRelayVerifyBudget !== undefined) {
          const verifyBudget = await deps.checkRelayVerifyBudget(auth.record.ownerUserId, nowMs);
          if (!verifyBudget.allowed) {
            return jsonNoStore(
              { error: "relay_verify_rate_exceeded" },
              429,
              { "Retry-After": String(Math.max(1, Math.ceil(verifyBudget.retryAfterSeconds))) },
            );
          }
        }

        if (parsed.data.action === "challenge") {
          const challengeToken = generateChallengeToken();
          const ttlMs = deps.relayChallengeTtlMs ?? DEFAULT_RELAY_CHALLENGE_TTL_MS;
          const expiresAtMs = nowMs + ttlMs;
          try {
            await deps.relayChallenges.set(
              auth.record.ownerUserId,
              built.host,
              {
                token: challengeToken,
                host: built.host,
                expiresAtMs,
              },
              nowMs,
            );
          } catch (error: unknown) {
            if (
              typeof error === "object" &&
              error !== null &&
              "code" in error &&
              error.code === "relay_challenge_limit_exceeded"
            ) {
              return jsonNoStore({ error: "relay_challenge_limit_exceeded" }, 429);
            }
            throw error;
          }
          return jsonNoStore(
            {
              challengeToken,
              challengeUrl: built.url,
              host: built.host,
              expiresAtMs,
            },
            201,
          );
        }

        let verifiedRepo: string | undefined;
        let verifiedInstallationId: number | undefined = parsed.data.installationId;
        const resolvedScopes: ResolvedRelayScope[] = [];

        if (parsed.data.repo === undefined && parsed.data.installationId !== undefined) {
          if (auth.record.allowedRepos.length > 0) {
            return jsonNoStore({ error: "repo_scope_denied" }, 403);
          }
          if (!auth.record.allowedInstallations.includes(parsed.data.installationId)) {
            return jsonNoStore({ error: "installation_scope_denied" }, 403);
          }
          resolvedScopes.push({ installationId: parsed.data.installationId });
        } else if (parsed.data.repo !== undefined) {
          const normalized = normalizeRepoSlug(parsed.data.repo);
          if (normalized === null) {
            return jsonNoStore({ error: "invalid_repo_format" }, 400);
          }
          if (!(await authorizeMachineKeyRepoAsync(auth.record, normalized, installationStore))) {
            return jsonNoStore({ error: "repo_scope_denied" }, 403);
          }
          verifiedRepo = normalized;
          const knownInstallations = await installationStore.getAll(normalized);
          if (parsed.data.installationId !== undefined) {
            if (!auth.record.allowedInstallations.includes(parsed.data.installationId)) {
              return jsonNoStore({ error: "installation_scope_denied" }, 403);
            }
            if (
              knownInstallations.length > 0 &&
              !knownInstallations.includes(parsed.data.installationId)
            ) {
              return jsonNoStore({ error: "installation_scope_denied" }, 403);
            }
            resolvedScopes.push({
              repo: normalized,
              installationId: parsed.data.installationId,
            });
          } else if (auth.record.allowedInstallations.length > 0) {
            const matchedInstallation = knownInstallations.find((instId) =>
              auth.record.allowedInstallations.includes(instId),
            );
            verifiedInstallationId = matchedInstallation;
            resolvedScopes.push({
              repo: normalized,
              ...(matchedInstallation !== undefined ? { installationId: matchedInstallation } : {}),
            });
          } else {
            resolvedScopes.push({ repo: normalized });
          }
        } else if (auth.record.allowedRepos.length > 0) {
          for (const candidateRepo of auth.record.allowedRepos) {
            const normalized = normalizeRepoSlug(candidateRepo);
            if (normalized === null) {
              continue;
            }
            if (!(await authorizeMachineKeyRepoAsync(auth.record, normalized, installationStore))) {
              continue;
            }
            if (auth.record.allowedInstallations.length > 0) {
              const knownInstallations = await installationStore.getAll(normalized);
              const matchedInstallation = knownInstallations.find((instId) =>
                auth.record.allowedInstallations.includes(instId),
              );
              resolvedScopes.push({
                repo: normalized,
                ...(matchedInstallation !== undefined
                  ? { installationId: matchedInstallation }
                  : {}),
              });
            } else {
              resolvedScopes.push({ repo: normalized });
            }
          }
          if (resolvedScopes.length === 0) {
            return jsonNoStore({ error: "repo_scope_denied" }, 403);
          }
        } else if (auth.record.allowedInstallations.length > 0) {
          for (const instId of auth.record.allowedInstallations) {
            resolvedScopes.push({ installationId: instId });
          }
        } else {
          return jsonNoStore({ error: "empty_scope" }, 403);
        }

        const storedChallenge = await deps.relayChallenges.get(
          auth.record.ownerUserId,
          built.host,
          nowMs,
        );
        if (storedChallenge === null) {
          return jsonNoStore({ error: "challenge_not_found" }, 404);
        }

        const result = await verifyDomainOwnership({
          targetUrl: parsed.data.targetUrl,
          expectedToken: storedChallenge.token,
          ...(deps.relayFetchImpl !== undefined ? { fetchImpl: deps.relayFetchImpl } : {}),
          ...(deps.relaySsrfOptions !== undefined ? { ssrfOptions: deps.relaySsrfOptions } : {}),
        });
        if (result.verified) {
          const consumeNowMs = nowMsFn();
          if (deps.relayChallenges.consumeMatching !== undefined) {
            const consumed = await deps.relayChallenges.consumeMatching(
              auth.record.ownerUserId,
              built.host,
              storedChallenge.token,
              consumeNowMs,
            );
            if (!consumed) {
              return jsonNoStore({ error: "challenge_not_found" }, 404);
            }
          } else {
            await deps.relayChallenges.delete(auth.record.ownerUserId, built.host);
          }
          if (deps.onRelayVerified !== undefined) {
            try {
              await deps.onRelayVerified({
                record: auth.record,
                host: result.host,
                targetUrl: parsed.data.targetUrl,
                ...(verifiedRepo !== undefined ? { repo: verifiedRepo } : {}),
                ...(verifiedInstallationId !== undefined
                  ? { installationId: verifiedInstallationId }
                  : {}),
                resolvedScopes,
                nowIso,
              });
            } catch (error: unknown) {
              if (
                typeof error === "object" &&
                error !== null &&
                "code" in error &&
                error.code === "relay_target_limit_exceeded"
              ) {
                return jsonNoStore({ error: "relay_target_limit_exceeded" }, 429);
              }
              if (
                typeof error === "object" &&
                error !== null &&
                "code" in error &&
                error.code === "custody_violation"
              ) {
                return jsonNoStore({ error: "invalid_request" }, 400);
              }
              throw error;
            }
          }
          return jsonNoStore(result, 200);
        }
        return jsonNoStore(result, 422);
      }

      case "/v1/state": {
        const auth = await verifyMachineKey(
          request.headers.get("Authorization"),
          deps.keyStore,
          nowIso,
        );
        if (!auth.ok) {
          return jsonNoStore({ error: auth.reason }, 401);
        }

        const rawRepo = url.searchParams.get("repo");
        const repo = rawRepo !== null ? normalizeRepoSlug(rawRepo) : null;
        if (repo === null) {
          return jsonNoStore({ error: "invalid_repo" }, 400);
        }

        if (!(await authorizeMachineKeyRepoAsync(auth.record, repo, installationStore))) {
          return jsonNoStore({ error: "repo_forbidden" }, 403);
        }

        let target: WaitTarget | undefined;
        const rawTarget = url.searchParams.get("target");
        if (rawTarget !== null) {
          let decodedTarget: unknown;
          try {
            decodedTarget = JSON.parse(rawTarget);
          } catch {
            return jsonNoStore({ error: "invalid_target" }, 400);
          }
          const parsedTarget = WaitTargetSchema.safeParse(decodedTarget);
          if (!parsedTarget.success) {
            return jsonNoStore({ error: "invalid_target" }, 400);
          }
          target = parsedTarget.data;
        }

        const parsedExplain = parseStateExplainQueryParams(url.searchParams);
        if (!parsedExplain.ok) {
          return jsonNoStore({ error: parsedExplain.error }, 400);
        }

        const stateResult = await deps.queryRepoState(repo, target, nowMs, parsedExplain.explain);
        return jsonNoStore(stateResult, 200);
      }

      case "/v1/connect": {
        const auth = await verifyMachineKey(
          request.headers.get("Authorization"),
          deps.keyStore,
          nowIso,
        );
        if (!auth.ok) {
          return jsonNoStore({ error: auth.reason }, 401);
        }

        const upgrade = request.headers.get("Upgrade");
        if (upgrade === null || upgrade.toLowerCase() !== "websocket") {
          return jsonNoStore({ error: "upgrade_required" }, 426);
        }

        return deps.handleWebSocketUpgrade(request, auth.record, deps.installationRegistry);
      }

      case "/v1/waits": {
        const auth = await verifyMachineKey(
          request.headers.get("Authorization"),
          deps.keyStore,
          nowIso,
        );
        if (!auth.ok) {
          return jsonNoStore({ error: auth.reason }, 401);
        }

        if (request.method === "POST") {
          if (deps.registerDetachedWait === undefined) {
            return jsonNoStore({ error: "detached_waits_not_configured" }, 503);
          }
          if (!hasJsonContentType(request)) {
            return jsonNoStore({ error: "unsupported_media_type" }, 415);
          }
          const bodyRead = await readBoundedBytes(request, MAX_API_BODY_BYTES);
          if (!bodyRead.ok) {
            return jsonNoStore(
              { error: bodyRead.reason === "too_large" ? "payload_too_large" : "invalid_json" },
              bodyRead.reason === "too_large" ? 413 : 400,
            );
          }
          let rawBody: unknown;
          try {
            rawBody = JSON.parse(new TextDecoder("utf-8").decode(bodyRead.bytes));
          } catch {
            return jsonNoStore({ error: "invalid_json" }, 400);
          }
          const parsed = CreateDetachedWaitRequestSchema.safeParse(rawBody);
          if (!parsed.success) {
            return jsonNoStore({ error: "invalid_request" }, 400);
          }
          const repo = normalizeRepoSlug(parsed.data.repo);
          if (repo === null) {
            return jsonNoStore({ error: "invalid_repo" }, 400);
          }
          if (!(await authorizeMachineKeyRepoAsync(auth.record, repo, installationStore))) {
            return jsonNoStore({ error: "repo_forbidden" }, 403);
          }
          if (parsed.data.destinationId !== undefined) {
            if (deps.wakeupDestinations === undefined) {
              return jsonNoStore({ error: "destinations_not_configured" }, 503);
            }
            const dest = await deps.wakeupDestinations.getForOwner(
              auth.record.ownerUserId,
              parsed.data.destinationId,
            );
            if (dest === null) {
              return jsonNoStore({ error: "destination_not_found" }, 404);
            }
            if (dest.status !== "verified") {
              return jsonNoStore({ error: "destination_unverified" }, 422);
            }
          }
          const result = await deps.registerDetachedWait(
            {
              ownerUserId: auth.record.ownerUserId,
              keyId: auth.record.id,
              repo,
              target: parsed.data.target,
              timeoutSeconds: parsed.data.timeoutSeconds,
              ...(parsed.data.clientIntentId !== undefined
                ? { clientIntentId: parsed.data.clientIntentId }
                : {}),
              ...(parsed.data.label !== undefined ? { label: parsed.data.label } : {}),
              ...(parsed.data.destinationId !== undefined
                ? { destinationId: parsed.data.destinationId }
                : {}),
              allowedRepos: auth.record.allowedRepos,
              allowedInstallations: auth.record.allowedInstallations,
            },
            nowMs,
          );
          if (!result.ok) {
            if (result.error === "repo_forbidden") {
              return jsonNoStore({ error: "repo_forbidden" }, 403);
            }
            return jsonNoStore(
              {
                error: result.error,
                limit: result.limit,
                activeCount: result.activeCount,
              },
              429,
            );
          }
          return jsonNoStore(
            {
              wait: result.wait,
              deduplicated: result.deduplicated,
              ...(result.inboxItem !== undefined ? { inboxItem: result.inboxItem } : {}),
            },
            result.deduplicated ? 200 : 201,
          );
        }

        if (request.method === "GET") {
          if (deps.listDetachedWaits === undefined) {
            return jsonNoStore({ error: "detached_waits_not_configured" }, 503);
          }
          const rawRepo = url.searchParams.get("repo");
          const repo = rawRepo !== null ? normalizeRepoSlug(rawRepo) : null;
          if (repo === null) {
            return jsonNoStore({ error: "invalid_repo" }, 400);
          }
          if (!(await authorizeMachineKeyRepoAsync(auth.record, repo, installationStore))) {
            return jsonNoStore({ error: "repo_forbidden" }, 403);
          }
          const rawStatus = url.searchParams.get("status") ?? "all";
          const parsedStatus = WaitStatusFilterSchema.safeParse(rawStatus);
          if (!parsedStatus.success) {
            return jsonNoStore({ error: "invalid_status" }, 400);
          }
          const waits = await deps.listDetachedWaits(
            auth.record.ownerUserId,
            repo,
            parsedStatus.data,
            nowMs,
          );
          return jsonNoStore({ waits }, 200);
        }

        if (deps.cancelDetachedWait === undefined) {
          return jsonNoStore({ error: "detached_waits_not_configured" }, 503);
        }
        let targetRepoRaw = url.searchParams.get("repo");
        let targetWaitId = url.searchParams.get("id") ?? url.searchParams.get("waitId");
        if (targetRepoRaw === null || targetWaitId === null) {
          const bodyRead = await readBoundedBytes(request, MAX_API_BODY_BYTES);
          if (bodyRead.ok && bodyRead.bytes.byteLength > 0) {
            try {
              const rawBody: unknown = JSON.parse(new TextDecoder("utf-8").decode(bodyRead.bytes));
              const parsed = WaitDeleteBodySchema.safeParse(rawBody);
              if (parsed.success) {
                targetRepoRaw = targetRepoRaw ?? parsed.data.repo ?? null;
                targetWaitId = targetWaitId ?? parsed.data.waitId ?? parsed.data.id ?? null;
              }
            } catch {
              return jsonNoStore({ error: "invalid_json" }, 400);
            }
          }
        }
        const repo = targetRepoRaw !== null ? normalizeRepoSlug(targetRepoRaw) : null;
        if (repo === null || targetWaitId === null || targetWaitId.trim().length === 0) {
          return jsonNoStore({ error: "invalid_request" }, 400);
        }
        if (!(await authorizeMachineKeyRepoAsync(auth.record, repo, installationStore))) {
          return jsonNoStore({ error: "repo_forbidden" }, 403);
        }
        const cancelled = await deps.cancelDetachedWait(
          auth.record.ownerUserId,
          repo,
          targetWaitId.trim(),
          nowMs,
        );
        if (cancelled === null) {
          return jsonNoStore({ error: "wait_not_found" }, 404);
        }
        return jsonNoStore({ cancelled: true, wait: cancelled }, 200);
      }

      case "/v1/inbox": {
        const auth = await verifyMachineKey(
          request.headers.get("Authorization"),
          deps.keyStore,
          nowIso,
        );
        if (!auth.ok) {
          return jsonNoStore({ error: auth.reason }, 401);
        }

        if (request.method === "GET") {
          if (deps.listInboxItems === undefined) {
            return jsonNoStore({ error: "inbox_not_configured" }, 503);
          }
          const rawRepo = url.searchParams.get("repo");
          const repo = rawRepo !== null ? normalizeRepoSlug(rawRepo) : null;
          if (repo === null) {
            return jsonNoStore({ error: "invalid_repo" }, 400);
          }
          if (!(await authorizeMachineKeyRepoAsync(auth.record, repo, installationStore))) {
            return jsonNoStore({ error: "repo_forbidden" }, 403);
          }
          const includeAcked = url.searchParams.get("include_acked") === "true";
          const items = await deps.listInboxItems(
            auth.record.ownerUserId,
            repo,
            includeAcked,
            nowMs,
          );
          return jsonNoStore({ items }, 200);
        }

        if (!hasJsonContentType(request)) {
          return jsonNoStore({ error: "unsupported_media_type" }, 415);
        }
        const bodyRead = await readBoundedBytes(request, MAX_API_BODY_BYTES);
        if (!bodyRead.ok) {
          return jsonNoStore(
            { error: bodyRead.reason === "too_large" ? "payload_too_large" : "invalid_json" },
            bodyRead.reason === "too_large" ? 413 : 400,
          );
        }
        let rawBody: unknown;
        try {
          rawBody = JSON.parse(new TextDecoder("utf-8").decode(bodyRead.bytes));
        } catch {
          return jsonNoStore({ error: "invalid_json" }, 400);
        }
        const parsed = InboxActionRequestSchema.safeParse(rawBody);
        if (!parsed.success) {
          return jsonNoStore({ error: "invalid_request" }, 400);
        }
        const repo = normalizeRepoSlug(parsed.data.repo);
        if (repo === null) {
          return jsonNoStore({ error: "invalid_repo" }, 400);
        }
        if (!(await authorizeMachineKeyRepoAsync(auth.record, repo, installationStore))) {
          return jsonNoStore({ error: "repo_forbidden" }, 403);
        }

        if (parsed.data.action === "claim") {
          if (deps.claimInboxItems === undefined) {
            return jsonNoStore({ error: "inbox_not_configured" }, 503);
          }
          const items = await deps.claimInboxItems(
            {
              ownerUserId: auth.record.ownerUserId,
              repo,
              consumerId: parsed.data.consumerId,
              leaseSeconds: parsed.data.leaseSeconds,
              maxItems: parsed.data.maxItems,
              ...(parsed.data.waitId !== undefined ? { waitId: parsed.data.waitId } : {}),
            },
            nowMs,
          );
          return jsonNoStore({ items }, 200);
        }

        if (deps.ackInboxItem === undefined) {
          return jsonNoStore({ error: "inbox_not_configured" }, 503);
        }
        const acked = await deps.ackInboxItem(
          {
            ownerUserId: auth.record.ownerUserId,
            repo,
            inboxId: parsed.data.inboxId,
            leaseGeneration: parsed.data.leaseGeneration,
          },
          nowMs,
        );
        if (acked.status === "not_found") {
          return jsonNoStore({ error: "inbox_item_not_found" }, 404);
        }
        if (acked.status === "expired") {
          return jsonNoStore({ error: "inbox_item_expired" }, 410);
        }
        if (acked.status === "lease_mismatch") {
          return jsonNoStore(
            { error: "lease_generation_mismatch", currentGeneration: acked.currentGeneration },
            409,
          );
        }
        if (acked.status === "lease_expired") {
          return jsonNoStore(
            { error: "lease_expired", currentGeneration: acked.currentGeneration },
            409,
          );
        }
        return jsonNoStore(
          { acked: true, alreadyAcked: acked.alreadyAcked, item: acked.item },
          200,
        );
      }

      case "/v1/destinations": {
        const auth = await verifyMachineKey(
          request.headers.get("Authorization"),
          deps.keyStore,
          nowIso,
        );
        if (!auth.ok) {
          return jsonNoStore({ error: auth.reason }, 401);
        }
        if (deps.wakeupDestinations === undefined) {
          return jsonNoStore({ error: "destinations_not_configured" }, 503);
        }

        if (request.method === "GET") {
          const destinations = await deps.wakeupDestinations.listByOwner(
            auth.record.ownerUserId,
          );
          return jsonNoStore({ destinations }, 200);
        }

        if (request.method === "DELETE") {
          let destinationId =
            url.searchParams.get("id") ?? url.searchParams.get("destinationId");
          if (destinationId === null) {
            const bodyRead = await readBoundedBytes(request, MAX_API_BODY_BYTES);
            if (bodyRead.ok && bodyRead.bytes.byteLength > 0) {
              try {
                const rawBody: unknown = JSON.parse(
                  new TextDecoder("utf-8").decode(bodyRead.bytes),
                );
                const parsed = DestinationDeleteBodySchema.safeParse(rawBody);
                if (parsed.success) {
                  destinationId = parsed.data.destinationId ?? parsed.data.id ?? null;
                }
              } catch {
                return jsonNoStore({ error: "invalid_json" }, 400);
              }
            }
          }
          if (destinationId === null || destinationId.trim().length === 0) {
            return jsonNoStore({ error: "invalid_request" }, 400);
          }
          const disabled = await deps.wakeupDestinations.disable(
            auth.record.ownerUserId,
            destinationId.trim(),
            nowIso,
          );
          if (disabled === null) {
            return jsonNoStore({ error: "destination_not_found" }, 404);
          }
          return jsonNoStore({ disabled: true, destination: disabled }, 200);
        }

        if (!hasJsonContentType(request)) {
          return jsonNoStore({ error: "unsupported_media_type" }, 415);
        }
        const bodyRead = await readBoundedBytes(request, MAX_API_BODY_BYTES);
        if (!bodyRead.ok) {
          return jsonNoStore(
            { error: bodyRead.reason === "too_large" ? "payload_too_large" : "invalid_json" },
            bodyRead.reason === "too_large" ? 413 : 400,
          );
        }
        let rawBody: unknown;
        try {
          rawBody = JSON.parse(new TextDecoder("utf-8").decode(bodyRead.bytes));
        } catch {
          return jsonNoStore({ error: "invalid_json" }, 400);
        }
        const parsed = DestinationActionRequestSchema.safeParse(rawBody);
        if (!parsed.success) {
          return jsonNoStore({ error: "invalid_request" }, 400);
        }

        if (deps.checkRelayVerifyBudget !== undefined) {
          const probeBudget = await deps.checkRelayVerifyBudget(auth.record.ownerUserId, nowMs);
          if (!probeBudget.allowed) {
            return jsonNoStore(
              { error: "relay_verify_rate_exceeded" },
              429,
              { "Retry-After": String(Math.max(1, Math.ceil(probeBudget.retryAfterSeconds))) },
            );
          }
        }

        if (parsed.data.action === "add" || parsed.data.action === "challenge") {
          const built = buildChallengeUrl(
            parsed.data.url,
            deps.relaySsrfOptions,
            WAKEUP_CHALLENGE_PATH,
          );
          if (!built.ok) {
            return jsonNoStore(
              { ok: false, reason: built.reason, detail: built.detail },
              422,
            );
          }
          const challengeToken = generateWakeupChallengeToken();
          const ttlMs = deps.relayChallengeTtlMs ?? DEFAULT_RELAY_CHALLENGE_TTL_MS;
          const expiresAtMs = nowMs + ttlMs;
          const destinationId = `dst_${crypto.randomUUID()}`;
          try {
            const created = await deps.wakeupDestinations.createOrResetChallenge(
              {
                destinationId,
                ownerUserId: auth.record.ownerUserId,
                url: parsed.data.url,
                host: built.host,
                label: parsed.data.label ?? built.host,
                challengeToken,
                challengeExpiresAtMs: expiresAtMs,
                nowIso,
                ...(deps.relaySsrfOptions !== undefined
                  ? { ssrfOptions: deps.relaySsrfOptions }
                  : {}),
              },
              nowMs,
            );
            return jsonNoStore(
              {
                destination: created.destination,
                challengeToken: created.challengeToken,
                challengeUrl: built.url,
                host: built.host,
                expiresAtMs: created.challengeExpiresAtMs,
              },
              201,
            );
          } catch (error: unknown) {
            if (
              typeof error === "object" &&
              error !== null &&
              "code" in error &&
              error.code === "wakeup_destination_limit_exceeded"
            ) {
              return jsonNoStore({ error: "wakeup_destination_limit_exceeded" }, 429);
            }
            if (
              typeof error === "object" &&
              error !== null &&
              "code" in error &&
              error.code === "custody_violation"
            ) {
              return jsonNoStore({ error: "custody_violation" }, 400);
            }
            return jsonNoStore({ error: "invalid_request" }, 400);
          }
        }

        let destinationId = parsed.data.destinationId;
        if (destinationId === undefined && parsed.data.url !== undefined) {
          const validatedVerifyUrl = validateRelayUrl(parsed.data.url, deps.relaySsrfOptions);
          if (!validatedVerifyUrl.ok) {
            return jsonNoStore(
              {
                verified: false,
                reason: validatedVerifyUrl.reason,
                detail: validatedVerifyUrl.detail,
              },
              422,
            );
          }
          const canonicalVerifyUrl = validatedVerifyUrl.url.toString();
          const all = await deps.wakeupDestinations.listByOwner(auth.record.ownerUserId);
          const matching = all
            .filter((entry) => entry.url === canonicalVerifyUrl && entry.status === "pending")
            .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
          destinationId = matching[0]?.destinationId;
        }
        if (destinationId === undefined) {
          return jsonNoStore({ error: "destination_not_found" }, 404);
        }
        const pending = await deps.wakeupDestinations.getPendingChallenge(
          auth.record.ownerUserId,
          destinationId,
          nowMs,
        );
        if (pending === null) {
          return jsonNoStore({ verified: false, reason: "challenge_missing_or_expired" }, 422);
        }
        const verifiedCheck = await verifyDomainOwnership({
          targetUrl: pending.destination.url,
          expectedToken: pending.challengeToken,
          challengePath: WAKEUP_CHALLENGE_PATH,
          ...(deps.relayFetchImpl !== undefined ? { fetchImpl: deps.relayFetchImpl } : {}),
          ...(deps.relaySsrfOptions !== undefined ? { ssrfOptions: deps.relaySsrfOptions } : {}),
        });
        if (!verifiedCheck.verified) {
          return jsonNoStore(
            {
              verified: false,
              reason: verifiedCheck.reason,
              detail: verifiedCheck.detail,
            },
            422,
          );
        }
        const marked = await deps.wakeupDestinations.markVerified(
          auth.record.ownerUserId,
          destinationId,
          nowIso,
        );
        if (marked === null) {
          return jsonNoStore({ verified: false, reason: "challenge_missing_or_expired" }, 422);
        }
        return jsonNoStore(
          {
            verified: true,
            destination: marked.destination,
            signingSecret: marked.signingSecret,
            checkedUrl: verifiedCheck.checkedUrl,
          },
          200,
        );
      }

      default: {
        return jsonNoStore({ error: "not_found" }, 404);
      }
    }
  };

  return async (request: Request): Promise<Response> => {
    const response = await handleRequest(request);
    if (hasForbiddenRawPath(request.url)) {
      return response;
    }
    let pathname: string;
    try {
      pathname = new URL(request.url).pathname;
    } catch {
      return response;
    }
    if (extractRawPath(request.url) !== pathname) {
      return response;
    }
    const route = GATEWAY_ROUTES.find((entry) => entry.path === pathname);
    if (route?.allowCors === true && request.method !== "OPTIONS") {
      return applyCorsHeaders(
        response,
        request.headers.get("Origin"),
        consoleConfig.allowedConsoleOrigins,
        route.methods,
      );
    }
    return response;
  };
}

export interface LocalRepoHubOptions {
  readonly sql?: SqlStorageAdapter;
  readonly sockets?: SocketRegistry;
  readonly alarms?: AlarmScheduler;
  readonly nowMs?: () => number;
  readonly maxConcurrentSockets?: number;
  readonly maxConcurrentSocketsPerKey?: number;
  readonly maxActiveDetachedWaitsPerOwner?: number;
  readonly inboxRetentionHours?: number;
  readonly wakeupDestinations?: WakeupDestinationStore;
  readonly wakeupFetchImpl?: typeof fetch;
  readonly wakeupSsrfOptions?: SsrfGuardOptions;
  readonly admitWakeupDelivery?: (
    ownerUserId: number,
    nowMs: number,
  ) => Promise<BudgetCheckOutcome>;
  readonly onInterestArmed?: (
    socketId: string,
    interestIds: readonly string[],
    interests: readonly Interest[],
  ) => void;
}

class NoopAlarmScheduler implements AlarmScheduler {
  public scheduledAtMs: number | null = null;

  public async setAlarm(timestampMs: number): Promise<void> {
    this.scheduledAtMs = timestampMs;
  }

  public async getAlarm(): Promise<number | null> {
    return this.scheduledAtMs;
  }

  public async deleteAlarm(): Promise<void> {
    this.scheduledAtMs = null;
  }
}

export class LocalGatewayHub {
  private readonly repoStates = new Map<string, RepoState>();
  private readonly activeSockets = new Set<HibernatableSocketLike>();
  private readonly socketIds = new Map<HibernatableSocketLike, string>();
  private readonly socketAuthRecords = new Map<string, MachineKeyRecord>();
  private readonly revokedKeyIds = new Set<string>();
  private readonly alarms: AlarmScheduler;
  public readonly core: RepoHubCore;
  public readonly installationRegistry: RepoInstallationRegistry;
  private readonly nowMs: () => number;

  public constructor(
    installationRegistry: RepoInstallationRegistry,
    options: LocalRepoHubOptions = {},
  ) {
    this.installationRegistry = installationRegistry;
    this.nowMs = options.nowMs ?? (() => Date.now());
    const sql = options.sql ?? new InMemoryRepoHubSqlAdapter();
    const sockets = options.sockets ?? {
      getWebSockets: () => Array.from(this.activeSockets),
    };
    this.alarms = options.alarms ?? new NoopAlarmScheduler();

    this.core = new RepoHubCore(sql, sockets, this.alarms, {
      nowMs: this.nowMs,
      ...(options.maxConcurrentSockets !== undefined
        ? { maxConcurrentSocketsPerOwner: options.maxConcurrentSockets }
        : {}),
      ...(options.maxConcurrentSocketsPerKey !== undefined
        ? { maxConcurrentSocketsPerKey: options.maxConcurrentSocketsPerKey }
        : {}),
      authorizeRepo: (repo, context) => {
        const record = this.socketAuthRecords.get(context.socketId);
        if (record === undefined || record.revoked || this.revokedKeyIds.has(record.id)) {
          return false;
        }
        return authorizeMachineKeyRepo(record, repo, this.installationRegistry);
      },
      evaluateWaitTarget: (repo, target, nowMs, context) => {
        const state = this.getOrCreateRepoState(repo);
        return evaluatePredicate(state, target, nowMs, context);
      },
      ...(options.onInterestArmed !== undefined
        ? { onInterestArmed: options.onInterestArmed }
        : {}),
      ...(options.maxActiveDetachedWaitsPerOwner !== undefined
        ? { maxActiveDetachedWaitsPerOwner: options.maxActiveDetachedWaitsPerOwner }
        : {}),
      ...(options.inboxRetentionHours !== undefined
        ? { inboxRetentionHours: options.inboxRetentionHours }
        : {}),
      authorizeDetachedWait: (input) => {
        if (this.revokedKeyIds.has(input.keyId)) {
          return false;
        }
        const syntheticRecord: MachineKeyRecord = {
          id: input.keyId,
          tokenHash: "0".repeat(64),
          prefix: "wfg_000000",
          ownerUserId: input.ownerUserId,
          ownerLogin: "local",
          allowedRepos: input.allowedRepos,
          allowedInstallations: input.allowedInstallations,
          label: "detached",
          createdAt: "1970-01-01T00:00:00.000Z",
          lastUsedAt: null,
          revoked: false,
          revokedAt: null,
        };
        return authorizeMachineKeyRepo(syntheticRecord, input.repo, this.installationRegistry);
      },
      ...(options.wakeupDestinations !== undefined
        ? {
            resolveWakeupDestination: async (ownerUserId, destinationId) => {
              const verified = await options.wakeupDestinations?.getInternalVerified(
                ownerUserId,
                destinationId,
              );
              if (verified === null || verified === undefined) {
                return null;
              }
              return {
                url: verified.destination.url,
                signingSecret: verified.signingSecret,
              };
            },
          }
        : {}),
      ...(options.admitWakeupDelivery !== undefined
        ? { admitWakeupDelivery: options.admitWakeupDelivery }
        : {}),
      ...(options.wakeupFetchImpl !== undefined
        ? { wakeupFetchImpl: options.wakeupFetchImpl }
        : {}),
      ...(options.wakeupSsrfOptions !== undefined
        ? { wakeupSsrfOptions: options.wakeupSsrfOptions }
        : {}),
    });
  }

  public revokeKey(keyId: string): void {
    this.revokedKeyIds.add(keyId);
    this.core.revokeKeyDetachedWaits(keyId);
    for (const socket of Array.from(this.activeSockets)) {
      const socketId = this.socketIds.get(socket);
      const record = socketId !== undefined ? this.socketAuthRecords.get(socketId) : undefined;
      if (socketId !== undefined && record?.id === keyId) {
        this.detachSocket(socket, socketId);
        try {
          socket.close(1008, "key_revoked");
        } catch {
          // already closed
        }
      }
    }
  }

  public getOrCreateRepoState(repo: string): RepoState {
    const key = normalizeRepoSlug(repo) ?? repo.toLowerCase();
    const existing = this.repoStates.get(key);
    if (existing !== undefined) {
      return existing;
    }
    const created = createRepoState(key);
    this.repoStates.set(key, created);
    return created;
  }

  public async attachSocket(
    socket: HibernatableSocketLike,
    options: AttachSocketOptions,
    authRecord: MachineKeyRecord,
  ): Promise<void> {
    const capacity = this.core.checkSocketCapacity(authRecord.id, options.nowMs ?? this.nowMs());
    if (!capacity.allowed) {
      const err = new Error(`Socket limit exceeded for ${capacity.scope}`);
      Object.defineProperty(err, "code", { value: "socket_limit_exceeded" });
      Object.defineProperty(err, "scope", { value: capacity.scope });
      throw err;
    }
    this.socketAuthRecords.set(options.socketId, authRecord);
    this.socketIds.set(socket, options.socketId);
    this.activeSockets.add(socket);
    await this.core.attachSocket(socket, {
      ...options,
      principalId: `key:${authRecord.id}`,
      keyId: authRecord.id,
      ownerLogin: authRecord.ownerLogin,
      allowedRepos: authRecord.allowedRepos,
      allowedInstallations: authRecord.allowedInstallations,
    });
  }

  public detachSocket(socket: HibernatableSocketLike, socketId: string): void {
    this.activeSockets.delete(socket);
    this.socketIds.delete(socket);
    this.socketAuthRecords.delete(socketId);
    this.core.detachSocket(socketId);
  }

  public async handleClientMessage(
    socket: HibernatableSocketLike,
    rawMessage: string,
    nowMs: number = this.nowMs(),
  ): Promise<void> {
    await this.core.handleClientMessage(socket, rawMessage, nowMs);
  }

  public async ingestWebhook(
    repo: string,
    record: NormalizedWebhookRecord,
    nowMs: number = this.nowMs(),
  ): Promise<{ readonly state: RepoState; readonly outcome: IngestOutcome }> {
    const key = normalizeRepoSlug(repo) ?? repo.toLowerCase();
    const prevState = this.getOrCreateRepoState(key);
    const isDuplicate =
      prevState.seenDeliveryIds.includes(record.event.deliveryId) ||
      this.core.ringBuffer.hasDelivery(record.event.deliveryId);
    const forcedSeq = isDuplicate ? undefined : this.core.ringBuffer.getLatestSeq() + 1;
    const nextState = isDuplicate
      ? prevState
      : applyWebhookEvent(
          prevState,
          record,
          forcedSeq !== undefined ? { forcedSeq } : undefined,
        );
    this.repoStates.set(key, nextState);

    const incomingEvent = toHubIncomingEvent(record);
    const outcome = await this.core.ingestEvent(incomingEvent, nowMs);
    if (outcome.appendResult.deduplicated && nextState !== prevState) {
      this.repoStates.set(key, prevState);
      return { state: prevState, outcome };
    }
    return { state: nextState, outcome };
  }

  public queryState(
    repo: string,
    target: WaitTarget | undefined,
    nowMs: number = this.nowMs(),
    explain?: RepoStateExplainOptions,
  ): RepoStateQueryResult {
    const key = normalizeRepoSlug(repo) ?? repo.toLowerCase();
    const state = this.getOrCreateRepoState(key);
    const seq = this.core.ringBuffer.getLatestSeq();
    const cursor = this.core.ringBuffer.getLatestCursor();
    const stateSummary = summarizeRepoState(state);
    const evaluation = target !== undefined ? evaluatePredicate(state, target, nowMs) : undefined;
    const pr =
      explain?.prNumber !== undefined
        ? explainPullRequest(
            state,
            explain.prNumber,
            {
              ...(explain.headSha !== undefined ? { headSha: explain.headSha } : {}),
              ...(explain.ignore !== undefined ? { ignore: explain.ignore } : {}),
              ...(explain.quiet !== undefined ? { quiet: explain.quiet } : {}),
            },
            nowMs,
          )
        : undefined;
    return {
      repo: key,
      seq,
      cursor,
      stateSummary,
      ...(evaluation !== undefined ? { evaluation } : {}),
      ...(pr !== undefined ? { pr, seeded: false } : {}),
    };
  }

  public async onAlarm(nowMs: number = this.nowMs()): Promise<AlarmOutcome> {
    return this.core.onAlarm(nowMs);
  }
}
