import { z } from "zod";
import { PLATFORM_LIMITS } from "../policies/platform-limits.js";
import {
  type MachineKeyStore,
  bytesToBase64Url,
  constantTimeEqual,
  mintMachineKey,
  normalizeRepoSlug,
  randomBase64Url,
  sha256Bytes,
  utf8ToBytes,
} from "./machine-keys.js";
import { isForbiddenHost, validateGatewayOrigin } from "./manifest.js";

export const DEFAULT_OAUTH_CHALLENGE_TTL_MS = 10 * 60 * 1000;
export const MAX_OAUTH_CHALLENGE_TTL_MS = 15 * 60 * 1000;
export const MAX_AUTH_EXCHANGE_BODY_BYTES = 64 * 1024;
export const MAX_UNNARROWED_INSTALLATIONS = PLATFORM_LIMITS.maxInstallationsPerExchange;
export const DEFAULT_GITHUB_OAUTH_BASE_URL = "https://github.com";

const PKCE_VERIFIER_REGEX = /^[A-Za-z0-9._~-]{43,128}$/;
const BASE64URL_43_REGEX = /^[A-Za-z0-9_-]{43}$/;
const PRINTABLE_NON_WS_TOKEN_REGEX = /^[\x21-\x7e]{10,512}$/;
const NO_STORE_HEADERS: Record<string, string> = {
  "Cache-Control": "no-store",
  Pragma: "no-cache",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Robots-Tag": "noindex, nofollow",
};

function isStrictLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "127.0.0.1" || lower === "localhost" || lower === "[::1]";
}

export function validateAndNormalizeGitHubBaseUrl(
  rawBaseUrl: string,
  allowLoopbackHttp: boolean,
  label: string,
): string {
  let parsed: URL;
  try {
    parsed = new URL(rawBaseUrl);
  } catch {
    throw new Error(`${label} must be a valid URL`);
  }
  if (
    parsed.username.length > 0 ||
    parsed.password.length > 0 ||
    parsed.search.length > 0 ||
    parsed.hash.length > 0
  ) {
    throw new Error(
      `${label} must not include credentials, query parameters, or fragments`,
    );
  }
  if (isStrictLoopbackHost(parsed.hostname)) {
    if (!allowLoopbackHttp) {
      throw new Error(`Loopback ${label} is disabled`);
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`Loopback ${label} must use http:// or https://`);
    }
  } else {
    if (parsed.protocol !== "https:") {
      throw new Error(`${label} must use HTTPS`);
    }
    if (isForbiddenHost(parsed.hostname)) {
      throw new Error(`${label} host is disallowed`);
    }
  }
  const trimmedPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${trimmedPath}`;
}

export const OAuthLoginModeSchema = z.enum(["popup", "redirect"]);

export type OAuthLoginMode = z.infer<typeof OAuthLoginModeSchema>;

export const OAuthLoginChallengeSchema = z
  .object({
    state: z.string().regex(BASE64URL_43_REGEX),
    codeVerifier: z.string().regex(BASE64URL_43_REGEX),
    codeChallenge: z.string().regex(BASE64URL_43_REGEX),
    createdAtMs: z.number().int().nonnegative(),
    expiresAtMs: z.number().int().positive(),
    returnOrigin: z.string().min(1).max(255).optional(),
    mode: OAuthLoginModeSchema.default("popup"),
  })
  .strict();

export type OAuthLoginChallenge = z.infer<typeof OAuthLoginChallengeSchema>;

export async function computeS256CodeChallenge(codeVerifier: string): Promise<string> {
  if (!PKCE_VERIFIER_REGEX.test(codeVerifier)) {
    throw new Error("Invalid PKCE code verifier format");
  }
  const digest = await sha256Bytes(utf8ToBytes(codeVerifier));
  return bytesToBase64Url(digest);
}

export interface CreateOAuthChallengeOptions {
  readonly nowMs?: number;
  readonly ttlMs?: number;
  readonly returnOrigin?: string;
  readonly mode?: OAuthLoginMode;
}

export async function createOAuthLoginChallenge(
  options: CreateOAuthChallengeOptions = {},
): Promise<OAuthLoginChallenge> {
  const nowMs = options.nowMs ?? Date.now();
  const ttlMs = options.ttlMs ?? DEFAULT_OAUTH_CHALLENGE_TTL_MS;
  if (!Number.isInteger(nowMs) || nowMs < 0) {
    throw new Error("Invalid challenge timestamp");
  }
  if (!Number.isInteger(ttlMs) || ttlMs <= 0 || ttlMs > MAX_OAUTH_CHALLENGE_TTL_MS) {
    throw new Error("OAuth challenge TTL must be within 1..900000 milliseconds");
  }
  const validatedReturnOrigin =
    options.returnOrigin !== undefined
      ? validateGatewayOrigin(options.returnOrigin)
      : undefined;
  const state = randomBase64Url(32);
  const codeVerifier = randomBase64Url(32);
  const codeChallenge = await computeS256CodeChallenge(codeVerifier);
  return OAuthLoginChallengeSchema.parse({
    state,
    codeVerifier,
    codeChallenge,
    createdAtMs: nowMs,
    expiresAtMs: nowMs + ttlMs,
    ...(validatedReturnOrigin !== undefined ? { returnOrigin: validatedReturnOrigin } : {}),
    mode: options.mode ?? "popup",
  });
}

export interface BuildGitHubAuthorizeUrlInput {
  readonly clientId: string;
  readonly redirectUri: string;
  readonly state: string;
  readonly codeChallenge: string;
  readonly oauthBaseUrl?: string;
  readonly allowLoopbackHttp?: boolean;
}

export function buildGitHubAuthorizeUrl(input: BuildGitHubAuthorizeUrlInput): string {
  const clientId = input.clientId.trim();
  if (clientId.length === 0) {
    throw new Error("GitHub OAuth clientId must be non-empty");
  }
  if (!BASE64URL_43_REGEX.test(input.state)) {
    throw new Error("OAuth state must be a 43-character base64url token");
  }
  if (!BASE64URL_43_REGEX.test(input.codeChallenge)) {
    throw new Error("PKCE codeChallenge must be a 43-character base64url S256 digest");
  }
  let redirect: URL;
  try {
    redirect = new URL(input.redirectUri);
  } catch {
    throw new Error("OAuth redirectUri must be a valid URL");
  }
  if (redirect.protocol !== "https:") {
    throw new Error("OAuth redirectUri must use HTTPS");
  }
  if (redirect.port.length > 0) {
    throw new Error("OAuth redirectUri must not specify a non-default port");
  }
  if (redirect.username.length > 0 || redirect.password.length > 0) {
    throw new Error("OAuth redirectUri must not embed credentials");
  }
  if (redirect.search.length > 0) {
    throw new Error("OAuth redirectUri must not include query parameters");
  }
  if (redirect.hash.length > 0) {
    throw new Error("OAuth redirectUri must not include a fragment");
  }
  if (isForbiddenHost(redirect.hostname)) {
    throw new Error("OAuth redirectUri host is disallowed");
  }

  const oauthBaseUrl = validateAndNormalizeGitHubBaseUrl(
    input.oauthBaseUrl ?? DEFAULT_GITHUB_OAUTH_BASE_URL,
    input.allowLoopbackHttp === true,
    "GitHub OAuth base URL",
  );
  const authorizeUrl = new URL(`${oauthBaseUrl}/login/oauth/authorize`);
  authorizeUrl.searchParams.set("client_id", clientId);
  authorizeUrl.searchParams.set("redirect_uri", redirect.toString());
  authorizeUrl.searchParams.set("response_type", "code");
  authorizeUrl.searchParams.set("code_challenge", input.codeChallenge);
  authorizeUrl.searchParams.set("code_challenge_method", "S256");
  authorizeUrl.searchParams.set("state", input.state);
  return authorizeUrl.toString();
}

export interface VerifyOAuthCallbackInput {
  readonly challenge: OAuthLoginChallenge;
  readonly receivedState: string | null;
  readonly nowMs?: number;
}

export type VerifyOAuthCallbackResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly reason: "missing_state" | "expired" | "state_mismatch" | "invalid_timestamp";
    };

export function verifyOAuthCallback(input: VerifyOAuthCallbackInput): VerifyOAuthCallbackResult {
  const nowMs = input.nowMs ?? Date.now();
  if (!Number.isFinite(nowMs)) {
    return { ok: false, reason: "invalid_timestamp" };
  }
  if (nowMs >= input.challenge.expiresAtMs) {
    return { ok: false, reason: "expired" };
  }
  if (input.receivedState === null || input.receivedState.length === 0) {
    return { ok: false, reason: "missing_state" };
  }
  if (!BASE64URL_43_REGEX.test(input.receivedState)) {
    return { ok: false, reason: "state_mismatch" };
  }
  if (!constantTimeEqual(input.challenge.state, input.receivedState)) {
    return { ok: false, reason: "state_mismatch" };
  }
  return { ok: true };
}

export interface VerifyPkceVerifierInput {
  readonly codeVerifier: string;
  readonly expectedCodeChallenge: string;
}

export async function verifyPkceVerifier(input: VerifyPkceVerifierInput): Promise<boolean> {
  if (
    !PKCE_VERIFIER_REGEX.test(input.codeVerifier) ||
    !BASE64URL_43_REGEX.test(input.expectedCodeChallenge)
  ) {
    return false;
  }
  const computed = await computeS256CodeChallenge(input.codeVerifier);
  return constantTimeEqual(computed, input.expectedCodeChallenge);
}

export const GitHubUserSchema = z.object({
  id: z.number().int().positive(),
  login: z.string().trim().min(1).max(39),
});

export type GitHubUser = z.infer<typeof GitHubUserSchema>;

export const GitHubInstallationsResponseSchema = z.object({
  total_count: z.number().int().nonnegative().optional(),
  installations: z.array(
    z.object({
      id: z.number().int().positive(),
      account: z
        .object({
          login: z.string().trim().min(1).max(100),
        })
        .optional(),
    }),
  ),
});

export type GitHubInstallationsResponse = z.infer<typeof GitHubInstallationsResponseSchema>;

export const GitHubInstallationReposResponseSchema = z.object({
  total_count: z.number().int().nonnegative().optional(),
  repositories: z.array(
    z.object({
      id: z.number().int().positive().optional(),
      full_name: z.string().trim().min(3).max(200),
    }),
  ),
});

export type GitHubInstallationReposResponse = z.infer<typeof GitHubInstallationReposResponseSchema>;

export const AuthExchangeRequestSchema = z
  .object({
    githubAccessToken: z.string().regex(PRINTABLE_NON_WS_TOKEN_REGEX),
    label: z.string().trim().min(1).max(100).optional(),
    repos: z.array(z.string().trim().min(3).max(200)).min(1).max(200).optional(),
    installationIds: z
      .array(z.number().int().positive())
      .min(1)
      .max(MAX_UNNARROWED_INSTALLATIONS)
      .optional(),
  })
  .strict();

export type AuthExchangeRequest = z.infer<typeof AuthExchangeRequestSchema>;

export interface GitHubAuthClient {
  getAuthenticatedUser(token: string): Promise<unknown>;
  listUserInstallations(token: string): Promise<unknown>;
  listInstallationRepositories(token: string, installationId: number): Promise<unknown>;
}

export interface HandleAuthExchangeDeps {
  readonly github: GitHubAuthClient;
  readonly store: MachineKeyStore;
  readonly nowIso?: string;
  readonly admitAuthExchange?: (
    ownerUserId: number,
  ) => Promise<
    | {
        readonly allowed: true;
        readonly retryAfterSeconds: number;
        readonly resetAt?: string;
      }
    | {
        readonly allowed: false;
        readonly reason: "owner_quota_exceeded" | "global_budget_exceeded";
        readonly retryAfterSeconds: number;
        readonly resetAt?: string;
      }
  >;
  readonly checkGlobalBudget?: () => Promise<{
    readonly allowed: boolean;
    readonly retryAfterSeconds: number;
    readonly resetAt?: string;
  }>;
  readonly checkOwnerBudget?: (
    ownerUserId: number,
  ) => Promise<{
    readonly allowed: boolean;
    readonly retryAfterSeconds: number;
    readonly resetAt?: string;
  }>;
}

function jsonNoStore(body: unknown, status: number, extraHeaders?: Record<string, string>): Response {
  return Response.json(body, {
    status,
    headers: {
      ...NO_STORE_HEADERS,
      ...extraHeaders,
    },
  });
}

function isJsonContentType(header: string | null): boolean {
  if (header === null) {
    return false;
  }
  const mediaType = header.split(";")[0]?.trim().toLowerCase() ?? "";
  return mediaType === "application/json";
}

async function readBoundedText(
  request: Request,
  maxBytes: number,
): Promise<{ readonly ok: true; readonly text: string } | { readonly ok: false; readonly reason: "too_large" | "read_error" }> {
  const declaredLength = request.headers.get("Content-Length");
  if (declaredLength !== null) {
    const parsedLength = Number(declaredLength);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      return { ok: false, reason: "too_large" };
    }
  }
  if (request.body === null) {
    return { ok: true, text: "" };
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) {
        break;
      }
      totalBytes += next.value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        return { ok: false, reason: "too_large" };
      }
      chunks.push(next.value);
    }
  } catch {
    return { ok: false, reason: "read_error" };
  }
  const mergedBuffer = new ArrayBuffer(totalBytes);
  const merged = new Uint8Array(mergedBuffer);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: new TextDecoder("utf-8").decode(merged) };
}

export interface MintedMachineKeySummary {
  readonly id: string;
  readonly prefix: string;
  readonly label: string;
  readonly ownerUserId: number;
  readonly ownerLogin: string;
  readonly allowedInstallations: readonly number[];
  readonly allowedRepos: readonly string[];
  readonly createdAt: string;
}

export interface RepoInstallationMapping {
  readonly repo: string;
  readonly installationId: number;
}

export interface MintMachineKeyFromGitHubTokenInput {
  readonly github: GitHubAuthClient;
  readonly store: MachineKeyStore;
  readonly githubToken: string;
  readonly requestedInstallations?: readonly number[];
  readonly uniqueRequestedRepos?: readonly string[];
  readonly label?: string;
  readonly nowIso?: string;
  readonly admitAuthExchange?: HandleAuthExchangeDeps["admitAuthExchange"];
  readonly checkGlobalBudget?: HandleAuthExchangeDeps["checkGlobalBudget"];
  readonly checkOwnerBudget?: HandleAuthExchangeDeps["checkOwnerBudget"];
}

export type MintMachineKeyFromGitHubTokenResult =
  | {
      readonly ok: true;
      readonly token: string;
      readonly key: MintedMachineKeySummary;
      readonly repoInstallations: readonly RepoInstallationMapping[];
    }
  | {
      readonly ok: false;
      readonly status: number;
      readonly error: string;
      readonly retryAfterSeconds?: number;
    };

export async function mintMachineKeyFromGitHubToken(
  input: MintMachineKeyFromGitHubTokenInput,
): Promise<MintMachineKeyFromGitHubTokenResult> {
  const { githubToken, requestedInstallations, uniqueRequestedRepos } = input;

  let rawUser: unknown;
  try {
    rawUser = await input.github.getAuthenticatedUser(githubToken);
  } catch {
    return { ok: false, status: 401, error: "github_auth_failed" };
  }

  const parsedUser = GitHubUserSchema.safeParse(rawUser);
  if (!parsedUser.success) {
    return { ok: false, status: 502, error: "invalid_github_user_response" };
  }

  if (input.admitAuthExchange !== undefined) {
    const admitted = await input.admitAuthExchange(parsedUser.data.id);
    if (!admitted.allowed) {
      return {
        ok: false,
        status: 429,
        error:
          admitted.reason === "owner_quota_exceeded"
            ? "auth_exchange_rate_exceeded"
            : "global_daily_budget_exceeded",
        retryAfterSeconds: Math.max(1, Math.ceil(admitted.retryAfterSeconds)),
      };
    }
  } else {
    if (input.checkOwnerBudget !== undefined) {
      const ownerBudget = await input.checkOwnerBudget(parsedUser.data.id);
      if (!ownerBudget.allowed) {
        return {
          ok: false,
          status: 429,
          error: "auth_exchange_rate_exceeded",
          retryAfterSeconds: Math.max(1, Math.ceil(ownerBudget.retryAfterSeconds)),
        };
      }
    }

    if (input.checkGlobalBudget !== undefined) {
      const globalBudget = await input.checkGlobalBudget();
      if (!globalBudget.allowed) {
        return {
          ok: false,
          status: 429,
          error: "global_daily_budget_exceeded",
          retryAfterSeconds: Math.max(1, Math.ceil(globalBudget.retryAfterSeconds)),
        };
      }
    }
  }

  let rawInstallations: unknown;
  try {
    rawInstallations = await input.github.listUserInstallations(githubToken);
  } catch {
    return { ok: false, status: 502, error: "github_installations_failed" };
  }

  const parsedInstallations = GitHubInstallationsResponseSchema.safeParse(rawInstallations);
  if (!parsedInstallations.success) {
    return { ok: false, status: 502, error: "invalid_github_installations_response" };
  }

  if (
    parsedInstallations.data.total_count !== undefined &&
    parsedInstallations.data.total_count > parsedInstallations.data.installations.length
  ) {
    return { ok: false, status: 502, error: "scope_list_truncated" };
  }

  const authorizedInstallationIds = new Set<number>(
    parsedInstallations.data.installations.map((entry) => entry.id),
  );
  if (authorizedInstallationIds.size === 0) {
    return { ok: false, status: 403, error: "no_authorized_installations" };
  }

  if (requestedInstallations !== undefined) {
    for (const installationId of requestedInstallations) {
      if (!authorizedInstallationIds.has(installationId)) {
        return { ok: false, status: 403, error: "installation_scope_denied" };
      }
    }
  }

  const targetInstallations =
    requestedInstallations !== undefined
      ? requestedInstallations
      : Array.from(authorizedInstallationIds);

  if (
    requestedInstallations === undefined &&
    targetInstallations.length > MAX_UNNARROWED_INSTALLATIONS
  ) {
    return { ok: false, status: 400, error: "too_many_installations" };
  }

  const repoOwners = new Map<string, Set<number>>();
  const repoInstallations: RepoInstallationMapping[] = [];
  for (const installationId of targetInstallations) {
    let rawRepos: unknown;
    try {
      rawRepos = await input.github.listInstallationRepositories(githubToken, installationId);
    } catch {
      return { ok: false, status: 502, error: "github_repositories_failed" };
    }
    const parsedRepos = GitHubInstallationReposResponseSchema.safeParse(rawRepos);
    if (!parsedRepos.success) {
      return { ok: false, status: 502, error: "invalid_github_repositories_response" };
    }
    if (
      parsedRepos.data.total_count !== undefined &&
      parsedRepos.data.total_count > parsedRepos.data.repositories.length
    ) {
      return { ok: false, status: 502, error: "scope_list_truncated" };
    }
    for (const repo of parsedRepos.data.repositories) {
      const normalized = normalizeRepoSlug(repo.full_name);
      if (normalized !== null) {
        const owners = repoOwners.get(normalized) ?? new Set<number>();
        owners.add(installationId);
        repoOwners.set(normalized, owners);
        repoInstallations.push({ repo: normalized, installationId });
      }
    }
  }

  let allowedRepos: readonly string[];
  let allowedInstallations: readonly number[];
  if (uniqueRequestedRepos !== undefined) {
    for (const repo of uniqueRequestedRepos) {
      if (!repoOwners.has(repo)) {
        return { ok: false, status: 403, error: "repo_scope_denied" };
      }
    }
    allowedRepos = uniqueRequestedRepos;
    if (requestedInstallations !== undefined) {
      allowedInstallations = requestedInstallations;
    } else {
      const narrowedInstallations = new Set<number>();
      for (const repo of allowedRepos) {
        const owners = repoOwners.get(repo);
        if (owners !== undefined) {
          for (const ownerId of owners) {
            narrowedInstallations.add(ownerId);
          }
        }
      }
      allowedInstallations = Array.from(narrowedInstallations);
    }
  } else {
    allowedRepos = Array.from(repoOwners.keys());
    allowedInstallations = targetInstallations;
  }

  if (allowedRepos.length === 0) {
    return { ok: false, status: 403, error: "no_authorized_repos" };
  }

  const label = (input.label ?? `wfg-${parsedUser.data.login}`).slice(0, 100);
  const minted = await mintMachineKey({
    ownerUserId: parsedUser.data.id,
    ownerLogin: parsedUser.data.login,
    allowedInstallations: [...allowedInstallations],
    allowedRepos: [...allowedRepos],
    label,
    ...(input.nowIso !== undefined ? { nowIso: input.nowIso } : {}),
  });

  await input.store.put(minted.record);

  return {
    ok: true,
    token: minted.token,
    key: {
      id: minted.record.id,
      prefix: minted.record.prefix,
      label: minted.record.label,
      ownerUserId: minted.record.ownerUserId,
      ownerLogin: minted.record.ownerLogin,
      allowedInstallations: minted.record.allowedInstallations,
      allowedRepos: minted.record.allowedRepos,
      createdAt: minted.record.createdAt,
    },
    repoInstallations,
  };
}

export async function handleAuthExchange(
  request: Request,
  deps: HandleAuthExchangeDeps,
): Promise<Response> {
  if (request.method !== "POST") {
    return jsonNoStore({ error: "method_not_allowed" }, 405, { Allow: "POST" });
  }

  if (!isJsonContentType(request.headers.get("Content-Type"))) {
    return jsonNoStore({ error: "unsupported_media_type" }, 415);
  }

  const bodyRead = await readBoundedText(request, MAX_AUTH_EXCHANGE_BODY_BYTES);
  if (!bodyRead.ok) {
    if (bodyRead.reason === "too_large") {
      return jsonNoStore({ error: "payload_too_large" }, 413);
    }
    return jsonNoStore({ error: "invalid_json" }, 400);
  }

  let rawBody: unknown;
  try {
    rawBody = JSON.parse(bodyRead.text);
  } catch {
    return jsonNoStore({ error: "invalid_json" }, 400);
  }

  const parsedRequest = AuthExchangeRequestSchema.safeParse(rawBody);
  if (!parsedRequest.success) {
    return jsonNoStore({ error: "invalid_request" }, 400);
  }

  const requestedInstallations =
    parsedRequest.data.installationIds !== undefined
      ? Array.from(new Set(parsedRequest.data.installationIds))
      : undefined;

  let uniqueRequestedRepos: readonly string[] | undefined;
  if (parsedRequest.data.repos !== undefined) {
    const requestedReposNormalized: string[] = [];
    for (const candidate of parsedRequest.data.repos) {
      const normalized = normalizeRepoSlug(candidate);
      if (normalized === null) {
        return jsonNoStore({ error: "invalid_repo_format" }, 400);
      }
      requestedReposNormalized.push(normalized);
    }
    uniqueRequestedRepos = Array.from(new Set(requestedReposNormalized));
  }

  const result = await mintMachineKeyFromGitHubToken({
    github: deps.github,
    store: deps.store,
    githubToken: parsedRequest.data.githubAccessToken,
    ...(requestedInstallations !== undefined ? { requestedInstallations } : {}),
    ...(uniqueRequestedRepos !== undefined ? { uniqueRequestedRepos } : {}),
    ...(parsedRequest.data.label !== undefined ? { label: parsedRequest.data.label } : {}),
    ...(deps.nowIso !== undefined ? { nowIso: deps.nowIso } : {}),
    ...(deps.admitAuthExchange !== undefined
      ? { admitAuthExchange: deps.admitAuthExchange }
      : {}),
    ...(deps.checkGlobalBudget !== undefined
      ? { checkGlobalBudget: deps.checkGlobalBudget }
      : {}),
    ...(deps.checkOwnerBudget !== undefined
      ? { checkOwnerBudget: deps.checkOwnerBudget }
      : {}),
  });

  if (!result.ok) {
    return jsonNoStore(
      { error: result.error },
      result.status,
      result.retryAfterSeconds !== undefined
        ? { "Retry-After": String(result.retryAfterSeconds) }
        : undefined,
    );
  }

  return jsonNoStore(
    {
      token: result.token,
      key: result.key,
    },
    201,
  );
}
