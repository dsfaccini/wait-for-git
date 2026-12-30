import { z } from "zod";
import { PLATFORM_LIMITS } from "../policies/platform-limits.js";
import {
  DEFAULT_GITHUB_OAUTH_BASE_URL,
  GitHubInstallationReposResponseSchema,
  GitHubInstallationsResponseSchema,
  validateAndNormalizeGitHubBaseUrl,
  type GitHubAuthClient,
  type GitHubInstallationReposResponse,
  type GitHubInstallationsResponse,
} from "./device-flow.js";

export { DEFAULT_GITHUB_OAUTH_BASE_URL };

export const DEFAULT_GITHUB_API_BASE_URL = "https://api.github.com";
export const DEFAULT_GITHUB_REST_TIMEOUT_MS = 10_000;
export const MAX_GITHUB_REST_TIMEOUT_MS = 60_000;
const MAX_OAUTH_TOKEN_RESPONSE_BYTES = 64 * 1024;

const PER_PAGE = 100;
const MAX_PAGES = PLATFORM_LIMITS.maxPagesPerGitHubList;
const PRINTABLE_NON_WS_ASCII_REGEX = /^[\x21-\x7e]+$/;
const LINK_NEXT_REL_REGEX = /;\s*rel="next"/i;

const GitHubOAuthTokenResponseSchema = z.object({
  access_token: z.string().min(10).max(512).optional(),
  token_type: z.string().optional(),
  error: z.string().optional(),
});

export interface GitHubRestAuthClientOptions {
  readonly apiBaseUrl?: string;
  readonly allowLoopbackHttp?: boolean;
  readonly fetchImpl?: typeof fetch;
  readonly timeoutMs?: number;
  readonly maxPages?: number;
}

export interface ExchangeGitHubOAuthCodeInput {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly code: string;
  readonly codeVerifier: string;
  readonly redirectUri: string;
  readonly oauthBaseUrl?: string;
  readonly allowLoopbackHttp?: boolean;
  readonly fetchImpl?: typeof fetch;
  readonly timeoutMs?: number;
}

export type ExchangeGitHubOAuthCodeResult =
  | { readonly ok: true; readonly accessToken: string }
  | { readonly ok: false; readonly error: string };

async function readBoundedResponseText(
  response: Response,
  maxBytes: number,
): Promise<string | null> {
  const declared = response.headers.get("Content-Length");
  if (declared !== null) {
    const parsedLength = Number(declared);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      await response.body?.cancel().catch(() => undefined);
      return null;
    }
  }
  if (response.body === null) {
    return "";
  }
  const reader = response.body.getReader();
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
        return null;
      }
      chunks.push(next.value);
    }
  } catch {
    return null;
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8").decode(merged);
}

export async function exchangeGitHubOAuthCode(
  input: ExchangeGitHubOAuthCodeInput,
): Promise<ExchangeGitHubOAuthCodeResult> {
  const clientId = input.clientId.trim();
  const clientSecret = input.clientSecret.trim();
  const code = input.code.trim();
  const codeVerifier = input.codeVerifier.trim();
  const redirectUri = input.redirectUri.trim();
  if (
    clientId.length === 0 ||
    clientSecret.length === 0 ||
    code.length === 0 ||
    codeVerifier.length === 0 ||
    redirectUri.length === 0
  ) {
    return { ok: false, error: "invalid_oauth_exchange_input" };
  }

  let baseUrl: string;
  try {
    baseUrl = validateAndNormalizeGitHubBaseUrl(
      input.oauthBaseUrl ?? DEFAULT_GITHUB_OAUTH_BASE_URL,
      input.allowLoopbackHttp === true,
      "GitHub OAuth base URL",
    );
  } catch {
    return { ok: false, error: "invalid_oauth_base_url" };
  }

  const timeoutMs = input.timeoutMs ?? DEFAULT_GITHUB_REST_TIMEOUT_MS;
  if (
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs <= 0 ||
    timeoutMs > MAX_GITHUB_REST_TIMEOUT_MS
  ) {
    return { ok: false, error: "invalid_oauth_timeout" };
  }

  const fetchFn = input.fetchImpl ?? fetch;
  const form = new URLSearchParams({
    client_id: clientId,
    client_secret: clientSecret,
    code,
    code_verifier: codeVerifier,
    redirect_uri: redirectUri,
  });

  let response: Response;
  try {
    response = await fetchFn(`${baseUrl}/login/oauth/access_token`, {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": "wait-for-git",
      },
      body: form.toString(),
    });
  } catch {
    return { ok: false, error: "oauth_exchange_network_error" };
  }

  if (
    response.type === "opaqueredirect" ||
    (response.status >= 300 && response.status < 400)
  ) {
    await response.body?.cancel().catch(() => undefined);
    return { ok: false, error: "oauth_exchange_redirect_rejected" };
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    return { ok: false, error: "oauth_exchange_failed" };
  }

  const text = await readBoundedResponseText(response, MAX_OAUTH_TOKEN_RESPONSE_BYTES);
  if (text === null) {
    return { ok: false, error: "oauth_exchange_invalid_response" };
  }

  let decoded: unknown;
  try {
    decoded = JSON.parse(text);
  } catch {
    return { ok: false, error: "oauth_exchange_invalid_json" };
  }

  const parsed = GitHubOAuthTokenResponseSchema.safeParse(decoded);
  if (!parsed.success) {
    return { ok: false, error: "oauth_exchange_invalid_response" };
  }
  if (parsed.data.error !== undefined || parsed.data.access_token === undefined) {
    return { ok: false, error: "oauth_code_rejected" };
  }
  if (!PRINTABLE_NON_WS_ASCII_REGEX.test(parsed.data.access_token)) {
    return { ok: false, error: "oauth_exchange_invalid_token" };
  }
  return { ok: true, accessToken: parsed.data.access_token };
}

function assertValidToken(token: string): void {
  if (!PRINTABLE_NON_WS_ASCII_REGEX.test(token)) {
    throw new Error("GitHub access token format is invalid");
  }
}

export function createGitHubRestAuthClient(
  options: GitHubRestAuthClientOptions = {},
): GitHubAuthClient {
  const rawBaseUrl = options.apiBaseUrl ?? DEFAULT_GITHUB_API_BASE_URL;
  const allowLoopbackHttp = options.allowLoopbackHttp === true;
  const baseUrl = validateAndNormalizeGitHubBaseUrl(
    rawBaseUrl,
    allowLoopbackHttp,
    "GitHub API base URL",
  );
  const timeoutMs = options.timeoutMs ?? DEFAULT_GITHUB_REST_TIMEOUT_MS;
  if (
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs <= 0 ||
    timeoutMs > MAX_GITHUB_REST_TIMEOUT_MS
  ) {
    throw new Error(
      `GitHub API timeoutMs must be a positive safe integer <= ${String(MAX_GITHUB_REST_TIMEOUT_MS)}`,
    );
  }
  const fetchFn = options.fetchImpl ?? fetch;
  const maxPages = options.maxPages ?? MAX_PAGES;
  if (!Number.isSafeInteger(maxPages) || maxPages <= 0) {
    throw new Error("GitHub API maxPages must be a positive safe integer");
  }

  async function fetchJsonPage(
    pathAndQuery: string,
    token: string,
  ): Promise<{ readonly data: unknown; readonly hasNextLink: boolean }> {
    assertValidToken(token);
    const endpoint = `${baseUrl}${pathAndQuery}`;
    const response = await fetchFn(endpoint, {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "wait-for-git",
      },
    });
    if (
      response.type === "opaqueredirect" ||
      (response.status >= 300 && response.status < 400)
    ) {
      await response.body?.cancel().catch(() => undefined);
      throw new Error(`GitHub API redirect response ${String(response.status)} rejected`);
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      throw new Error(`GitHub API request failed with status ${String(response.status)}`);
    }
    const linkHeader = response.headers.get("Link");
    const hasNextLink = linkHeader !== null && LINK_NEXT_REL_REGEX.test(linkHeader);
    let data: unknown;
    try {
      data = await response.json();
    } catch {
      throw new Error("GitHub API response returned invalid JSON");
    }
    return { data, hasNextLink };
  }

  return {
    async getAuthenticatedUser(token: string): Promise<unknown> {
      const page = await fetchJsonPage("/user", token);
      return page.data;
    },

    async listUserInstallations(token: string): Promise<GitHubInstallationsResponse> {
      const installations: GitHubInstallationsResponse["installations"] = [];
      let totalCount: number | undefined;
      let truncatedAtLimit = false;
      for (let page = 1; page <= maxPages; page += 1) {
        const result = await fetchJsonPage(
          `/user/installations?per_page=${String(PER_PAGE)}&page=${String(page)}`,
          token,
        );
        const parsed = GitHubInstallationsResponseSchema.safeParse(result.data);
        if (!parsed.success) {
          throw new Error("GitHub installations response failed validation");
        }
        if (parsed.data.total_count !== undefined) {
          totalCount = Math.max(totalCount ?? 0, parsed.data.total_count);
        }
        const pageItems = parsed.data.installations;
        installations.push(...pageItems);
        if (page === maxPages) {
          if (result.hasNextLink || (pageItems.length === PER_PAGE && totalCount === undefined)) {
            truncatedAtLimit = true;
          }
          break;
        }
        if (
          !result.hasNextLink &&
          (pageItems.length < PER_PAGE ||
            (totalCount !== undefined && installations.length >= totalCount))
        ) {
          break;
        }
      }
      const effectiveTotalCount = truncatedAtLimit
        ? Math.max(totalCount ?? 0, installations.length + 1)
        : totalCount;
      return {
        ...(effectiveTotalCount !== undefined ? { total_count: effectiveTotalCount } : {}),
        installations,
      };
    },

    async listInstallationRepositories(
      token: string,
      installationId: number,
    ): Promise<GitHubInstallationReposResponse> {
      if (!Number.isSafeInteger(installationId) || installationId <= 0) {
        throw new Error("installationId must be a positive safe integer");
      }
      const encodedId = encodeURIComponent(String(installationId));
      const repositories: GitHubInstallationReposResponse["repositories"] = [];
      let totalCount: number | undefined;
      let truncatedAtLimit = false;
      for (let page = 1; page <= maxPages; page += 1) {
        const result = await fetchJsonPage(
          `/user/installations/${encodedId}/repositories?per_page=${String(PER_PAGE)}&page=${String(page)}`,
          token,
        );
        const parsed = GitHubInstallationReposResponseSchema.safeParse(result.data);
        if (!parsed.success) {
          throw new Error("GitHub installation repositories response failed validation");
        }
        if (parsed.data.total_count !== undefined) {
          totalCount = Math.max(totalCount ?? 0, parsed.data.total_count);
        }
        const pageItems = parsed.data.repositories;
        repositories.push(...pageItems);
        if (page === maxPages) {
          if (result.hasNextLink || (pageItems.length === PER_PAGE && totalCount === undefined)) {
            truncatedAtLimit = true;
          }
          break;
        }
        if (
          !result.hasNextLink &&
          (pageItems.length < PER_PAGE ||
            (totalCount !== undefined && repositories.length >= totalCount))
        ) {
          break;
        }
      }
      const effectiveTotalCount = truncatedAtLimit
        ? Math.max(totalCount ?? 0, repositories.length + 1)
        : totalCount;
      return {
        ...(effectiveTotalCount !== undefined ? { total_count: effectiveTotalCount } : {}),
        repositories,
      };
    },
  };
}
