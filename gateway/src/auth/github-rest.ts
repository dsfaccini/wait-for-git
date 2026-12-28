import { PLATFORM_LIMITS } from "../policies/platform-limits.js";
import {
  GitHubInstallationReposResponseSchema,
  GitHubInstallationsResponseSchema,
  type GitHubAuthClient,
  type GitHubInstallationReposResponse,
  type GitHubInstallationsResponse,
} from "./device-flow.js";
import { isForbiddenHost } from "./manifest.js";

export const DEFAULT_GITHUB_API_BASE_URL = "https://api.github.com";
export const DEFAULT_GITHUB_REST_TIMEOUT_MS = 10_000;
export const MAX_GITHUB_REST_TIMEOUT_MS = 60_000;

const PER_PAGE = 100;
const MAX_PAGES = PLATFORM_LIMITS.maxPagesPerGitHubList;
const PRINTABLE_NON_WS_ASCII_REGEX = /^[\x21-\x7e]+$/;
const LINK_NEXT_REL_REGEX = /;\s*rel="next"/i;

export interface GitHubRestAuthClientOptions {
  readonly apiBaseUrl?: string;
  readonly allowLoopbackHttp?: boolean;
  readonly fetchImpl?: typeof fetch;
  readonly timeoutMs?: number;
  readonly maxPages?: number;
}

function isStrictLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "127.0.0.1" || lower === "localhost" || lower === "[::1]";
}

function validateAndNormalizeApiBaseUrl(
  rawBaseUrl: string,
  allowLoopbackHttp: boolean,
): string {
  let parsed: URL;
  try {
    parsed = new URL(rawBaseUrl);
  } catch {
    throw new Error("GitHub API base URL must be a valid URL");
  }
  if (
    parsed.username.length > 0 ||
    parsed.password.length > 0 ||
    parsed.search.length > 0 ||
    parsed.hash.length > 0
  ) {
    throw new Error(
      "GitHub API base URL must not include credentials, query parameters, or fragments",
    );
  }
  if (isStrictLoopbackHost(parsed.hostname)) {
    if (!allowLoopbackHttp) {
      throw new Error("Loopback GitHub API base URL is disabled");
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("Loopback GitHub API base URL must use http:// or https://");
    }
  } else {
    if (parsed.protocol !== "https:") {
      throw new Error("GitHub API base URL must use HTTPS");
    }
    if (isForbiddenHost(parsed.hostname)) {
      throw new Error("GitHub API base URL host is disallowed");
    }
  }
  const trimmedPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${trimmedPath}`;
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
  const baseUrl = validateAndNormalizeApiBaseUrl(rawBaseUrl, allowLoopbackHttp);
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
