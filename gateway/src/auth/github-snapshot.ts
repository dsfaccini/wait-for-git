import {
  CheckStatusSchema,
  CommitStatusStateSchema,
  RepoSnapshotSchema,
  ReviewStateSchema,
  SafeHttpUrlSchema,
  type CheckRunSnapshot,
  type CheckStatus,
  type CommitStatusSnapshot,
  type CommitStatusState,
  type IssueSnapshot,
  type MergeableState,
  type PullRequestSnapshot,
  type PullRequestState,
  type RepoSnapshot,
  type ReviewSnapshot,
  type ReviewState,
  type ReviewThreadSnapshot,
  type WorkflowRunSnapshot,
} from "@wfg/protocol";
import { z } from "zod";
import { PLATFORM_LIMITS } from "../policies/platform-limits.js";
import { extractHtmlMarkers, isBotActor } from "../webhooks/normalize.js";
import {
  readBoundedResponseText,
  type GitHubAppInstallationClient,
} from "./app-installation.js";
import { validateAndNormalizeGitHubBaseUrl } from "./device-flow.js";
import {
  DEFAULT_GITHUB_API_BASE_URL,
  DEFAULT_GITHUB_REST_TIMEOUT_MS,
  MAX_GITHUB_REST_TIMEOUT_MS,
} from "./github-rest.js";
import { normalizeRepoSlug } from "./machine-keys.js";

export const MAX_SNAPSHOT_BATCH_ENTITIES = 16;
export const MAX_SNAPSHOT_RESPONSE_BYTES = 2 * 1024 * 1024;
const PER_PAGE = 100;
const LINK_NEXT_REL_REGEX = /;\s*rel="next"/i;
const WORKFLOW_RUN_URL_REGEX = /\/actions\/runs\/(\d+)(?:\/|$)/;

export interface SnapshotTargetHints {
  readonly prNumbers?: readonly number[];
  readonly headShas?: readonly string[];
  readonly runIds?: readonly number[];
  readonly issueNumbers?: readonly number[];
  readonly installationId?: number;
}

export interface GitHubSnapshotFetcher {
  fetchSnapshot(repo: string, hints: SnapshotTargetHints): Promise<RepoSnapshot>;
}

export interface GitHubSnapshotFetcherOptions {
  readonly installationClient: GitHubAppInstallationClient;
  readonly apiBaseUrl?: string;
  readonly graphqlUrl?: string;
  readonly allowLoopbackHttp?: boolean;
  readonly fetchImpl?: typeof fetch;
  readonly timeoutMs?: number;
  readonly maxPages?: number;
  readonly nowMs?: () => number;
}

const GitHubActorSchema = z.object({
  login: z.string().min(1).optional(),
  type: z.string().min(1).optional(),
});

const GitHubLabelItemSchema = z.union([
  z.string(),
  z.object({
    name: z.string(),
  }),
]);

const GitHubPullRequestResponseSchema = z.object({
  number: z.number().int().positive(),
  state: z.string().min(1),
  draft: z.boolean().optional(),
  merged: z.boolean().optional(),
  mergeable: z.boolean().nullable().optional(),
  mergeable_state: z.string().min(1).nullable().optional(),
  updated_at: z.string().min(1),
  html_url: z.string().nullable().optional(),
  labels: z.array(GitHubLabelItemSchema).optional(),
  head: z.object({
    sha: z.string().min(1),
  }),
  base: z
    .object({
      ref: z.string().min(1).optional(),
    })
    .optional(),
});

const GitHubCheckRunItemSchema = z.object({
  id: z.number().int().positive(),
  name: z.string().min(1),
  head_sha: z.string().min(1).optional(),
  status: z.string().min(1),
  conclusion: z.string().nullable().optional(),
  started_at: z.string().nullable().optional(),
  completed_at: z.string().nullable().optional(),
  run_attempt: z.number().int().positive().nullable().optional(),
  workflow_run_id: z.number().int().positive().nullable().optional(),
  check_suite: z
    .object({
      id: z.number().int().positive().optional(),
    })
    .nullable()
    .optional(),
  app: z
    .object({
      slug: z.string().min(1).nullable().optional(),
    })
    .nullable()
    .optional(),
  html_url: z.string().nullable().optional(),
  details_url: z.string().nullable().optional(),
});

const GitHubCheckRunsResponseSchema = z.object({
  total_count: z.number().int().nonnegative().optional(),
  check_runs: z.array(GitHubCheckRunItemSchema),
});

const GitHubCommitStatusItemSchema = z.object({
  context: z.string().min(1),
  state: z.string().min(1),
  target_url: z.string().nullable().optional(),
  created_at: z.string().nullable().optional(),
  updated_at: z.string().nullable().optional(),
});

const GitHubCommitStatusResponseSchema = z.object({
  total_count: z.number().int().nonnegative().optional(),
  statuses: z.array(GitHubCommitStatusItemSchema),
});

const GitHubReviewItemSchema = z.object({
  id: z.number().int().positive(),
  user: GitHubActorSchema.nullable().optional(),
  state: z.string().min(1),
  commit_id: z.string().min(1).nullable().optional(),
  submitted_at: z.string().nullable().optional(),
  body: z.string().nullable().optional(),
  html_url: z.string().nullable().optional(),
});

const GitHubReviewsResponseSchema = z.array(GitHubReviewItemSchema);

const GitHubWorkflowRunResponseSchema = z.object({
  id: z.number().int().positive(),
  workflow_id: z.number().int().positive().nullable().optional(),
  name: z.string().min(1).nullable().optional(),
  event: z.string().min(1).optional(),
  head_sha: z.string().min(1),
  head_branch: z.string().min(1).nullable().optional(),
  status: z.string().min(1).nullable().optional(),
  conclusion: z.string().nullable().optional(),
  created_at: z.string().min(1),
  updated_at: z.string().min(1),
  run_started_at: z.string().nullable().optional(),
  run_attempt: z.number().int().positive().nullable().optional(),
  html_url: z.string().nullable().optional(),
});

const GitHubWorkflowRunsListResponseSchema = z.object({
  total_count: z.number().int().nonnegative().optional(),
  workflow_runs: z.array(GitHubWorkflowRunResponseSchema),
});

const GitHubIssueResponseSchema = z.object({
  number: z.number().int().positive(),
  state: z.string().min(1),
  labels: z.array(GitHubLabelItemSchema).optional(),
  assignees: z
    .array(
      z.object({
        login: z.string().min(1),
      }),
    )
    .optional(),
  updated_at: z.string().min(1),
  html_url: z.string().nullable().optional(),
});

const GraphQlReviewThreadsResponseSchema = z.object({
  data: z
    .object({
      repository: z
        .object({
          pullRequest: z
            .object({
              reviewThreads: z.object({
                totalCount: z.number().int().nonnegative(),
                pageInfo: z
                  .object({
                    hasNextPage: z.boolean(),
                    endCursor: z.string().nullable().optional(),
                  })
                  .optional(),
                nodes: z.array(
                  z
                    .object({
                      id: z.string().min(1),
                      isResolved: z.boolean(),
                      comments: z
                        .object({
                          nodes: z
                            .array(
                              z
                                .object({
                                  updatedAt: z.string().min(1).optional(),
                                })
                                .nullable(),
                            )
                            .optional(),
                        })
                        .optional(),
                    })
                    .nullable(),
                ),
              }),
            })
            .nullable(),
        })
        .nullable(),
    })
    .nullable()
    .optional(),
  errors: z.array(z.unknown()).optional(),
});

const REVIEW_THREADS_GRAPHQL_QUERY = `
query($owner: String!, $name: String!, $number: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      reviewThreads(first: 100, after: $after) {
        totalCount
        pageInfo {
          hasNextPage
          endCursor
        }
        nodes {
          id
          isResolved
          comments(last: 1) {
            nodes {
              updatedAt
            }
          }
        }
      }
    }
  }
}
`;

function dedupePositiveInts(values: readonly number[] | undefined): readonly number[] {
  if (values === undefined || values.length === 0) {
    return [];
  }
  const seen = new Set<number>();
  const out: number[] = [];
  for (const val of values) {
    if (Number.isSafeInteger(val) && val > 0 && !seen.has(val)) {
      seen.add(val);
      out.push(val);
      if (out.length >= MAX_SNAPSHOT_BATCH_ENTITIES) {
        break;
      }
    }
  }
  return out;
}

const UNSAFE_REF_CHAR_REGEX = /[\u0000-\u001f\u007f\s\\?#]/;
const MAX_REF_LENGTH = 256;

function isSafeGitRef(value: string): boolean {
  if (
    value.length === 0 ||
    value.length > MAX_REF_LENGTH ||
    value === "." ||
    value === ".." ||
    UNSAFE_REF_CHAR_REGEX.test(value)
  ) {
    return false;
  }
  const segments = value.split("/");
  for (const seg of segments) {
    if (seg === "." || seg === "..") {
      return false;
    }
  }
  return true;
}

function dedupeStrings(values: readonly string[] | undefined): readonly string[] {
  if (values === undefined || values.length === 0) {
    return [];
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of values) {
    const val = raw.trim();
    if (isSafeGitRef(val) && !seen.has(val)) {
      seen.add(val);
      out.push(val);
      if (out.length >= MAX_SNAPSHOT_BATCH_ENTITIES) {
        break;
      }
    }
  }
  return out;
}

function safeUrl(raw: string | null | undefined): string | undefined {
  if (typeof raw !== "string" || raw.length === 0) {
    return undefined;
  }
  const parsed = SafeHttpUrlSchema.safeParse(raw);
  return parsed.success ? parsed.data : undefined;
}

function normalizeIsoTimestamp(raw: string | null | undefined): string | undefined {
  if (typeof raw !== "string" || raw.length === 0) {
    return undefined;
  }
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) {
    return undefined;
  }
  return new Date(ms).toISOString();
}

function requiredIsoTimestamp(raw: string | null | undefined, fallback: string): string {
  return normalizeIsoTimestamp(raw) ?? fallback;
}

function normalizeCheckStatus(raw: string): CheckStatus {
  const parsed = CheckStatusSchema.safeParse(raw.toLowerCase());
  return parsed.success ? parsed.data : "pending";
}

function normalizeCommitStatusState(raw: string): CommitStatusState {
  const parsed = CommitStatusStateSchema.safeParse(raw.toLowerCase());
  return parsed.success ? parsed.data : "pending";
}

function normalizeReviewState(raw: string): ReviewState {
  const parsed = ReviewStateSchema.safeParse(raw.toUpperCase());
  return parsed.success ? parsed.data : "COMMENTED";
}

function normalizeMergeable(value: boolean | null | undefined): MergeableState {
  if (value === true) {
    return "MERGEABLE";
  }
  if (value === false) {
    return "CONFLICTING";
  }
  return "UNKNOWN";
}

function normalizePrState(state: string, merged: boolean): PullRequestState {
  if (merged) {
    return "MERGED";
  }
  return state.toLowerCase() === "closed" ? "CLOSED" : "OPEN";
}

function extractLabels(
  labels: readonly z.infer<typeof GitHubLabelItemSchema>[] | undefined,
): string[] {
  if (labels === undefined) {
    return [];
  }
  const out: string[] = [];
  for (const item of labels) {
    const name = typeof item === "string" ? item : item.name;
    if (name.length > 0) {
      out.push(name);
    }
  }
  return out;
}

function extractWorkflowRunId(
  explicitId: number | null | undefined,
  htmlUrl: string | undefined,
): number | undefined {
  if (typeof explicitId === "number" && Number.isSafeInteger(explicitId) && explicitId > 0) {
    return explicitId;
  }
  if (htmlUrl === undefined) {
    return undefined;
  }
  const match = WORKFLOW_RUN_URL_REGEX.exec(htmlUrl);
  const raw = match?.[1];
  if (raw === undefined) {
    return undefined;
  }
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
}

function splitRepoKey(repo: string): {
  readonly repoKey: string;
  readonly owner: string;
  readonly repoName: string;
} {
  const repoKey = normalizeRepoSlug(repo);
  if (repoKey === null) {
    throw new Error(`Invalid repository slug: ${repo}`);
  }
  const slashIndex = repoKey.indexOf("/");
  return {
    repoKey,
    owner: repoKey.slice(0, slashIndex),
    repoName: repoKey.slice(slashIndex + 1),
  };
}

export function createGitHubSnapshotFetcher(
  options: GitHubSnapshotFetcherOptions,
): GitHubSnapshotFetcher {
  const allowLoopbackHttp = options.allowLoopbackHttp === true;
  const baseUrl = validateAndNormalizeGitHubBaseUrl(
    options.apiBaseUrl ?? DEFAULT_GITHUB_API_BASE_URL,
    allowLoopbackHttp,
    "GitHub API base URL",
  );
  const graphqlUrl = validateAndNormalizeGitHubBaseUrl(
    options.graphqlUrl ?? `${baseUrl}/graphql`,
    allowLoopbackHttp,
    "GitHub GraphQL URL",
  );
  const timeoutMs = options.timeoutMs ?? DEFAULT_GITHUB_REST_TIMEOUT_MS;
  if (
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs <= 0 ||
    timeoutMs > MAX_GITHUB_REST_TIMEOUT_MS
  ) {
    throw new Error(
      `GitHub snapshot timeoutMs must be a positive safe integer <= ${String(MAX_GITHUB_REST_TIMEOUT_MS)}`,
    );
  }
  const maxPages = options.maxPages ?? PLATFORM_LIMITS.maxPagesPerGitHubList;
  if (!Number.isSafeInteger(maxPages) || maxPages <= 0) {
    throw new Error("GitHub snapshot maxPages must be a positive safe integer");
  }
  const fetchFn = options.fetchImpl ?? fetch;
  const nowMsFn = options.nowMs ?? (() => Date.now());
  const installationClient = options.installationClient;

  async function requestJson(
    url: string,
    token: string,
    init: {
      readonly method: "GET" | "POST";
      readonly body?: string;
      readonly allowNotFound?: boolean;
    },
  ): Promise<{ readonly notFound: true } | { readonly notFound: false; readonly data: unknown; readonly hasNextLink: boolean }> {
    const response = await fetchFn(url, {
      method: init.method,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "wait-for-git",
        ...(init.body !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      ...(init.body !== undefined ? { body: init.body } : {}),
    });
    if (
      response.type === "opaqueredirect" ||
      (response.status >= 300 && response.status < 400)
    ) {
      await response.body?.cancel().catch(() => undefined);
      throw new Error(`GitHub snapshot redirect response ${String(response.status)} rejected`);
    }
    if (init.allowNotFound === true && response.status === 404) {
      await response.body?.cancel().catch(() => undefined);
      return { notFound: true };
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      throw new Error(`GitHub snapshot request failed with status ${String(response.status)}`);
    }
    const linkHeader = response.headers.get("Link");
    const hasNextLink = linkHeader !== null && LINK_NEXT_REL_REGEX.test(linkHeader);
    const text = await readBoundedResponseText(response, MAX_SNAPSHOT_RESPONSE_BYTES);
    if (text === null) {
      throw new Error("GitHub snapshot response exceeded size limit");
    }
    let data: unknown;
    try {
      data = JSON.parse(text);
    } catch {
      throw new Error("GitHub snapshot response returned invalid JSON");
    }
    return { notFound: false, data, hasNextLink };
  }

  async function fetchCheckRunsForSha(
    owner: string,
    repoName: string,
    headSha: string,
    token: string,
    capturedAt: string,
  ): Promise<CheckRunSnapshot[]> {
    const out: CheckRunSnapshot[] = [];
    const encodedSha = encodeURIComponent(headSha);
    for (let page = 1; page <= maxPages; page += 1) {
      const url = `${baseUrl}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/commits/${encodedSha}/check-runs?per_page=${String(PER_PAGE)}&page=${String(page)}`;
      const res = await requestJson(url, token, { method: "GET" });
      if (res.notFound) {
        break;
      }
      const parsed = GitHubCheckRunsResponseSchema.safeParse(res.data);
      if (!parsed.success) {
        throw new Error("GitHub check-runs response failed validation");
      }
      for (const item of parsed.data.check_runs) {
        const htmlUrl = safeUrl(item.html_url ?? item.details_url);
        const startedAt = normalizeIsoTimestamp(item.started_at);
        const completedAt = normalizeIsoTimestamp(item.completed_at);
        const workflowRunId = extractWorkflowRunId(item.workflow_run_id, htmlUrl);
        const checkSuiteId = item.check_suite?.id;
        const appSlug = item.app?.slug ?? undefined;
        out.push({
          id: item.id,
          name: item.name,
          headSha: item.head_sha ?? headSha,
          status: normalizeCheckStatus(item.status),
          conclusion: item.conclusion ?? null,
          ...(startedAt !== undefined ? { startedAt } : {}),
          ...(completedAt !== undefined ? { completedAt } : {}),
          ...(workflowRunId !== undefined ? { workflowRunId } : {}),
          ...(checkSuiteId !== undefined ? { checkSuiteId } : {}),
          ...(item.run_attempt !== undefined && item.run_attempt !== null
            ? { runAttempt: item.run_attempt }
            : {}),
          ...(appSlug !== undefined && appSlug.length > 0 ? { appSlug } : {}),
          updatedAt: completedAt ?? startedAt ?? capturedAt,
          ...(htmlUrl !== undefined ? { url: htmlUrl } : {}),
        });
      }
      if (page === maxPages) {
        if (
          res.hasNextLink ||
          (parsed.data.total_count !== undefined && parsed.data.total_count > out.length)
        ) {
          throw new Error("GitHub check-runs response truncated at page limit");
        }
        break;
      }
      if (!res.hasNextLink) {
        break;
      }
    }
    return out;
  }

  function mapWorkflowRunSnapshot(
    run: z.infer<typeof GitHubWorkflowRunResponseSchema>,
    capturedAt: string,
  ): WorkflowRunSnapshot {
    const htmlUrl = safeUrl(run.html_url);
    const runStartedAt = normalizeIsoTimestamp(run.run_started_at);
    const workflowId = run.workflow_id ?? undefined;
    const branch = run.head_branch ?? undefined;
    return {
      id: run.id,
      ...(workflowId !== undefined ? { workflowId } : {}),
      name: run.name ?? `workflow-${String(run.id)}`,
      triggerEvent: run.event ?? "workflow_dispatch",
      headSha: run.head_sha,
      ...(branch !== undefined ? { branch } : {}),
      status: normalizeCheckStatus(run.status ?? "pending"),
      conclusion: run.conclusion ?? null,
      createdAt: requiredIsoTimestamp(run.created_at, capturedAt),
      updatedAt: requiredIsoTimestamp(run.updated_at, capturedAt),
      ...(runStartedAt !== undefined ? { runStartedAt } : {}),
      runAttempt: run.run_attempt ?? 1,
      ...(htmlUrl !== undefined ? { url: htmlUrl } : {}),
    };
  }

  async function fetchWorkflowRunsForSha(
    owner: string,
    repoName: string,
    headSha: string,
    token: string,
    capturedAt: string,
  ): Promise<WorkflowRunSnapshot[]> {
    const out: WorkflowRunSnapshot[] = [];
    const encodedSha = encodeURIComponent(headSha);
    for (let page = 1; page <= maxPages; page += 1) {
      const url = `${baseUrl}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/actions/runs?head_sha=${encodedSha}&per_page=${String(PER_PAGE)}&page=${String(page)}`;
      const res = await requestJson(url, token, { method: "GET", allowNotFound: true });
      if (res.notFound) {
        break;
      }
      const parsed = GitHubWorkflowRunsListResponseSchema.safeParse(res.data);
      if (!parsed.success) {
        throw new Error("GitHub workflow runs response failed validation");
      }
      for (const item of parsed.data.workflow_runs) {
        out.push(mapWorkflowRunSnapshot(item, capturedAt));
      }
      if (page === maxPages) {
        if (
          res.hasNextLink ||
          (parsed.data.total_count !== undefined && parsed.data.total_count > out.length)
        ) {
          throw new Error("GitHub workflow runs response truncated at page limit");
        }
        break;
      }
      if (!res.hasNextLink) {
        break;
      }
    }
    return out;
  }

  async function fetchCommitStatusesForSha(
    owner: string,
    repoName: string,
    headSha: string,
    token: string,
    capturedAt: string,
  ): Promise<CommitStatusSnapshot[]> {
    const out: CommitStatusSnapshot[] = [];
    const encodedSha = encodeURIComponent(headSha);
    for (let page = 1; page <= maxPages; page += 1) {
      const url = `${baseUrl}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/commits/${encodedSha}/status?per_page=${String(PER_PAGE)}&page=${String(page)}`;
      const res = await requestJson(url, token, { method: "GET" });
      if (res.notFound) {
        break;
      }
      const parsed = GitHubCommitStatusResponseSchema.safeParse(res.data);
      if (!parsed.success) {
        throw new Error("GitHub commit status response failed validation");
      }
      for (const item of parsed.data.statuses) {
        const targetUrl = safeUrl(item.target_url);
        const updatedAt = requiredIsoTimestamp(item.updated_at ?? item.created_at, capturedAt);
        out.push({
          context: item.context,
          state: normalizeCommitStatusState(item.state),
          headSha,
          ...(targetUrl !== undefined ? { targetUrl } : {}),
          updatedAt,
        });
      }
      if (page === maxPages) {
        if (
          res.hasNextLink ||
          (parsed.data.total_count !== undefined && parsed.data.total_count > out.length)
        ) {
          throw new Error("GitHub commit status response truncated at page limit");
        }
        break;
      }
      if (!res.hasNextLink) {
        break;
      }
    }
    return out;
  }

  async function fetchReviewsForPr(
    owner: string,
    repoName: string,
    prNumber: number,
    token: string,
    capturedAt: string,
  ): Promise<ReviewSnapshot[]> {
    const out: ReviewSnapshot[] = [];
    for (let page = 1; page <= maxPages; page += 1) {
      const url = `${baseUrl}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/pulls/${encodeURIComponent(String(prNumber))}/reviews?per_page=${String(PER_PAGE)}&page=${String(page)}`;
      const res = await requestJson(url, token, { method: "GET" });
      if (res.notFound) {
        break;
      }
      const parsed = GitHubReviewsResponseSchema.safeParse(res.data);
      if (!parsed.success) {
        throw new Error("GitHub pull request reviews response failed validation");
      }
      for (const item of parsed.data) {
        const user = item.user ?? undefined;
        const author = user?.login;
        const commitId = item.commit_id ?? undefined;
        const htmlUrl = safeUrl(item.html_url);
        out.push({
          id: item.id,
          ...(author !== undefined && author.length > 0 ? { author } : {}),
          actorIsBot: isBotActor(user),
          state: normalizeReviewState(item.state),
          ...(commitId !== undefined && commitId.length > 0 ? { commitId } : {}),
          submittedAt: requiredIsoTimestamp(item.submitted_at, capturedAt),
          markers: [...extractHtmlMarkers(item.body)],
          ...(htmlUrl !== undefined ? { url: htmlUrl } : {}),
        });
      }
      if (!res.hasNextLink) {
        break;
      }
    }
    return out;
  }

  async function fetchReviewThreadsForPr(
    owner: string,
    repoName: string,
    prNumber: number,
    token: string,
    capturedAt: string,
  ): Promise<{
    readonly threads: ReviewThreadSnapshot[];
    readonly unresolvedThreads: number;
  } | null> {
    const threads: ReviewThreadSnapshot[] = [];
    let totalCount = 0;
    let hasMorePagesAfterLimit = false;
    let afterCursor: string | null = null;

    for (let page = 1; page <= maxPages; page += 1) {
      const res = await requestJson(graphqlUrl, token, {
        method: "POST",
        allowNotFound: true,
        body: JSON.stringify({
          query: REVIEW_THREADS_GRAPHQL_QUERY,
          variables: {
            owner,
            name: repoName,
            number: prNumber,
            after: afterCursor,
          },
        }),
      });
      if (res.notFound) {
        return null;
      }
      const parsed = GraphQlReviewThreadsResponseSchema.safeParse(res.data);
      if (!parsed.success) {
        throw new Error("GitHub GraphQL review threads response failed validation");
      }
      if (parsed.data.errors !== undefined && parsed.data.errors.length > 0) {
        throw new Error("GitHub GraphQL review threads query returned errors");
      }
      const reviewThreads = parsed.data.data?.repository?.pullRequest?.reviewThreads;
      if (reviewThreads === undefined) {
        throw new Error("GitHub GraphQL review threads response missing pullRequest data");
      }
      totalCount = Math.max(totalCount, reviewThreads.totalCount);
      for (const node of reviewThreads.nodes) {
        if (node === null) {
          continue;
        }
        const commentUpdatedAt = node.comments?.nodes?.[0]?.updatedAt;
        threads.push({
          id: node.id,
          isResolved: node.isResolved,
          updatedAt: requiredIsoTimestamp(commentUpdatedAt, capturedAt),
        });
      }
      const pageInfo = reviewThreads.pageInfo;
      if (pageInfo?.hasNextPage === true) {
        if (
          page === maxPages ||
          typeof pageInfo.endCursor !== "string" ||
          pageInfo.endCursor.length === 0
        ) {
          hasMorePagesAfterLimit = true;
          break;
        }
        afterCursor = pageInfo.endCursor;
      } else {
        break;
      }
    }

    const enumeratedUnresolved = threads.filter((thread) => !thread.isResolved).length;
    if (totalCount > threads.length || hasMorePagesAfterLimit) {
      const uninspected = Math.max(1, totalCount - threads.length);
      return {
        threads,
        unresolvedThreads: enumeratedUnresolved + uninspected,
      };
    }
    return {
      threads,
      unresolvedThreads: enumeratedUnresolved,
    };
  }

  async function fetchSnapshot(repo: string, hints: SnapshotTargetHints): Promise<RepoSnapshot> {
    const { repoKey, owner, repoName } = splitRepoKey(repo);
    const prNumbers = dedupePositiveInts(hints.prNumbers);
    const headShas = dedupeStrings(hints.headShas);
    const runIds = dedupePositiveInts(hints.runIds);
    const issueNumbers = dedupePositiveInts(hints.issueNumbers);

    const { token } = await installationClient.getRepoInstallationToken(
      repoKey,
      hints.installationId,
    );
    const capturedAt = new Date(nowMsFn()).toISOString();
    const fetchedShas = new Set<string>();

    const pullRequests: PullRequestSnapshot[] = [];
    const checkRuns: CheckRunSnapshot[] = [];
    const workflowRuns: WorkflowRunSnapshot[] = [];
    const statuses: CommitStatusSnapshot[] = [];
    const issues: IssueSnapshot[] = [];

    for (const prNumber of prNumbers) {
      const prUrl = `${baseUrl}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/pulls/${encodeURIComponent(String(prNumber))}`;
      const prRes = await requestJson(prUrl, token, { method: "GET", allowNotFound: true });
      if (prRes.notFound) {
        continue;
      }
      const parsedPr = GitHubPullRequestResponseSchema.safeParse(prRes.data);
      if (!parsedPr.success) {
        throw new Error("GitHub pull request response failed validation");
      }
      const pr = parsedPr.data;
      const headSha = pr.head.sha;
      const merged = pr.merged === true;
      const updatedAt = requiredIsoTimestamp(pr.updated_at, capturedAt);
      const htmlUrl = safeUrl(pr.html_url);

      const prCheckRuns = await fetchCheckRunsForSha(owner, repoName, headSha, token, capturedAt);
      const prWorkflowRuns = await fetchWorkflowRunsForSha(
        owner,
        repoName,
        headSha,
        token,
        capturedAt,
      );
      const prStatuses = await fetchCommitStatusesForSha(
        owner,
        repoName,
        headSha,
        token,
        capturedAt,
      );
      fetchedShas.add(headSha);

      const prReviews = await fetchReviewsForPr(owner, repoName, prNumber, token, capturedAt);
      const threadResult = await fetchReviewThreadsForPr(
        owner,
        repoName,
        prNumber,
        token,
        capturedAt,
      );

      const mergeableState = pr.mergeable_state ?? undefined;
      const baseRef = pr.base?.ref;

      pullRequests.push({
        number: pr.number,
        state: normalizePrState(pr.state, merged),
        draft: pr.draft === true,
        merged,
        mergeable: normalizeMergeable(pr.mergeable),
        ...(mergeableState !== undefined ? { mergeableState } : {}),
        headSha,
        ...(baseRef !== undefined ? { baseRef } : {}),
        labels: extractLabels(pr.labels),
        lastPushAt: updatedAt,
        ...(threadResult !== null ? { unresolvedThreads: threadResult.unresolvedThreads } : {}),
        updatedAt,
        ...(htmlUrl !== undefined ? { url: htmlUrl } : {}),
        reviews: prReviews,
        ...(threadResult !== null ? { threads: threadResult.threads } : {}),
        checkRuns: prCheckRuns,
        ...(prWorkflowRuns.length > 0 ? { workflowRuns: prWorkflowRuns } : {}),
        statuses: prStatuses,
      });
    }

    for (const headSha of headShas) {
      if (fetchedShas.has(headSha)) {
        continue;
      }
      const shaCheckRuns = await fetchCheckRunsForSha(owner, repoName, headSha, token, capturedAt);
      const shaWorkflowRuns = await fetchWorkflowRunsForSha(
        owner,
        repoName,
        headSha,
        token,
        capturedAt,
      );
      const shaStatuses = await fetchCommitStatusesForSha(
        owner,
        repoName,
        headSha,
        token,
        capturedAt,
      );
      fetchedShas.add(headSha);
      checkRuns.push(...shaCheckRuns);
      workflowRuns.push(...shaWorkflowRuns);
      statuses.push(...shaStatuses);
    }

    for (const runId of runIds) {
      const runUrl = `${baseUrl}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/actions/runs/${encodeURIComponent(String(runId))}`;
      const runRes = await requestJson(runUrl, token, { method: "GET", allowNotFound: true });
      if (runRes.notFound) {
        continue;
      }
      const parsedRun = GitHubWorkflowRunResponseSchema.safeParse(runRes.data);
      if (!parsedRun.success) {
        throw new Error("GitHub workflow run response failed validation");
      }
      const run = parsedRun.data;
      workflowRuns.push(mapWorkflowRunSnapshot(run, capturedAt));
      if (!fetchedShas.has(run.head_sha)) {
        const runChecks = await fetchCheckRunsForSha(
          owner,
          repoName,
          run.head_sha,
          token,
          capturedAt,
        );
        fetchedShas.add(run.head_sha);
        checkRuns.push(...runChecks);
      }
    }

    for (const issueNumber of issueNumbers) {
      const issueUrl = `${baseUrl}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/issues/${encodeURIComponent(String(issueNumber))}`;
      const issueRes = await requestJson(issueUrl, token, { method: "GET", allowNotFound: true });
      if (issueRes.notFound) {
        continue;
      }
      const parsedIssue = GitHubIssueResponseSchema.safeParse(issueRes.data);
      if (!parsedIssue.success) {
        throw new Error("GitHub issue response failed validation");
      }
      const issue = parsedIssue.data;
      const htmlUrl = safeUrl(issue.html_url);
      issues.push({
        number: issue.number,
        state: issue.state.toLowerCase() === "closed" ? "CLOSED" : "OPEN",
        labels: extractLabels(issue.labels),
        assignees: (issue.assignees ?? []).map((entry) => entry.login),
        updatedAt: requiredIsoTimestamp(issue.updated_at, capturedAt),
        ...(htmlUrl !== undefined ? { url: htmlUrl } : {}),
      });
    }

    return RepoSnapshotSchema.parse({
      repo: repoKey,
      capturedAt,
      ...(pullRequests.length > 0 ? { pullRequests } : {}),
      ...(issues.length > 0 ? { issues } : {}),
      ...(checkRuns.length > 0 ? { checkRuns } : {}),
      ...(workflowRuns.length > 0 ? { workflowRuns } : {}),
      ...(statuses.length > 0 ? { statuses } : {}),
    });
  }

  return { fetchSnapshot };
}
