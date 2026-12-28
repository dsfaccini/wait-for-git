import { z } from "zod";

export interface SovereignAppPermissions {
  readonly actions: "read";
  readonly checks: "read";
  readonly deployments: "read";
  readonly issues: "read";
  readonly merge_queues: "read";
  readonly metadata: "read";
  readonly pull_requests: "read";
  readonly repository_advisories: "read";
  readonly statuses: "read";
}

export const SOVEREIGN_APP_PERMISSIONS: SovereignAppPermissions = {
  actions: "read",
  checks: "read",
  deployments: "read",
  issues: "read",
  merge_queues: "read",
  metadata: "read",
  pull_requests: "read",
  repository_advisories: "read",
  statuses: "read",
};

export type SovereignAppEvent =
  | "check_run"
  | "check_suite"
  | "status"
  | "pull_request"
  | "pull_request_review"
  | "pull_request_review_comment"
  | "pull_request_review_thread"
  | "issues"
  | "issue_comment"
  | "workflow_run"
  | "deployment_status"
  | "deployment_protection_rule"
  | "merge_group"
  | "repository_advisory";

export const SOVEREIGN_APP_EVENTS: readonly SovereignAppEvent[] = [
  "check_run",
  "check_suite",
  "status",
  "pull_request",
  "pull_request_review",
  "pull_request_review_comment",
  "pull_request_review_thread",
  "issues",
  "issue_comment",
  "workflow_run",
  "deployment_status",
  "deployment_protection_rule",
  "merge_group",
  "repository_advisory",
];

const MANIFEST_CODE_REGEX = /^[A-Za-z0-9_-]{8,128}$/;
const STRICT_IPV4_OCTET_REGEX = /^(?:0|[1-9]\d{0,2})$/;
const RFC1123_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const HAS_LETTER_REGEX = /[a-z]/;

function parseStrictDecimalIpv4(labels: readonly string[]): readonly [number, number, number, number] | null {
  if (labels.length !== 4) {
    return null;
  }
  const values: number[] = [];
  for (const label of labels) {
    if (!STRICT_IPV4_OCTET_REGEX.test(label)) {
      return null;
    }
    const octet = Number(label);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) {
      return null;
    }
    values.push(octet);
  }
  const a = values[0];
  const b = values[1];
  const c = values[2];
  const d = values[3];
  if (a === undefined || b === undefined || c === undefined || d === undefined) {
    return null;
  }
  return [a, b, c, d];
}

function isNonGlobalIpv4(octets: readonly [number, number, number, number]): boolean {
  const [a, b, c] = octets;
  if (a === 0 || a === 10 || a === 127) {
    return true;
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return true;
  }
  if (a === 169 && b === 254) {
    return true;
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return true;
  }
  if (a === 192 && b === 0 && (c === 0 || c === 2)) {
    return true;
  }
  if (a === 192 && b === 168) {
    return true;
  }
  if (a === 198 && (b === 18 || b === 19)) {
    return true;
  }
  if (a === 198 && b === 51 && c === 100) {
    return true;
  }
  if (a === 203 && b === 0 && c === 113) {
    return true;
  }
  if (a >= 224) {
    return true;
  }
  return false;
}

export function isForbiddenHost(rawHostname: string): boolean {
  const host = rawHostname.trim().toLowerCase();
  if (host.length === 0 || host.length > 253) {
    return true;
  }
  if (host.includes(":")) {
    return true;
  }
  if (host.startsWith(".") || host.endsWith(".") || host.includes("..")) {
    return true;
  }
  if (
    host === "localhost" ||
    host === "metadata" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".home.arpa")
  ) {
    return true;
  }

  const labels = host.split(".");
  const ipv4 = parseStrictDecimalIpv4(labels);
  if (ipv4 !== null) {
    return isNonGlobalIpv4(ipv4);
  }

  if (labels.length < 2) {
    return true;
  }
  for (const label of labels) {
    if (!RFC1123_LABEL_REGEX.test(label)) {
      return true;
    }
  }
  const tld = labels[labels.length - 1] ?? "";
  if (!HAS_LETTER_REGEX.test(tld)) {
    return true;
  }
  return false;
}

export function validateGatewayOrigin(rawOrigin: string): string {
  if (rawOrigin.length === 0) {
    throw new Error("gatewayOrigin must be a valid URL");
  }
  if (/[\u0000-\u001f\u007f\s\\]/.test(rawOrigin)) {
    throw new Error("gatewayOrigin must not contain whitespace, control characters, or backslashes");
  }
  if (rawOrigin.includes("@") || rawOrigin.includes("?") || rawOrigin.includes("#")) {
    throw new Error(
      "gatewayOrigin must not embed credentials, query parameters, or fragments",
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(rawOrigin);
  } catch {
    throw new Error("gatewayOrigin must be a valid URL");
  }
  if (parsed.protocol !== "https:") {
    throw new Error("gatewayOrigin must use HTTPS");
  }
  if (parsed.port.length > 0) {
    throw new Error("gatewayOrigin must not specify a non-default port");
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new Error("gatewayOrigin must not embed credentials");
  }
  if (parsed.search.length > 0 || parsed.hash.length > 0) {
    throw new Error("gatewayOrigin must not include query parameters or fragments");
  }
  if (parsed.pathname !== "/") {
    throw new Error("gatewayOrigin must not include a path");
  }
  if (isForbiddenHost(parsed.hostname)) {
    throw new Error("gatewayOrigin host is disallowed");
  }
  return parsed.origin;
}

export interface BuildSovereignAppManifestInput {
  readonly gatewayOrigin: string;
  readonly appName?: string;
  readonly description?: string;
  readonly isPublic?: boolean;
  readonly redirectPath?: string;
}

export interface SovereignAppManifest {
  readonly name: string;
  readonly url: string;
  readonly description: string;
  readonly public: boolean;
  readonly redirect_url: string;
  readonly hook_attributes: {
    readonly url: string;
    readonly active: true;
  };
  readonly default_permissions: SovereignAppPermissions;
  readonly default_events: readonly SovereignAppEvent[];
}

export function buildSovereignAppManifest(
  input: BuildSovereignAppManifestInput,
): SovereignAppManifest {
  const origin = validateGatewayOrigin(input.gatewayOrigin);
  const name = (input.appName ?? "wait-for-git Sovereign").trim();
  if (name.length === 0 || name.length > 34) {
    throw new Error("GitHub App name must be 1..34 characters");
  }
  const description = (
    input.description ?? "Read-only webhook delivery for wait-for-git (wfg)"
  ).trim();
  if (description.length === 0 || description.length > 200) {
    throw new Error("GitHub App description must be 1..200 characters");
  }
  const redirectPath = input.redirectPath ?? "/v1/auth/github/callback";
  if (
    !redirectPath.startsWith("/") ||
    redirectPath.includes("//") ||
    redirectPath.includes("\\") ||
    redirectPath.includes("?") ||
    redirectPath.includes("#")
  ) {
    throw new Error("redirectPath must be a safe relative path");
  }
  const redirectUrl = new URL(redirectPath, origin);
  if (
    redirectUrl.origin !== origin ||
    redirectUrl.protocol !== "https:" ||
    redirectUrl.search.length > 0 ||
    redirectUrl.hash.length > 0
  ) {
    throw new Error("redirectPath must resolve to gatewayOrigin over HTTPS");
  }

  return {
    name,
    url: origin,
    description,
    public: input.isPublic ?? false,
    redirect_url: redirectUrl.toString(),
    hook_attributes: {
      url: `${origin}/webhooks/github`,
      active: true,
    },
    default_permissions: {
      actions: SOVEREIGN_APP_PERMISSIONS.actions,
      checks: SOVEREIGN_APP_PERMISSIONS.checks,
      deployments: SOVEREIGN_APP_PERMISSIONS.deployments,
      issues: SOVEREIGN_APP_PERMISSIONS.issues,
      merge_queues: SOVEREIGN_APP_PERMISSIONS.merge_queues,
      metadata: SOVEREIGN_APP_PERMISSIONS.metadata,
      pull_requests: SOVEREIGN_APP_PERMISSIONS.pull_requests,
      repository_advisories: SOVEREIGN_APP_PERMISSIONS.repository_advisories,
      statuses: SOVEREIGN_APP_PERMISSIONS.statuses,
    },
    default_events: [...SOVEREIGN_APP_EVENTS],
  };
}

export function assertReadOnlyManifestPermissions(permissions: Record<string, string>): void {
  const entries = Object.entries(permissions);
  if (entries.length === 0) {
    throw new Error("Sovereign App manifest rejected: permissions must not be empty");
  }
  for (const [permission, level] of entries) {
    if (!Object.hasOwn(SOVEREIGN_APP_PERMISSIONS, permission) || level !== "read") {
      throw new Error(
        `Sovereign App manifest rejected: permission "${permission}" is disallowed`,
      );
    }
  }
}

export const GitHubManifestConversionResponseSchema = z
  .object({
    id: z.number().int().positive(),
    slug: z.string().min(1),
    name: z.string().min(1),
    owner: z.object({
      login: z.string().min(1),
      id: z.number().int().positive().optional(),
    }),
    client_id: z.string().min(1),
    client_secret: z.string().min(1),
    webhook_secret: z.string().min(1),
    pem: z.string().min(1),
    html_url: z.string().url().optional(),
    permissions: z.record(z.string(), z.string()),
    events: z.array(z.string()).optional(),
  })
  .superRefine((value, ctx) => {
    try {
      assertReadOnlyManifestPermissions(value.permissions);
    } catch (error) {
      ctx.addIssue({
        code: "custom",
        message: error instanceof Error ? error.message : "Disallowed manifest permissions",
      });
    }
  });

export type GitHubManifestConversionResponse = z.infer<
  typeof GitHubManifestConversionResponseSchema
>;

export interface ConvertAppManifestCodeInput {
  readonly code: string;
  readonly fetchImpl?: typeof fetch;
}

export async function convertAppManifestCode(
  input: ConvertAppManifestCodeInput,
): Promise<GitHubManifestConversionResponse> {
  if (!MANIFEST_CODE_REGEX.test(input.code)) {
    throw new Error("Invalid GitHub App manifest conversion code format");
  }
  const fetchFn = input.fetchImpl ?? fetch;
  const endpoint = `https://api.github.com/app-manifests/${encodeURIComponent(input.code)}/conversions`;
  const response = await fetchFn(endpoint, {
    method: "POST",
    redirect: "manual",
    headers: {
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
    throw new Error(
      `GitHub App manifest conversion redirect response ${String(response.status)} rejected`,
    );
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error(`GitHub App manifest conversion failed with status ${response.status}`);
  }
  let raw: unknown;
  try {
    raw = await response.json();
  } catch {
    throw new Error("GitHub App manifest conversion returned invalid JSON");
  }
  const parsed = GitHubManifestConversionResponseSchema.safeParse(raw);
  if (!parsed.success) {
    throw new Error("GitHub App manifest conversion response failed validation");
  }
  return parsed.data;
}
