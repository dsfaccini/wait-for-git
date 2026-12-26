import { z } from "zod";
import {
  CheckStatusSchema,
  CommitStatusStateSchema,
  SUPPORTED_WEBHOOK_EVENTS,
  containsSensitiveToken,
  type CheckStatus,
  type MergeableState,
  type NormalizedWebhookEvent,
  type PendingDeploymentMeta,
  type ReviewState,
  type SupportedWebhookEvent,
} from "@wfg/protocol";

const MAX_MARKER_LENGTH = 128;
const MAX_MARKERS_PER_ITEM = 16;
const MAX_DELIVERY_ID_LENGTH = 256;
const CONTROL_CHAR_PATTERN = /[\u0000-\u001f\u007f]/;
const DELIVERY_ID_PATTERN = /^[\u0021-\u002b\u002d-\u007e]+$/;
const REDACTED_TEXT = "[redacted]";

export type NormalizedWebhookRecord = NormalizedWebhookEvent;

export interface NormalizeWebhookInput {
  readonly deliveryId: string;
  readonly event: string;
  readonly payload: unknown;
  readonly receivedAt?: string;
  readonly seq?: number;
}

export type NormalizeWebhookFailureCode = "UNSUPPORTED_EVENT" | "INVALID_PAYLOAD";

export type NormalizeWebhookResult =
  | { readonly ok: true; readonly record: NormalizedWebhookRecord }
  | {
      readonly ok: false;
      readonly code: NormalizeWebhookFailureCode;
      readonly message: string;
    };

function scrubRequiredMetadata(value: string): string {
  return containsSensitiveToken(value) ? REDACTED_TEXT : value;
}

function scrubOptionalMetadata(value: string | null | undefined): string | undefined {
  if (typeof value !== "string" || value.length === 0) {
    return undefined;
  }
  return containsSensitiveToken(value) ? REDACTED_TEXT : value;
}

function formatSchemaFailure(event: string, error: z.ZodError): string {
  const details = error.issues
    .slice(0, 5)
    .map((issue) => {
      const pathText = issue.path.length > 0 ? issue.path.join(".") : "<root>";
      return `${pathText}:${issue.code}`;
    })
    .join(", ");
  return details.length > 0
    ? `Invalid ${event} payload (${details})`
    : `Invalid ${event} payload`;
}

export function extractHtmlMarkers(text: string | null | undefined): readonly string[] {
  if (typeof text !== "string" || text.length === 0) {
    return [];
  }
  const markers: string[] = [];
  let cursor = 0;
  while (cursor < text.length && markers.length < MAX_MARKERS_PER_ITEM) {
    const start = text.indexOf("<!--", cursor);
    if (start === -1) {
      break;
    }
    const contentStart = start + 4;
    const end = text.indexOf("-->", contentStart);
    if (end === -1) {
      break;
    }
    const inner = text.slice(contentStart, end).trim();
    cursor = end + 3;
    if (
      inner.length === 0 ||
      inner.length > MAX_MARKER_LENGTH ||
      CONTROL_CHAR_PATTERN.test(inner) ||
      inner.includes("<!--") ||
      containsSensitiveToken(inner)
    ) {
      continue;
    }
    if (!markers.includes(inner)) {
      markers.push(inner);
    }
  }
  return markers;
}

const ActorSchema = z.object({
  login: z.string().min(1).optional(),
  type: z.string().min(1).optional(),
});
type ActorMeta = z.infer<typeof ActorSchema>;

export function isBotActor(actor: ActorMeta | undefined): boolean {
  if (actor === undefined) {
    return false;
  }
  if (actor.type === "Bot") {
    return true;
  }
  if (actor.login !== undefined && actor.login.toLowerCase().endsWith("[bot]")) {
    return true;
  }
  return false;
}

const RepositorySchema = z.object({
  full_name: z.string().regex(/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/i),
});

const PrRefSchema = z.object({
  number: z.number().int().positive(),
});

const LabelRefSchema = z.object({
  name: z.string().min(1),
});

const PendingDeploymentInputSchema = z.object({
  environment: z.object({
    name: z.string().min(1),
  }),
  state: z.string().min(1).optional(),
  id: z.number().int().positive().optional(),
  html_url: z.string().optional(),
});

const BaseEnvelopeSchema = z.object({
  action: z.string().min(1).optional(),
  repository: RepositorySchema.optional(),
  sender: ActorSchema.optional(),
});

const CheckRunPayloadSchema = BaseEnvelopeSchema.extend({
  repository: RepositorySchema,
  check_run: z.object({
    id: z.number().int().positive(),
    name: z.string().min(1),
    head_sha: z.string().min(1),
    status: z.string().min(1),
    conclusion: z.string().nullable().optional(),
    started_at: z.string().nullable().optional(),
    completed_at: z.string().nullable().optional(),
    updated_at: z.string().nullable().optional(),
    html_url: z.string().nullable().optional(),
    run_attempt: z.number().int().positive().optional(),
    app: z.object({ slug: z.string().min(1).optional() }).nullable().optional(),
    pull_requests: z.array(PrRefSchema).optional(),
    check_suite: z
      .object({
        id: z.number().int().positive().optional(),
        pull_requests: z.array(PrRefSchema).optional(),
      })
      .nullable()
      .optional(),
    details_url: z.string().nullable().optional(),
  }),
});

const CheckSuitePayloadSchema = BaseEnvelopeSchema.extend({
  repository: RepositorySchema,
  check_suite: z.object({
    id: z.number().int().positive(),
    head_sha: z.string().min(1),
    status: z.string().min(1),
    conclusion: z.string().nullable().optional(),
    updated_at: z.string().nullable().optional(),
    created_at: z.string().nullable().optional(),
    app: z.object({ slug: z.string().min(1).optional() }).nullable().optional(),
    pull_requests: z.array(PrRefSchema).optional(),
  }),
});

const WorkflowRunJobInputSchema = z.object({
  id: z.number().int().positive().optional(),
  name: z.string().min(1),
  status: z.string().optional(),
  conclusion: z.string().nullable().optional(),
  started_at: z.string().nullable().optional(),
  completed_at: z.string().nullable().optional(),
});

const WorkflowRunPayloadSchema = BaseEnvelopeSchema.extend({
  repository: RepositorySchema,
  workflow_run: z.object({
    id: z.number().int().positive(),
    workflow_id: z.number().int().positive().optional(),
    name: z.string().min(1),
    event: z.string().min(1),
    head_sha: z.string().min(1),
    head_branch: z.string().nullable().optional(),
    status: z.string().min(1),
    conclusion: z.string().nullable().optional(),
    created_at: z.string().min(1),
    updated_at: z.string().min(1),
    run_started_at: z.string().nullable().optional(),
    run_attempt: z.number().int().positive().optional(),
    html_url: z.string().nullable().optional(),
    pull_requests: z.array(PrRefSchema).optional(),
    jobs: z.array(WorkflowRunJobInputSchema).optional(),
    pending_deployments: z.array(PendingDeploymentInputSchema).optional(),
  }),
});

const StatusPayloadSchema = BaseEnvelopeSchema.extend({
  repository: RepositorySchema,
  sha: z.string().min(1),
  context: z.string().min(1),
  state: z.string().min(1),
  target_url: z.string().nullable().optional(),
  updated_at: z.string().nullable().optional(),
  created_at: z.string().nullable().optional(),
});

const PullRequestPayloadSchema = BaseEnvelopeSchema.extend({
  repository: RepositorySchema,
  number: z.number().int().positive().optional(),
  reason: z.string().min(1).optional(),
  label: LabelRefSchema.optional(),
  pull_request: z.object({
    number: z.number().int().positive(),
    state: z.string().min(1),
    draft: z.boolean().optional(),
    merged: z.boolean().optional(),
    mergeable: z.boolean().nullable().optional(),
    mergeable_state: z.string().nullable().optional(),
    head: z.object({
      sha: z.string().min(1),
      ref: z.string().min(1).optional(),
    }),
    base: z
      .object({
        ref: z.string().min(1).optional(),
      })
      .optional(),
    labels: z.array(LabelRefSchema).optional(),
    body: z.string().nullable().optional(),
    updated_at: z.string().min(1),
    html_url: z.string().nullable().optional(),
  }),
});

const PullRequestReviewPayloadSchema = BaseEnvelopeSchema.extend({
  repository: RepositorySchema,
  pull_request: z.object({
    number: z.number().int().positive(),
    head: z.object({ sha: z.string().min(1) }).optional(),
  }),
  review: z.object({
    id: z.number().int().positive(),
    state: z.string().min(1),
    user: ActorSchema.optional(),
    commit_id: z.string().nullable().optional(),
    submitted_at: z.string().nullable().optional(),
    body: z.string().nullable().optional(),
    html_url: z.string().nullable().optional(),
  }),
});

const PullRequestReviewCommentPayloadSchema = BaseEnvelopeSchema.extend({
  repository: RepositorySchema,
  pull_request: z.object({
    number: z.number().int().positive(),
    head: z.object({ sha: z.string().min(1) }).optional(),
  }),
  comment: z.object({
    id: z.number().int().positive(),
    user: ActorSchema.optional(),
    created_at: z.string().min(1),
    updated_at: z.string().min(1),
    body: z.string().nullable().optional(),
    html_url: z.string().nullable().optional(),
  }),
});

const PullRequestReviewThreadPayloadSchema = BaseEnvelopeSchema.extend({
  repository: RepositorySchema,
  pull_request: z.object({
    number: z.number().int().positive(),
    head: z.object({ sha: z.string().min(1) }).optional(),
  }),
  thread: z.object({
    node_id: z.string().min(1).optional(),
    id: z.union([z.string().min(1), z.number().int().positive()]).optional(),
    is_resolved: z.boolean().optional(),
    updated_at: z.string().nullable().optional(),
  }),
});

const IssuesPayloadSchema = BaseEnvelopeSchema.extend({
  repository: RepositorySchema,
  label: LabelRefSchema.nullable().optional(),
  assignee: ActorSchema.nullable().optional(),
  issue: z.object({
    number: z.number().int().positive(),
    state: z.string().min(1),
    labels: z.array(LabelRefSchema).optional(),
    assignees: z.array(ActorSchema).nullable().optional(),
    body: z.string().nullable().optional(),
    updated_at: z.string().min(1),
    html_url: z.string().nullable().optional(),
  }),
});

const IssueCommentPayloadSchema = BaseEnvelopeSchema.extend({
  repository: RepositorySchema,
  issue: z.object({
    number: z.number().int().positive(),
    pull_request: z.record(z.string(), z.unknown()).optional(),
  }),
  comment: z.object({
    id: z.number().int().positive(),
    user: ActorSchema.optional(),
    created_at: z.string().min(1),
    updated_at: z.string().min(1),
    body: z.string().nullable().optional(),
    html_url: z.string().nullable().optional(),
  }),
});

const MergeGroupPayloadSchema = BaseEnvelopeSchema.extend({
  repository: RepositorySchema,
  reason: z.string().min(1).optional(),
  merge_group: z.object({
    head_sha: z.string().min(1),
    base_ref: z.string().min(1).optional(),
    head_ref: z.string().min(1).optional(),
  }),
});

const DeploymentStatusPayloadSchema = BaseEnvelopeSchema.extend({
  repository: RepositorySchema,
  deployment: z.object({
    id: z.number().int().positive(),
    environment: z.string().min(1),
    sha: z.string().min(1).optional(),
    ref: z.string().min(1).optional(),
  }),
  deployment_status: z.object({
    state: z.string().min(1),
    environment: z.string().min(1).optional(),
    target_url: z.string().nullable().optional(),
    updated_at: z.string().nullable().optional(),
    created_at: z.string().nullable().optional(),
  }),
  pending_deployments: z.array(PendingDeploymentInputSchema).optional(),
});

const DeploymentProtectionRulePayloadSchema = BaseEnvelopeSchema.extend({
  repository: RepositorySchema,
  environment: z.string().min(1),
  deployment: z
    .object({
      id: z.number().int().positive().optional(),
      sha: z.string().min(1).optional(),
    })
    .optional(),
  deployment_callback_url: z.string().nullable().optional(),
  event: z.string().optional(),
  pull_requests: z.array(PrRefSchema).optional(),
});

const ReleasePayloadSchema = BaseEnvelopeSchema.extend({
  repository: RepositorySchema,
  release: z.object({
    id: z.number().int().positive(),
    tag_name: z.string().min(1),
    draft: z.boolean().optional(),
    prerelease: z.boolean().optional(),
    published_at: z.string().nullable().optional(),
    updated_at: z.string().nullable().optional(),
    created_at: z.string().nullable().optional(),
    html_url: z.string().nullable().optional(),
  }),
});

const RepositoryAdvisoryPayloadSchema = BaseEnvelopeSchema.extend({
  repository: RepositorySchema,
  repository_advisory: z.object({
    ghsa_id: z.string().min(1),
    severity: z.string().min(1).optional(),
    state: z.string().min(1).optional(),
    published_at: z.string().nullable().optional(),
    updated_at: z.string().nullable().optional(),
    html_url: z.string().nullable().optional(),
  }),
});

function isSupportedEvent(value: string): value is SupportedWebhookEvent {
  return SUPPORTED_WEBHOOK_EVENTS.some((entry) => entry === value);
}

function normalizeIsoTimestamp(value: string | null | undefined, fallback: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    return fallback;
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    return fallback;
  }
  return new Date(ms).toISOString();
}

function sanitizeUrl(value: string | null | undefined): string | undefined {
  if (typeof value !== "string" || value.trim().length === 0) {
    return undefined;
  }
  const trimmed = value.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return undefined;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return undefined;
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return undefined;
  }
  if (containsSensitiveToken(trimmed)) {
    return undefined;
  }
  try {
    const decoded = decodeURIComponent(trimmed);
    if (containsSensitiveToken(decoded)) {
      return undefined;
    }
  } catch {
    return undefined;
  }
  return parsed.toString();
}

function normalizeCheckStatus(value: string): CheckStatus {
  const lower = value.toLowerCase();
  const parsed = CheckStatusSchema.safeParse(lower);
  if (parsed.success) {
    return parsed.data;
  }
  return "pending";
}

function normalizeReviewState(value: string): ReviewState {
  const upper = value.toUpperCase();
  if (
    upper === "APPROVED" ||
    upper === "CHANGES_REQUESTED" ||
    upper === "COMMENTED" ||
    upper === "DISMISSED" ||
    upper === "PENDING"
  ) {
    return upper;
  }
  return "COMMENTED";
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

function collectPrNumbers(lists: readonly (readonly { number: number }[] | undefined)[]): number[] {
  const unique: number[] = [];
  for (const list of lists) {
    if (list === undefined) {
      continue;
    }
    for (const item of list) {
      if (!unique.includes(item.number)) {
        unique.push(item.number);
      }
    }
  }
  return unique;
}

function mapPendingDeployments(
  entries: readonly z.infer<typeof PendingDeploymentInputSchema>[] | undefined,
): PendingDeploymentMeta[] {
  if (entries === undefined) {
    return [];
  }
  return entries.map((entry) => {
    const url = sanitizeUrl(entry.html_url);
    return {
      environment: scrubRequiredMetadata(entry.environment.name),
      ...(entry.state !== undefined ? { state: scrubRequiredMetadata(entry.state) } : {}),
      ...(entry.id !== undefined ? { deploymentId: entry.id } : {}),
      ...(url !== undefined ? { url } : {}),
    };
  });
}

function extractWorkflowRunIdFromUrl(url: string | undefined): number | undefined {
  if (url === undefined) {
    return undefined;
  }
  const match = /\/actions\/runs\/(\d+)/.exec(url);
  const digits = match?.[1];
  if (digits === undefined) {
    return undefined;
  }
  const parsed = Number.parseInt(digits, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
}

function buildOptionalUrl(url: string | undefined): { url?: string } {
  return url !== undefined ? { url } : {};
}

function buildOptionalAction(action: string | undefined): { action?: string } {
  const scrubbed = scrubOptionalMetadata(action);
  return scrubbed !== undefined ? { action: scrubbed } : {};
}

function scrubConclusion(value: string | null | undefined): string | null {
  if (value === null || value === undefined) {
    return null;
  }
  return scrubRequiredMetadata(value);
}

export function normalizeGitHubWebhook(input: NormalizeWebhookInput): NormalizeWebhookResult {
  if (
    input.deliveryId.length === 0 ||
    input.deliveryId.length > MAX_DELIVERY_ID_LENGTH ||
    !DELIVERY_ID_PATTERN.test(input.deliveryId)
  ) {
    return {
      ok: false,
      code: "INVALID_PAYLOAD",
      message: "Invalid deliveryId",
    };
  }

  const seq = input.seq ?? 0;
  if (!Number.isSafeInteger(seq) || seq < 0) {
    return {
      ok: false,
      code: "INVALID_PAYLOAD",
      message: "Invalid seq",
    };
  }

  if (!isSupportedEvent(input.event)) {
    return {
      ok: false,
      code: "UNSUPPORTED_EVENT",
      message: "Unsupported webhook event type",
    };
  }

  const receivedAt = normalizeIsoTimestamp(input.receivedAt, new Date().toISOString());

  switch (input.event) {
    case "check_run": {
      const parsed = CheckRunPayloadSchema.safeParse(input.payload);
      if (!parsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: formatSchemaFailure("check_run", parsed.error),
        };
      }
      const data = parsed.data;
      const run = data.check_run;
      const prNumbers = collectPrNumbers([run.pull_requests, run.check_suite?.pull_requests]);
      const status = normalizeCheckStatus(run.status);
      const conclusion = scrubConclusion(run.conclusion);
      const url = sanitizeUrl(run.html_url ?? run.details_url);
      const updatedAt = normalizeIsoTimestamp(
        run.updated_at ?? run.completed_at ?? run.started_at,
        receivedAt,
      );
      const startedAt =
        run.started_at != null ? normalizeIsoTimestamp(run.started_at, updatedAt) : undefined;
      const completedAt =
        run.completed_at != null ? normalizeIsoTimestamp(run.completed_at, updatedAt) : undefined;
      const actor = scrubOptionalMetadata(data.sender?.login);
      const appSlug = scrubOptionalMetadata(run.app?.slug);
      const checkName = scrubRequiredMetadata(run.name);
      const workflowRunId = extractWorkflowRunIdFromUrl(url);
      const checkSuiteId = run.check_suite?.id;

      return {
        ok: true,
        record: {
          event: {
            seq,
            deliveryId: input.deliveryId,
            repo: data.repository.full_name,
            event: "check_run",
            ...buildOptionalAction(data.action),
            receivedAt,
            prNumbers,
            headSha: run.head_sha,
            ...(workflowRunId !== undefined ? { runId: workflowRunId } : {}),
            ...(run.run_attempt !== undefined ? { runAttempt: run.run_attempt } : {}),
            ...(actor !== undefined ? { actor } : {}),
            actorIsBot: isBotActor(data.sender),
            state: status,
            conclusion,
            context: checkName,
            ...buildOptionalUrl(url),
          },
          detail: {
            event: "check_run",
            ...buildOptionalAction(data.action),
            checkRunId: run.id,
            name: checkName,
            headSha: run.head_sha,
            status,
            conclusion,
            ...(startedAt !== undefined ? { startedAt } : {}),
            ...(completedAt !== undefined ? { completedAt } : {}),
            ...(workflowRunId !== undefined ? { workflowRunId } : {}),
            ...(checkSuiteId !== undefined ? { checkSuiteId } : {}),
            ...(run.run_attempt !== undefined ? { runAttempt: run.run_attempt } : {}),
            ...(appSlug !== undefined ? { appSlug } : {}),
            updatedAt,
            ...buildOptionalUrl(url),
          },
        },
      };
    }

    case "check_suite": {
      const parsed = CheckSuitePayloadSchema.safeParse(input.payload);
      if (!parsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: formatSchemaFailure("check_suite", parsed.error),
        };
      }
      const data = parsed.data;
      const suite = data.check_suite;
      const prNumbers = collectPrNumbers([suite.pull_requests]);
      const status = normalizeCheckStatus(suite.status);
      const conclusion = scrubConclusion(suite.conclusion);
      const updatedAt = normalizeIsoTimestamp(suite.updated_at ?? suite.created_at, receivedAt);
      const actor = scrubOptionalMetadata(data.sender?.login);
      const appSlug = scrubOptionalMetadata(suite.app?.slug);

      return {
        ok: true,
        record: {
          event: {
            seq,
            deliveryId: input.deliveryId,
            repo: data.repository.full_name,
            event: "check_suite",
            ...buildOptionalAction(data.action),
            receivedAt,
            prNumbers,
            headSha: suite.head_sha,
            ...(actor !== undefined ? { actor } : {}),
            actorIsBot: isBotActor(data.sender),
            state: status,
            conclusion,
          },
          detail: {
            event: "check_suite",
            ...buildOptionalAction(data.action),
            checkSuiteId: suite.id,
            headSha: suite.head_sha,
            status,
            conclusion,
            ...(appSlug !== undefined ? { appSlug } : {}),
            updatedAt,
          },
        },
      };
    }

    case "workflow_run": {
      const parsed = WorkflowRunPayloadSchema.safeParse(input.payload);
      if (!parsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: formatSchemaFailure("workflow_run", parsed.error),
        };
      }
      const data = parsed.data;
      const run = data.workflow_run;
      const prNumbers = collectPrNumbers([run.pull_requests]);
      const status = normalizeCheckStatus(run.status);
      const conclusion = scrubConclusion(run.conclusion);
      const createdAt = normalizeIsoTimestamp(run.created_at, receivedAt);
      const updatedAt = normalizeIsoTimestamp(run.updated_at, receivedAt);
      const runStartedAt =
        run.run_started_at != null ? normalizeIsoTimestamp(run.run_started_at, updatedAt) : undefined;
      const runAttempt = run.run_attempt ?? 1;
      const url = sanitizeUrl(run.html_url);
      const actor = scrubOptionalMetadata(data.sender?.login);
      const runName = scrubRequiredMetadata(run.name);
      const branch = scrubOptionalMetadata(run.head_branch);
      const pendingDeployments = mapPendingDeployments(run.pending_deployments);
      const jobs = (run.jobs ?? []).map((job) => ({
        ...(job.id !== undefined ? { id: job.id } : {}),
        name: scrubRequiredMetadata(job.name),
        ...(job.status !== undefined ? { status: normalizeCheckStatus(job.status) } : {}),
        ...(job.conclusion !== undefined ? { conclusion: scrubConclusion(job.conclusion) } : {}),
        ...(job.started_at != null
          ? { startedAt: normalizeIsoTimestamp(job.started_at, updatedAt) }
          : {}),
        ...(job.completed_at != null
          ? { completedAt: normalizeIsoTimestamp(job.completed_at, updatedAt) }
          : {}),
      }));

      return {
        ok: true,
        record: {
          event: {
            seq,
            deliveryId: input.deliveryId,
            repo: data.repository.full_name,
            event: "workflow_run",
            ...buildOptionalAction(data.action),
            receivedAt,
            prNumbers,
            headSha: run.head_sha,
            runId: run.id,
            runAttempt,
            ...(actor !== undefined ? { actor } : {}),
            actorIsBot: isBotActor(data.sender),
            state: status,
            conclusion,
            context: runName,
            ...buildOptionalUrl(url),
          },
          detail: {
            event: "workflow_run",
            ...buildOptionalAction(data.action),
            workflowRunId: run.id,
            ...(run.workflow_id !== undefined ? { workflowId: run.workflow_id } : {}),
            name: runName,
            triggerEvent: scrubRequiredMetadata(run.event),
            headSha: run.head_sha,
            ...(branch !== undefined ? { branch } : {}),
            status,
            conclusion,
            createdAt,
            updatedAt,
            ...(runStartedAt !== undefined ? { runStartedAt } : {}),
            runAttempt,
            jobs,
            ...(run.pending_deployments !== undefined ? { pendingDeployments } : {}),
            ...buildOptionalUrl(url),
          },
        },
      };
    }

    case "status": {
      const parsed = StatusPayloadSchema.safeParse(input.payload);
      if (!parsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: formatSchemaFailure("status", parsed.error),
        };
      }
      const data = parsed.data;
      const stateParsed = CommitStatusStateSchema.safeParse(data.state.toLowerCase());
      if (!stateParsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: "Invalid status payload (state:invalid_value)",
        };
      }
      const targetUrl = sanitizeUrl(data.target_url);
      const updatedAt = normalizeIsoTimestamp(data.updated_at ?? data.created_at, receivedAt);
      const actor = scrubOptionalMetadata(data.sender?.login);
      const context = scrubRequiredMetadata(data.context);

      return {
        ok: true,
        record: {
          event: {
            seq,
            deliveryId: input.deliveryId,
            repo: data.repository.full_name,
            event: "status",
            ...buildOptionalAction(data.action),
            receivedAt,
            prNumbers: [],
            headSha: data.sha,
            ...(actor !== undefined ? { actor } : {}),
            actorIsBot: isBotActor(data.sender),
            state: stateParsed.data,
            context,
            ...(targetUrl !== undefined ? { url: targetUrl } : {}),
          },
          detail: {
            event: "status",
            context,
            state: stateParsed.data,
            headSha: data.sha,
            ...(targetUrl !== undefined ? { targetUrl } : {}),
            updatedAt,
          },
        },
      };
    }

    case "pull_request": {
      const parsed = PullRequestPayloadSchema.safeParse(input.payload);
      if (!parsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: formatSchemaFailure("pull_request", parsed.error),
        };
      }
      const data = parsed.data;
      const pr = data.pull_request;
      const merged = pr.merged === true;
      const state = merged ? "MERGED" : pr.state.toUpperCase() === "CLOSED" ? "CLOSED" : "OPEN";
      const mergeable = normalizeMergeable(pr.mergeable);
      const labels = (pr.labels ?? [])
        .map((entry) => entry.name)
        .filter((name) => !containsSensitiveToken(name));
      const eventLabel =
        data.label?.name !== undefined && !containsSensitiveToken(data.label.name)
          ? data.label.name
          : undefined;
      const markers = extractHtmlMarkers(pr.body);
      const updatedAt = normalizeIsoTimestamp(pr.updated_at, receivedAt);
      const url = sanitizeUrl(pr.html_url);
      const actor = scrubOptionalMetadata(data.sender?.login);
      const baseRef = scrubOptionalMetadata(pr.base?.ref);
      const rawRemovalReason =
        data.action === "dequeued"
          ? (data.reason ?? "removed_from_merge_queue")
          : data.reason;
      const mergeQueueRemovalReason = scrubOptionalMetadata(rawRemovalReason);

      return {
        ok: true,
        record: {
          event: {
            seq,
            deliveryId: input.deliveryId,
            repo: data.repository.full_name,
            event: "pull_request",
            ...buildOptionalAction(data.action),
            receivedAt,
            prNumbers: [pr.number],
            headSha: pr.head.sha,
            ...(actor !== undefined ? { actor } : {}),
            actorIsBot: isBotActor(data.sender),
            state,
            ...(eventLabel !== undefined ? { label: eventLabel } : {}),
            ...(markers[0] !== undefined ? { marker: markers[0] } : {}),
            ...buildOptionalUrl(url),
          },
          detail: {
            event: "pull_request",
            ...buildOptionalAction(data.action),
            prNumber: pr.number,
            state,
            draft: pr.draft === true,
            merged,
            mergeable,
            ...(pr.mergeable_state != null && pr.mergeable_state.length > 0
              ? { mergeableState: scrubRequiredMetadata(pr.mergeable_state) }
              : {}),
            headSha: pr.head.sha,
            ...(baseRef !== undefined ? { baseRef } : {}),
            labels,
            markers: [...markers],
            ...(mergeQueueRemovalReason !== undefined ? { mergeQueueRemovalReason } : {}),
            updatedAt,
            ...buildOptionalUrl(url),
          },
        },
      };
    }

    case "pull_request_review": {
      const parsed = PullRequestReviewPayloadSchema.safeParse(input.payload);
      if (!parsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: formatSchemaFailure("pull_request_review", parsed.error),
        };
      }
      const data = parsed.data;
      const review = data.review;
      const reviewActorObj = review.user ?? data.sender;
      const actor = scrubOptionalMetadata(reviewActorObj?.login);
      const state = normalizeReviewState(review.state);
      const markers = extractHtmlMarkers(review.body);
      const submittedAt = normalizeIsoTimestamp(review.submitted_at, receivedAt);
      const url = sanitizeUrl(review.html_url);
      const headSha = review.commit_id ?? data.pull_request.head?.sha;

      return {
        ok: true,
        record: {
          event: {
            seq,
            deliveryId: input.deliveryId,
            repo: data.repository.full_name,
            event: "pull_request_review",
            ...buildOptionalAction(data.action),
            receivedAt,
            prNumbers: [data.pull_request.number],
            ...(headSha !== undefined ? { headSha } : {}),
            ...(actor !== undefined ? { actor } : {}),
            actorIsBot: isBotActor(reviewActorObj),
            state,
            ...(markers[0] !== undefined ? { marker: markers[0] } : {}),
            ...buildOptionalUrl(url),
          },
          detail: {
            event: "pull_request_review",
            ...buildOptionalAction(data.action),
            prNumber: data.pull_request.number,
            reviewId: review.id,
            state,
            ...(review.commit_id != null && review.commit_id.length > 0
              ? { commitId: review.commit_id }
              : {}),
            submittedAt,
            markers: [...markers],
            ...buildOptionalUrl(url),
          },
        },
      };
    }

    case "pull_request_review_comment": {
      const parsed = PullRequestReviewCommentPayloadSchema.safeParse(input.payload);
      if (!parsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: formatSchemaFailure("pull_request_review_comment", parsed.error),
        };
      }
      const data = parsed.data;
      const comment = data.comment;
      const commentActorObj = comment.user ?? data.sender;
      const actor = scrubOptionalMetadata(commentActorObj?.login);
      const markers = extractHtmlMarkers(comment.body);
      const createdAt = normalizeIsoTimestamp(comment.created_at, receivedAt);
      const updatedAt = normalizeIsoTimestamp(comment.updated_at, createdAt);
      const url = sanitizeUrl(comment.html_url);
      const headSha = data.pull_request.head?.sha;

      return {
        ok: true,
        record: {
          event: {
            seq,
            deliveryId: input.deliveryId,
            repo: data.repository.full_name,
            event: "pull_request_review_comment",
            ...buildOptionalAction(data.action),
            receivedAt,
            prNumbers: [data.pull_request.number],
            ...(headSha !== undefined ? { headSha } : {}),
            ...(actor !== undefined ? { actor } : {}),
            actorIsBot: isBotActor(commentActorObj),
            ...(markers[0] !== undefined ? { marker: markers[0] } : {}),
            ...buildOptionalUrl(url),
          },
          detail: {
            event: "pull_request_review_comment",
            ...buildOptionalAction(data.action),
            prNumber: data.pull_request.number,
            commentId: comment.id,
            createdAt,
            updatedAt,
            markers: [...markers],
            isPrComment: true,
            ...buildOptionalUrl(url),
          },
        },
      };
    }

    case "pull_request_review_thread": {
      const parsed = PullRequestReviewThreadPayloadSchema.safeParse(input.payload);
      if (!parsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: formatSchemaFailure("pull_request_review_thread", parsed.error),
        };
      }
      const data = parsed.data;
      const threadId =
        data.thread.node_id ??
        (data.thread.id !== undefined ? String(data.thread.id) : undefined);
      if (threadId === undefined) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: "Invalid pull_request_review_thread payload (thread.id:required)",
        };
      }
      const isResolved =
        data.action === "resolved"
          ? true
          : data.action === "unresolved"
            ? false
            : (data.thread.is_resolved ?? false);
      const updatedAt = normalizeIsoTimestamp(data.thread.updated_at, receivedAt);
      const actor = scrubOptionalMetadata(data.sender?.login);
      const headSha = data.pull_request.head?.sha;

      return {
        ok: true,
        record: {
          event: {
            seq,
            deliveryId: input.deliveryId,
            repo: data.repository.full_name,
            event: "pull_request_review_thread",
            ...buildOptionalAction(data.action),
            receivedAt,
            prNumbers: [data.pull_request.number],
            ...(headSha !== undefined ? { headSha } : {}),
            ...(actor !== undefined ? { actor } : {}),
            actorIsBot: isBotActor(data.sender),
            state: isResolved ? "resolved" : "unresolved",
          },
          detail: {
            event: "pull_request_review_thread",
            ...buildOptionalAction(data.action),
            prNumber: data.pull_request.number,
            threadId,
            isResolved,
            updatedAt,
          },
        },
      };
    }

    case "issues": {
      const parsed = IssuesPayloadSchema.safeParse(input.payload);
      if (!parsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: formatSchemaFailure("issues", parsed.error),
        };
      }
      const data = parsed.data;
      const issue = data.issue;
      const state = issue.state.toUpperCase() === "CLOSED" ? "CLOSED" : "OPEN";
      const labels = (issue.labels ?? [])
        .map((entry) => entry.name)
        .filter((name) => !containsSensitiveToken(name));
      const eventLabel =
        data.label != null && !containsSensitiveToken(data.label.name)
          ? data.label.name
          : undefined;
      const assignees = (issue.assignees ?? [])
        .map((entry) => entry.login)
        .filter(
          (login): login is string =>
            typeof login === "string" && login.length > 0 && !containsSensitiveToken(login),
        );
      const eventAssignee =
        data.assignee != null &&
        data.assignee.login !== undefined &&
        !containsSensitiveToken(data.assignee.login)
          ? data.assignee.login
          : undefined;
      const markers = extractHtmlMarkers(issue.body);
      const updatedAt = normalizeIsoTimestamp(issue.updated_at, receivedAt);
      const url = sanitizeUrl(issue.html_url);
      const actor = scrubOptionalMetadata(data.sender?.login);

      return {
        ok: true,
        record: {
          event: {
            seq,
            deliveryId: input.deliveryId,
            repo: data.repository.full_name,
            event: "issues",
            ...buildOptionalAction(data.action),
            receivedAt,
            prNumbers: [],
            ...(actor !== undefined ? { actor } : {}),
            actorIsBot: isBotActor(data.sender),
            state,
            ...(eventLabel !== undefined ? { label: eventLabel } : {}),
            ...(markers[0] !== undefined ? { marker: markers[0] } : {}),
            ...buildOptionalUrl(url),
          },
          detail: {
            event: "issues",
            ...buildOptionalAction(data.action),
            issueNumber: issue.number,
            state,
            labels,
            ...(eventLabel !== undefined ? { eventLabel } : {}),
            assignees,
            ...(eventAssignee !== undefined ? { eventAssignee } : {}),
            markers: [...markers],
            updatedAt,
            ...buildOptionalUrl(url),
          },
        },
      };
    }

    case "issue_comment": {
      const parsed = IssueCommentPayloadSchema.safeParse(input.payload);
      if (!parsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: formatSchemaFailure("issue_comment", parsed.error),
        };
      }
      const data = parsed.data;
      const comment = data.comment;
      const isPrComment = data.issue.pull_request !== undefined;
      const commentActorObj = comment.user ?? data.sender;
      const actor = scrubOptionalMetadata(commentActorObj?.login);
      const markers = extractHtmlMarkers(comment.body);
      const createdAt = normalizeIsoTimestamp(comment.created_at, receivedAt);
      const updatedAt = normalizeIsoTimestamp(comment.updated_at, createdAt);
      const url = sanitizeUrl(comment.html_url);

      return {
        ok: true,
        record: {
          event: {
            seq,
            deliveryId: input.deliveryId,
            repo: data.repository.full_name,
            event: "issue_comment",
            ...buildOptionalAction(data.action),
            receivedAt,
            prNumbers: isPrComment ? [data.issue.number] : [],
            ...(actor !== undefined ? { actor } : {}),
            actorIsBot: isBotActor(commentActorObj),
            ...(markers[0] !== undefined ? { marker: markers[0] } : {}),
            ...buildOptionalUrl(url),
          },
          detail: {
            event: "issue_comment",
            ...buildOptionalAction(data.action),
            issueNumber: data.issue.number,
            commentId: comment.id,
            isPrComment,
            createdAt,
            updatedAt,
            markers: [...markers],
            ...buildOptionalUrl(url),
          },
        },
      };
    }

    case "merge_group": {
      const parsed = MergeGroupPayloadSchema.safeParse(input.payload);
      if (!parsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: formatSchemaFailure("merge_group", parsed.error),
        };
      }
      const data = parsed.data;
      const actor = scrubOptionalMetadata(data.sender?.login);
      const baseRef = scrubOptionalMetadata(data.merge_group.base_ref);
      const reason = scrubOptionalMetadata(data.reason);

      return {
        ok: true,
        record: {
          event: {
            seq,
            deliveryId: input.deliveryId,
            repo: data.repository.full_name,
            event: "merge_group",
            ...buildOptionalAction(data.action),
            receivedAt,
            prNumbers: [],
            headSha: data.merge_group.head_sha,
            ...(actor !== undefined ? { actor } : {}),
            actorIsBot: isBotActor(data.sender),
            ...(reason !== undefined ? { state: reason } : {}),
          },
          detail: {
            event: "merge_group",
            ...buildOptionalAction(data.action),
            headSha: data.merge_group.head_sha,
            ...(baseRef !== undefined ? { baseRef } : {}),
            ...(reason !== undefined ? { reason } : {}),
            updatedAt: receivedAt,
          },
        },
      };
    }

    case "deployment_status": {
      const parsed = DeploymentStatusPayloadSchema.safeParse(input.payload);
      if (!parsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: formatSchemaFailure("deployment_status", parsed.error),
        };
      }
      const data = parsed.data;
      const environment = scrubRequiredMetadata(
        data.deployment_status.environment ?? data.deployment.environment,
      );
      const updatedAt = normalizeIsoTimestamp(
        data.deployment_status.updated_at ?? data.deployment_status.created_at,
        receivedAt,
      );
      const url = sanitizeUrl(data.deployment_status.target_url);
      const actor = scrubOptionalMetadata(data.sender?.login);
      const ref = scrubOptionalMetadata(data.deployment.ref);
      const depState = scrubRequiredMetadata(data.deployment_status.state);
      const pendingDeployments = mapPendingDeployments(data.pending_deployments);

      return {
        ok: true,
        record: {
          event: {
            seq,
            deliveryId: input.deliveryId,
            repo: data.repository.full_name,
            event: "deployment_status",
            ...buildOptionalAction(data.action),
            receivedAt,
            prNumbers: [],
            ...(data.deployment.sha !== undefined ? { headSha: data.deployment.sha } : {}),
            ...(actor !== undefined ? { actor } : {}),
            actorIsBot: isBotActor(data.sender),
            state: depState,
            context: environment,
            ...buildOptionalUrl(url),
          },
          detail: {
            event: "deployment_status",
            ...buildOptionalAction(data.action),
            deploymentId: data.deployment.id,
            environment,
            state: depState,
            ...(data.deployment.sha !== undefined ? { headSha: data.deployment.sha } : {}),
            ...(ref !== undefined ? { ref } : {}),
            ...(data.pending_deployments !== undefined ? { pendingDeployments } : {}),
            updatedAt,
            ...buildOptionalUrl(url),
          },
        },
      };
    }

    case "deployment_protection_rule": {
      const parsed = DeploymentProtectionRulePayloadSchema.safeParse(input.payload);
      if (!parsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: formatSchemaFailure("deployment_protection_rule", parsed.error),
        };
      }
      const data = parsed.data;
      const prNumbers = collectPrNumbers([data.pull_requests]);
      const state = scrubRequiredMetadata(data.action ?? "requested");
      const url = sanitizeUrl(data.deployment_callback_url);
      const actor = scrubOptionalMetadata(data.sender?.login);
      const environment = scrubRequiredMetadata(data.environment);
      const pendingDeployments: PendingDeploymentMeta[] = [
        {
          environment,
          state,
          ...(data.deployment?.id !== undefined ? { deploymentId: data.deployment.id } : {}),
          ...(url !== undefined ? { url } : {}),
        },
      ];

      return {
        ok: true,
        record: {
          event: {
            seq,
            deliveryId: input.deliveryId,
            repo: data.repository.full_name,
            event: "deployment_protection_rule",
            ...buildOptionalAction(data.action),
            receivedAt,
            prNumbers,
            ...(data.deployment?.sha !== undefined ? { headSha: data.deployment.sha } : {}),
            ...(actor !== undefined ? { actor } : {}),
            actorIsBot: isBotActor(data.sender),
            state,
            context: environment,
            ...buildOptionalUrl(url),
          },
          detail: {
            event: "deployment_protection_rule",
            ...buildOptionalAction(data.action),
            ...(data.deployment?.id !== undefined ? { deploymentId: data.deployment.id } : {}),
            environment,
            state,
            ...(data.deployment?.sha !== undefined ? { headSha: data.deployment.sha } : {}),
            pendingDeployments,
            updatedAt: receivedAt,
            ...buildOptionalUrl(url),
          },
        },
      };
    }

    case "release": {
      const parsed = ReleasePayloadSchema.safeParse(input.payload);
      if (!parsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: formatSchemaFailure("release", parsed.error),
        };
      }
      const data = parsed.data;
      const rel = data.release;
      const updatedAt = normalizeIsoTimestamp(
        rel.updated_at ?? rel.published_at ?? rel.created_at,
        receivedAt,
      );
      const publishedAt =
        rel.published_at != null ? normalizeIsoTimestamp(rel.published_at, updatedAt) : undefined;
      const url = sanitizeUrl(rel.html_url);
      const actor = scrubOptionalMetadata(data.sender?.login);
      const tagName = scrubRequiredMetadata(rel.tag_name);

      return {
        ok: true,
        record: {
          event: {
            seq,
            deliveryId: input.deliveryId,
            repo: data.repository.full_name,
            event: "release",
            ...buildOptionalAction(data.action),
            receivedAt,
            prNumbers: [],
            ...(actor !== undefined ? { actor } : {}),
            actorIsBot: isBotActor(data.sender),
            context: tagName,
            ...buildOptionalUrl(url),
          },
          detail: {
            event: "release",
            ...buildOptionalAction(data.action),
            releaseId: rel.id,
            tagName,
            draft: rel.draft === true,
            prerelease: rel.prerelease === true,
            ...(publishedAt !== undefined ? { publishedAt } : {}),
            updatedAt,
            ...buildOptionalUrl(url),
          },
        },
      };
    }

    case "repository_advisory": {
      const parsed = RepositoryAdvisoryPayloadSchema.safeParse(input.payload);
      if (!parsed.success) {
        return {
          ok: false,
          code: "INVALID_PAYLOAD",
          message: formatSchemaFailure("repository_advisory", parsed.error),
        };
      }
      const data = parsed.data;
      const advisory = data.repository_advisory;
      const updatedAt = normalizeIsoTimestamp(
        advisory.updated_at ?? advisory.published_at,
        receivedAt,
      );
      const publishedAt =
        advisory.published_at != null
          ? normalizeIsoTimestamp(advisory.published_at, updatedAt)
          : undefined;
      const url = sanitizeUrl(advisory.html_url);
      const actor = scrubOptionalMetadata(data.sender?.login);
      const ghsaId = scrubRequiredMetadata(advisory.ghsa_id);
      const severity = scrubRequiredMetadata(advisory.severity ?? "unknown");
      const state = scrubRequiredMetadata(advisory.state ?? data.action ?? "published");

      return {
        ok: true,
        record: {
          event: {
            seq,
            deliveryId: input.deliveryId,
            repo: data.repository.full_name,
            event: "repository_advisory",
            ...buildOptionalAction(data.action),
            receivedAt,
            prNumbers: [],
            ...(actor !== undefined ? { actor } : {}),
            actorIsBot: isBotActor(data.sender),
            state,
            context: ghsaId,
            ...buildOptionalUrl(url),
          },
          detail: {
            event: "repository_advisory",
            ...buildOptionalAction(data.action),
            ghsaId,
            severity,
            state,
            ...(publishedAt !== undefined ? { publishedAt } : {}),
            updatedAt,
            ...buildOptionalUrl(url),
          },
        },
      };
    }
  }
}
