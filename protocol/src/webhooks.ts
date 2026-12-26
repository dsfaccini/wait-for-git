import { z } from "zod";
import { SafeHttpUrlSchema, WfgEventSchema } from "./core.js";

export const SUPPORTED_WEBHOOK_EVENTS: readonly [
  "check_run",
  "check_suite",
  "workflow_run",
  "status",
  "pull_request",
  "pull_request_review",
  "pull_request_review_comment",
  "pull_request_review_thread",
  "issues",
  "issue_comment",
  "merge_group",
  "deployment_status",
  "deployment_protection_rule",
  "release",
  "repository_advisory",
] = [
  "check_run",
  "check_suite",
  "workflow_run",
  "status",
  "pull_request",
  "pull_request_review",
  "pull_request_review_comment",
  "pull_request_review_thread",
  "issues",
  "issue_comment",
  "merge_group",
  "deployment_status",
  "deployment_protection_rule",
  "release",
  "repository_advisory",
];

export const SupportedWebhookEventSchema = z.enum(SUPPORTED_WEBHOOK_EVENTS);
export type SupportedWebhookEvent = z.infer<typeof SupportedWebhookEventSchema>;

export const CheckStatusSchema = z.enum([
  "queued",
  "in_progress",
  "completed",
  "waiting",
  "requested",
  "pending",
]);
export type CheckStatus = z.infer<typeof CheckStatusSchema>;

export const MergeableStateSchema = z.enum(["MERGEABLE", "CONFLICTING", "UNKNOWN"]);
export type MergeableState = z.infer<typeof MergeableStateSchema>;

export const PullRequestStateSchema = z.enum(["OPEN", "CLOSED", "MERGED"]);
export type PullRequestState = z.infer<typeof PullRequestStateSchema>;

export const ReviewStateSchema = z.enum([
  "APPROVED",
  "CHANGES_REQUESTED",
  "COMMENTED",
  "DISMISSED",
  "PENDING",
]);
export type ReviewState = z.infer<typeof ReviewStateSchema>;

export const CommitStatusStateSchema = z.enum(["pending", "success", "failure", "error"]);
export type CommitStatusState = z.infer<typeof CommitStatusStateSchema>;

export const PendingDeploymentMetaSchema = z.object({
  environment: z.string().min(1),
  state: z.string().min(1).optional(),
  deploymentId: z.number().int().positive().optional(),
  url: SafeHttpUrlSchema.optional(),
});
export type PendingDeploymentMeta = z.infer<typeof PendingDeploymentMetaSchema>;

export const CheckRunDetailSchema = z.object({
  event: z.literal("check_run"),
  action: z.string().min(1).optional(),
  checkRunId: z.number().int().positive(),
  name: z.string().min(1),
  headSha: z.string().min(1),
  status: CheckStatusSchema,
  conclusion: z.string().nullable(),
  startedAt: z.string().datetime().optional(),
  completedAt: z.string().datetime().optional(),
  runStartedAt: z.string().datetime().optional(),
  workflowRunId: z.number().int().positive().optional(),
  checkSuiteId: z.number().int().positive().optional(),
  runAttempt: z.number().int().positive().optional(),
  appSlug: z.string().min(1).optional(),
  updatedAt: z.string().datetime(),
  url: SafeHttpUrlSchema.optional(),
});

export const CheckSuiteDetailSchema = z.object({
  event: z.literal("check_suite"),
  action: z.string().min(1).optional(),
  checkSuiteId: z.number().int().positive(),
  headSha: z.string().min(1),
  status: CheckStatusSchema,
  conclusion: z.string().nullable(),
  appSlug: z.string().min(1).optional(),
  updatedAt: z.string().datetime(),
  url: SafeHttpUrlSchema.optional(),
});

export const WorkflowRunJobMetaSchema = z.object({
  id: z.number().int().positive().optional(),
  name: z.string().min(1),
  status: CheckStatusSchema.optional(),
  conclusion: z.string().nullable().optional(),
  startedAt: z.string().datetime().optional(),
  completedAt: z.string().datetime().optional(),
});

export const WorkflowRunDetailSchema = z.object({
  event: z.literal("workflow_run"),
  action: z.string().min(1).optional(),
  workflowRunId: z.number().int().positive(),
  workflowId: z.number().int().positive().optional(),
  name: z.string().min(1),
  triggerEvent: z.string().min(1),
  headSha: z.string().min(1),
  branch: z.string().min(1).optional(),
  status: CheckStatusSchema,
  conclusion: z.string().nullable(),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
  runStartedAt: z.string().datetime().optional(),
  runAttempt: z.number().int().positive(),
  jobs: z.array(WorkflowRunJobMetaSchema),
  pendingDeployments: z.array(PendingDeploymentMetaSchema).optional(),
  url: SafeHttpUrlSchema.optional(),
});

export const StatusDetailSchema = z.object({
  event: z.literal("status"),
  context: z.string().min(1),
  state: CommitStatusStateSchema,
  headSha: z.string().min(1),
  targetUrl: SafeHttpUrlSchema.optional(),
  updatedAt: z.string().datetime(),
});

export const PullRequestDetailSchema = z.object({
  event: z.literal("pull_request"),
  action: z.string().min(1).optional(),
  prNumber: z.number().int().positive(),
  state: PullRequestStateSchema,
  draft: z.boolean(),
  merged: z.boolean(),
  mergeable: MergeableStateSchema,
  mergeableState: z.string().min(1).optional(),
  headSha: z.string().min(1),
  baseRef: z.string().min(1).optional(),
  labels: z.array(z.string()),
  markers: z.array(z.string()),
  mergeQueueRemovalReason: z.string().min(1).optional(),
  updatedAt: z.string().datetime(),
  url: SafeHttpUrlSchema.optional(),
});

export const PullRequestReviewDetailSchema = z.object({
  event: z.literal("pull_request_review"),
  action: z.string().min(1).optional(),
  prNumber: z.number().int().positive(),
  reviewId: z.number().int().positive(),
  state: ReviewStateSchema,
  commitId: z.string().min(1).optional(),
  submittedAt: z.string().datetime(),
  markers: z.array(z.string()),
  url: SafeHttpUrlSchema.optional(),
});

export const PullRequestReviewCommentDetailSchema = z.object({
  event: z.literal("pull_request_review_comment"),
  action: z.string().min(1).optional(),
  prNumber: z.number().int().positive(),
  commentId: z.number().int().positive(),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
  markers: z.array(z.string()),
  isPrComment: z.literal(true),
  url: SafeHttpUrlSchema.optional(),
});

export const PullRequestReviewThreadDetailSchema = z.object({
  event: z.literal("pull_request_review_thread"),
  action: z.string().min(1).optional(),
  prNumber: z.number().int().positive(),
  threadId: z.string().min(1),
  isResolved: z.boolean(),
  updatedAt: z.string().datetime(),
});

export const IssuesDetailSchema = z.object({
  event: z.literal("issues"),
  action: z.string().min(1).optional(),
  issueNumber: z.number().int().positive(),
  state: z.enum(["OPEN", "CLOSED"]),
  labels: z.array(z.string()),
  eventLabel: z.string().min(1).optional(),
  assignees: z.array(z.string()),
  eventAssignee: z.string().min(1).optional(),
  markers: z.array(z.string()),
  updatedAt: z.string().datetime(),
  url: SafeHttpUrlSchema.optional(),
});

export const IssueCommentDetailSchema = z.object({
  event: z.literal("issue_comment"),
  action: z.string().min(1).optional(),
  issueNumber: z.number().int().positive(),
  commentId: z.number().int().positive(),
  isPrComment: z.boolean(),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
  markers: z.array(z.string()),
  url: SafeHttpUrlSchema.optional(),
});

export const MergeGroupDetailSchema = z.object({
  event: z.literal("merge_group"),
  action: z.string().min(1).optional(),
  headSha: z.string().min(1),
  baseRef: z.string().min(1).optional(),
  reason: z.string().min(1).optional(),
  updatedAt: z.string().datetime(),
});

export const DeploymentStatusDetailSchema = z.object({
  event: z.literal("deployment_status"),
  action: z.string().min(1).optional(),
  deploymentId: z.number().int().positive(),
  environment: z.string().min(1),
  state: z.string().min(1),
  headSha: z.string().min(1).optional(),
  ref: z.string().min(1).optional(),
  pendingDeployments: z.array(PendingDeploymentMetaSchema).optional(),
  updatedAt: z.string().datetime(),
  url: SafeHttpUrlSchema.optional(),
});

export const DeploymentProtectionRuleDetailSchema = z.object({
  event: z.literal("deployment_protection_rule"),
  action: z.string().min(1).optional(),
  deploymentId: z.number().int().positive().optional(),
  environment: z.string().min(1),
  state: z.string().min(1),
  headSha: z.string().min(1).optional(),
  pendingDeployments: z.array(PendingDeploymentMetaSchema),
  updatedAt: z.string().datetime(),
  url: SafeHttpUrlSchema.optional(),
});

export const ReleaseDetailSchema = z.object({
  event: z.literal("release"),
  action: z.string().min(1).optional(),
  releaseId: z.number().int().positive(),
  tagName: z.string().min(1),
  draft: z.boolean(),
  prerelease: z.boolean(),
  publishedAt: z.string().datetime().optional(),
  updatedAt: z.string().datetime(),
  url: SafeHttpUrlSchema.optional(),
});

export const RepositoryAdvisoryDetailSchema = z.object({
  event: z.literal("repository_advisory"),
  action: z.string().min(1).optional(),
  ghsaId: z.string().min(1),
  severity: z.string().min(1),
  state: z.string().min(1),
  publishedAt: z.string().datetime().optional(),
  updatedAt: z.string().datetime(),
  url: SafeHttpUrlSchema.optional(),
});

export const WebhookDetailSchema = z.discriminatedUnion("event", [
  CheckRunDetailSchema,
  CheckSuiteDetailSchema,
  WorkflowRunDetailSchema,
  StatusDetailSchema,
  PullRequestDetailSchema,
  PullRequestReviewDetailSchema,
  PullRequestReviewCommentDetailSchema,
  PullRequestReviewThreadDetailSchema,
  IssuesDetailSchema,
  IssueCommentDetailSchema,
  MergeGroupDetailSchema,
  DeploymentStatusDetailSchema,
  DeploymentProtectionRuleDetailSchema,
  ReleaseDetailSchema,
  RepositoryAdvisoryDetailSchema,
]);
export type WebhookDetail = z.infer<typeof WebhookDetailSchema>;

export const NormalizedWebhookEventSchema = z.object({
  event: WfgEventSchema,
  detail: WebhookDetailSchema,
});
export type NormalizedWebhookEvent = z.infer<typeof NormalizedWebhookEventSchema>;
