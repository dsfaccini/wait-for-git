import { z } from "zod";
import { SafeHttpUrlSchema } from "./core.js";
import {
  CheckStatusSchema,
  CommitStatusStateSchema,
  MergeableStateSchema,
  PendingDeploymentMetaSchema,
  PullRequestStateSchema,
  ReviewStateSchema,
} from "./webhooks.js";

export const CheckRunSnapshotSchema = z.object({
  id: z.number().int().positive(),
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
export type CheckRunSnapshot = z.infer<typeof CheckRunSnapshotSchema>;

export const WorkflowRunSnapshotSchema = z.object({
  id: z.number().int().positive(),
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
  pendingDeployments: z.array(PendingDeploymentMetaSchema).optional(),
  url: SafeHttpUrlSchema.optional(),
});
export type WorkflowRunSnapshot = z.infer<typeof WorkflowRunSnapshotSchema>;

export const CommitStatusSnapshotSchema = z.object({
  context: z.string().min(1),
  state: CommitStatusStateSchema,
  headSha: z.string().min(1),
  targetUrl: SafeHttpUrlSchema.optional(),
  updatedAt: z.string().datetime(),
});
export type CommitStatusSnapshot = z.infer<typeof CommitStatusSnapshotSchema>;

export const ReviewSnapshotSchema = z.object({
  id: z.number().int().positive(),
  author: z.string().min(1).optional(),
  actorIsBot: z.boolean(),
  state: ReviewStateSchema,
  commitId: z.string().min(1).optional(),
  submittedAt: z.string().datetime(),
  markers: z.array(z.string()),
  url: SafeHttpUrlSchema.optional(),
});
export type ReviewSnapshot = z.infer<typeof ReviewSnapshotSchema>;

export const ReviewThreadSnapshotSchema = z.object({
  id: z.string().min(1),
  isResolved: z.boolean(),
  updatedAt: z.string().datetime(),
});
export type ReviewThreadSnapshot = z.infer<typeof ReviewThreadSnapshotSchema>;

export const CommentSnapshotSchema = z.object({
  id: z.number().int().positive(),
  author: z.string().min(1).optional(),
  actorIsBot: z.boolean(),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
  markers: z.array(z.string()),
  isPrComment: z.boolean(),
  commentKind: z.enum(["issue", "review"]).optional(),
  url: SafeHttpUrlSchema.optional(),
});
export type CommentSnapshot = z.infer<typeof CommentSnapshotSchema>;

export const DeploymentSnapshotSchema = z.object({
  id: z.number().int().positive(),
  environment: z.string().min(1),
  headSha: z.string().min(1).optional(),
  ref: z.string().min(1).optional(),
  state: z.string().min(1),
  isPendingProtection: z.boolean().optional(),
  updatedAt: z.string().datetime(),
  url: SafeHttpUrlSchema.optional(),
});
export type DeploymentSnapshot = z.infer<typeof DeploymentSnapshotSchema>;

export const PendingDeploymentSnapshotSchema = z.object({
  environment: z.string().min(1),
  state: z.string().min(1),
  deploymentId: z.number().int().positive().optional(),
  headSha: z.string().min(1).optional(),
  workflowRunId: z.number().int().positive().optional(),
  updatedAt: z.string().datetime(),
  url: SafeHttpUrlSchema.optional(),
});
export type PendingDeploymentSnapshot = z.infer<typeof PendingDeploymentSnapshotSchema>;

export const ReleaseSnapshotSchema = z.object({
  id: z.number().int().positive(),
  tagName: z.string().min(1),
  draft: z.boolean(),
  prerelease: z.boolean(),
  publishedAt: z.string().datetime().optional(),
  updatedAt: z.string().datetime(),
  url: SafeHttpUrlSchema.optional(),
});
export type ReleaseSnapshot = z.infer<typeof ReleaseSnapshotSchema>;

export const IssueSnapshotSchema = z.object({
  number: z.number().int().positive(),
  state: z.enum(["OPEN", "CLOSED"]),
  labels: z.array(z.string()),
  assignees: z.array(z.string()).optional(),
  updatedAt: z.string().datetime(),
  url: SafeHttpUrlSchema.optional(),
  comments: z.array(CommentSnapshotSchema).optional(),
});
export type IssueSnapshot = z.infer<typeof IssueSnapshotSchema>;

export const AdvisorySnapshotSchema = z.object({
  ghsaId: z.string().min(1),
  severity: z.string().min(1),
  state: z.string().min(1),
  publishedAt: z.string().datetime().optional(),
  updatedAt: z.string().datetime(),
  url: SafeHttpUrlSchema.optional(),
});
export type AdvisorySnapshot = z.infer<typeof AdvisorySnapshotSchema>;

export const PullRequestSnapshotSchema = z.object({
  number: z.number().int().positive(),
  state: PullRequestStateSchema,
  draft: z.boolean(),
  merged: z.boolean(),
  mergeable: MergeableStateSchema,
  mergeableState: z.string().min(1).optional(),
  headSha: z.string().min(1),
  baseRef: z.string().min(1).optional(),
  labels: z.array(z.string()),
  lastPushAt: z.string().datetime().optional(),
  mergeQueueRemovalReason: z.string().min(1).optional(),
  mergeQueueRemovedAt: z.string().datetime().optional(),
  unresolvedThreads: z.number().int().nonnegative().optional(),
  updatedAt: z.string().datetime(),
  url: SafeHttpUrlSchema.optional(),
  reviews: z.array(ReviewSnapshotSchema).optional(),
  threads: z.array(ReviewThreadSnapshotSchema).optional(),
  comments: z.array(CommentSnapshotSchema).optional(),
  checkRuns: z.array(CheckRunSnapshotSchema).optional(),
  workflowRuns: z.array(WorkflowRunSnapshotSchema).optional(),
  statuses: z.array(CommitStatusSnapshotSchema).optional(),
  pendingDeployments: z.array(PendingDeploymentSnapshotSchema).optional(),
});
export type PullRequestSnapshot = z.infer<typeof PullRequestSnapshotSchema>;

export const RepoSnapshotSchema = z.object({
  repo: z.string().regex(/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/i),
  capturedAt: z.string().datetime(),
  pullRequests: z.array(PullRequestSnapshotSchema).optional(),
  issues: z.array(IssueSnapshotSchema).optional(),
  checkRuns: z.array(CheckRunSnapshotSchema).optional(),
  workflowRuns: z.array(WorkflowRunSnapshotSchema).optional(),
  statuses: z.array(CommitStatusSnapshotSchema).optional(),
  deployments: z.array(DeploymentSnapshotSchema).optional(),
  pendingDeployments: z.array(PendingDeploymentSnapshotSchema).optional(),
  releases: z.array(ReleaseSnapshotSchema).optional(),
  advisories: z.array(AdvisorySnapshotSchema).optional(),
});
export type RepoSnapshot = z.infer<typeof RepoSnapshotSchema>;
