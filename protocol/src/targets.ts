import { z } from "zod";
import { ReviewStateSchema } from "./webhooks.js";

export const DEFAULT_STARTUP_GRACE_MS = 60_000;
export const DEFAULT_CANCEL_GRACE_MS = 90_000;

export const WAIT_TARGET_KINDS: readonly [
  "pr_ready",
  "pr_ci",
  "pr_review",
  "pr_comment",
  "pr_label",
  "pr_queue",
  "pr_closed",
  "run",
  "status",
  "issue",
  "release",
  "deploy",
  "event",
] = [
  "pr_ready",
  "pr_ci",
  "pr_review",
  "pr_comment",
  "pr_label",
  "pr_queue",
  "pr_closed",
  "run",
  "status",
  "issue",
  "release",
  "deploy",
  "event",
];

export const WaitTargetKindSchema = z.enum(WAIT_TARGET_KINDS);
export type WaitTargetKind = z.infer<typeof WaitTargetKindSchema>;

const GraceAndFilterFields = {
  startupGraceMs: z.number().int().nonnegative().optional(),
  cancelGraceMs: z.number().int().nonnegative().optional(),
  ignore: z.array(z.string().min(1).max(256)).max(64).optional(),
  awaitCheck: z.array(z.string().min(1).max(256)).max(64).optional(),
};

const ActorAndMarkerFields = {
  author: z.string().min(1).optional(),
  excludeAuthor: z.array(z.string().min(1)).optional(),
  marker: z.string().min(1).optional(),
  since: z.string().datetime().optional(),
  sinceSeq: z.number().int().nonnegative().optional(),
};

export const PrReadyTargetSchema = z.object({
  kind: z.literal("pr_ready"),
  prNumber: z.number().int().positive(),
  prNumbers: z.array(z.number().int().positive()).max(64).optional(),
  allowDraft: z.boolean().optional(),
  allowThreads: z.boolean().optional(),
  requireMergeable: z.boolean().optional(),
  headSha: z.string().min(1).optional(),
  followHead: z.boolean().optional(),
  until: z.enum(["green", "complete"]).optional(),
  failFast: z.boolean().optional(),
  ...GraceAndFilterFields,
});

export const PrCiTargetSchema = z.object({
  kind: z.literal("pr_ci"),
  prNumber: z.number().int().positive(),
  prNumbers: z.array(z.number().int().positive()).max(64).optional(),
  headSha: z.string().min(1).optional(),
  followHead: z.boolean().optional(),
  until: z.enum(["green", "complete"]).optional(),
  failFast: z.boolean().optional(),
  ...GraceAndFilterFields,
});

export const PrReviewTargetSchema = z.object({
  kind: z.literal("pr_review"),
  prNumber: z.number().int().positive(),
  requireApproval: z.boolean().optional(),
  state: ReviewStateSchema.optional(),
  ...ActorAndMarkerFields,
});

export const PrCommentTargetSchema = z.object({
  kind: z.literal("pr_comment"),
  prNumber: z.number().int().positive(),
  ...ActorAndMarkerFields,
});

export const PrLabelTargetSchema = z.object({
  kind: z.literal("pr_label"),
  prNumber: z.number().int().positive(),
  label: z.string().min(1),
  labels: z.array(z.string().min(1)).optional(),
  mode: z.enum(["present", "absent"]).optional(),
});

export const PrQueueTargetSchema = z.object({
  kind: z.literal("pr_queue"),
  prNumber: z.number().int().positive(),
});

export const PrClosedTargetSchema = z.object({
  kind: z.literal("pr_closed"),
  prNumber: z.number().int().positive(),
});

export const RunTargetSchema = z.object({
  kind: z.literal("run"),
  runId: z.number().int().positive().optional(),
  workflowId: z.number().int().positive().optional(),
  workflowName: z.string().min(1).optional(),
  branch: z.string().min(1).optional(),
  headSha: z.string().min(1).optional(),
  runAttempt: z.number().int().positive().optional(),
  ...GraceAndFilterFields,
});

export const StatusTargetSchema = z.object({
  kind: z.literal("status"),
  ref: z.string().min(1),
  context: z.string().min(1),
  headSha: z.string().min(1).optional(),
});

export const IssueTargetSchema = z.object({
  kind: z.literal("issue"),
  issueNumber: z.number().int().positive(),
  mode: z.enum(["comment", "label", "closed", "assigned", "state"]).optional(),
  label: z.string().min(1).optional(),
  labels: z.array(z.string().min(1)).optional(),
  labelMode: z.enum(["present", "absent"]).optional(),
  assignee: z.string().min(1).optional(),
  state: z.enum(["OPEN", "CLOSED"]).optional(),
  ...ActorAndMarkerFields,
});

export const ReleaseTargetSchema = z.object({
  kind: z.literal("release"),
  tagPattern: z.string().min(1).max(256).optional(),
  includePrerelease: z.boolean().optional(),
  includeDraft: z.boolean().optional(),
  since: z.string().datetime().optional(),
  sinceSeq: z.number().int().nonnegative().optional(),
});

export const DeployTargetSchema = z.object({
  kind: z.literal("deploy"),
  environment: z.string().min(1).optional(),
  headSha: z.string().min(1).optional(),
  ref: z.string().min(1).optional(),
  prNumber: z.number().int().positive().optional(),
  since: z.string().datetime().optional(),
  sinceSeq: z.number().int().nonnegative().optional(),
});

export const EventTargetSchema = z.object({
  kind: z.literal("event"),
  eventType: z.string().min(1),
  action: z.string().min(1).optional(),
  actor: z.string().min(1).optional(),
  excludeAuthor: z.array(z.string().min(1)).optional(),
  marker: z.string().min(1).optional(),
  prNumber: z.number().int().positive().optional(),
  since: z.string().datetime().optional(),
  sinceSeq: z.number().int().nonnegative().optional(),
});

export const WaitTargetSchema = z.discriminatedUnion("kind", [
  PrReadyTargetSchema,
  PrCiTargetSchema,
  PrReviewTargetSchema,
  PrCommentTargetSchema,
  PrLabelTargetSchema,
  PrQueueTargetSchema,
  PrClosedTargetSchema,
  RunTargetSchema,
  StatusTargetSchema,
  IssueTargetSchema,
  ReleaseTargetSchema,
  DeployTargetSchema,
  EventTargetSchema,
]);
export type WaitTarget = z.infer<typeof WaitTargetSchema>;
