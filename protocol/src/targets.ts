import { z } from "zod";
import { ReviewStateSchema } from "./webhooks.js";

export const DEFAULT_STARTUP_GRACE_MS = 60_000;
export const DEFAULT_CANCEL_GRACE_MS = 90_000;
export const MIN_QUIET_SECONDS = 1;
export const MAX_QUIET_SECONDS = 86_400;

export const COMPOSITE_MAX_DEPTH = 8;
export const COMPOSITE_MAX_LEAVES = 16;
export const COMPOSITE_MAX_TARGETS = 16;
export const COMPOSITE_MAX_TIMERS = 8;
export const COMPOSITE_MIN_DURATION_MS = 1_000;
export const COMPOSITE_MAX_DURATION_MS = 259_200_000;

export const QuietStreamSchema = z.enum(["review", "comments", "checks", "all"]);
export type QuietStream = z.infer<typeof QuietStreamSchema>;

export const QuietReqSchema = z.object({
  stream: QuietStreamSchema,
  seconds: z.number().int().min(MIN_QUIET_SECONDS).max(MAX_QUIET_SECONDS),
});
export type QuietReq = z.infer<typeof QuietReqSchema>;

export const WAIT_TARGET_KINDS: readonly [
  "pr_ready",
  "pr_ci",
  "pr_quiet",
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
  "composite",
] = [
  "pr_ready",
  "pr_ci",
  "pr_quiet",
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
  "composite",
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
  quiet: z.array(QuietReqSchema).min(1).max(4).optional(),
  excludeAuthor: z.array(z.string().min(1)).optional(),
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
  quiet: z.array(QuietReqSchema).min(1).max(4).optional(),
  excludeAuthor: z.array(z.string().min(1)).optional(),
  ...GraceAndFilterFields,
});

export const PrQuietTargetSchema = z.object({
  kind: z.literal("pr_quiet"),
  prNumber: z.number().int().positive(),
  prNumbers: z.array(z.number().int().positive()).max(64).optional(),
  headSha: z.string().min(1).optional(),
  followHead: z.boolean().optional(),
  quiet: z.array(QuietReqSchema).min(1).max(4),
  excludeAuthor: z.array(z.string().min(1)).optional(),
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

const CompositeGlobListSchema = z.array(z.string().min(1).max(256)).max(16);
const CompositeActorListSchema = z.array(z.string().min(1).max(128)).max(16);

export const CompositeLeafPredicateSchema = z.discriminatedUnion("predicate", [
  z
    .object({
      predicate: z.literal("ci_green"),
      except: CompositeGlobListSchema.optional(),
      awaitCheck: CompositeGlobListSchema.optional(),
      failFast: z.boolean().optional(),
      startupGraceMs: z.number().int().nonnegative().optional(),
      cancelGraceMs: z.number().int().nonnegative().optional(),
    })
    .strict(),
  z
    .object({
      predicate: z.literal("ci_failed"),
      except: CompositeGlobListSchema.optional(),
    })
    .strict(),
  z
    .object({
      predicate: z.literal("ci_complete"),
      except: CompositeGlobListSchema.optional(),
      startupGraceMs: z.number().int().nonnegative().optional(),
      cancelGraceMs: z.number().int().nonnegative().optional(),
    })
    .strict(),
  z.object({ predicate: z.literal("threads_resolved") }).strict(),
  z.object({ predicate: z.literal("threads_open") }).strict(),
  z
    .object({
      predicate: z.literal("review_approved"),
      author: z.string().min(1).max(128).optional(),
      excludeAuthor: CompositeActorListSchema.optional(),
      marker: z.string().min(1).max(256).optional(),
    })
    .strict(),
  z
    .object({
      predicate: z.literal("review_changes_requested"),
      author: z.string().min(1).max(128).optional(),
      excludeAuthor: CompositeActorListSchema.optional(),
      marker: z.string().min(1).max(256).optional(),
    })
    .strict(),
  z
    .object({
      predicate: z.literal("review_submitted"),
      author: z.string().min(1).max(128).optional(),
      excludeAuthor: CompositeActorListSchema.optional(),
      marker: z.string().min(1).max(256).optional(),
      state: ReviewStateSchema.optional(),
    })
    .strict(),
  z
    .object({
      predicate: z.literal("comment_new"),
      author: z.string().min(1).max(128).optional(),
      excludeAuthor: CompositeActorListSchema.optional(),
      marker: z.string().min(1).max(256).optional(),
    })
    .strict(),
  z
    .object({
      predicate: z.literal("quiet"),
      stream: QuietStreamSchema,
      seconds: z.number().int().min(MIN_QUIET_SECONDS).max(MAX_QUIET_SECONDS),
      excludeAuthor: CompositeActorListSchema.optional(),
    })
    .strict(),
  z
    .object({
      predicate: z.literal("label_present"),
      label: z.string().min(1).max(128),
    })
    .strict(),
  z
    .object({
      predicate: z.literal("label_absent"),
      label: z.string().min(1).max(128),
    })
    .strict(),
  z
    .object({
      predicate: z.literal("label_added"),
      label: z.string().min(1).max(128),
    })
    .strict(),
  z
    .object({
      predicate: z.literal("label_removed"),
      label: z.string().min(1).max(128),
    })
    .strict(),
  z.object({ predicate: z.literal("draft") }).strict(),
  z.object({ predicate: z.literal("mergeable") }).strict(),
  z.object({ predicate: z.literal("merged") }).strict(),
  z.object({ predicate: z.literal("closed") }).strict(),
  z.object({ predicate: z.literal("queue") }).strict(),
]);

export type CompositeLeafPredicate = z.infer<typeof CompositeLeafPredicateSchema>;

export const OCCURRENCE_ONLY_PREDICATES: ReadonlySet<CompositeLeafPredicate["predicate"]> = new Set([
  "comment_new",
  "review_submitted",
  "label_added",
  "label_removed",
  "quiet",
]);

export type CompositeExpr =
  | {
      readonly op: "leaf";
      readonly id: string;
      readonly prNumber: number;
      readonly headSha?: string | undefined;
      readonly followHead?: boolean | undefined;
      readonly spec: CompositeLeafPredicate;
    }
  | {
      readonly op: "allOf";
      readonly children: readonly CompositeExpr[];
    }
  | {
      readonly op: "either";
      readonly children: readonly CompositeExpr[];
    }
  | {
      readonly op: "negate";
      readonly child: CompositeExpr;
    }
  | {
      readonly op: "sequence";
      readonly stages: readonly CompositeExpr[];
    }
  | {
      readonly op: "holdFor";
      readonly id: string;
      readonly durationMs: number;
      readonly child: CompositeExpr;
    }
  | {
      readonly op: "deadline";
      readonly id: string;
      readonly withinMs: number;
      readonly otherwise: "wake" | "fail";
      readonly child: CompositeExpr;
    };

const CompositeLeafSchema = z
  .object({
    op: z.literal("leaf"),
    id: z.string().min(1).max(64),
    prNumber: z.number().int().positive(),
    headSha: z.string().min(1).max(128).optional(),
    followHead: z.boolean().optional(),
    spec: CompositeLeafPredicateSchema,
  })
  .strict();

export function createCompositeExprSchema(remainingDepth: number): z.ZodType<CompositeExpr> {
  if (remainingDepth <= 1) {
    return CompositeLeafSchema;
  }
  const childSchema = createCompositeExprSchema(remainingDepth - 1);
  return z.discriminatedUnion("op", [
    CompositeLeafSchema,
    z
      .object({
        op: z.literal("allOf"),
        children: z.array(childSchema).min(2).max(COMPOSITE_MAX_LEAVES),
      })
      .strict(),
    z
      .object({
        op: z.literal("either"),
        children: z.array(childSchema).min(2).max(COMPOSITE_MAX_LEAVES),
      })
      .strict(),
    z
      .object({
        op: z.literal("negate"),
        child: childSchema,
      })
      .strict(),
    z
      .object({
        op: z.literal("sequence"),
        stages: z.array(childSchema).min(2).max(8),
      })
      .strict(),
    z
      .object({
        op: z.literal("holdFor"),
        id: z.string().min(1).max(64),
        durationMs: z
          .number()
          .int()
          .min(COMPOSITE_MIN_DURATION_MS)
          .max(COMPOSITE_MAX_DURATION_MS),
        child: childSchema,
      })
      .strict(),
    z
      .object({
        op: z.literal("deadline"),
        id: z.string().min(1).max(64),
        withinMs: z
          .number()
          .int()
          .min(COMPOSITE_MIN_DURATION_MS)
          .max(COMPOSITE_MAX_DURATION_MS),
        otherwise: z.enum(["wake", "fail"]),
        child: childSchema,
      })
      .strict(),
  ]);
}

export const CompositeExprSchema: z.ZodType<CompositeExpr> =
  createCompositeExprSchema(COMPOSITE_MAX_DEPTH);

export interface CompositeValidationIssue {
  readonly path: readonly (string | number)[];
  readonly message: string;
}

export function validateCompositeExpr(expr: CompositeExpr): readonly CompositeValidationIssue[] {
  const issues: CompositeValidationIssue[] = [];
  let leafCount = 0;
  let timerCount = 0;
  const distinctPrs = new Set<number>();
  const seenIds = new Set<string>();

  const registerId = (id: string, path: readonly (string | number)[]): void => {
    if (seenIds.has(id)) {
      issues.push({ path: [...path, "id"], message: `duplicate composite node id "${id}"` });
    } else {
      seenIds.add(id);
    }
  };

  const visit = (
    node: CompositeExpr,
    depth: number,
    insideNegate: boolean,
    path: readonly (string | number)[],
  ): void => {
    if (depth > COMPOSITE_MAX_DEPTH) {
      issues.push({
        path,
        message: `composite expression depth ${depth} exceeds limit ${COMPOSITE_MAX_DEPTH}`,
      });
      return;
    }

    switch (node.op) {
      case "leaf": {
        leafCount += 1;
        distinctPrs.add(node.prNumber);
        registerId(node.id, path);
        if (node.spec.predicate === "quiet") {
          timerCount += 1;
        }
        if (insideNegate && OCCURRENCE_ONLY_PREDICATES.has(node.spec.predicate)) {
          issues.push({
            path,
            message: `negate cannot wrap occurrence-only predicate "${node.spec.predicate}"; use quiet <stream> for <duration> instead`,
          });
        }
        break;
      }
      case "allOf":
      case "either": {
        node.children.forEach((child, idx) => {
          visit(child, depth + 1, insideNegate, [...path, "children", idx]);
        });
        break;
      }
      case "negate": {
        visit(node.child, depth + 1, true, [...path, "child"]);
        break;
      }
      case "sequence": {
        if (insideNegate) {
          issues.push({
            path,
            message: "negate cannot wrap temporal sequence operator",
          });
        }
        node.stages.forEach((stage, idx) => {
          visit(stage, depth + 1, insideNegate, [...path, "stages", idx]);
        });
        break;
      }
      case "holdFor": {
        timerCount += 1;
        registerId(node.id, path);
        if (insideNegate) {
          issues.push({
            path,
            message: "negate cannot wrap temporal holdFor operator",
          });
        }
        visit(node.child, depth + 1, insideNegate, [...path, "child"]);
        break;
      }
      case "deadline": {
        timerCount += 1;
        registerId(node.id, path);
        if (insideNegate) {
          issues.push({
            path,
            message: "negate cannot wrap temporal deadline operator",
          });
        }
        visit(node.child, depth + 1, insideNegate, [...path, "child"]);
        break;
      }
    }
  };

  visit(expr, 1, false, []);

  if (leafCount > COMPOSITE_MAX_LEAVES) {
    issues.push({
      path: [],
      message: `composite expression has ${leafCount} leaves, exceeding limit ${COMPOSITE_MAX_LEAVES}`,
    });
  }
  if (distinctPrs.size > COMPOSITE_MAX_TARGETS) {
    issues.push({
      path: [],
      message: `composite expression references ${distinctPrs.size} distinct pull requests, exceeding limit ${COMPOSITE_MAX_TARGETS}`,
    });
  }
  if (timerCount > COMPOSITE_MAX_TIMERS) {
    issues.push({
      path: [],
      message: `composite expression defines ${timerCount} timers, exceeding limit ${COMPOSITE_MAX_TIMERS}`,
    });
  }

  return issues;
}

export const CompositeTargetSchema = z
  .object({
    kind: z.literal("composite"),
    version: z.literal(1),
    expr: CompositeExprSchema,
    headSha: z.string().min(1).max(128).optional(),
    followHead: z.boolean().optional(),
    defaultPrNumber: z.number().int().positive().optional(),
    sinceSeq: z.number().int().nonnegative().optional(),
    label: z.string().min(1).max(256).optional(),
  })
  .strict()
  .superRefine((target, ctx) => {
    for (const issue of validateCompositeExpr(target.expr)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["expr", ...issue.path],
        message: issue.message,
      });
    }
  });

export type CompositeTarget = z.infer<typeof CompositeTargetSchema>;

export const WaitTargetSchema = z.discriminatedUnion("kind", [
  PrReadyTargetSchema,
  PrCiTargetSchema,
  PrQuietTargetSchema,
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
  CompositeTargetSchema,
]);
export type WaitTarget = z.infer<typeof WaitTargetSchema>;
