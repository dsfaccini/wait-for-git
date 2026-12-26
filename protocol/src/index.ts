import { z } from "zod";

export const EXIT_CODE: {
  readonly MATCH: 0;
  readonly NEGATIVE_VERDICT: 1;
  readonly USAGE_ERROR: 2;
  readonly BLOCKED: 3;
  readonly TIMEOUT: 4;
  readonly SUPERSEDED: 5;
  readonly UNAVAILABLE: 6;
} = {
  MATCH: 0,
  NEGATIVE_VERDICT: 1,
  USAGE_ERROR: 2,
  BLOCKED: 3,
  TIMEOUT: 4,
  SUPERSEDED: 5,
  UNAVAILABLE: 6,
};

export type ExitCode = (typeof EXIT_CODE)[keyof typeof EXIT_CODE];

export const VerdictSchema = z.enum([
  "READY",
  "GREEN",
  "COMPLETE",
  "MERGED",
  "REVIEWED",
  "COMMENTED",
  "LABEL_MATCHED",
  "DEPLOYED",
  "EVENT_MATCHED",
  "BATCH_READY",
  "CI_FAILED",
  "CHANGES_REQUESTED",
  "EJECTED",
  "CLOSED_UNMERGED",
  "CONFLICTING",
  "THREADS_OPEN",
  "PENDING_DEPLOYMENT",
  "TIMEOUT",
  "SUPERSEDED",
  "UNAVAILABLE",
]);

export type Verdict = z.infer<typeof VerdictSchema>;

export const WfgEventSchema = z.object({
  seq: z.number().int().nonnegative(),
  deliveryId: z.string().min(1),
  repo: z.string().regex(/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/i),
  event: z.string().min(1),
  action: z.string().optional(),
  receivedAt: z.string().datetime(),
  prNumbers: z.array(z.number().int().positive()),
  headSha: z.string().optional(),
  runId: z.number().int().positive().optional(),
  runAttempt: z.number().int().positive().optional(),
  actor: z.string().optional(),
  actorIsBot: z.boolean(),
  state: z.string().optional(),
  conclusion: z.string().nullable().optional(),
  context: z.string().optional(),
  label: z.string().optional(),
  marker: z.string().optional(),
  url: z.string().url().optional(),
});

export type WfgEvent = z.infer<typeof WfgEventSchema>;

export const VerdictOutputSchema = z.object({
  verdict: VerdictSchema,
  exitCode: z.number().int().min(0).max(6),
  repo: z.string(),
  target: z.string(),
  headSha: z.string().optional(),
  cursor: z.string().optional(),
  failingChecks: z.array(z.string()),
  pendingChecks: z.array(z.string()),
  unresolvedThreads: z.number().int().nonnegative().optional(),
  reason: z.string().optional(),
  url: z.string().url().optional(),
  nextHint: z.string().optional(),
});

export type VerdictOutput = z.infer<typeof VerdictOutputSchema>;
