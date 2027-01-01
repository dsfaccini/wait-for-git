import { z } from "zod";

export const SENSITIVE_TOKEN_PREFIXES: readonly string[] = [
  "ghu_",
  "ghp_",
  "ghs_",
  "gho_",
  "ghr_",
  "github_pat_",
  "wfg_",
];

const CREDENTIALED_URL_PATTERN = /:\/\/[^\s/@:]+:[^\s/@]+@/;

export function containsSensitiveToken(text: string): boolean {
  const lower = text.toLowerCase();
  if (SENSITIVE_TOKEN_PREFIXES.some((prefix) => lower.includes(prefix))) {
    return true;
  }
  if (
    lower.includes("bearer ") ||
    lower.includes("basic ") ||
    lower.includes("x-access-token:")
  ) {
    return true;
  }
  return CREDENTIALED_URL_PATTERN.test(text);
}

function isSafeHttpUrl(value: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return false;
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return false;
  }
  if (containsSensitiveToken(value)) {
    return false;
  }
  try {
    const decoded = decodeURIComponent(value);
    if (containsSensitiveToken(decoded)) {
      return false;
    }
  } catch {
    return false;
  }
  return true;
}

export const SafeHttpUrlSchema = z.string().min(1).refine(isSafeHttpUrl, {
  message: "Must be an http(s) URL without userinfo or embedded tokens",
});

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
  "QUIET",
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
  "BLOCKED",
  "USAGE_ERROR",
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
  url: SafeHttpUrlSchema.optional(),
});

export type WfgEvent = z.infer<typeof WfgEventSchema>;

export const FailureHintKindSchema = z.enum([
  "check_run",
  "workflow_run",
  "commit_status",
]);

export type FailureHintKind = z.infer<typeof FailureHintKindSchema>;

export const FailureHintSchema = z.object({
  name: z.string().trim().min(1),
  kind: FailureHintKindSchema,
  conclusion: z.string().trim().min(1),
  runId: z.number().int().positive().optional(),
  runAttempt: z.number().int().positive().optional(),
  checkRunId: z.number().int().positive().optional(),
  appSlug: z.string().min(1).optional(),
  url: SafeHttpUrlSchema.optional(),
  logCommand: z.string().min(1).optional(),
});

export type FailureHint = z.infer<typeof FailureHintSchema>;

export const ClauseValueSchema = z.enum(["true", "false", "unknown"]);
export type ClauseValue = z.infer<typeof ClauseValueSchema>;

export const ClauseResultSchema = z.object({
  id: z.string().min(1).max(64),
  prNumber: z.number().int().positive().optional(),
  predicate: z.string().min(1).max(128),
  value: ClauseValueSchema,
  reason: z.string().min(1).max(256).optional(),
  dueAtMs: z.number().int().nonnegative().optional(),
  seq: z.number().int().nonnegative().optional(),
});
export type ClauseResult = z.infer<typeof ClauseResultSchema>;

export const ActionReceiptKindSchema = z.enum([
  "label_add",
  "request_review",
  "enqueue",
  "wake",
]);
export type ActionReceiptKind = z.infer<typeof ActionReceiptKindSchema>;

export const ActionReceiptStatusSchema = z.enum([
  "confirmed",
  "reused",
  "dry_run",
  "uncertain",
  "superseded",
  "blocked",
]);
export type ActionReceiptStatus = z.infer<typeof ActionReceiptStatusSchema>;

export const ActionReceiptSchema = z.object({
  stageIndex: z.number().int().nonnegative(),
  prNumber: z.number().int().positive().optional(),
  kind: ActionReceiptKindSchema,
  arg: z.string().min(1).max(128).optional(),
  headSha: z.string().min(1).max(128),
  intentKey: z.string().min(1).max(128),
  status: ActionReceiptStatusSchema,
  preActionCursor: z.string().min(1).max(64).optional(),
  detail: z.string().min(1).max(512).optional(),
});
export type ActionReceipt = z.infer<typeof ActionReceiptSchema>;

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
  url: SafeHttpUrlSchema.optional(),
  nextHint: z.string().optional(),
  failureHints: z.array(FailureHintSchema).optional(),
  decidedBy: z.array(z.string().min(1).max(64)).max(32).optional(),
  clauses: z.array(ClauseResultSchema).max(32).optional(),
  actionReceipts: z.array(ActionReceiptSchema).max(16).optional(),
});

export type VerdictOutput = z.infer<typeof VerdictOutputSchema>;
