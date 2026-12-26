import { z } from "zod";
import { VerdictOutputSchema } from "./core.js";

export const PredicatePendingSchema = z.object({
  status: z.literal("pending"),
  reason: z.string().min(1),
  pendingChecks: z.array(z.string()),
  failingChecks: z.array(z.string()),
  nextCheckAtMs: z.number().int().nonnegative().optional(),
});
export type PredicatePending = z.infer<typeof PredicatePendingSchema>;

export const PredicateTerminalSchema = z.object({
  status: z.literal("terminal"),
  output: VerdictOutputSchema,
});
export type PredicateTerminal = z.infer<typeof PredicateTerminalSchema>;

export const PredicateEvaluationSchema = z.discriminatedUnion("status", [
  PredicatePendingSchema,
  PredicateTerminalSchema,
]);
export type PredicateEvaluation = z.infer<typeof PredicateEvaluationSchema>;
