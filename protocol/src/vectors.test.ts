import { describe, expect, it } from "vitest";
import wfgEventVectors from "../vectors/wfg-event.vectors.json" with { type: "json" };
import verdictOutputVectors from "../vectors/verdict-output.vectors.json" with { type: "json" };
import waitTargetVectors from "../vectors/wait-target.vectors.json" with { type: "json" };
import {
  PredicateEvaluationSchema,
  VerdictOutputSchema,
  WaitTargetSchema,
  WfgEventSchema,
} from "./index.js";

describe("@wfg/protocol cross-language wire vectors", () => {
  it("validates every WfgEvent vector", () => {
    expect(wfgEventVectors.valid.length).toBeGreaterThan(0);
    expect(wfgEventVectors.invalid.length).toBeGreaterThan(0);
    for (const sample of wfgEventVectors.valid) {
      const parsed = WfgEventSchema.safeParse(sample.payload);
      expect(parsed.success, `expected valid WfgEvent vector: ${sample.name}`).toBe(true);
    }
    for (const sample of wfgEventVectors.invalid) {
      const parsed = WfgEventSchema.safeParse(sample.payload);
      expect(parsed.success, `expected invalid WfgEvent vector: ${sample.name}`).toBe(false);
    }
  });

  it("validates every VerdictOutput vector", () => {
    expect(verdictOutputVectors.valid.length).toBeGreaterThan(0);
    expect(verdictOutputVectors.invalid.length).toBeGreaterThan(0);
    for (const sample of verdictOutputVectors.valid) {
      const parsed = VerdictOutputSchema.safeParse(sample.payload);
      expect(parsed.success, `expected valid VerdictOutput vector: ${sample.name}`).toBe(true);
      if (parsed.success) {
        const evalResult = PredicateEvaluationSchema.safeParse({
          status: "terminal",
          output: parsed.data,
        });
        expect(evalResult.success).toBe(true);
      }
    }
    for (const sample of verdictOutputVectors.invalid) {
      const parsed = VerdictOutputSchema.safeParse(sample.payload);
      expect(parsed.success, `expected invalid VerdictOutput vector: ${sample.name}`).toBe(false);
    }
  });

  it("validates every WaitTarget vector", () => {
    expect(waitTargetVectors.valid.length).toBeGreaterThan(0);
    expect(waitTargetVectors.invalid.length).toBeGreaterThan(0);
    for (const sample of waitTargetVectors.valid) {
      const parsed = WaitTargetSchema.safeParse(sample.payload);
      expect(parsed.success, `expected valid WaitTarget vector: ${sample.name}`).toBe(true);
    }
    for (const sample of waitTargetVectors.invalid) {
      const parsed = WaitTargetSchema.safeParse(sample.payload);
      expect(parsed.success, `expected invalid WaitTarget vector: ${sample.name}`).toBe(false);
    }
  });

  it("validates pending predicate evaluations with optional wake timestamp", () => {
    const pending = PredicateEvaluationSchema.safeParse({
      status: "pending",
      reason: "NO_CHECKS",
      pendingChecks: [],
      failingChecks: [],
      nextCheckAtMs: 1_766_764_860_000,
    });
    expect(pending.success).toBe(true);
  });
});
