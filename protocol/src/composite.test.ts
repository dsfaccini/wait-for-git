import { describe, expect, it } from "vitest";
import {
  COMPOSITE_MAX_DEPTH,
  COMPOSITE_MAX_LEAVES,
  COMPOSITE_MAX_TARGETS,
  COMPOSITE_MAX_TIMERS,
  CompositeTargetSchema,
  EXIT_CODE,
  VerdictOutputSchema,
  WaitTargetSchema,
  type CompositeExpr,
} from "./index.js";

describe("CompositeTargetSchema and VerdictOutput explanation fields", () => {
  it("parses valid composite expressions and verdict explanations", () => {
    const parsed = WaitTargetSchema.parse({
      kind: "composite",
      version: 1,
      defaultPrNumber: 42,
      headSha: "1111111111111111111111111111111111111111",
      label: "pr#42:expr",
      expr: {
        op: "sequence",
        stages: [
          {
            op: "deadline",
            id: "deadline_1",
            withinMs: 60_000,
            otherwise: "wake",
            child: {
              op: "allOf",
              children: [
                {
                  op: "leaf",
                  id: "pr42_ci_green",
                  prNumber: 42,
                  spec: { predicate: "ci_green", except: ["Gate: *"] },
                },
                {
                  op: "negate",
                  child: {
                    op: "leaf",
                    id: "pr42_draft",
                    prNumber: 42,
                    spec: { predicate: "draft" },
                  },
                },
              ],
            },
          },
          {
            op: "holdFor",
            id: "hold_1",
            durationMs: 5_000,
            child: {
              op: "either",
              children: [
                {
                  op: "leaf",
                  id: "pr42_comment_new",
                  prNumber: 42,
                  spec: { predicate: "comment_new", marker: "ping" },
                },
                {
                  op: "leaf",
                  id: "pr42_quiet",
                  prNumber: 42,
                  spec: { predicate: "quiet", stream: "review", seconds: 60 },
                },
              ],
            },
          },
        ],
      },
    });
    expect(parsed.kind).toBe("composite");

    const verdict = VerdictOutputSchema.parse({
      verdict: "READY",
      exitCode: EXIT_CODE.MATCH,
      repo: "acme/app",
      target: "pr#42:expr",
      failingChecks: [],
      pendingChecks: [],
      decidedBy: ["pr42_comment_new"],
      clauses: [
        {
          id: "pr42_comment_new",
          prNumber: 42,
          predicate: "comment_new",
          value: "true",
          reason: "comment received",
          seq: 9,
        },
      ],
    });
    expect(verdict.decidedBy).toEqual(["pr42_comment_new"]);
    expect(verdict.clauses?.[0]?.value).toBe("true");
  });

  it("rejects depth above max bound", () => {
    let node: CompositeExpr = {
      op: "leaf",
      id: "leaf_1",
      prNumber: 1,
      spec: { predicate: "draft" },
    };
    for (let i = 0; i < COMPOSITE_MAX_DEPTH; i += 1) {
      node = { op: "negate", child: node };
    }
    const result = CompositeTargetSchema.safeParse({
      kind: "composite",
      version: 1,
      expr: node,
    });
    expect(result.success).toBe(false);
  });

  it("rejects too many leaves and too many distinct PR targets", () => {
    const leaves: CompositeExpr[] = Array.from({ length: COMPOSITE_MAX_LEAVES + 1 }, (_, i) => ({
      op: "leaf",
      id: `l_${i + 1}`,
      prNumber: 1,
      spec: { predicate: "merged" },
    }));
    expect(
      CompositeTargetSchema.safeParse({
        kind: "composite",
        version: 1,
        expr: { op: "allOf", children: leaves },
      }).success,
    ).toBe(false);

    const manyPrs: CompositeExpr[] = Array.from({ length: COMPOSITE_MAX_TARGETS + 1 }, (_, i) => ({
      op: "leaf",
      id: `p_${i + 1}`,
      prNumber: i + 1,
      spec: { predicate: "merged" },
    }));
    expect(
      CompositeTargetSchema.safeParse({
        kind: "composite",
        version: 1,
        expr: {
          op: "allOf",
          children: [
            { op: "allOf", children: manyPrs.slice(0, 9) },
            { op: "allOf", children: manyPrs.slice(9) },
          ],
        },
      }).success,
    ).toBe(false);
  });

  it("rejects too many timers and duplicate node IDs", () => {
    const timers: CompositeExpr[] = Array.from({ length: COMPOSITE_MAX_TIMERS + 1 }, (_, i) => ({
      op: "holdFor",
      id: `h_${i + 1}`,
      durationMs: 1_000,
      child: {
        op: "leaf",
        id: `l_${i + 1}`,
        prNumber: 1,
        spec: { predicate: "draft" },
      },
    }));
    expect(
      CompositeTargetSchema.safeParse({
        kind: "composite",
        version: 1,
        expr: { op: "allOf", children: timers },
      }).success,
    ).toBe(false);

    expect(
      CompositeTargetSchema.safeParse({
        kind: "composite",
        version: 1,
        expr: {
          op: "allOf",
          children: [
            {
              op: "leaf",
              id: "dup_id",
              prNumber: 1,
              spec: { predicate: "draft" },
            },
            {
              op: "leaf",
              id: "dup_id",
              prNumber: 2,
              spec: { predicate: "merged" },
            },
          ],
        },
      }).success,
    ).toBe(false);
  });

  it("rejects negate over occurrence-only predicates and temporal operators", () => {
    const forbidden: CompositeExpr[] = [
      {
        op: "leaf",
        id: "l1",
        prNumber: 1,
        spec: { predicate: "comment_new" },
      },
      {
        op: "leaf",
        id: "l2",
        prNumber: 1,
        spec: { predicate: "quiet", stream: "all", seconds: 30 },
      },
      {
        op: "sequence",
        stages: [
          { op: "leaf", id: "s1", prNumber: 1, spec: { predicate: "draft" } },
          { op: "leaf", id: "s2", prNumber: 1, spec: { predicate: "merged" } },
        ],
      },
      {
        op: "holdFor",
        id: "h1",
        durationMs: 1_000,
        child: { op: "leaf", id: "l3", prNumber: 1, spec: { predicate: "draft" } },
      },
      {
        op: "deadline",
        id: "d1",
        withinMs: 5_000,
        otherwise: "fail",
        child: { op: "leaf", id: "l4", prNumber: 1, spec: { predicate: "draft" } },
      },
    ];
    for (const child of forbidden) {
      const res = CompositeTargetSchema.safeParse({
        kind: "composite",
        version: 1,
        expr: { op: "negate", child },
      });
      expect(res.success).toBe(false);
    }
  });

  it("rejects unknown fields strictly", () => {
    const res = CompositeTargetSchema.safeParse({
      kind: "composite",
      version: 1,
      extraField: true,
      expr: {
        op: "leaf",
        id: "l1",
        prNumber: 1,
        spec: { predicate: "draft" },
      },
    });
    expect(res.success).toBe(false);
  });

  it("rejects 1200-level deep nesting without overflowing the stack", () => {
    let deep: CompositeExpr = {
      op: "leaf",
      id: "leaf_deep",
      prNumber: 1,
      spec: { predicate: "draft" },
    };
    for (let i = 0; i < 1_200; i += 1) {
      deep = { op: "negate", child: deep };
    }
    const res = CompositeTargetSchema.safeParse({
      kind: "composite",
      version: 1,
      expr: deep,
    });
    expect(res.success).toBe(false);
  });
});
