import { describe, expect, it } from "vitest";
import { EXIT_CODE, VerdictOutputSchema, WfgEventSchema } from "./index.js";

describe("@wfg/protocol schemas", () => {
  it("validates normalized webhook events and terminal verdict records", () => {
    const ev = WfgEventSchema.parse({
      seq: 1,
      deliveryId: "del_01",
      repo: "owner/repo",
      event: "check_suite",
      action: "completed",
      receivedAt: "2026-12-26T16:00:00Z",
      prNumbers: [42],
      headSha: "deadbeef",
      actorIsBot: false,
      conclusion: "success",
    });
    expect(ev.prNumbers).toEqual([42]);

    const out = VerdictOutputSchema.parse({
      verdict: "READY",
      exitCode: EXIT_CODE.MATCH,
      repo: "owner/repo",
      target: "pr#42",
      headSha: "deadbeef",
      cursor: "seq_1",
      failingChecks: [],
      pendingChecks: [],
      unresolvedThreads: 0,
    });
    expect(out.exitCode).toBe(0);
  });
});
