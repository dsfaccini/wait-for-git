import { describe, expect, it } from "vitest";
import {
  EXIT_CODE,
  VerdictOutputSchema,
  WfgEventSchema,
  containsSensitiveToken,
} from "./index.js";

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

  it("checks credentialed URLs linearly without catastrophic backtracking", () => {
    const start = Date.now();
    expect(containsSensitiveToken(`https://example.com/?x=http://${"a:".repeat(20_000)}`)).toBe(
      false,
    );
    expect(Date.now() - start).toBeLessThan(200);
    expect(containsSensitiveToken("https://user:pass@example.test/path")).toBe(true);
  });
});
