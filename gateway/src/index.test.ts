import { describe, expect, it } from "vitest";
import worker from "./index.js";
import { GATEWAY_ROUTES } from "./routes.js";

describe("@wfg/gateway trunk routing", () => {
  it("exposes explicit closed route table and answers /healthz", async () => {
    expect(GATEWAY_ROUTES.length).toBeGreaterThan(0);
    const res = await worker.fetch(new Request("https://waitforgit.dev/healthz"), {
      REPO_HUB: {
        getByName: () => ({
          fetch: async () => Response.json({ status: "ok" }),
        }),
      },
    });
    expect(res.status).toBe(200);
  });
});
