import { describe, expect, it } from "vitest";
import { SITE_DOMAIN } from "./index.js";

describe("@wfg/site trunk", () => {
  it("binds primary domain waitforgit.dev", () => {
    expect(SITE_DOMAIN).toBe("waitforgit.dev");
  });
});
