import { describe, expect, it } from "vitest";
import { NormalizedWebhookEventSchema, SUPPORTED_WEBHOOK_EVENTS } from "@wfg/protocol";
import {
  DEFAULT_MAX_WEBHOOK_PAYLOAD_BYTES,
  extractHtmlMarkers,
  isBotActor,
  normalizeGitHubWebhook,
  verifyGitHubWebhook,
} from "./index.js";

const encoder = new TextEncoder();

async function signHmacHex(secret: string, body: Uint8Array): Promise<string> {
  const secretBytes = encoder.encode(secret);
  const key = await crypto.subtle.importKey(
    "raw",
    secretBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const copy = new Uint8Array(new ArrayBuffer(body.byteLength));
  copy.set(body);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, copy));
  let hex = "";
  for (const byte of sig) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

describe("verifyGitHubWebhook", () => {
  const secret = "test-webhook-secret-value";
  const bodyText = JSON.stringify({ action: "completed", ok: true });
  const bodyBytes = encoder.encode(bodyText);

  it("accepts valid lowercase and uppercase sha256 signatures with Headers", async () => {
    const hex = await signHmacHex(secret, bodyBytes);
    const headersLower = new Headers({
      "X-GitHub-Delivery": "del-001",
      "X-GitHub-Event": "check_run",
      "X-Hub-Signature-256": `sha256=${hex.toLowerCase()}`,
    });
    const resLower = await verifyGitHubWebhook({
      secret,
      headers: headersLower,
      rawBody: bodyBytes,
    });
    expect(resLower.ok).toBe(true);
    if (resLower.ok) {
      expect(resLower.deliveryId).toBe("del-001");
      expect(resLower.event).toBe("check_run");
      expect(resLower.payloadBytes.byteLength).toBe(bodyBytes.byteLength);
    }

    const resUpper = await verifyGitHubWebhook({
      secret,
      headers: {
        "x-github-delivery": " del-002 ",
        "x-github-event": " status ",
        "x-hub-signature-256": `sha256=${hex.toUpperCase()}`,
      },
      rawBody: bodyBytes.buffer.slice(bodyBytes.byteOffset, bodyBytes.byteOffset + bodyBytes.byteLength),
    });
    expect(resUpper.ok).toBe(true);
    if (resUpper.ok) {
      expect(resUpper.deliveryId).toBe("del-002");
      expect(resUpper.event).toBe("status");
    }
  });

  it("accepts a sliced Uint8Array view with non-zero byteOffset", async () => {
    const padded = new Uint8Array(bodyBytes.byteLength + 6);
    padded.set(bodyBytes, 3);
    const slice = padded.subarray(3, 3 + bodyBytes.byteLength);
    const hex = await signHmacHex(secret, slice);

    const res = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": "del-slice",
        "X-GitHub-Event": "ping",
        "X-Hub-Signature-256": `sha256=${hex}`,
      },
      rawBody: slice,
    });
    expect(res.ok).toBe(true);
  });

  it("rejects wrong secret and tampered body", async () => {
    const hex = await signHmacHex(secret, bodyBytes);
    const wrongSecret = await verifyGitHubWebhook({
      secret: "other-secret",
      headers: {
        "X-GitHub-Delivery": "del-1",
        "X-GitHub-Event": "status",
        "X-Hub-Signature-256": `sha256=${hex}`,
      },
      rawBody: bodyBytes,
    });
    expect(wrongSecret.ok).toBe(false);
    if (!wrongSecret.ok) {
      expect(wrongSecret.code).toBe("SIGNATURE_MISMATCH");
    }

    const tampered = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": "del-1",
        "X-GitHub-Event": "status",
        "X-Hub-Signature-256": `sha256=${hex}`,
      },
      rawBody: encoder.encode(`${bodyText} `),
    });
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) {
      expect(tampered.code).toBe("SIGNATURE_MISMATCH");
    }
  });

  it("rejects malformed signature formats, missing headers, empty secret, and oversized bodies", async () => {
    const hex = await signHmacHex(secret, bodyBytes);

    const oddHex = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": "del-1",
        "X-GitHub-Event": "status",
        "X-Hub-Signature-256": `sha256=${hex.slice(0, 63)}`,
      },
      rawBody: bodyBytes,
    });
    expect(oddHex.ok ? "" : oddHex.code).toBe("INVALID_SIGNATURE_FORMAT");

    const nonHex = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": "del-1",
        "X-GitHub-Event": "status",
        "X-Hub-Signature-256": `sha256=${"z".repeat(64)}`,
      },
      rawBody: bodyBytes,
    });
    expect(nonHex.ok ? "" : nonHex.code).toBe("INVALID_SIGNATURE_FORMAT");

    const wrongPrefix = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": "del-1",
        "X-GitHub-Event": "status",
        "X-Hub-Signature-256": `sha1=${hex}`,
      },
      rawBody: bodyBytes,
    });
    expect(wrongPrefix.ok ? "" : wrongPrefix.code).toBe("INVALID_SIGNATURE_FORMAT");

    const missingSig = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": "del-1",
        "X-GitHub-Event": "status",
      },
      rawBody: bodyBytes,
    });
    expect(missingSig.ok ? "" : missingSig.code).toBe("MISSING_SIGNATURE");

    const missingDelivery = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": "   ",
        "X-GitHub-Event": "status",
        "X-Hub-Signature-256": `sha256=${hex}`,
      },
      rawBody: bodyBytes,
    });
    expect(missingDelivery.ok ? "" : missingDelivery.code).toBe("MISSING_DELIVERY_ID");

    const controlEvent = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": "del-1",
        "X-GitHub-Event": "status\nbad",
        "X-Hub-Signature-256": `sha256=${hex}`,
      },
      rawBody: bodyBytes,
    });
    expect(controlEvent.ok ? "" : controlEvent.code).toBe("MISSING_EVENT");

    const emptySecret = await verifyGitHubWebhook({
      secret: "",
      headers: {
        "X-GitHub-Delivery": "del-1",
        "X-GitHub-Event": "status",
        "X-Hub-Signature-256": `sha256=${hex}`,
      },
      rawBody: bodyBytes,
    });
    expect(emptySecret.ok ? "" : emptySecret.code).toBe("INVALID_SECRET");

    const tooLarge = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": "del-1",
        "X-GitHub-Event": "status",
        "X-Hub-Signature-256": `sha256=${hex}`,
      },
      rawBody: bodyBytes,
      maxPayloadBytes: 4,
    });
    expect(tooLarge.ok ? "" : tooLarge.code).toBe("PAYLOAD_TOO_LARGE");

    for (const badMax of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      const badLimit = await verifyGitHubWebhook({
        secret,
        headers: {
          "X-GitHub-Delivery": "del-1",
          "X-GitHub-Event": "status",
          "X-Hub-Signature-256": `sha256=${hex}`,
        },
        rawBody: bodyBytes,
        maxPayloadBytes: badMax,
      });
      expect(badLimit.ok ? "" : badLimit.code).toBe("INVALID_MAX_PAYLOAD_BYTES");
    }

    const dupHeader = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": "del-1",
        "x-github-delivery": "del-2",
        "X-GitHub-Event": "status",
        "X-Hub-Signature-256": `sha256=${hex}`,
      },
      rawBody: bodyBytes,
    });
    expect(dupHeader.ok ? "" : dupHeader.code).toBe("DUPLICATE_HEADER");

    const commaDelivery = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": "del-1, del-2",
        "X-GitHub-Event": "status",
        "X-Hub-Signature-256": `sha256=${hex}`,
      },
      rawBody: bodyBytes,
    });
    expect(commaDelivery.ok ? "" : commaDelivery.code).toBe("MISSING_DELIVERY_ID");

    const badEventChars = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": "del-1",
        "X-GitHub-Event": "check-run",
        "X-Hub-Signature-256": `sha256=${hex}`,
      },
      rawBody: bodyBytes,
    });
    expect(badEventChars.ok ? "" : badEventChars.code).toBe("MISSING_EVENT");

    const paddedOversized = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": `${" ".repeat(260)}del-1`,
        "X-GitHub-Event": "status",
        "X-Hub-Signature-256": `sha256=${hex}`,
      },
      rawBody: bodyBytes,
    });
    expect(paddedOversized.ok ? "" : paddedOversized.code).toBe("MISSING_DELIVERY_ID");

    const controlSig = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": "del-1",
        "X-GitHub-Event": "status",
        "X-Hub-Signature-256": `sha256=${hex}\r`,
      },
      rawBody: bodyBytes,
    });
    expect(controlSig.ok ? "" : controlSig.code).toBe("INVALID_SIGNATURE_FORMAT");
  });

  it("enforces the 1 MiB default webhook payload boundary", async () => {
    expect(DEFAULT_MAX_WEBHOOK_PAYLOAD_BYTES).toBe(1_048_576);
    const exactBody = new Uint8Array(DEFAULT_MAX_WEBHOOK_PAYLOAD_BYTES);
    exactBody.fill(0x78);
    const exactHex = await signHmacHex(secret, exactBody);
    const exactRes = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": "del-exact-1m",
        "X-GitHub-Event": "status",
        "X-Hub-Signature-256": `sha256=${exactHex}`,
      },
      rawBody: exactBody,
    });
    expect(exactRes.ok).toBe(true);

    const overBody = new Uint8Array(DEFAULT_MAX_WEBHOOK_PAYLOAD_BYTES + 1);
    const overRes = await verifyGitHubWebhook({
      secret,
      headers: {
        "X-GitHub-Delivery": "del-over-1m",
        "X-GitHub-Event": "status",
        "X-Hub-Signature-256": `sha256=${exactHex}`,
      },
      rawBody: overBody,
    });
    expect(overRes.ok ? "" : overRes.code).toBe("PAYLOAD_TOO_LARGE");
  });
});

describe("extractHtmlMarkers and isBotActor", () => {
  it("extracts bounded unique HTML markers and strips token-bearing markers", () => {
    const body = [
      "<!-- review-bot:v2 -->",
      "Some private prose text that must never be retained",
      "<!--   -->",
      "<!-- review-bot:v2 -->",
      "<!-- coverage-summary -->",
      "<!-- leaked ghp_1234567890 -->",
      "<!-- leaked wfg_1234567890 -->",
      "<!-- Bearer eyJhbGciOiJIUzI1NiJ9 -->",
      "<!-- ansi\u001b[31m -->",
      "<!-- nul\u0000byte -->",
      "<!-- outer <!-- nested -->",
      "<!-- multi\nline -->",
      "<!-- unclosed",
    ].join("\n");
    expect(extractHtmlMarkers(body)).toEqual(["review-bot:v2", "coverage-summary"]);
  });

  it("classifies bots by user.type or [bot] login suffix", () => {
    expect(isBotActor({ login: "custom-service", type: "Bot" })).toBe(true);
    expect(isBotActor({ login: "github-actions[bot]", type: "User" })).toBe(true);
    expect(isBotActor({ login: "Renovate[BOT]" })).toBe(true);
    expect(isBotActor({ login: "octocat", type: "User" })).toBe(false);
    expect(isBotActor(undefined)).toBe(false);
  });
});

describe("normalizeGitHubWebhook", () => {
  const repo = { full_name: "acme/widgets" };
  const receivedAt = "2026-12-26T16:00:00.000Z";
  const sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";

  const fixtures: readonly { readonly event: string; readonly payload: Record<string, unknown> }[] = [
    {
      event: "check_run",
      payload: {
        action: "completed",
        repository: repo,
        sender: { login: "github-actions[bot]", type: "Bot" },
        check_run: {
          id: 501,
          name: "test",
          head_sha: sha,
          status: "completed",
          conclusion: "success",
          started_at: "2026-12-26T15:55:00Z",
          completed_at: "2026-12-26T15:59:00Z",
          updated_at: "2026-12-26T15:59:00Z",
          html_url: "https://github.com/acme/widgets/actions/runs/9001/job/501",
          run_attempt: 1,
          app: { slug: "github-actions" },
          check_suite: { id: 88, pull_requests: [{ number: 42 }] },
        },
      },
    },
    {
      event: "check_suite",
      payload: {
        action: "completed",
        repository: repo,
        sender: { login: "octocat", type: "User" },
        check_suite: {
          id: 88,
          head_sha: sha,
          status: "completed",
          conclusion: "success",
          updated_at: "2026-12-26T15:59:00Z",
          pull_requests: [{ number: 42 }],
        },
      },
    },
    {
      event: "workflow_run",
      payload: {
        action: "completed",
        repository: repo,
        sender: { login: "github-actions[bot]", type: "Bot" },
        workflow_run: {
          id: 9001,
          workflow_id: 77,
          name: "CI",
          event: "pull_request",
          head_sha: sha,
          head_branch: "feat/test",
          status: "completed",
          conclusion: "success",
          created_at: "2026-12-26T15:54:00Z",
          updated_at: "2026-12-26T15:59:00Z",
          run_started_at: "2026-12-26T15:54:10Z",
          run_attempt: 1,
          pull_requests: [{ number: 42 }],
          jobs: [{ id: 1, name: "test", status: "completed", conclusion: "success" }],
        },
      },
    },
    {
      event: "status",
      payload: {
        repository: repo,
        sender: { login: "ci-bot[bot]", type: "Bot" },
        sha,
        context: "deploy/preview",
        state: "success",
        target_url: "https://ci.example.test/build/1",
        updated_at: "2026-12-26T15:59:00Z",
      },
    },
    {
      event: "pull_request",
      payload: {
        action: "opened",
        repository: repo,
        sender: { login: "octocat", type: "User" },
        pull_request: {
          number: 42,
          state: "open",
          draft: false,
          merged: false,
          mergeable: true,
          mergeable_state: "clean",
          head: { sha, ref: "feat/test" },
          base: { ref: "main" },
          labels: [{ name: "enhancement" }],
          body: "<!-- pr-meta:1 --> SECRET_BODY_TEXT ghu_secretvalue",
          updated_at: "2026-12-26T15:58:00Z",
          html_url: "https://github.com/acme/widgets/pull/42",
        },
      },
    },
    {
      event: "pull_request_review",
      payload: {
        action: "submitted",
        repository: repo,
        pull_request: { number: 42, head: { sha } },
        review: {
          id: 701,
          state: "approved",
          user: { login: "github-actions[bot]", type: "Bot" },
          commit_id: sha,
          submitted_at: "2026-12-26T15:58:00Z",
          body: "<!-- bot:reviewer --> PRIVATE_REVIEW_PROSE ghp_secretvalue",
          html_url: "https://github.com/acme/widgets/pull/42#pullrequestreview-701",
        },
      },
    },
    {
      event: "pull_request_review_comment",
      payload: {
        action: "created",
        repository: repo,
        pull_request: { number: 42, head: { sha } },
        comment: {
          id: 801,
          user: { login: "reviewer", type: "User" },
          created_at: "2026-12-26T15:58:00Z",
          updated_at: "2026-12-26T15:59:00Z",
          diff_hunk: "@@ -1,3 +1,4 @@ const leakedSource = 123;",
          patch: "+const secretPatch = true;",
          body: "<!-- inline-note --> PRIVATE_INLINE_COMMENT wfg_secretvalue",
          html_url: "https://github.com/acme/widgets/pull/42#discussion_r801",
        },
      },
    },
    {
      event: "pull_request_review_thread",
      payload: {
        action: "resolved",
        repository: repo,
        sender: { login: "octocat", type: "User" },
        pull_request: { number: 42, head: { sha } },
        thread: {
          node_id: "PRRT_001",
          is_resolved: true,
          updated_at: "2026-12-26T15:59:00Z",
        },
      },
    },
    {
      event: "issues",
      payload: {
        action: "assigned",
        repository: repo,
        sender: { login: "triage-bot[bot]", type: "Bot" },
        label: { name: "bug" },
        assignee: { login: "alice", type: "User" },
        issue: {
          number: 77,
          state: "open",
          labels: [{ name: "bug" }, { name: "needs-triage" }],
          assignees: [{ login: "alice", type: "User" }],
          body: "<!-- triage-marker --> PRIVATE_ISSUE_BODY ghu_secretvalue",
          updated_at: "2026-12-26T15:59:00Z",
          html_url: "https://github.com/acme/widgets/issues/77",
        },
      },
    },
    {
      event: "issue_comment",
      payload: {
        action: "edited",
        repository: repo,
        issue: {
          number: 42,
          pull_request: { url: "https://github.com/acme/widgets/pull/42" },
        },
        comment: {
          id: 901,
          user: { login: "github-actions[bot]", type: "Bot" },
          created_at: "2026-12-26T15:55:00Z",
          updated_at: "2026-12-26T15:59:30Z",
          body: "<!-- coverage-report --> SECRET_ISSUE_COMMENT ghs_secretvalue",
          html_url: "https://github.com/acme/widgets/pull/42#issuecomment-901",
        },
      },
    },
    {
      event: "merge_group",
      payload: {
        action: "destroyed",
        reason: "merged",
        repository: repo,
        merge_group: { head_sha: sha, base_ref: "refs/heads/main" },
      },
    },
    {
      event: "deployment_status",
      payload: {
        action: "created",
        repository: repo,
        deployment: { id: 301, environment: "production", sha, ref: "main" },
        deployment_status: {
          state: "success",
          environment: "production",
          updated_at: "2026-12-26T15:59:00Z",
          target_url: "https://deploy.example.test/301",
        },
      },
    },
    {
      event: "deployment_protection_rule",
      payload: {
        action: "requested",
        repository: repo,
        environment: "production",
        deployment: { id: 302, sha },
        deployment_callback_url: "https://deploy.example.test/callback/302",
        pull_requests: [{ number: 42 }],
      },
    },
    {
      event: "release",
      payload: {
        action: "published",
        repository: repo,
        release: {
          id: 401,
          tag_name: "v1.2.3",
          draft: false,
          prerelease: false,
          published_at: "2026-12-26T15:59:00Z",
          updated_at: "2026-12-26T15:59:00Z",
          body: "PRIVATE_RELEASE_NOTES github_pat_secretvalue",
          html_url: "https://github.com/acme/widgets/releases/tag/v1.2.3",
        },
      },
    },
    {
      event: "repository_advisory",
      payload: {
        action: "published",
        repository: repo,
        repository_advisory: {
          ghsa_id: "GHSA-0000-0000-0001",
          severity: "high",
          state: "published",
          published_at: "2026-12-26T15:59:00Z",
          updated_at: "2026-12-26T15:59:00Z",
          description: "PRIVATE_ADVISORY_DESCRIPTION",
          html_url: "https://github.com/acme/widgets/security/advisories/GHSA-0000-0000-0001",
        },
      },
    },
  ];

  it("normalizes all 15 supported GitHub webhook events without retaining source code or tokens", () => {
    expect(fixtures.length).toBe(SUPPORTED_WEBHOOK_EVENTS.length);
    for (let i = 0; i < fixtures.length; i += 1) {
      const fixture = fixtures[i];
      if (fixture === undefined) {
        continue;
      }
      const result = normalizeGitHubWebhook({
        deliveryId: `del_${i + 1}`,
        event: fixture.event,
        payload: fixture.payload,
        receivedAt,
        seq: i + 1,
      });
      expect(result.ok, `expected ok for event ${fixture.event}`).toBe(true);
      if (!result.ok) {
        continue;
      }
      const schemaCheck = NormalizedWebhookEventSchema.safeParse(result.record);
      expect(schemaCheck.success, `schema check failed for ${fixture.event}`).toBe(true);

      const serialized = JSON.stringify(result.record);
      expect(serialized).not.toContain("leakedSource");
      expect(serialized).not.toContain("secretPatch");
      expect(serialized).not.toContain("SECRET_BODY_TEXT");
      expect(serialized).not.toContain("PRIVATE_REVIEW_PROSE");
      expect(serialized).not.toContain("PRIVATE_INLINE_COMMENT");
      expect(serialized).not.toContain("SECRET_ISSUE_COMMENT");
      expect(serialized).not.toContain("PRIVATE_RELEASE_NOTES");
      expect(serialized).not.toContain("PRIVATE_ADVISORY_DESCRIPTION");
      expect(serialized).not.toContain("ghu_");
      expect(serialized).not.toContain("ghp_");
      expect(serialized).not.toContain("ghs_");
      expect(serialized).not.toContain("github_pat_");
      expect(serialized).not.toContain("wfg_");

      if (fixture.event === "check_run" && result.record.detail.event === "check_run") {
        expect(result.record.detail.workflowRunId).toBe(9001);
        expect(result.record.detail.checkSuiteId).toBe(88);
      }
      if (fixture.event === "pull_request_review" && result.record.detail.event === "pull_request_review") {
        expect(result.record.event.actorIsBot).toBe(true);
        expect(result.record.event.marker).toBe("bot:reviewer");
        expect(result.record.detail.markers).toEqual(["bot:reviewer"]);
      }
      if (fixture.event === "issue_comment" && result.record.detail.event === "issue_comment") {
        expect(result.record.detail.isPrComment).toBe(true);
        expect(result.record.event.prNumbers).toEqual([42]);
        expect(result.record.detail.markers).toEqual(["coverage-report"]);
      }
    }
  });

  it("handles unsupported events and malformed payloads cleanly without throwing", () => {
    const unsupported = normalizeGitHubWebhook({
      deliveryId: "del-u",
      event: "star",
      payload: {},
      receivedAt,
    });
    expect(unsupported.ok ? "" : unsupported.code).toBe("UNSUPPORTED_EVENT");

    const invalid = normalizeGitHubWebhook({
      deliveryId: "del-i",
      event: "check_run",
      payload: { repository: { full_name: "acme/widgets" } },
      receivedAt,
    });
    expect(invalid.ok ? "" : invalid.code).toBe("INVALID_PAYLOAD");
  });

  it("scrubs tokens across metadata, rejects unsafe URLs, validates deliveryId/seq, separates checkSuiteId, and defaults dequeued reason", () => {
    const badDelivery = normalizeGitHubWebhook({
      deliveryId: "del-1, del-2",
      event: "status",
      payload: {},
      receivedAt,
    });
    expect(badDelivery.ok ? "" : badDelivery.code).toBe("INVALID_PAYLOAD");

    const badSeq = normalizeGitHubWebhook({
      deliveryId: "del-seq",
      event: "status",
      payload: {},
      receivedAt,
      seq: -2,
    });
    expect(badSeq.ok ? "" : badSeq.code).toBe("INVALID_PAYLOAD");

    const badEventEcho = normalizeGitHubWebhook({
      deliveryId: "del-echo",
      event: "secret_custom_value",
      payload: {},
      receivedAt,
    });
    expect(badEventEcho.ok).toBe(false);
    if (!badEventEcho.ok) {
      expect(badEventEcho.message).not.toContain("secret_custom_value");
    }

    const noUrlCheckRun = normalizeGitHubWebhook({
      deliveryId: "del-suite-only",
      event: "check_run",
      payload: {
        action: "completed",
        repository: repo,
        check_run: {
          id: 999,
          name: "Bearer supersecret",
          head_sha: sha,
          status: "completed",
          conclusion: "success",
          html_url: "https://user:pass@example.test/runs/999",
          check_suite: { id: 444 },
          updated_at: receivedAt,
        },
      },
      receivedAt,
    });
    expect(noUrlCheckRun.ok).toBe(true);
    if (noUrlCheckRun.ok && noUrlCheckRun.record.detail.event === "check_run") {
      expect(noUrlCheckRun.record.detail.workflowRunId).toBeUndefined();
      expect(noUrlCheckRun.record.detail.checkSuiteId).toBe(444);
      expect(noUrlCheckRun.record.detail.name).toBe("[redacted]");
      expect(noUrlCheckRun.record.detail.url).toBeUndefined();
    }

    const scrubbedPr = normalizeGitHubWebhook({
      deliveryId: "del-pr-scrub",
      event: "pull_request",
      payload: {
        action: "dequeued",
        repository: repo,
        pull_request: {
          number: 42,
          state: "open",
          draft: false,
          merged: false,
          mergeable: true,
          head: { sha },
          base: { ref: "https://x:y@host.test/repo" },
          labels: [{ name: "safe" }, { name: "x-access-token:abc" }],
          html_url: "https://example.test/pr/42?t=ghp%5Fsecret",
          updated_at: receivedAt,
        },
      },
      receivedAt,
    });
    expect(scrubbedPr.ok).toBe(true);
    if (scrubbedPr.ok && scrubbedPr.record.detail.event === "pull_request") {
      expect(scrubbedPr.record.detail.labels).toEqual(["safe"]);
      expect(scrubbedPr.record.detail.baseRef).toBe("[redacted]");
      expect(scrubbedPr.record.detail.url).toBeUndefined();
      expect(scrubbedPr.record.detail.mergeQueueRemovalReason).toBe("removed_from_merge_queue");
    }

    const jsUrlStatus = normalizeGitHubWebhook({
      deliveryId: "del-js-url",
      event: "status",
      payload: {
        repository: repo,
        sha,
        context: "basic abc123",
        state: "success",
        target_url: "javascript:alert(1)",
        updated_at: receivedAt,
      },
      receivedAt,
    });
    expect(jsUrlStatus.ok).toBe(true);
    if (jsUrlStatus.ok && jsUrlStatus.record.detail.event === "status") {
      expect(jsUrlStatus.record.detail.context).toBe("[redacted]");
      expect(jsUrlStatus.record.detail.targetUrl).toBeUndefined();
    }

    const scrubbedAdvisory = normalizeGitHubWebhook({
      deliveryId: "del-adv-scrub",
      event: "repository_advisory",
      payload: {
        action: "Bearer tok123",
        repository: repo,
        repository_advisory: {
          ghsa_id: "ghp_secretid",
          severity: "basic secret",
          state: "wfg_secretstate",
          updated_at: receivedAt,
        },
      },
      receivedAt,
    });
    expect(scrubbedAdvisory.ok).toBe(true);
    if (scrubbedAdvisory.ok && scrubbedAdvisory.record.detail.event === "repository_advisory") {
      expect(scrubbedAdvisory.record.event.action).toBe("[redacted]");
      expect(scrubbedAdvisory.record.detail.ghsaId).toBe("[redacted]");
      expect(scrubbedAdvisory.record.detail.severity).toBe("[redacted]");
      expect(scrubbedAdvisory.record.detail.state).toBe("[redacted]");
    }

    const scrubbedRunFields = normalizeGitHubWebhook({
      deliveryId: "del-wf-scrub",
      event: "workflow_run",
      payload: {
        action: "completed",
        repository: repo,
        workflow_run: {
          id: 777,
          name: "CI",
          event: "x-access-token:abc",
          head_sha: sha,
          status: "completed",
          conclusion: "ghs_secretconclusion",
          created_at: receivedAt,
          updated_at: receivedAt,
          run_attempt: 1,
          jobs: [{ name: "job", conclusion: "github_pat_jobsecret" }],
        },
      },
      receivedAt,
    });
    expect(scrubbedRunFields.ok).toBe(true);
    if (scrubbedRunFields.ok && scrubbedRunFields.record.detail.event === "workflow_run") {
      expect(scrubbedRunFields.record.detail.triggerEvent).toBe("[redacted]");
      expect(scrubbedRunFields.record.detail.conclusion).toBe("[redacted]");
      expect(scrubbedRunFields.record.detail.jobs[0]?.conclusion).toBe("[redacted]");
    }
  });

  it("accepts nullable label, assignee, and assignees on issues webhooks", () => {
    const res = normalizeGitHubWebhook({
      deliveryId: "del-issues-nulls",
      event: "issues",
      payload: {
        action: "edited",
        repository: repo,
        label: null,
        assignee: null,
        issue: {
          number: 99,
          state: "open",
          labels: [],
          assignees: null,
          updated_at: receivedAt,
        },
      },
      receivedAt,
    });
    expect(res.ok).toBe(true);
    if (res.ok && res.record.detail.event === "issues") {
      expect(res.record.detail.eventLabel).toBeUndefined();
      expect(res.record.detail.eventAssignee).toBeUndefined();
      expect(res.record.detail.assignees).toEqual([]);
      expect(res.record.event.prNumbers).toEqual([]);
    }
  });
});
