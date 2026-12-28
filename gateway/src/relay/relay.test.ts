import { describe, expect, it, vi } from "vitest";
import { InMemoryRepoHubSqlAdapter } from "../do/ring-buffer.js";
import {
  DEFAULT_RELAY_TIMEOUT_MS,
  InMemoryRelayQuotaStore,
  OfficialAppRelay,
  RELAY_SIGNATURE_HEADER,
  RELAY_TIMESTAMP_HEADER,
  RelayCircuitBreaker,
  SqlRelayQuotaStore,
  generateChallengeToken,
  getUtcMonthKey,
  signRelayPayload,
  ssrfGuardedFetch,
  validateRelayUrl,
  verifyDomainOwnership,
  verifyRelayPayload,
} from "./index.js";

describe("validateRelayUrl SSRF guard", () => {
  it("allows clean public https URLs and strips trailing dot from normalized output URL", () => {
    const clean = validateRelayUrl("https://hooks.example.org/webhooks/github");
    expect(clean.ok).toBe(true);

    const explicitPort = validateRelayUrl("https://hooks.example.org:443/webhooks/github");
    expect(explicitPort.ok).toBe(true);

    const trailingDot = validateRelayUrl("https://hooks.example.org./webhooks/github");
    expect(trailingDot.ok).toBe(true);
    if (trailingDot.ok) {
      expect(trailingDot.hostname).toBe("hooks.example.org");
      expect(trailingDot.url.hostname).toBe("hooks.example.org");
    }
  });

  it("blocks non-https protocols, malformed authorities, non-443 ports, credentials, and traversal tricks", () => {
    const expectedReasons: readonly (readonly [string, string])[] = [
      ["http://hooks.example.org/webhooks/github", "invalid_protocol"],
      ["ftp://hooks.example.org/webhooks/github", "invalid_protocol"],
      ["https:hooks.example.org:0443/webhooks/github", "invalid_url"],
      ["https:///hooks.example.org:0443/webhooks/github", "invalid_url"],
      ["https://hooks.example.org:8443/webhooks/github", "invalid_port"],
      ["https://hooks.example.org:80/webhooks/github", "invalid_port"],
      ["https://hooks.example.org:0443/webhooks/github", "invalid_port"],
      ["https://user:pass@hooks.example.org/webhooks/github", "credentials_forbidden"],
      ["https://@hooks.example.org/webhooks/github", "credentials_forbidden"],
      ["https://:@hooks.example.org/webhooks/github", "credentials_forbidden"],
      ["https://hooks.example.org/a/../b", "path_traversal"],
      ["https://hooks.example.org/%2e%2e/secret", "path_traversal"],
      ["https://hooks.example.org/%252e%252e/secret", "path_traversal"],
      ["https://hooks.example.org/a%00b", "path_traversal"],
      ["https://hooks.example.org/a%2fb", "path_traversal"],
      ["https://hooks.example.org/a%5cb", "path_traversal"],
      ["https://hooks.example.org/a\\b", "path_traversal"],
      ["https://hooks.example.org/./hook", "path_traversal"],
    ];
    for (const [candidate, reason] of expectedReasons) {
      const result = validateRelayUrl(candidate);
      expect(result.ok, `expected blocked: ${candidate}`).toBe(false);
      if (!result.ok) {
        expect(result.reason, `reason for ${candidate}`).toBe(reason);
      }
    }
  });

  it("blocks self-zone, bare single-label hostnames, and internal hostnames case-insensitively", () => {
    const expectedReasons: readonly (readonly [string, string])[] = [
      ["https://waitforgit.dev/webhooks/github", "blocked_zone"],
      ["https://sub.waitforgit.dev/webhooks/github", "blocked_zone"],
      ["https://WAITFORGIT.DEV./webhooks/github", "blocked_zone"],
      ["https://localhost/webhooks/github", "internal_hostname"],
      ["https://api.localhost/webhooks/github", "internal_hostname"],
      ["https://service.local/webhooks/github", "internal_hostname"],
      ["https://db.internal/webhooks/github", "internal_hostname"],
      ["https://metadata.google.internal/computeMetadata/v1/", "internal_hostname"],
      ["https://metadata.goog/", "internal_hostname"],
      ["https://metadata/", "internal_hostname"],
      ["https://instance-data/", "internal_hostname"],
      ["https://kubernetes/", "internal_hostname"],
    ];
    for (const [candidate, reason] of expectedReasons) {
      const result = validateRelayUrl(candidate);
      expect(result.ok, `expected blocked: ${candidate}`).toBe(false);
      if (!result.ok) {
        expect(result.reason, `reason for ${candidate}`).toBe(reason);
      }
    }
  });

  it("blocks private, loopback, metadata, Azure WireServer, 6to4 anycast, CGNAT, NAT64, IPv4-translated, site-local, and shared Worker CIDRs", () => {
    const blockedIps = [
      "https://127.0.0.1/",
      "https://127.1/",
      "https://0x7f000001/",
      "https://0177.0.0.1/",
      "https://2130706433/",
      "https://0.0.0.0/",
      "https://10.0.0.1/",
      "https://172.16.0.1/",
      "https://192.168.1.1/",
      "https://168.63.129.16/",
      "https://169.254.1.1/",
      "https://169.254.169.254/latest/meta-data/",
      "https://192.88.99.1/",
      "https://100.64.0.1/",
      "https://224.0.0.1/",
      "https://240.0.0.1/",
      "https://[::1]/",
      "https://[::]/",
      "https://[fe80::1]/",
      "https://[fec0::1]/",
      "https://[fd00:ec2::254]/",
      "https://[::ffff:127.0.0.1]/",
      "https://[::ffff:169.254.169.254]/",
      "https://[::ffff:7f00:1]/",
      "https://[::ffff:0:10.0.0.1]/",
      "https://[64:ff9b::10.0.0.1]/",
      "https://[2001:2::1]/",
      "https://[2001:10::1]/",
      "https://[2001:20::1]/",
      "https://[3fff::1]/",
      "https://[2a06:98c0::1]/",
      "https://[2a06:98c7:ffff::1]/",
    ];
    for (const candidate of blockedIps) {
      const result = validateRelayUrl(candidate);
      expect(result.ok, `expected blocked: ${candidate}`).toBe(false);
      if (!result.ok) {
        expect(result.reason, `reason for ${candidate}`).toBe("blocked_ip");
      }
    }

    const zoneResult = validateRelayUrl("https://[fe80::1%25eth0]/");
    expect(zoneResult.ok).toBe(false);
    if (!zoneResult.ok) {
      expect(zoneResult.reason).toBe("path_traversal");
    }
  });

  it("enforces redirect: manual, cancels 3xx and opaqueredirect bodies, validates timeoutMs, and enforces timeout", async () => {
    const cancelSpy = vi.fn(async () => undefined);
    const redirectFetch = vi.fn<typeof fetch>(async (_input, init) => {
      expect(init?.redirect).toBe("manual");
      const stream = new ReadableStream<Uint8Array>({
        cancel: cancelSpy,
      });
      return new Response(stream, {
        status: 302,
        headers: { Location: "https://169.254.169.254/latest/meta-data/" },
      });
    });

    const redirectResult = await ssrfGuardedFetch(
      "https://hooks.example.org/webhooks/github",
      { method: "POST" },
      redirectFetch,
    );
    expect(redirectResult.ok).toBe(false);
    if (!redirectResult.ok) {
      expect(redirectResult.reason).toBe("redirect_blocked");
    }
    expect(cancelSpy).toHaveBeenCalledTimes(1);

    const badTimeout = await ssrfGuardedFetch(
      "https://hooks.example.org/webhooks/github",
      { method: "POST" },
      redirectFetch,
      { timeoutMs: Number.NaN },
    );
    expect(badTimeout).toMatchObject({ ok: false, reason: "invalid_timeout" });

    vi.useFakeTimers();
    try {
      const slowFetch = vi.fn<typeof fetch>(async (_input, init) => {
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(new Error("aborted"));
          });
        });
      });

      const timeoutPromise = ssrfGuardedFetch(
        "https://hooks.example.org/webhooks/github",
        { method: "POST" },
        slowFetch,
        { timeoutMs: 25 },
      );
      await vi.advanceTimersByTimeAsync(30);
      const timeoutResult = await timeoutPromise;
      expect(timeoutResult.ok).toBe(false);
      if (!timeoutResult.ok) {
        expect(timeoutResult.reason).toBe("timeout");
      }
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("Domain ownership verification challenge", () => {
  it("verifies matching token, rejects mismatch, redirects, non-200, oversized body, slowloris body timeout, invalid limits, and SSRF targets", async () => {
    const token = generateChallengeToken();
    expect(token.startsWith("wfg-challenge-")).toBe(true);

    const okFetch = vi.fn<typeof fetch>(async (url) => {
      expect(String(url)).toBe("https://hooks.example.org/.well-known/wfg-challenge");
      return new Response(`  ${token}\n`, { status: 200 });
    });
    const okResult = await verifyDomainOwnership({
      targetUrl: "https://hooks.example.org/webhooks/github",
      expectedToken: token,
      fetchImpl: okFetch,
    });
    expect(okResult.verified).toBe(true);

    const badLimit = await verifyDomainOwnership({
      targetUrl: "https://hooks.example.org/webhooks/github",
      expectedToken: token,
      maxBodyBytes: 0,
      fetchImpl: okFetch,
    });
    expect(badLimit).toMatchObject({ verified: false, reason: "invalid_limit" });

    const mismatchFetch = vi.fn<typeof fetch>(async () => new Response("wrong", { status: 200 }));
    const mismatchResult = await verifyDomainOwnership({
      targetUrl: "https://hooks.example.org/webhooks/github",
      expectedToken: token,
      fetchImpl: mismatchFetch,
    });
    expect(mismatchResult).toMatchObject({ verified: false, reason: "token_mismatch" });

    const redirectFetch = vi.fn<typeof fetch>(
      async () =>
        new Response(null, { status: 301, headers: { Location: "https://other.example/" } }),
    );
    const redirectResult = await verifyDomainOwnership({
      targetUrl: "https://hooks.example.org/webhooks/github",
      expectedToken: token,
      fetchImpl: redirectFetch,
    });
    expect(redirectResult).toMatchObject({ verified: false, reason: "redirect_blocked" });

    const non200Cancel = vi.fn(async () => undefined);
    const statusFetch = vi.fn<typeof fetch>(
      async () => new Response(new ReadableStream({ cancel: non200Cancel }), { status: 404 }),
    );
    const statusResult = await verifyDomainOwnership({
      targetUrl: "https://hooks.example.org/webhooks/github",
      expectedToken: token,
      fetchImpl: statusFetch,
    });
    expect(statusResult).toMatchObject({ verified: false, reason: "non_200_status" });
    expect(non200Cancel).toHaveBeenCalledTimes(1);

    const bigFetch = vi.fn<typeof fetch>(
      async () => new Response("x".repeat(5000), { status: 200 }),
    );
    const bigResult = await verifyDomainOwnership({
      targetUrl: "https://hooks.example.org/webhooks/github",
      expectedToken: token,
      fetchImpl: bigFetch,
      maxBodyBytes: 4096,
    });
    expect(bigResult).toMatchObject({ verified: false, reason: "body_too_large" });

    // Slowloris: headers arrive immediately, body stalls past deadline.
    vi.useFakeTimers();
    try {
      const slowBodyCancel = vi.fn(async () => undefined);
      const slowBodyFetch = vi.fn<typeof fetch>(async () => {
        const stalled = new ReadableStream<Uint8Array>({
          start() {
            // Never enqueue chunks.
          },
          cancel: slowBodyCancel,
        });
        return new Response(stalled, { status: 200 });
      });
      const slowPromise = verifyDomainOwnership({
        targetUrl: "https://hooks.example.org/webhooks/github",
        expectedToken: token,
        fetchImpl: slowBodyFetch,
        timeoutMs: 50,
      });
      await vi.advanceTimersByTimeAsync(60);
      const slowResult = await slowPromise;
      expect(slowResult).toMatchObject({ verified: false, reason: "timeout" });
      expect(slowBodyCancel).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }

    const neverCalledFetch = vi.fn<typeof fetch>(async () => new Response(token, { status: 200 }));
    const ssrfResult = await verifyDomainOwnership({
      targetUrl: "https://169.254.169.254/webhooks/github",
      expectedToken: token,
      fetchImpl: neverCalledFetch,
    });
    expect(ssrfResult.verified).toBe(false);
    expect(neverCalledFetch).not.toHaveBeenCalled();
  });
});

describe("Relay signing, quota meter, circuit breaker, and forwarding", () => {
  it("rejects empty secret, leading-zero timestamps, and invalid skew; preserves raw bytes and verifies HMAC", async () => {
    const rawBytes = new TextEncoder().encode('  { "weird" :  "spacing — ✓" }\n\r\t');
    const secret = "relay-signing-secret-value";
    const nowMs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const quotaStore = new InMemoryRelayQuotaStore();
    const circuitBreaker = new RelayCircuitBreaker();

    await expect(signRelayPayload(rawBytes, "", 100)).rejects.toThrow(/non-empty/);

    const badSecretVerify = await verifyRelayPayload({
      payload: rawBytes,
      secret: "",
      timestampHeader: "100",
      signatureHeader: "sha256=deadbeef",
      nowMs,
    });
    expect(badSecretVerify).toEqual({ ok: false, reason: "invalid_secret" });

    const leadingZero = await verifyRelayPayload({
      payload: rawBytes,
      secret,
      timestampHeader: "0123",
      signatureHeader: "sha256=deadbeef",
      nowMs,
    });
    expect(leadingZero).toEqual({ ok: false, reason: "invalid_timestamp" });

    const badSkew = await verifyRelayPayload({
      payload: rawBytes,
      secret,
      timestampHeader: String(Math.floor(nowMs / 1000)),
      signatureHeader: "sha256=deadbeef",
      nowMs,
      maxSkewSeconds: Number.NaN,
    });
    expect(badSkew).toEqual({ ok: false, reason: "invalid_skew" });

    const captured: { bytes: Uint8Array | null; headers: Headers | null } = {
      bytes: null,
      headers: null,
    };

    const fetchImpl = vi.fn<typeof fetch>(async (_input, init) => {
      captured.headers = new Headers(init?.headers);
      if (init?.body instanceof Uint8Array) {
        captured.bytes = new Uint8Array(init.body);
      } else if (init?.body instanceof ArrayBuffer) {
        captured.bytes = new Uint8Array(init.body);
      }
      return new Response("accepted", { status: 202 });
    });

    const relay = new OfficialAppRelay({ quotaStore, circuitBreaker, fetchImpl });

    // Empty secret must fail BEFORE consuming quota.
    const emptySecretRes = await relay.forward({
      targetId: "tenant-1",
      targetUrl: "https://hooks.example.org/webhooks/github",
      domainVerified: true,
      monthlyLimit: 1,
      rawBody: rawBytes,
      relaySecret: "",
      nowMs,
    });
    expect(emptySecretRes).toMatchObject({ ok: false, status: "invalid_config" });
    expect(quotaStore.getUsage("tenant-1", nowMs).used).toBe(0);

    // Mismatched verifiedHost must fail BEFORE consuming quota.
    const wrongHostRes = await relay.forward({
      targetId: "tenant-1",
      targetUrl: "https://hooks.example.org/webhooks/github",
      domainVerified: true,
      verifiedHost: "other.example.org",
      monthlyLimit: 1,
      rawBody: rawBytes,
      relaySecret: secret,
      nowMs,
    });
    expect(wrongHostRes).toMatchObject({ ok: false, status: "domain_unverified" });
    expect(quotaStore.getUsage("tenant-1", nowMs).used).toBe(0);

    const result = await relay.forward({
      targetId: "tenant-1",
      targetUrl: "https://hooks.example.org/webhooks/github",
      domainVerified: true,
      verifiedHost: "HOOKS.EXAMPLE.ORG.",
      monthlyLimit: 10,
      rawBody: rawBytes,
      relaySecret: secret,
      githubSignature256: "sha256=original-github-hmac",
      githubEvent: "check_run",
      githubDelivery: "del-99",
      contentType: "application/json; charset=utf-8",
      nowMs,
    });

    expect(result.ok).toBe(true);
    expect(captured.bytes).toEqual(rawBytes);
    expect(captured.headers?.get("X-Hub-Signature-256")).toBe("sha256=original-github-hmac");
    expect(captured.headers?.get("X-GitHub-Event")).toBe("check_run");
    expect(captured.headers?.get("X-GitHub-Delivery")).toBe("del-99");

    const verified = await verifyRelayPayload({
      payload: rawBytes,
      secret,
      timestampHeader: captured.headers?.get(RELAY_TIMESTAMP_HEADER),
      signatureHeader: captured.headers?.get(RELAY_SIGNATURE_HEADER),
      nowMs: nowMs + 60_000,
    });
    expect(verified.ok).toBe(true);

    const skewed = await verifyRelayPayload({
      payload: rawBytes,
      secret,
      timestampHeader: captured.headers?.get(RELAY_TIMESTAMP_HEADER),
      signatureHeader: captured.headers?.get(RELAY_SIGNATURE_HEADER),
      nowMs: nowMs + 301_000,
    });
    expect(skewed).toEqual({ ok: false, reason: "replay_skew" });

    const tampered = await signRelayPayload(
      new TextEncoder().encode("other"),
      secret,
      Math.floor(nowMs / 1000),
    );
    const mismatch = await verifyRelayPayload({
      payload: rawBytes,
      secret,
      timestampHeader: tampered.timestamp,
      signatureHeader: tampered.signature,
      nowMs,
    });
    expect(mismatch).toEqual({ ok: false, reason: "signature_mismatch" });
  });

  it("enforces monthly delivery quota, rejects NaN/Infinity limits, and resets on next UTC month", async () => {
    const juneMs = Date.UTC(2026, 5, 30, 23, 59, 0);
    const julyMs = Date.UTC(2026, 6, 1, 0, 0, 0);
    expect(getUtcMonthKey(juneMs).month).toBe("2026-06");
    expect(getUtcMonthKey(julyMs).month).toBe("2026-07");

    const sqlStore = new SqlRelayQuotaStore(new InMemoryRepoHubSqlAdapter());
    expect(sqlStore.consume("t-sql", Number.NaN, juneMs)).toMatchObject({
      allowed: false,
      status: "quota_exceeded",
    });
    expect(sqlStore.consume("t-sql", Number.POSITIVE_INFINITY, juneMs)).toMatchObject({
      allowed: false,
      status: "quota_exceeded",
    });
    expect(sqlStore.consume("t-sql", 2, juneMs)).toMatchObject({
      allowed: true,
      used: 1,
      remaining: 1,
    });
    expect(sqlStore.consume("t-sql", 2, juneMs)).toMatchObject({
      allowed: true,
      used: 2,
      remaining: 0,
    });
    expect(sqlStore.consume("t-sql", 2, juneMs)).toMatchObject({
      allowed: false,
      status: "quota_exceeded",
    });
    expect(sqlStore.consume("t-sql", 2, julyMs)).toMatchObject({
      allowed: true,
      used: 1,
      remaining: 1,
    });

    const memStore = new InMemoryRelayQuotaStore();
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("ok", { status: 200 }));
    const relay = new OfficialAppRelay({
      quotaStore: memStore,
      circuitBreaker: new RelayCircuitBreaker(),
      fetchImpl,
    });

    const payload = new TextEncoder().encode("{}");
    const first = await relay.forward({
      targetId: "t-mem",
      targetUrl: "https://hooks.example.org/webhooks/github",
      domainVerified: true,
      monthlyLimit: 1,
      rawBody: payload,
      relaySecret: "sec",
      nowMs: juneMs,
    });
    const second = await relay.forward({
      targetId: "t-mem",
      targetUrl: "https://hooks.example.org/webhooks/github",
      domainVerified: true,
      monthlyLimit: 1,
      rawBody: payload,
      relaySecret: "sec",
      nowMs: juneMs + 1000,
    });

    expect(first.ok).toBe(true);
    expect(second).toMatchObject({ ok: false, status: "quota_exceeded" });
    expect(fetchImpl).toHaveBeenCalledTimes(1);

    // Past month entry is evicted when consuming in next UTC month.
    expect(memStore.consume("t-mem", 1, julyMs)).toMatchObject({ allowed: true, used: 1 });
    expect(memStore.getUsage("t-mem", juneMs).used).toBe(0);
  });

  it("keeps getState read-only, gates half_open to a single probe, settles on 4xx, and recovers on 2xx", async () => {
    const baseMs = Date.UTC(2026, 5, 1, 12, 0, 0);
    expect(() => new RelayCircuitBreaker({ failureThreshold: 0 })).toThrow();
    expect(() => new RelayCircuitBreaker({ cooldownMs: Number.NaN })).toThrow();

    const circuitBreaker = new RelayCircuitBreaker({
      failureThreshold: 3,
      cooldownMs: 30_000,
      halfOpenProbeTimeoutMs: 10_000,
    });
    const quotaStore = new InMemoryRelayQuotaStore();
    let status = 502;
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("err", { status }));
    const relay = new OfficialAppRelay({ quotaStore, circuitBreaker, fetchImpl });
    const payload = new TextEncoder().encode("{}");

    for (let i = 0; i < 3; i += 1) {
      const res = await relay.forward({
        targetId: "t-cb",
        targetUrl: "https://hooks.example.org/webhooks/github",
        domainVerified: true,
        monthlyLimit: 100,
        rawBody: payload,
        relaySecret: "sec",
        nowMs: baseMs + i * 1000,
      });
      expect(res.ok).toBe(false);
    }

    expect(circuitBreaker.getState("t-cb", baseMs + 5000)).toBe("open");
    // getState past cooldown reports half_open without mutating internal state.
    expect(circuitBreaker.getState("t-cb", baseMs + 35_000)).toBe("half_open");
    expect(circuitBreaker.getState("t-cb", baseMs + 5000)).toBe("open");

    // First check claims single probe; concurrent check is rejected while probe is in flight.
    expect(circuitBreaker.check("t-cb", baseMs + 35_000)).toEqual({ allowed: true });
    expect(circuitBreaker.check("t-cb", baseMs + 36_000).allowed).toBe(false);

    // 4xx settles probe cleanly without leaving circuit wedged.
    circuitBreaker.recordProbeSettled("t-cb");
    expect(circuitBreaker.getState("t-cb", baseMs + 36_000)).toBe("closed");

    // Re-open and confirm 2xx probe via relay closes circuit.
    for (let i = 0; i < 3; i += 1) {
      circuitBreaker.recordFailure("t-cb", baseMs + 40_000 + i * 1000);
    }
    status = 200;
    const probe = await relay.forward({
      targetId: "t-cb",
      targetUrl: "https://hooks.example.org/webhooks/github",
      domainVerified: true,
      monthlyLimit: 100,
      rawBody: payload,
      relaySecret: "sec",
      nowMs: baseMs + 80_000,
    });
    expect(probe.ok).toBe(true);
    expect(circuitBreaker.getState("t-cb", baseMs + 81_000)).toBe("closed");
  });

  it("rejects query strings, fragments, and wildcard loopback DNS suffixes", () => {
    const queryAndFrag = [
      "https://hooks.example.org/webhook?token=abc",
      "https://hooks.example.org/webhook?",
      "https://hooks.example.org/webhook#section",
      "https://hooks.example.org/webhook#",
    ];
    for (const candidate of queryAndFrag) {
      const res = validateRelayUrl(candidate);
      expect(res.ok, candidate).toBe(false);
      if (!res.ok) {
        expect(res.reason).toBe("invalid_url");
      }
    }

    const loopbackDns = [
      "https://nip.io/hook",
      "https://127.0.0.1.nip.io/hook",
      "https://sslip.io/hook",
      "https://169-254-169-254.sslip.io/hook",
      "https://xip.io/hook",
      "https://10.0.0.1.xip.io/hook",
      "https://lvh.me/hook",
      "https://sub.lvh.me/hook",
      "https://localtest.me/hook",
      "https://api.localtest.me/hook",
    ];
    for (const candidate of loopbackDns) {
      const res = validateRelayUrl(candidate);
      expect(res.ok, candidate).toBe(false);
      if (!res.ok) {
        expect(res.reason).toBe("internal_hostname");
      }
    }

    const malformedPercent = validateRelayUrl("https://hooks.example.org/%ZZ%0d%0a");
    expect(malformedPercent.ok).toBe(false);
    if (!malformedPercent.ok) {
      expect(malformedPercent.reason).toBe("path_traversal");
    }
    expect(DEFAULT_RELAY_TIMEOUT_MS).toBe(2_000);
  });
});
