import { constantTimeEqualBytes } from "./challenge.js";
import type { RelayQuotaStore } from "./quota.js";
import {
  DEFAULT_RELAY_TIMEOUT_MS,
  ssrfGuardedFetch,
  validateRelayUrl,
  type SsrfGuardOptions,
  type SsrfRejectionReason,
} from "./ssrf.js";

export const RELAY_TIMESTAMP_HEADER = "X-Wfg-Relay-Timestamp";
export const RELAY_SIGNATURE_HEADER = "X-Wfg-Relay-Signature";
export const DEFAULT_REPLAY_SKEW_SECONDS = 300;
export const DEFAULT_CIRCUIT_FAILURE_THRESHOLD = 5;
export const DEFAULT_CIRCUIT_COOLDOWN_MS = 60 * 1000;
export const DEFAULT_CIRCUIT_PROBE_TIMEOUT_MS = 30 * 1000;
export const DEFAULT_CIRCUIT_MAX_ENTRIES = 4096;

const CANONICAL_EPOCH_REGEX = /^(0|[1-9]\d*)$/;
const utf8Encoder = new TextEncoder();

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.+$/, "");
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    utf8Encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

export async function signRelayPayload(
  payload: Uint8Array,
  secret: string,
  timestampSeconds: number,
): Promise<{ readonly timestamp: string; readonly signature: string }> {
  if (typeof secret !== "string" || secret.length === 0) {
    throw new Error("Relay signing secret must be non-empty");
  }
  if (!Number.isSafeInteger(timestampSeconds) || timestampSeconds < 0) {
    throw new Error("Relay timestamp must be a non-negative integer epoch second");
  }
  const timestamp = String(timestampSeconds);
  const prefix = utf8Encoder.encode(`${timestamp}.`);
  const signedInput = new Uint8Array(prefix.byteLength + payload.byteLength);
  signedInput.set(prefix, 0);
  signedInput.set(payload, prefix.byteLength);

  const key = await importHmacKey(secret);
  const mac = await crypto.subtle.sign("HMAC", key, signedInput);
  return {
    timestamp,
    signature: `sha256=${bytesToHex(new Uint8Array(mac))}`,
  };
}

export interface VerifyRelayPayloadInput {
  readonly payload: Uint8Array;
  readonly secret: string;
  readonly timestampHeader: string | null | undefined;
  readonly signatureHeader: string | null | undefined;
  readonly nowMs?: number;
  readonly maxSkewSeconds?: number;
}

export type VerifyRelayPayloadResult =
  | { readonly ok: true; readonly timestampSeconds: number }
  | {
      readonly ok: false;
      readonly reason:
        | "missing_headers"
        | "invalid_secret"
        | "invalid_skew"
        | "invalid_timestamp"
        | "replay_skew"
        | "signature_mismatch";
    };

export async function verifyRelayPayload(
  input: VerifyRelayPayloadInput,
): Promise<VerifyRelayPayloadResult> {
  if (typeof input.secret !== "string" || input.secret.length === 0) {
    return { ok: false, reason: "invalid_secret" };
  }

  const timestampHeader = input.timestampHeader?.trim();
  const signatureHeader = input.signatureHeader?.trim();
  if (!timestampHeader || !signatureHeader) {
    return { ok: false, reason: "missing_headers" };
  }
  if (!CANONICAL_EPOCH_REGEX.test(timestampHeader)) {
    return { ok: false, reason: "invalid_timestamp" };
  }

  const timestampSeconds = Number(timestampHeader);
  if (!Number.isSafeInteger(timestampSeconds)) {
    return { ok: false, reason: "invalid_timestamp" };
  }

  const maxSkewSeconds = input.maxSkewSeconds ?? DEFAULT_REPLAY_SKEW_SECONDS;
  if (!Number.isFinite(maxSkewSeconds) || maxSkewSeconds < 0) {
    return { ok: false, reason: "invalid_skew" };
  }

  const nowSeconds = Math.floor((input.nowMs ?? Date.now()) / 1000);
  if (Math.abs(nowSeconds - timestampSeconds) > maxSkewSeconds) {
    return { ok: false, reason: "replay_skew" };
  }

  const expected = await signRelayPayload(input.payload, input.secret, timestampSeconds);
  const matched = constantTimeEqualBytes(
    utf8Encoder.encode(signatureHeader),
    utf8Encoder.encode(expected.signature),
  );
  if (!matched) {
    return { ok: false, reason: "signature_mismatch" };
  }

  return { ok: true, timestampSeconds };
}

export type CircuitState = "closed" | "open" | "half_open";

interface CircuitEntry {
  consecutiveFailures: number;
  state: CircuitState;
  openedUntilMs: number;
  probeStartedAtMs: number | null;
  lastUpdatedAtMs: number;
}

export interface RelayCircuitBreakerOptions {
  readonly failureThreshold?: number;
  readonly cooldownMs?: number;
  readonly halfOpenProbeTimeoutMs?: number;
  readonly maxEntries?: number;
}

export class RelayCircuitBreaker {
  private readonly failureThreshold: number;
  private readonly cooldownMs: number;
  private readonly halfOpenProbeTimeoutMs: number;
  private readonly maxEntries: number;
  private readonly entries = new Map<string, CircuitEntry>();

  public constructor(options: RelayCircuitBreakerOptions = {}) {
    const failureThreshold =
      options.failureThreshold ?? DEFAULT_CIRCUIT_FAILURE_THRESHOLD;
    const cooldownMs = options.cooldownMs ?? DEFAULT_CIRCUIT_COOLDOWN_MS;
    const halfOpenProbeTimeoutMs =
      options.halfOpenProbeTimeoutMs ?? DEFAULT_CIRCUIT_PROBE_TIMEOUT_MS;
    const maxEntries = options.maxEntries ?? DEFAULT_CIRCUIT_MAX_ENTRIES;

    if (!Number.isSafeInteger(failureThreshold) || failureThreshold <= 0) {
      throw new Error("RelayCircuitBreaker failureThreshold must be a positive integer");
    }
    if (!Number.isFinite(cooldownMs) || cooldownMs <= 0) {
      throw new Error("RelayCircuitBreaker cooldownMs must be a finite positive number");
    }
    if (!Number.isFinite(halfOpenProbeTimeoutMs) || halfOpenProbeTimeoutMs <= 0) {
      throw new Error(
        "RelayCircuitBreaker halfOpenProbeTimeoutMs must be a finite positive number",
      );
    }
    if (!Number.isSafeInteger(maxEntries) || maxEntries <= 0) {
      throw new Error("RelayCircuitBreaker maxEntries must be a positive integer");
    }

    this.failureThreshold = failureThreshold;
    this.cooldownMs = cooldownMs;
    this.halfOpenProbeTimeoutMs = halfOpenProbeTimeoutMs;
    this.maxEntries = maxEntries;
  }

  public getState(targetId: string, nowMs: number = Date.now()): CircuitState {
    const entry = this.entries.get(targetId);
    if (!entry) {
      return "closed";
    }
    if (entry.state === "open" && nowMs >= entry.openedUntilMs) {
      return "half_open";
    }
    return entry.state;
  }

  public check(
    targetId: string,
    nowMs: number = Date.now(),
  ): { readonly allowed: true } | { readonly allowed: false; readonly retryAfterMs: number } {
    const entry = this.entries.get(targetId);
    if (!entry) {
      return { allowed: true };
    }
    if (entry.state === "open") {
      if (nowMs >= entry.openedUntilMs) {
        entry.state = "half_open";
        entry.probeStartedAtMs = nowMs;
        entry.lastUpdatedAtMs = nowMs;
        return { allowed: true };
      }
      return { allowed: false, retryAfterMs: Math.max(0, entry.openedUntilMs - nowMs) };
    }
    if (entry.state === "half_open") {
      if (
        entry.probeStartedAtMs !== null &&
        nowMs - entry.probeStartedAtMs < this.halfOpenProbeTimeoutMs
      ) {
        return {
          allowed: false,
          retryAfterMs: Math.max(
            0,
            this.halfOpenProbeTimeoutMs - (nowMs - entry.probeStartedAtMs),
          ),
        };
      }
      entry.probeStartedAtMs = nowMs;
      entry.lastUpdatedAtMs = nowMs;
      return { allowed: true };
    }
    return { allowed: true };
  }

  public recordSuccess(targetId: string): void {
    this.entries.delete(targetId);
  }

  public recordProbeSettled(targetId: string): void {
    const entry = this.entries.get(targetId);
    if (entry && entry.state === "half_open") {
      this.entries.delete(targetId);
    }
  }

  public recordFailure(targetId: string, nowMs: number = Date.now()): CircuitState {
    this.pruneEntries(nowMs);
    const existing = this.entries.get(targetId) ?? {
      consecutiveFailures: 0,
      state: "closed",
      openedUntilMs: 0,
      probeStartedAtMs: null,
      lastUpdatedAtMs: nowMs,
    };
    existing.consecutiveFailures += 1;
    existing.lastUpdatedAtMs = nowMs;
    if (
      existing.state === "half_open" ||
      existing.consecutiveFailures >= this.failureThreshold
    ) {
      existing.state = "open";
      existing.openedUntilMs = nowMs + this.cooldownMs;
      existing.probeStartedAtMs = null;
    }
    this.entries.set(targetId, existing);
    return existing.state;
  }

  private pruneEntries(nowMs: number): void {
    if (this.entries.size < this.maxEntries) {
      return;
    }
    const staleThreshold = Math.max(this.cooldownMs, this.halfOpenProbeTimeoutMs) * 4;
    for (const [key, entry] of this.entries.entries()) {
      if (nowMs - entry.lastUpdatedAtMs > staleThreshold) {
        this.entries.delete(key);
      }
    }
    while (this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      this.entries.delete(oldestKey);
    }
  }
}

export interface RelayForwardRequest {
  readonly targetId: string;
  readonly targetUrl: string;
  readonly domainVerified: boolean;
  readonly verifiedHost?: string;
  readonly monthlyLimit: number;
  readonly rawBody: Uint8Array;
  readonly relaySecret: string;
  readonly githubSignature256?: string;
  readonly githubEvent?: string;
  readonly githubDelivery?: string;
  readonly contentType?: string;
  readonly nowMs?: number;
}

export interface RelayDependencies {
  readonly quotaStore: RelayQuotaStore;
  readonly circuitBreaker: RelayCircuitBreaker;
  readonly fetchImpl?: typeof fetch;
  readonly timeoutMs?: number;
  readonly ssrfOptions?: SsrfGuardOptions;
}

export type RelayForwardResult =
  | {
      readonly ok: true;
      readonly status: number;
      readonly targetUrl: string;
      readonly quotaUsed: number;
      readonly quotaRemaining: number;
      readonly relayTimestamp: string;
      readonly relaySignature: string;
    }
  | {
      readonly ok: false;
      readonly status:
        | "ssrf_blocked"
        | "domain_unverified"
        | "invalid_config"
        | "circuit_open"
        | "quota_exceeded"
        | "redirect_blocked"
        | "timeout"
        | "network_error"
        | "upstream_error";
      readonly detail: string;
      readonly reason?: SsrfRejectionReason;
      readonly httpStatus?: number;
      readonly retryAfterMs?: number;
      readonly resetAt?: string;
    };

export async function forwardWebhookRelay(
  request: RelayForwardRequest,
  deps: RelayDependencies,
): Promise<RelayForwardResult> {
  const nowMs = request.nowMs ?? Date.now();

  const validated = validateRelayUrl(request.targetUrl, deps.ssrfOptions);
  if (!validated.ok) {
    return {
      ok: false,
      status: "ssrf_blocked",
      reason: validated.reason,
      detail: validated.detail,
    };
  }

  if (!request.domainVerified) {
    return {
      ok: false,
      status: "domain_unverified",
      detail: "Relay target domain has not passed ownership verification",
    };
  }

  if (
    request.verifiedHost !== undefined &&
    normalizeHost(request.verifiedHost) !== validated.hostname
  ) {
    return {
      ok: false,
      status: "domain_unverified",
      detail: "Relay target host does not match verified domain",
    };
  }

  if (typeof request.relaySecret !== "string" || request.relaySecret.length === 0) {
    return {
      ok: false,
      status: "invalid_config",
      detail: "Relay signing secret must be non-empty",
    };
  }

  let headers: Headers;
  try {
    headers = new Headers();
    headers.set("Content-Type", request.contentType ?? "application/json");
    if (request.githubSignature256 !== undefined) {
      headers.set("X-Hub-Signature-256", request.githubSignature256);
    }
    if (request.githubEvent !== undefined) {
      headers.set("X-GitHub-Event", request.githubEvent);
    }
    if (request.githubDelivery !== undefined) {
      headers.set("X-GitHub-Delivery", request.githubDelivery);
    }
  } catch (error: unknown) {
    return {
      ok: false,
      status: "invalid_config",
      detail:
        error instanceof Error
          ? error.message
          : "Outgoing relay headers failed validation",
    };
  }

  const circuit = deps.circuitBreaker.check(request.targetId, nowMs);
  if (!circuit.allowed) {
    return {
      ok: false,
      status: "circuit_open",
      detail: "Relay target circuit breaker is open",
      retryAfterMs: circuit.retryAfterMs,
    };
  }

  const timestampSeconds = Math.floor(nowMs / 1000);
  const signed = await signRelayPayload(
    request.rawBody,
    request.relaySecret,
    timestampSeconds,
  );
  headers.set(RELAY_TIMESTAMP_HEADER, signed.timestamp);
  headers.set(RELAY_SIGNATURE_HEADER, signed.signature);

  const quota = deps.quotaStore.consume(request.targetId, request.monthlyLimit, nowMs);
  if (!quota.allowed) {
    deps.circuitBreaker.recordProbeSettled(request.targetId);
    return {
      ok: false,
      status: "quota_exceeded",
      detail: `Monthly relay delivery limit of ${String(quota.limit)} reached for ${quota.month}`,
      resetAt: quota.resetAt,
    };
  }

  const bodyCopy = new Uint8Array(request.rawBody);
  const fetched = await ssrfGuardedFetch(
    validated.url.toString(),
    {
      method: "POST",
      headers,
      body: bodyCopy,
    },
    deps.fetchImpl ?? fetch,
    {
      ...(deps.ssrfOptions ?? {}),
      timeoutMs: deps.timeoutMs ?? DEFAULT_RELAY_TIMEOUT_MS,
    },
  );

  if (!fetched.ok) {
    if (
      fetched.reason === "redirect_blocked" ||
      fetched.reason === "timeout" ||
      fetched.reason === "network_error"
    ) {
      deps.circuitBreaker.recordFailure(request.targetId, nowMs);
      return {
        ok: false,
        status: fetched.reason,
        detail: fetched.detail,
        ...(fetched.status !== undefined ? { httpStatus: fetched.status } : {}),
      };
    }
    if (fetched.reason === "invalid_timeout") {
      deps.circuitBreaker.recordProbeSettled(request.targetId);
      return {
        ok: false,
        status: "invalid_config",
        detail: fetched.detail,
      };
    }
    deps.circuitBreaker.recordProbeSettled(request.targetId);
    return {
      ok: false,
      status: "ssrf_blocked",
      reason: fetched.reason,
      detail: fetched.detail,
    };
  }

  const httpStatus = fetched.response.status;
  await fetched.response.body?.cancel().catch(() => undefined);

  if (httpStatus >= 200 && httpStatus < 300) {
    deps.circuitBreaker.recordSuccess(request.targetId);
    return {
      ok: true,
      status: httpStatus,
      targetUrl: fetched.url.toString(),
      quotaUsed: quota.used,
      quotaRemaining: quota.remaining,
      relayTimestamp: signed.timestamp,
      relaySignature: signed.signature,
    };
  }

  if (httpStatus >= 500) {
    deps.circuitBreaker.recordFailure(request.targetId, nowMs);
  } else {
    deps.circuitBreaker.recordProbeSettled(request.targetId);
  }

  return {
    ok: false,
    status: "upstream_error",
    httpStatus,
    detail: `Relay target returned HTTP ${String(httpStatus)}`,
  };
}

export class OfficialAppRelay {
  private readonly deps: RelayDependencies;

  public constructor(deps: RelayDependencies) {
    this.deps = deps;
  }

  public async forward(request: RelayForwardRequest): Promise<RelayForwardResult> {
    return forwardWebhookRelay(request, this.deps);
  }
}
