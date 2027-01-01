import {
  WakeupPayloadSchema,
  containsSensitiveToken,
  type InboxItemRecord,
  type WakeupPayload,
} from "@wfg/protocol";
import { PLATFORM_LIMITS } from "../policies/platform-limits.js";
import { constantTimeEqualBytes } from "../relay/challenge.js";
import {
  ssrfGuardedFetch,
  validateRelayUrl,
  type SsrfGuardOptions,
} from "../relay/ssrf.js";

export const WAKEUP_SIGNATURE_HEADER = "X-Wfg-Signature-256";
export const WAKEUP_TIMESTAMP_HEADER = "X-Wfg-Timestamp";
export const WAKEUP_DELIVERY_HEADER = "X-Wfg-Delivery";
export const WAKEUP_AUDIENCE_HEADER = "X-Wfg-Audience";
export const WAKEUP_MAX_ATTEMPTS = 5;
export const WAKEUP_RETRY_BACKOFF_MS: readonly number[] = [
  30_000,
  120_000,
  600_000,
  600_000,
];
export const WAKEUP_MAX_RESPONSE_BYTES = 1024;
export const WAKEUP_DEFAULT_AUDIENCE = "wait-for-git-wakeup";

const utf8Encoder = new TextEncoder();

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    const pair = hex.slice(i * 2, i * 2 + 2);
    out[i] = Number.parseInt(pair, 16);
  }
  return out;
}

function truncateSafe(raw: string, maxLen: number): string {
  const trimmed = raw.trim();
  if (trimmed.length <= maxLen) {
    return trimmed;
  }
  return trimmed.slice(0, maxLen);
}

export function buildWakeupPayload(item: InboxItemRecord): WakeupPayload {
  const rawReason =
    item.verdict.reason !== undefined && item.verdict.reason.trim().length > 0
      ? truncateSafe(item.verdict.reason, 256)
      : item.verdict.verdict;
  const rawCursor =
    item.verdict.cursor !== undefined && item.verdict.cursor.trim().length > 0
      ? truncateSafe(item.verdict.cursor, 128)
      : "seq_0";

  const candidate = {
    version: 1,
    inboxId: item.inboxId,
    waitId: item.waitId,
    ...(item.clientIntentId !== undefined ? { clientIntentId: item.clientIntentId } : {}),
    repo: item.repo,
    verdict: item.verdict.verdict,
    exitCode: item.verdict.exitCode,
    ...(item.verdict.headSha !== undefined ? { headSha: item.verdict.headSha } : {}),
    cursor: rawCursor,
    reason: rawReason,
    ...(item.verdict.decidedBy !== undefined && item.verdict.decidedBy.length > 0
      ? { decidedBy: item.verdict.decidedBy }
      : {}),
    observedAt: new Date(item.createdAtMs).toISOString(),
  };

  const validated = WakeupPayloadSchema.parse(candidate);
  const serialized = JSON.stringify(validated);
  if (containsSensitiveToken(serialized)) {
    throw new Error("Wakeup payload rejected: contains sensitive token");
  }
  return validated;
}

export async function signWakeupPayload(
  rawBodyBytes: Uint8Array,
  secret: string,
  timestampSeconds: number,
): Promise<{ readonly timestamp: string; readonly signature: string }> {
  if (secret.length === 0) {
    throw new Error("Wakeup signing secret must be non-empty");
  }
  if (!Number.isSafeInteger(timestampSeconds) || timestampSeconds < 0) {
    throw new Error("Wakeup timestampSeconds must be a non-negative integer");
  }
  const timestamp = String(timestampSeconds);
  const prefix = utf8Encoder.encode(`${timestamp}.`);
  const message = new Uint8Array(prefix.byteLength + rawBodyBytes.byteLength);
  message.set(prefix, 0);
  message.set(rawBodyBytes, prefix.byteLength);

  const key = await crypto.subtle.importKey(
    "raw",
    utf8Encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sigBuffer = await crypto.subtle.sign("HMAC", key, message);
  const signature = `sha256=${bytesToHex(new Uint8Array(sigBuffer))}`;
  return { timestamp, signature };
}

export async function verifyWakeupPayload(input: {
  readonly rawBodyBytes: Uint8Array;
  readonly secret: string;
  readonly timestampHeader: string;
  readonly signatureHeader: string;
}): Promise<boolean> {
  if (input.secret.length === 0) {
    return false;
  }
  if (!/^\d+$/.test(input.timestampHeader.trim())) {
    return false;
  }
  const sigRaw = input.signatureHeader.trim();
  if (!sigRaw.startsWith("sha256=")) {
    return false;
  }
  const providedBytes = hexToBytes(sigRaw.slice("sha256=".length));
  if (providedBytes === null || providedBytes.byteLength !== 32) {
    return false;
  }
  const timestampSeconds = Number(input.timestampHeader.trim());
  if (!Number.isSafeInteger(timestampSeconds) || timestampSeconds < 0) {
    return false;
  }
  const expected = await signWakeupPayload(
    input.rawBodyBytes,
    input.secret,
    timestampSeconds,
  );
  const expectedBytes = hexToBytes(expected.signature.slice("sha256=".length));
  if (expectedBytes === null) {
    return false;
  }
  return constantTimeEqualBytes(providedBytes, expectedBytes);
}

type DeadlineOutcome<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly timedOut: boolean };

async function readWithDeadline<T>(
  promise: Promise<T>,
  deadlineMs: number,
  onTimeout: () => void,
): Promise<DeadlineOutcome<T>> {
  const remainingMs = deadlineMs - Date.now();
  if (remainingMs <= 0) {
    onTimeout();
    return { ok: false, timedOut: true };
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<DeadlineOutcome<T>>((resolve) => {
    timer = setTimeout(() => {
      onTimeout();
      resolve({ ok: false, timedOut: true });
    }, remainingMs);
  });
  try {
    const wrapped = promise.then(
      (value): DeadlineOutcome<T> => ({ ok: true, value }),
      (): DeadlineOutcome<T> => ({ ok: false, timedOut: false }),
    );
    return await Promise.race([wrapped, timeoutPromise]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

async function drainBoundedResponse(
  response: Response,
  deadlineMs: number,
): Promise<void> {
  const reader = response.body?.getReader();
  if (reader === undefined) {
    await response.body?.cancel().catch(() => undefined);
    return;
  }
  let readBytes = 0;
  try {
    while (readBytes < WAKEUP_MAX_RESPONSE_BYTES) {
      const outcome = await readWithDeadline(
        reader.read(),
        deadlineMs,
        () => {
          void reader.cancel().catch(() => undefined);
        },
      );
      if (!outcome.ok) {
        return;
      }
      if (outcome.value.done) {
        break;
      }
      readBytes += outcome.value.value.byteLength;
    }
    await reader.cancel().catch(() => undefined);
  } catch {
    // Response drain errors must not alter delivery classification.
  } finally {
    reader.releaseLock();
  }
}

export type WakeupDeliveryOutcome =
  | { readonly outcome: "delivered"; readonly httpStatus: number }
  | {
      readonly outcome: "retry";
      readonly reason: string;
      readonly httpStatus?: number;
    }
  | {
      readonly outcome: "quarantine";
      readonly reason: string;
      readonly httpStatus?: number;
    };

export interface DeliverWakeupNotificationInput {
  readonly url: string;
  readonly payload: WakeupPayload;
  readonly signingSecret: string;
  readonly deliveryId: string;
  readonly nowMs: number;
  readonly audience?: string;
  readonly fetchImpl?: typeof fetch;
  readonly ssrfOptions?: SsrfGuardOptions;
  readonly timeoutMs?: number;
}

export async function deliverWakeupNotification(
  input: DeliverWakeupNotificationInput,
): Promise<WakeupDeliveryOutcome> {
  const validatedUrl = validateRelayUrl(input.url, input.ssrfOptions);
  if (!validatedUrl.ok) {
    return {
      outcome: "quarantine",
      reason: `ssrf_blocked:${validatedUrl.reason}`,
    };
  }

  let rawPayload: string;
  try {
    const validatedPayload = WakeupPayloadSchema.parse(input.payload);
    rawPayload = JSON.stringify(validatedPayload);
    if (containsSensitiveToken(rawPayload)) {
      return {
        outcome: "quarantine",
        reason: "sensitive_token_in_payload",
      };
    }
  } catch {
    return {
      outcome: "quarantine",
      reason: "invalid_payload",
    };
  }

  const rawBodyBytes = utf8Encoder.encode(rawPayload);
  const timestampSeconds = Math.floor(input.nowMs / 1000);
  const { timestamp, signature } = await signWakeupPayload(
    rawBodyBytes,
    input.signingSecret,
    timestampSeconds,
  );

  const effectiveTimeoutMs = input.timeoutMs ?? PLATFORM_LIMITS.wakeupFetchTimeoutMs;
  const deadlineMs = Date.now() + effectiveTimeoutMs;

  const fetched = await ssrfGuardedFetch(
    validatedUrl.url.toString(),
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [WAKEUP_SIGNATURE_HEADER]: signature,
        [WAKEUP_TIMESTAMP_HEADER]: timestamp,
        [WAKEUP_DELIVERY_HEADER]: input.deliveryId,
        [WAKEUP_AUDIENCE_HEADER]: input.audience ?? WAKEUP_DEFAULT_AUDIENCE,
      },
      body: rawPayload,
    },
    input.fetchImpl ?? fetch,
    {
      ...(input.ssrfOptions ?? {}),
      timeoutMs: effectiveTimeoutMs,
      deadlineMs,
    },
  );

  if (!fetched.ok) {
    if (fetched.reason === "timeout" || fetched.reason === "network_error") {
      return { outcome: "retry", reason: fetched.reason };
    }
    if (fetched.reason === "redirect_blocked") {
      return {
        outcome: "quarantine",
        reason: "redirect_blocked",
        ...(fetched.status !== undefined ? { httpStatus: fetched.status } : {}),
      };
    }
    return {
      outcome: "quarantine",
      reason: `ssrf_blocked:${fetched.reason}`,
    };
  }

  const status = fetched.response.status;
  await drainBoundedResponse(fetched.response, deadlineMs);

  if (status >= 200 && status < 300) {
    return { outcome: "delivered", httpStatus: status };
  }

  if (status === 408 || status === 429 || status >= 500) {
    return { outcome: "retry", reason: `http_${String(status)}`, httpStatus: status };
  }

  return { outcome: "quarantine", reason: `http_${String(status)}`, httpStatus: status };
}

export function nextWakeupBackoffMs(failedAttemptNumber: number): number | null {
  if (failedAttemptNumber >= WAKEUP_MAX_ATTEMPTS) {
    return null;
  }
  const idx = Math.max(0, Math.min(WAKEUP_RETRY_BACKOFF_MS.length - 1, failedAttemptNumber - 1));
  return WAKEUP_RETRY_BACKOFF_MS[idx] ?? 600_000;
}
