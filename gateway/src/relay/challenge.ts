import {
  DEFAULT_RELAY_TIMEOUT_MS,
  ssrfGuardedFetch,
  validateRelayUrl,
  type SsrfGuardOptions,
  type SsrfRejectionReason,
} from "./ssrf.js";

export const DEFAULT_CHALLENGE_MAX_BODY_BYTES = 4096;
export const CHALLENGE_TOKEN_PREFIX = "wfg-challenge-";
export const CHALLENGE_PATH = "/.well-known/wfg-challenge";
export const WAKEUP_CHALLENGE_TOKEN_PREFIX = "wfg-wakeup-challenge-";
export const WAKEUP_CHALLENGE_PATH = "/.well-known/wfg-wakeup-challenge";

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function generateChallengeToken(): string {
  const randomBytes = new Uint8Array(32);
  crypto.getRandomValues(randomBytes);
  return `${CHALLENGE_TOKEN_PREFIX}${bytesToBase64Url(randomBytes)}`;
}

export function generateWakeupChallengeToken(): string {
  const randomBytes = new Uint8Array(32);
  crypto.getRandomValues(randomBytes);
  return `${WAKEUP_CHALLENGE_TOKEN_PREFIX}${bytesToBase64Url(randomBytes)}`;
}

export function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i += 1) {
    const ba = a[i] ?? 0;
    const bb = b[i] ?? 0;
    diff |= ba ^ bb;
  }
  return diff === 0;
}

export type BuildChallengeUrlResult =
  | { readonly ok: true; readonly url: string; readonly host: string }
  | {
      readonly ok: false;
      readonly reason: SsrfRejectionReason;
      readonly detail: string;
    };

export function buildChallengeUrl(
  targetUrl: string,
  ssrfOptions: SsrfGuardOptions = {},
  challengePath: string = CHALLENGE_PATH,
): BuildChallengeUrlResult {
  const validated = validateRelayUrl(targetUrl, ssrfOptions);
  if (!validated.ok) {
    return validated;
  }
  const challengeUrl = `https://${validated.hostname}${challengePath}`;
  const rechecked = validateRelayUrl(challengeUrl, ssrfOptions);
  if (!rechecked.ok) {
    return rechecked;
  }
  return { ok: true, url: rechecked.url.toString(), host: rechecked.hostname };
}

export interface VerifyDomainOwnershipInput {
  readonly targetUrl: string;
  readonly expectedToken: string;
  readonly challengePath?: string;
  readonly fetchImpl?: typeof fetch;
  readonly maxBodyBytes?: number;
  readonly timeoutMs?: number;
  readonly ssrfOptions?: SsrfGuardOptions;
}

export type VerifyDomainOwnershipResult =
  | { readonly verified: true; readonly host: string; readonly checkedUrl: string }
  | {
      readonly verified: false;
      readonly reason:
        | SsrfRejectionReason
        | "invalid_timeout"
        | "invalid_limit"
        | "redirect_blocked"
        | "timeout"
        | "network_error"
        | "non_200_status"
        | "body_too_large"
        | "token_mismatch"
        | "invalid_token";
      readonly detail: string;
    };

type ReadBodyResult =
  | { readonly ok: true; readonly bytes: Uint8Array }
  | {
      readonly ok: false;
      readonly reason: "body_too_large" | "timeout" | "network_error";
      readonly detail: string;
    };

type DeadlineOutcome<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly timedOut: boolean; readonly error?: unknown };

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
    const wrappedPromise = promise.then(
      (value): DeadlineOutcome<T> => ({ ok: true, value }),
      (error: unknown): DeadlineOutcome<T> => ({ ok: false, timedOut: false, error }),
    );
    return await Promise.race([wrappedPromise, timeoutPromise]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

async function readBodyCapped(
  response: Response,
  maxBodyBytes: number,
  deadlineMs: number,
): Promise<ReadBodyResult> {
  const reader = response.body?.getReader();
  if (!reader) {
    const outcome = await readWithDeadline(
      response.arrayBuffer(),
      deadlineMs,
      () => undefined,
    );
    if (!outcome.ok) {
      return outcome.timedOut
        ? {
            ok: false,
            reason: "timeout",
            detail: "Challenge response body read timed out",
          }
        : {
            ok: false,
            reason: "network_error",
            detail:
              outcome.error instanceof Error
                ? outcome.error.message
                : "Challenge response body read failed",
          };
    }
    const buffer = new Uint8Array(outcome.value);
    if (buffer.byteLength > maxBodyBytes) {
      return {
        ok: false,
        reason: "body_too_large",
        detail: `Challenge response exceeded ${String(maxBodyBytes)} bytes`,
      };
    }
    return { ok: true, bytes: buffer };
  }

  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const outcome = await readWithDeadline(
        reader.read(),
        deadlineMs,
        () => {
          void reader.cancel().catch(() => undefined);
        },
      );
      if (!outcome.ok) {
        return outcome.timedOut
          ? {
              ok: false,
              reason: "timeout",
              detail: "Challenge response body read timed out",
            }
          : {
              ok: false,
              reason: "network_error",
              detail:
                outcome.error instanceof Error
                  ? outcome.error.message
                  : "Challenge response body read failed",
            };
      }
      const next = outcome.value;
      if (next.done) {
        break;
      }
      total += next.value.byteLength;
      if (total > maxBodyBytes) {
        await reader.cancel().catch(() => undefined);
        return {
          ok: false,
          reason: "body_too_large",
          detail: `Challenge response exceeded ${String(maxBodyBytes)} bytes`,
        };
      }
      chunks.push(next.value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: merged };
}

export async function verifyDomainOwnership(
  input: VerifyDomainOwnershipInput,
): Promise<VerifyDomainOwnershipResult> {
  const expected = input.expectedToken.trim();
  if (expected.length === 0) {
    return {
      verified: false,
      reason: "invalid_token",
      detail: "Expected challenge token must be non-empty",
    };
  }

  const maxBodyBytes = input.maxBodyBytes ?? DEFAULT_CHALLENGE_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes <= 0) {
    return {
      verified: false,
      reason: "invalid_limit",
      detail: "Challenge maxBodyBytes must be a positive safe integer",
    };
  }

  const timeoutMs = input.timeoutMs ?? DEFAULT_RELAY_TIMEOUT_MS;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return {
      verified: false,
      reason: "invalid_timeout",
      detail: "Challenge timeoutMs must be a finite positive number",
    };
  }

  const built = buildChallengeUrl(
    input.targetUrl,
    input.ssrfOptions,
    input.challengePath ?? CHALLENGE_PATH,
  );
  if (!built.ok) {
    return { verified: false, reason: built.reason, detail: built.detail };
  }

  const deadlineMs = Date.now() + timeoutMs;
  const fetched = await ssrfGuardedFetch(
    built.url,
    {
      method: "GET",
      headers: { Accept: "text/plain" },
    },
    input.fetchImpl ?? fetch,
    {
      ...(input.ssrfOptions ?? {}),
      timeoutMs,
      deadlineMs,
    },
  );

  if (!fetched.ok) {
    return { verified: false, reason: fetched.reason, detail: fetched.detail };
  }

  if (fetched.response.status !== 200) {
    await fetched.response.body?.cancel().catch(() => undefined);
    return {
      verified: false,
      reason: "non_200_status",
      detail: `Challenge endpoint returned HTTP ${String(fetched.response.status)}`,
    };
  }

  const body = await readBodyCapped(fetched.response, maxBodyBytes, deadlineMs);
  if (!body.ok) {
    return {
      verified: false,
      reason: body.reason,
      detail: body.detail,
    };
  }

  const actualText = new TextDecoder().decode(body.bytes).trim();
  const encoder = new TextEncoder();
  const matched = constantTimeEqualBytes(
    encoder.encode(actualText),
    encoder.encode(expected),
  );

  if (!matched) {
    return {
      verified: false,
      reason: "token_mismatch",
      detail: "Challenge response body did not match expected token",
    };
  }

  return {
    verified: true,
    host: built.host,
    checkedUrl: built.url,
  };
}
