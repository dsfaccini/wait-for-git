import { PLATFORM_LIMITS } from "../policies/platform-limits.js";

export const DEFAULT_MAX_WEBHOOK_PAYLOAD_BYTES = PLATFORM_LIMITS.maxWebhookPayloadBytes;
const MAX_HEADER_LENGTH = 256;
const SIGNATURE_HEX_PATTERN = /^sha256=([0-9a-fA-F]{64})$/;
const CONTROL_CHAR_PATTERN = /[\u0000-\u001f\u007f]/;
const EVENT_HEADER_PATTERN = /^[a-z0-9_]+$/i;
const DELIVERY_ID_PATTERN = /^[\u0021-\u002b\u002d-\u007e]+$/;

export type WebhookHeaderInput = Headers | Readonly<Record<string, string | undefined>>;

export interface VerifyWebhookOptions {
  readonly secret: string;
  readonly headers: WebhookHeaderInput;
  readonly rawBody: Uint8Array | ArrayBuffer;
  readonly maxPayloadBytes?: number;
}

export type WebhookVerificationFailureCode =
  | "INVALID_MAX_PAYLOAD_BYTES"
  | "PAYLOAD_TOO_LARGE"
  | "DUPLICATE_HEADER"
  | "MISSING_DELIVERY_ID"
  | "MISSING_EVENT"
  | "MISSING_SIGNATURE"
  | "INVALID_SIGNATURE_FORMAT"
  | "INVALID_SECRET"
  | "SIGNATURE_MISMATCH";

export type WebhookVerificationResult =
  | {
      readonly ok: true;
      readonly deliveryId: string;
      readonly event: string;
      readonly payloadBytes: Uint8Array<ArrayBuffer>;
    }
  | {
      readonly ok: false;
      readonly code: WebhookVerificationFailureCode;
      readonly message: string;
    };

type HeaderLookupResult =
  | { readonly ok: true; readonly value: string | undefined }
  | { readonly ok: false; readonly code: "DUPLICATE_HEADER"; readonly message: string };

const textEncoder = new TextEncoder();

function readHeaderCaseInsensitive(
  headers: WebhookHeaderInput,
  name: string,
): HeaderLookupResult {
  if (headers instanceof Headers) {
    return { ok: true, value: headers.get(name) ?? undefined };
  }
  const lowerTarget = name.toLowerCase();
  let found: string | undefined;
  let matchCount = 0;
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lowerTarget && value !== undefined) {
      matchCount += 1;
      if (matchCount > 1) {
        return {
          ok: false,
          code: "DUPLICATE_HEADER",
          message: `Duplicate ${name} header supplied`,
        };
      }
      found = value;
    }
  }
  return { ok: true, value: found };
}

function validateRawHeaderBounds(raw: string | undefined): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (raw.length > MAX_HEADER_LENGTH || CONTROL_CHAR_PATTERN.test(raw)) {
    return undefined;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  return trimmed;
}

function toArrayBufferBytes(input: Uint8Array | ArrayBuffer): Uint8Array<ArrayBuffer> {
  if (input instanceof ArrayBuffer) {
    const copy = new Uint8Array(new ArrayBuffer(input.byteLength));
    copy.set(new Uint8Array(input));
    return copy;
  }
  const copy = new Uint8Array(new ArrayBuffer(input.byteLength));
  copy.set(input);
  return copy;
}

function decodeHexToBytes(hex: string): Uint8Array<ArrayBuffer> | undefined {
  if (hex.length !== 64 || hex.length % 2 !== 0) {
    return undefined;
  }
  const bytes = new Uint8Array(new ArrayBuffer(32));
  for (let i = 0; i < 64; i += 2) {
    const byteText = hex.slice(i, i + 2);
    const parsed = Number.parseInt(byteText, 16);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > 255) {
      return undefined;
    }
    bytes[i / 2] = parsed;
  }
  return bytes;
}

export async function verifyGitHubWebhook(
  options: VerifyWebhookOptions,
): Promise<WebhookVerificationResult> {
  const maxBytes = options.maxPayloadBytes ?? DEFAULT_MAX_WEBHOOK_PAYLOAD_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
    return {
      ok: false,
      code: "INVALID_MAX_PAYLOAD_BYTES",
      message: "maxPayloadBytes must be a positive safe integer",
    };
  }

  if (options.rawBody.byteLength > maxBytes) {
    return {
      ok: false,
      code: "PAYLOAD_TOO_LARGE",
      message: `Webhook payload exceeds maximum allowed size of ${maxBytes} bytes`,
    };
  }

  const deliveryLookup = readHeaderCaseInsensitive(options.headers, "x-github-delivery");
  if (!deliveryLookup.ok) {
    return deliveryLookup;
  }
  const deliveryId = validateRawHeaderBounds(deliveryLookup.value);
  if (deliveryId === undefined || !DELIVERY_ID_PATTERN.test(deliveryId)) {
    return {
      ok: false,
      code: "MISSING_DELIVERY_ID",
      message: "Missing or invalid X-GitHub-Delivery header",
    };
  }

  const eventLookup = readHeaderCaseInsensitive(options.headers, "x-github-event");
  if (!eventLookup.ok) {
    return eventLookup;
  }
  const event = validateRawHeaderBounds(eventLookup.value);
  if (event === undefined || !EVENT_HEADER_PATTERN.test(event)) {
    return {
      ok: false,
      code: "MISSING_EVENT",
      message: "Missing or invalid X-GitHub-Event header",
    };
  }

  const sigLookup = readHeaderCaseInsensitive(options.headers, "x-hub-signature-256");
  if (!sigLookup.ok) {
    return sigLookup;
  }
  const rawSignature = sigLookup.value;
  if (rawSignature === undefined) {
    return {
      ok: false,
      code: "MISSING_SIGNATURE",
      message: "Missing X-Hub-Signature-256 header",
    };
  }
  if (rawSignature.length > MAX_HEADER_LENGTH || CONTROL_CHAR_PATTERN.test(rawSignature)) {
    return {
      ok: false,
      code: "INVALID_SIGNATURE_FORMAT",
      message: "Invalid X-Hub-Signature-256 header",
    };
  }
  const trimmedSignature = rawSignature.trim();
  if (trimmedSignature.length === 0) {
    return {
      ok: false,
      code: "MISSING_SIGNATURE",
      message: "Missing X-Hub-Signature-256 header",
    };
  }

  const match = SIGNATURE_HEX_PATTERN.exec(trimmedSignature);
  const hexDigest = match?.[1];
  if (hexDigest === undefined) {
    return {
      ok: false,
      code: "INVALID_SIGNATURE_FORMAT",
      message: "X-Hub-Signature-256 must start with sha256= followed by 64 hexadecimal characters",
    };
  }

  const signatureBytes = decodeHexToBytes(hexDigest);
  if (signatureBytes === undefined) {
    return {
      ok: false,
      code: "INVALID_SIGNATURE_FORMAT",
      message: "Failed to decode hex digest from X-Hub-Signature-256 header",
    };
  }

  if (options.secret.length === 0) {
    return {
      ok: false,
      code: "INVALID_SECRET",
      message: "Webhook HMAC secret must not be empty",
    };
  }

  const payloadBytes = toArrayBufferBytes(options.rawBody);
  const encodedSecret = textEncoder.encode(options.secret);
  const secretBuffer = new ArrayBuffer(encodedSecret.byteLength);
  const secretBytes = new Uint8Array(secretBuffer);
  secretBytes.set(encodedSecret);

  const key = await crypto.subtle.importKey(
    "raw",
    secretBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"],
  );

  const verified = await crypto.subtle.verify("HMAC", key, signatureBytes, payloadBytes);
  if (!verified) {
    return {
      ok: false,
      code: "SIGNATURE_MISMATCH",
      message: "Webhook HMAC-SHA256 signature verification failed",
    };
  }

  return {
    ok: true,
    deliveryId,
    event,
    payloadBytes,
  };
}
