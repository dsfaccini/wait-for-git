import { z } from "zod";
import { base64UrlToBytes, utf8ToBytes } from "./machine-keys.js";
import { isForbiddenHost } from "./manifest.js";

export const CF_ACCESS_JWT_HEADER = "Cf-Access-Jwt-Assertion";
export const DEFAULT_MIN_RSA_MODULUS_BITS = 3072;
export const DEFAULT_CLOCK_SKEW_SEC = 30;
export const MAX_CLOCK_SKEW_SEC = 60;
const DEFAULT_JWKS_CACHE_TTL_MS = 5 * 60 * 1000;
const JWKS_REFRESH_COOLDOWN_MS = 30 * 1000;
const JWKS_FETCH_TIMEOUT_MS = 5 * 1000;
const MAX_JWKS_BODY_BYTES = 256 * 1024;
const MAX_JWT_LENGTH = 16 * 1024;
const NO_STORE_HEADERS: Record<string, string> = {
  "Cache-Control": "no-store",
  Pragma: "no-cache",
};

const JwtHeaderSchema = z.object({
  alg: z.string().min(1),
  kid: z.string().min(1),
  typ: z.string().optional(),
});

const JwtPayloadSchema = z.object({
  iss: z.string().min(1),
  aud: z.union([z.string().min(1), z.array(z.string().min(1)).min(1)]),
  exp: z.number().finite(),
  nbf: z.number().finite().optional(),
  iat: z.number().finite().optional(),
  sub: z.string().optional(),
  email: z.string().optional(),
});

export type VerifiedAccessClaims = z.infer<typeof JwtPayloadSchema>;

export const JwkSchema = z.object({
  kty: z.string().min(1),
  kid: z.string().min(1),
  use: z.string().optional(),
  alg: z.string().optional(),
  key_ops: z.array(z.string()).optional(),
  n: z.string().min(1).optional(),
  e: z.string().min(1).optional(),
  crv: z.string().min(1).optional(),
  x: z.string().min(1).optional(),
  y: z.string().min(1).optional(),
});

export type AccessJwk = z.infer<typeof JwkSchema>;

export const JwksSchema = z.object({
  keys: z.array(JwkSchema),
});

export type AccessJwks = z.infer<typeof JwksSchema>;

export interface AccessJwtOptions {
  readonly issuer: string;
  readonly audience: string;
  readonly jwks?: AccessJwks;
  readonly jwksUrl?: string;
  readonly fetchImpl?: typeof fetch;
  readonly nowSec?: number;
  readonly clockSkewSec?: number;
  readonly minRsaModulusBits?: number;
  readonly allowLegacyEs256?: boolean;
  readonly jwksCacheTtlMs?: number;
}

export type AccessJwtFailureReason =
  | "missing_token"
  | "malformed_token"
  | "unsupported_alg"
  | "unknown_kid"
  | "invalid_jwk"
  | "weak_rsa_key"
  | "jwks_unavailable"
  | "invalid_signature"
  | "invalid_issuer"
  | "invalid_audience"
  | "token_expired"
  | "token_not_yet_valid"
  | "token_issued_in_future"
  | "invalid_claims";

export type VerifyAccessJwtResult =
  | {
      readonly ok: true;
      readonly claims: VerifiedAccessClaims;
      readonly kid: string;
      readonly alg: string;
    }
  | { readonly ok: false; readonly reason: AccessJwtFailureReason };

interface CachedJwksEntry {
  readonly jwks: AccessJwks;
  readonly fetchedAtMs: number;
}

const jwksCache = new Map<string, CachedJwksEntry>();
const jwksLastForcedRefreshMs = new Map<string, number>();
const jwksInFlight = new Map<string, Promise<AccessJwks | null>>();

export function clearAccessJwksCache(): void {
  jwksCache.clear();
  jwksLastForcedRefreshMs.clear();
  jwksInFlight.clear();
}

function normalizeIssuerUrl(rawIssuer: string): string {
  if (rawIssuer.length === 0 || rawIssuer.trim() !== rawIssuer) {
    throw new Error("issuer must be a valid HTTPS URL without surrounding whitespace");
  }
  let parsed: URL;
  try {
    parsed = new URL(rawIssuer);
  } catch {
    throw new Error("issuer must be a valid HTTPS URL");
  }
  if (parsed.protocol !== "https:") {
    throw new Error("issuer must use HTTPS");
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new Error("issuer must not embed credentials");
  }
  if (parsed.search.length > 0 || parsed.hash.length > 0) {
    throw new Error("issuer must not include query parameters or fragments");
  }
  return rawIssuer.replace(/\/+$/g, "");
}

function stripTrailingSlashes(issuer: string): string {
  return issuer.replace(/\/+$/g, "");
}

function decodeJsonSegment(segment: string): unknown {
  const bytes = base64UrlToBytes(segment);
  if (bytes === null) {
    return undefined;
  }
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

export function rsaModulusBitLength(modulusBase64Url: string): number | null {
  const bytes = base64UrlToBytes(modulusBase64Url);
  if (bytes === null || bytes.length === 0) {
    return null;
  }
  let firstNonZero = 0;
  while (firstNonZero < bytes.length && (bytes[firstNonZero] ?? 0) === 0) {
    firstNonZero += 1;
  }
  if (firstNonZero >= bytes.length) {
    return null;
  }
  const leadingByte = bytes[firstNonZero] ?? 0;
  const leadingBits = 32 - Math.clz32(leadingByte);
  const remainingBytes = bytes.length - firstNonZero - 1;
  return remainingBytes * 8 + leadingBits;
}

function validateJwksUrl(rawUrl: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") {
    return null;
  }
  if (parsed.port.length > 0) {
    return null;
  }
  if (parsed.username.length > 0 || parsed.password.length > 0 || parsed.hash.length > 0) {
    return null;
  }
  if (isForbiddenHost(parsed.hostname)) {
    return null;
  }
  return parsed.toString();
}

async function readBoundedResponseText(response: Response, maxBytes: number): Promise<string | null> {
  const declaredLength = response.headers.get("Content-Length");
  if (declaredLength !== null) {
    const parsedLength = Number(declaredLength);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      return null;
    }
  }
  if (response.body === null) {
    return "";
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) {
        break;
      }
      totalBytes += next.value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(next.value);
    }
  } catch {
    return null;
  }
  const mergedBuffer = new ArrayBuffer(totalBytes);
  const merged = new Uint8Array(mergedBuffer);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(merged);
  } catch {
    return null;
  }
}

async function loadJwksRemote(
  validatedUrl: string,
  fetchFn: typeof fetch,
  nowMs: number,
): Promise<AccessJwks | null> {
  const existing = jwksInFlight.get(validatedUrl);
  if (existing !== undefined) {
    return existing;
  }
  const pending = (async (): Promise<AccessJwks | null> => {
    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort();
    }, JWKS_FETCH_TIMEOUT_MS);
    try {
      const response = await fetchFn(validatedUrl, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: { Accept: "application/json" },
      });
      if (
        response.type === "opaqueredirect" ||
        (response.status >= 300 && response.status < 400)
      ) {
        await response.body?.cancel().catch(() => undefined);
        return null;
      }
      if (!response.ok) {
        await response.body?.cancel().catch(() => undefined);
        return null;
      }
      const text = await readBoundedResponseText(response, MAX_JWKS_BODY_BYTES);
      if (text === null) {
        return null;
      }
      let raw: unknown;
      try {
        raw = JSON.parse(text);
      } catch {
        return null;
      }
      const parsed = JwksSchema.safeParse(raw);
      if (!parsed.success) {
        return null;
      }
      jwksCache.set(validatedUrl, { jwks: parsed.data, fetchedAtMs: nowMs });
      return parsed.data;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
      jwksInFlight.delete(validatedUrl);
    }
  })();
  jwksInFlight.set(validatedUrl, pending);
  return pending;
}

async function fetchJwks(
  jwksUrl: string,
  fetchFn: typeof fetch,
  ttlMs: number,
  nowMs: number,
  forceRefresh: boolean,
): Promise<AccessJwks | null> {
  const validatedUrl = validateJwksUrl(jwksUrl);
  if (validatedUrl === null) {
    return null;
  }
  const cached = jwksCache.get(validatedUrl);
  if (!forceRefresh && cached !== undefined && nowMs - cached.fetchedAtMs < ttlMs) {
    return cached.jwks;
  }
  if (forceRefresh) {
    const lastRefresh = jwksLastForcedRefreshMs.get(validatedUrl);
    if (lastRefresh !== undefined && nowMs - lastRefresh < JWKS_REFRESH_COOLDOWN_MS) {
      return cached?.jwks ?? null;
    }
    jwksLastForcedRefreshMs.set(validatedUrl, nowMs);
  }
  return loadJwksRemote(validatedUrl, fetchFn, nowMs);
}

type SupportedAlgorithm =
  | { readonly kind: "rsa"; readonly hash: "SHA-256" | "SHA-384" | "SHA-512" }
  | {
      readonly kind: "ec";
      readonly namedCurve: "P-384" | "P-256";
      readonly hash: "SHA-384" | "SHA-256";
      readonly signatureLength: 96 | 64;
    };

function resolveAlgorithm(alg: string, allowLegacyEs256: boolean): SupportedAlgorithm | null {
  switch (alg) {
    case "RS256":
      return { kind: "rsa", hash: "SHA-256" };
    case "RS384":
      return { kind: "rsa", hash: "SHA-384" };
    case "RS512":
      return { kind: "rsa", hash: "SHA-512" };
    case "ES384":
      return { kind: "ec", namedCurve: "P-384", hash: "SHA-384", signatureLength: 96 };
    case "ES256":
      return allowLegacyEs256
        ? { kind: "ec", namedCurve: "P-256", hash: "SHA-256", signatureLength: 64 }
        : null;
    default:
      return null;
  }
}

function jwkMatchesHeaderConstraints(jwk: AccessJwk, alg: string): boolean {
  if (jwk.use !== undefined && jwk.use !== "sig") {
    return false;
  }
  if (jwk.alg !== undefined && jwk.alg !== alg) {
    return false;
  }
  if (jwk.key_ops !== undefined && !jwk.key_ops.includes("verify")) {
    return false;
  }
  return true;
}

function selectJwkForKid(
  jwks: AccessJwks,
  kid: string,
  alg: string,
): { readonly status: "matched"; readonly jwk: AccessJwk } | { readonly status: "invalid_jwk" } | { readonly status: "missing" } {
  const candidates = jwks.keys.filter((key) => key.kid === kid);
  if (candidates.length === 0) {
    return { status: "missing" };
  }
  const match = candidates.find((key) => jwkMatchesHeaderConstraints(key, alg));
  if (match === undefined) {
    return { status: "invalid_jwk" };
  }
  return { status: "matched", jwk: match };
}

async function importVerificationKey(
  jwk: AccessJwk,
  alg: string,
  spec: SupportedAlgorithm,
  minRsaModulusBits: number,
): Promise<{ readonly ok: true; readonly key: CryptoKey } | { readonly ok: false; readonly reason: AccessJwtFailureReason }> {
  if (!jwkMatchesHeaderConstraints(jwk, alg)) {
    return { ok: false, reason: "invalid_jwk" };
  }

  if (spec.kind === "rsa") {
    if (jwk.kty !== "RSA" || jwk.n === undefined || jwk.e === undefined) {
      return { ok: false, reason: "invalid_jwk" };
    }
    if (base64UrlToBytes(jwk.e) === null) {
      return { ok: false, reason: "invalid_jwk" };
    }
    const modulusBits = rsaModulusBitLength(jwk.n);
    if (modulusBits === null) {
      return { ok: false, reason: "invalid_jwk" };
    }
    if (modulusBits < minRsaModulusBits) {
      return { ok: false, reason: "weak_rsa_key" };
    }
    const rsaJwk: JsonWebKey = {
      kty: "RSA",
      n: jwk.n,
      e: jwk.e,
      alg,
      ext: true,
    };
    try {
      const key = await crypto.subtle.importKey(
        "jwk",
        rsaJwk,
        { name: "RSASSA-PKCS1-v1_5", hash: { name: spec.hash } },
        false,
        ["verify"],
      );
      return { ok: true, key };
    } catch {
      return { ok: false, reason: "invalid_jwk" };
    }
  }

  if (
    jwk.kty !== "EC" ||
    jwk.crv !== spec.namedCurve ||
    jwk.x === undefined ||
    jwk.y === undefined
  ) {
    return { ok: false, reason: "invalid_jwk" };
  }
  if (base64UrlToBytes(jwk.x) === null || base64UrlToBytes(jwk.y) === null) {
    return { ok: false, reason: "invalid_jwk" };
  }
  const ecJwk: JsonWebKey = {
    kty: "EC",
    crv: spec.namedCurve,
    x: jwk.x,
    y: jwk.y,
    ext: true,
  };
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      ecJwk,
      { name: "ECDSA", namedCurve: spec.namedCurve },
      false,
      ["verify"],
    );
    return { ok: true, key };
  } catch {
    return { ok: false, reason: "invalid_jwk" };
  }
}

export async function verifyCloudflareAccessJwt(
  token: string | null,
  options: AccessJwtOptions,
): Promise<VerifyAccessJwtResult> {
  const expectedIssuer = normalizeIssuerUrl(options.issuer);
  if (options.audience.trim().length === 0 || options.audience !== options.audience.trim()) {
    throw new Error("audience must be a non-empty string without surrounding whitespace");
  }
  const clockSkewSec = options.clockSkewSec ?? DEFAULT_CLOCK_SKEW_SEC;
  if (!Number.isFinite(clockSkewSec) || clockSkewSec < 0 || clockSkewSec > MAX_CLOCK_SKEW_SEC) {
    throw new Error("clockSkewSec must be within 0..60");
  }
  const minRsaModulusBits = options.minRsaModulusBits ?? DEFAULT_MIN_RSA_MODULUS_BITS;
  if (!Number.isInteger(minRsaModulusBits) || minRsaModulusBits < 2048) {
    throw new Error("minRsaModulusBits must be an integer >= 2048");
  }
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  if (!Number.isFinite(nowSec) || nowSec <= 0) {
    throw new Error("nowSec must be a positive finite timestamp");
  }
  const allowLegacyEs256 = options.allowLegacyEs256 ?? false;
  const ttlMs = options.jwksCacheTtlMs ?? DEFAULT_JWKS_CACHE_TTL_MS;
  const nowMs = nowSec * 1000;

  if (token === null || token.trim().length === 0) {
    return { ok: false, reason: "missing_token" };
  }
  if (token.length > MAX_JWT_LENGTH) {
    return { ok: false, reason: "malformed_token" };
  }

  const segments = token.split(".");
  if (segments.length !== 3) {
    return { ok: false, reason: "malformed_token" };
  }
  const headerSegment = segments[0];
  const payloadSegment = segments[1];
  const signatureSegment = segments[2];
  if (
    headerSegment === undefined ||
    payloadSegment === undefined ||
    signatureSegment === undefined ||
    headerSegment.length === 0 ||
    payloadSegment.length === 0 ||
    signatureSegment.length === 0
  ) {
    return { ok: false, reason: "malformed_token" };
  }

  const rawHeader = decodeJsonSegment(headerSegment);
  if (typeof rawHeader === "object" && rawHeader !== null && "crit" in rawHeader) {
    return { ok: false, reason: "malformed_token" };
  }
  const parsedHeader = JwtHeaderSchema.safeParse(rawHeader);
  if (!parsedHeader.success) {
    return { ok: false, reason: "malformed_token" };
  }

  const algSpec = resolveAlgorithm(parsedHeader.data.alg, allowLegacyEs256);
  if (algSpec === null) {
    return { ok: false, reason: "unsupported_alg" };
  }

  const signatureBytes = base64UrlToBytes(signatureSegment);
  if (signatureBytes === null) {
    return { ok: false, reason: "malformed_token" };
  }
  if (algSpec.kind === "ec" && signatureBytes.byteLength !== algSpec.signatureLength) {
    return { ok: false, reason: "invalid_signature" };
  }

  let matchingJwk: AccessJwk;
  if (options.jwks !== undefined) {
    const parsedJwks = JwksSchema.safeParse(options.jwks);
    if (!parsedJwks.success) {
      return { ok: false, reason: "jwks_unavailable" };
    }
    const selection = selectJwkForKid(
      parsedJwks.data,
      parsedHeader.data.kid,
      parsedHeader.data.alg,
    );
    if (selection.status === "missing") {
      return { ok: false, reason: "unknown_kid" };
    }
    if (selection.status === "invalid_jwk") {
      return { ok: false, reason: "invalid_jwk" };
    }
    matchingJwk = selection.jwk;
  } else if (options.jwksUrl !== undefined) {
    const fetchFn = options.fetchImpl ?? fetch;
    let jwks = await fetchJwks(options.jwksUrl, fetchFn, ttlMs, nowMs, false);
    if (jwks === null) {
      return { ok: false, reason: "jwks_unavailable" };
    }
    let selection = selectJwkForKid(jwks, parsedHeader.data.kid, parsedHeader.data.alg);
    if (selection.status === "missing") {
      jwks = await fetchJwks(options.jwksUrl, fetchFn, ttlMs, nowMs, true);
      if (jwks === null) {
        return { ok: false, reason: "jwks_unavailable" };
      }
      selection = selectJwkForKid(jwks, parsedHeader.data.kid, parsedHeader.data.alg);
    }
    if (selection.status === "missing") {
      return { ok: false, reason: "unknown_kid" };
    }
    if (selection.status === "invalid_jwk") {
      return { ok: false, reason: "invalid_jwk" };
    }
    matchingJwk = selection.jwk;
  } else {
    return { ok: false, reason: "jwks_unavailable" };
  }

  const imported = await importVerificationKey(
    matchingJwk,
    parsedHeader.data.alg,
    algSpec,
    minRsaModulusBits,
  );
  if (!imported.ok) {
    return { ok: false, reason: imported.reason };
  }

  const signingInput = utf8ToBytes(`${headerSegment}.${payloadSegment}`);
  const verifyParams: AlgorithmIdentifier | EcdsaParams =
    algSpec.kind === "rsa"
      ? { name: "RSASSA-PKCS1-v1_5" }
      : { name: "ECDSA", hash: { name: algSpec.hash } };

  let validSignature = false;
  try {
    validSignature = await crypto.subtle.verify(
      verifyParams,
      imported.key,
      signatureBytes,
      signingInput,
    );
  } catch {
    return { ok: false, reason: "invalid_signature" };
  }
  if (!validSignature) {
    return { ok: false, reason: "invalid_signature" };
  }

  const parsedPayload = JwtPayloadSchema.safeParse(decodeJsonSegment(payloadSegment));
  if (!parsedPayload.success) {
    return { ok: false, reason: "invalid_claims" };
  }

  const claims = parsedPayload.data;
  if (stripTrailingSlashes(claims.iss) !== expectedIssuer) {
    return { ok: false, reason: "invalid_issuer" };
  }

  const audMatches =
    typeof claims.aud === "string"
      ? claims.aud === options.audience
      : claims.aud.includes(options.audience);
  if (!audMatches) {
    return { ok: false, reason: "invalid_audience" };
  }

  if (claims.exp <= nowSec - clockSkewSec) {
    return { ok: false, reason: "token_expired" };
  }
  if (claims.nbf !== undefined && claims.nbf > nowSec + clockSkewSec) {
    return { ok: false, reason: "token_not_yet_valid" };
  }
  if (claims.iat !== undefined && claims.iat > nowSec + clockSkewSec) {
    return { ok: false, reason: "token_issued_in_future" };
  }

  return {
    ok: true,
    claims,
    kid: parsedHeader.data.kid,
    alg: parsedHeader.data.alg,
  };
}

export type RequireAccessJwtResult =
  | {
      readonly ok: true;
      readonly claims: VerifiedAccessClaims;
      readonly kid: string;
      readonly alg: string;
    }
  | { readonly ok: false; readonly response: Response };

export async function requireCloudflareAccessJwt(
  request: Request,
  options: AccessJwtOptions,
): Promise<RequireAccessJwtResult> {
  const token = request.headers.get(CF_ACCESS_JWT_HEADER);
  const result = await verifyCloudflareAccessJwt(token, options);
  if (!result.ok) {
    return {
      ok: false,
      response: Response.json(
        { error: "access_denied", reason: result.reason },
        { status: 403, headers: NO_STORE_HEADERS },
      ),
    };
  }
  return {
    ok: true,
    claims: result.claims,
    kid: result.kid,
    alg: result.alg,
  };
}
