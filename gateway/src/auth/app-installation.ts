import { z } from "zod";
import { validateAndNormalizeGitHubBaseUrl } from "./device-flow.js";
import {
  DEFAULT_GITHUB_API_BASE_URL,
  DEFAULT_GITHUB_REST_TIMEOUT_MS,
  MAX_GITHUB_REST_TIMEOUT_MS,
} from "./github-rest.js";
import { bytesToBase64Url, normalizeRepoSlug, utf8ToBytes } from "./machine-keys.js";
import { SOVEREIGN_APP_PERMISSIONS } from "./manifest.js";

export const DEFAULT_MIN_APP_RSA_MODULUS_BITS = 2048;
export const APP_JWT_BACKDATE_SEC = 60;
export const APP_JWT_TTL_SEC = 540;
export const INSTALLATION_TOKEN_REFRESH_SKEW_MS = 5 * 60_000;
export const MAX_INSTALLATION_TOKEN_CACHE_ENTRIES = 256;
export const MAX_INSTALLATION_AUTH_RESPONSE_BYTES = 64 * 1024;

const PRINTABLE_NON_WS_ASCII_REGEX = /^[\x21-\x7e]+$/;
const STRICT_BASE64_REGEX = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const PKCS8_PEM_REGEX = /^-----BEGIN PRIVATE KEY-----\n([\s\S]+?)\n-----END PRIVATE KEY-----$/;
const PKCS1_PEM_REGEX =
  /^-----BEGIN RSA PRIVATE KEY-----\n([\s\S]+?)\n-----END RSA PRIVATE KEY-----$/;

// DER-encoded OID for rsaEncryption (1.2.840.113549.1.1.1)
const RSA_ENCRYPTION_OID_BYTES = new Uint8Array([
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
]);

const GitHubInstallationLookupResponseSchema = z.object({
  id: z.number().int().positive(),
});

const GitHubInstallationTokenResponseSchema = z.object({
  token: z.string().min(10).max(512),
  expires_at: z.string().datetime(),
  permissions: z.record(z.string(), z.string()),
});

export interface ParsedRsaPrivateKey {
  readonly pkcs8Der: Uint8Array<ArrayBuffer>;
  readonly modulusBits: number;
}

export interface RepoInstallationToken {
  readonly token: string;
  readonly expiresAtMs: number;
  readonly installationId: number;
}

export interface GitHubAppInstallationClientOptions {
  readonly appId: string;
  readonly privateKeyPem: string;
  readonly apiBaseUrl?: string;
  readonly allowLoopbackHttp?: boolean;
  readonly fetchImpl?: typeof fetch;
  readonly timeoutMs?: number;
  readonly nowMs?: () => number;
  readonly minRsaModulusBits?: number;
  readonly onInstallationResolved?: (repo: string, installationId: number) => void;
}

export interface GitHubAppInstallationClient {
  signAppJwt(nowMs?: number): Promise<string>;
  resolveRepoInstallationId(repo: string): Promise<number>;
  getRepoInstallationToken(
    repo: string,
    installationId?: number,
  ): Promise<RepoInstallationToken>;
}

interface DerTlv {
  readonly tag: number;
  readonly valueStart: number;
  readonly valueEnd: number;
  readonly nextOffset: number;
}

function concatBytes(chunks: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const chunk of chunks) {
    total += chunk.byteLength;
  }
  const buffer = new ArrayBuffer(total);
  const out = new Uint8Array(buffer);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) {
    return false;
  }
  for (let index = 0; index < left.byteLength; index += 1) {
    if (left[index] !== right[index]) {
      return false;
    }
  }
  return true;
}

function readDerTlv(bytes: Uint8Array, offset: number): DerTlv {
  if (offset < 0 || offset >= bytes.byteLength) {
    throw new Error("DER parsing error: unexpected end of input");
  }
  const tag = bytes[offset];
  if (tag === undefined) {
    throw new Error("DER parsing error: missing tag byte");
  }
  if (offset + 1 >= bytes.byteLength) {
    throw new Error("DER parsing error: missing length byte");
  }
  const firstLenByte = bytes[offset + 1];
  if (firstLenByte === undefined) {
    throw new Error("DER parsing error: missing length byte");
  }

  let length = 0;
  let valueStart = offset + 2;

  if ((firstLenByte & 0x80) === 0) {
    length = firstLenByte;
  } else {
    const numLenBytes = firstLenByte & 0x7f;
    if (numLenBytes === 0 || numLenBytes > 4) {
      throw new Error("DER parsing error: unsupported length encoding");
    }
    if (offset + 2 + numLenBytes > bytes.byteLength) {
      throw new Error("DER parsing error: truncated length field");
    }
    const leadingLenByte = bytes[offset + 2];
    if (leadingLenByte === 0) {
      throw new Error("DER parsing error: non-minimal length encoding");
    }
    for (let i = 0; i < numLenBytes; i += 1) {
      const lenByte = bytes[offset + 2 + i] ?? 0;
      length = (length << 8) | lenByte;
    }
    length = length >>> 0;
    if (length < 128) {
      throw new Error("DER parsing error: non-minimal long-form length");
    }
    valueStart = offset + 2 + numLenBytes;
  }

  const valueEnd = valueStart + length;
  if (valueEnd > bytes.byteLength) {
    throw new Error("DER parsing error: value exceeds buffer bounds");
  }

  return {
    tag,
    valueStart,
    valueEnd,
    nextOffset: valueEnd,
  };
}

function encodeDerLength(length: number): Uint8Array<ArrayBuffer> {
  if (!Number.isSafeInteger(length) || length < 0) {
    throw new Error("DER encoding error: invalid length");
  }
  if (length < 128) {
    const buf = new ArrayBuffer(1);
    const out = new Uint8Array(buf);
    out[0] = length;
    return out;
  }
  const octets: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    octets.unshift(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }
  const buf = new ArrayBuffer(1 + octets.length);
  const out = new Uint8Array(buf);
  out[0] = 0x80 | octets.length;
  for (let i = 0; i < octets.length; i += 1) {
    out[1 + i] = octets[i] ?? 0;
  }
  return out;
}

function encodeDerTlv(tag: number, value: Uint8Array): Uint8Array<ArrayBuffer> {
  const tagBuf = new ArrayBuffer(1);
  const tagView = new Uint8Array(tagBuf);
  tagView[0] = tag & 0xff;
  return concatBytes([tagView, encodeDerLength(value.byteLength), value]);
}

function decodeStrictBase64(body: string): Uint8Array<ArrayBuffer> {
  const compact = body.replace(/\s+/g, "");
  if (compact.length === 0 || !STRICT_BASE64_REGEX.test(compact)) {
    throw new Error("Invalid RSA private key PEM base64 encoding");
  }
  let binary: string;
  try {
    binary = atob(compact);
  } catch {
    throw new Error("Invalid RSA private key PEM base64 encoding");
  }
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function computeIntegerModulusBits(bytes: Uint8Array): number {
  if (bytes.byteLength === 0) {
    throw new Error("RSA modulus integer is empty");
  }
  const firstByte = bytes[0];
  if (firstByte === undefined || (firstByte & 0x80) !== 0) {
    throw new Error("RSA modulus integer must be positive");
  }
  let firstNonZero = 0;
  while (firstNonZero < bytes.byteLength && bytes[firstNonZero] === 0) {
    firstNonZero += 1;
  }
  if (firstNonZero >= bytes.byteLength) {
    return 0;
  }
  const leadingByte = bytes[firstNonZero] ?? 0;
  const leadingBits = 32 - Math.clz32(leadingByte);
  return (bytes.byteLength - firstNonZero - 1) * 8 + leadingBits;
}

function extractPkcs1ModulusBits(pkcs1Der: Uint8Array): number {
  const outer = readDerTlv(pkcs1Der, 0);
  if (outer.tag !== 0x30 || outer.nextOffset !== pkcs1Der.byteLength) {
    throw new Error("Invalid PKCS#1 RSA private key structure");
  }
  const version = readDerTlv(pkcs1Der, outer.valueStart);
  if (version.tag !== 0x02 || version.valueEnd <= version.valueStart) {
    throw new Error("Invalid PKCS#1 RSA private key version");
  }
  const modulus = readDerTlv(pkcs1Der, version.nextOffset);
  if (modulus.tag !== 0x02) {
    throw new Error("Invalid PKCS#1 RSA private key modulus");
  }
  return computeIntegerModulusBits(pkcs1Der.subarray(modulus.valueStart, modulus.valueEnd));
}

function wrapPkcs1InPkcs8(pkcs1Der: Uint8Array): Uint8Array<ArrayBuffer> {
  const versionTlv = encodeDerTlv(0x02, new Uint8Array([0x00]));
  const algIdTlv = encodeDerTlv(
    0x30,
    concatBytes([
      encodeDerTlv(0x06, RSA_ENCRYPTION_OID_BYTES),
      encodeDerTlv(0x05, new Uint8Array(0)),
    ]),
  );
  const privateKeyTlv = encodeDerTlv(0x04, pkcs1Der);
  return encodeDerTlv(0x30, concatBytes([versionTlv, algIdTlv, privateKeyTlv]));
}

export function parseRsaPrivateKeyPem(
  pem: string,
  minModulusBits: number = DEFAULT_MIN_APP_RSA_MODULUS_BITS,
): ParsedRsaPrivateKey {
  if (!Number.isSafeInteger(minModulusBits) || minModulusBits <= 0) {
    throw new Error("minModulusBits must be a positive safe integer");
  }
  const effectiveMinBits = Math.max(DEFAULT_MIN_APP_RSA_MODULUS_BITS, minModulusBits);
  const normalized = pem.replace(/\\n/g, "\n").replace(/\r/g, "").trim();

  const pkcs8Match = PKCS8_PEM_REGEX.exec(normalized);
  if (pkcs8Match !== null) {
    const body = pkcs8Match[1] ?? "";
    const der = decodeStrictBase64(body);
    const outer = readDerTlv(der, 0);
    if (outer.tag !== 0x30 || outer.nextOffset !== der.byteLength) {
      throw new Error("Invalid PKCS#8 private key structure");
    }
    const version = readDerTlv(der, outer.valueStart);
    if (
      version.tag !== 0x02 ||
      version.valueEnd - version.valueStart !== 1 ||
      der[version.valueStart] !== 0x00
    ) {
      throw new Error("Unsupported PKCS#8 private key version");
    }
    const algId = readDerTlv(der, version.nextOffset);
    if (algId.tag !== 0x30 || algId.nextOffset > outer.valueEnd) {
      throw new Error("Invalid PKCS#8 algorithm identifier");
    }
    const algIdSlice = der.subarray(algId.valueStart, algId.valueEnd);
    const oid = readDerTlv(algIdSlice, 0);
    if (
      oid.tag !== 0x06 ||
      !bytesEqual(algIdSlice.subarray(oid.valueStart, oid.valueEnd), RSA_ENCRYPTION_OID_BYTES)
    ) {
      throw new Error("Unsupported PKCS#8 private key algorithm (expected rsaEncryption)");
    }
    const privateKeyOctets = readDerTlv(der, algId.nextOffset);
    if (privateKeyOctets.tag !== 0x04 || privateKeyOctets.nextOffset > outer.valueEnd) {
      throw new Error("Invalid PKCS#8 private key octet string");
    }
    const innerPkcs1 = der.subarray(privateKeyOctets.valueStart, privateKeyOctets.valueEnd);
    const modulusBits = extractPkcs1ModulusBits(innerPkcs1);
    if (modulusBits < effectiveMinBits) {
      throw new Error(
        `RSA private key modulus ${String(modulusBits)} bits is below minimum ${String(effectiveMinBits)} bits`,
      );
    }
    return { pkcs8Der: der, modulusBits };
  }

  const pkcs1Match = PKCS1_PEM_REGEX.exec(normalized);
  if (pkcs1Match !== null) {
    const body = pkcs1Match[1] ?? "";
    const pkcs1Der = decodeStrictBase64(body);
    const modulusBits = extractPkcs1ModulusBits(pkcs1Der);
    if (modulusBits < effectiveMinBits) {
      throw new Error(
        `RSA private key modulus ${String(modulusBits)} bits is below minimum ${String(effectiveMinBits)} bits`,
      );
    }
    return { pkcs8Der: wrapPkcs1InPkcs8(pkcs1Der), modulusBits };
  }

  throw new Error("Unsupported RSA private key PEM format (expected PKCS#1 or PKCS#8)");
}

export async function importRsaSigningKey(
  privateKeyPem: string,
  minModulusBits: number = DEFAULT_MIN_APP_RSA_MODULUS_BITS,
): Promise<CryptoKey> {
  const parsed = parseRsaPrivateKeyPem(privateKeyPem, minModulusBits);
  const keyBuffer = new ArrayBuffer(parsed.pkcs8Der.byteLength);
  new Uint8Array(keyBuffer).set(parsed.pkcs8Der);
  return crypto.subtle.importKey(
    "pkcs8",
    keyBuffer,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

export async function signGitHubAppJwt(
  appId: string,
  signingKey: CryptoKey,
  nowMs: number = Date.now(),
): Promise<string> {
  const issuer = appId.trim();
  if (issuer.length === 0) {
    throw new Error("GitHub App ID must be a non-empty string");
  }
  const nowSec = Math.floor(nowMs / 1000);
  const iat = nowSec - APP_JWT_BACKDATE_SEC;
  const exp = nowSec + APP_JWT_TTL_SEC;
  const headerB64 = bytesToBase64Url(utf8ToBytes(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const payloadB64 = bytesToBase64Url(utf8ToBytes(JSON.stringify({ iss: issuer, iat, exp })));
  const signingInput = `${headerB64}.${payloadB64}`;
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    signingKey,
    utf8ToBytes(signingInput),
  );
  return `${signingInput}.${bytesToBase64Url(new Uint8Array(signature))}`;
}

export async function readBoundedResponseText(
  response: Response,
  maxBytes: number,
): Promise<string | null> {
  const declared = response.headers.get("Content-Length");
  if (declared !== null) {
    const parsedLength = Number(declared);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      await response.body?.cancel().catch(() => undefined);
      return null;
    }
  }
  if (response.body === null) {
    return "";
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) {
        break;
      }
      total += next.value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(next.value);
    }
  } catch {
    return null;
  }
  const merged = concatBytes(chunks);
  return new TextDecoder("utf-8").decode(merged);
}

function lruGet<K, V>(cache: Map<K, V>, key: K): V | undefined {
  const value = cache.get(key);
  if (value === undefined) {
    return undefined;
  }
  cache.delete(key);
  cache.set(key, value);
  return value;
}

function lruSet<K, V>(cache: Map<K, V>, key: K, value: V, maxEntries: number): void {
  if (cache.has(key)) {
    cache.delete(key);
  } else {
    while (cache.size >= maxEntries) {
      const oldestKey = cache.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      cache.delete(oldestKey);
    }
  }
  cache.set(key, value);
}

function splitRepoKey(repo: string): {
  readonly repoKey: string;
  readonly owner: string;
  readonly repoName: string;
} {
  const repoKey = normalizeRepoSlug(repo);
  if (repoKey === null) {
    throw new Error(`Invalid repository slug: ${repo}`);
  }
  const slashIndex = repoKey.indexOf("/");
  const owner = repoKey.slice(0, slashIndex);
  const repoName = repoKey.slice(slashIndex + 1);
  return { repoKey, owner, repoName };
}

export function createGitHubAppInstallationClient(
  options: GitHubAppInstallationClientOptions,
): GitHubAppInstallationClient {
  const appId = options.appId.trim();
  if (appId.length === 0) {
    throw new Error("GitHub App ID must be a non-empty string");
  }
  const rawBaseUrl = options.apiBaseUrl ?? DEFAULT_GITHUB_API_BASE_URL;
  const allowLoopbackHttp = options.allowLoopbackHttp === true;
  const baseUrl = validateAndNormalizeGitHubBaseUrl(
    rawBaseUrl,
    allowLoopbackHttp,
    "GitHub API base URL",
  );
  const timeoutMs = options.timeoutMs ?? DEFAULT_GITHUB_REST_TIMEOUT_MS;
  if (
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs <= 0 ||
    timeoutMs > MAX_GITHUB_REST_TIMEOUT_MS
  ) {
    throw new Error(
      `GitHub API timeoutMs must be a positive safe integer <= ${String(MAX_GITHUB_REST_TIMEOUT_MS)}`,
    );
  }
  const minRsaModulusBits = options.minRsaModulusBits ?? DEFAULT_MIN_APP_RSA_MODULUS_BITS;
  // Validate PEM eagerly so invalid configuration fails immediately.
  parseRsaPrivateKeyPem(options.privateKeyPem, minRsaModulusBits);

  const fetchFn = options.fetchImpl ?? fetch;
  const nowMsFn = options.nowMs ?? (() => Date.now());
  const privateKeyPem = options.privateKeyPem;
  const onInstallationResolved = options.onInstallationResolved;

  class InstallationTokenHttpError extends Error {
    public readonly status: number;

    public constructor(status: number) {
      super(`GitHub App installation token mint failed with status ${String(status)}`);
      this.status = status;
    }
  }

  let signingKeyPromise: Promise<CryptoKey> | null = null;
  const installationIdCache = new Map<string, number>();
  const installationIdInFlight = new Map<string, Promise<number>>();
  const tokenCache = new Map<string, RepoInstallationToken>();
  const tokenInFlight = new Map<string, Promise<RepoInstallationToken>>();

  function getSigningKey(): Promise<CryptoKey> {
    if (signingKeyPromise === null) {
      signingKeyPromise = importRsaSigningKey(privateKeyPem, minRsaModulusBits).catch(
        (err: unknown) => {
          signingKeyPromise = null;
          throw err;
        },
      );
    }
    return signingKeyPromise;
  }

  async function signAppJwt(nowMs: number = nowMsFn()): Promise<string> {
    const key = await getSigningKey();
    return signGitHubAppJwt(appId, key, nowMs);
  }

  async function resolveRepoInstallationId(repo: string): Promise<number> {
    const { repoKey, owner, repoName } = splitRepoKey(repo);
    const inFlight = installationIdInFlight.get(repoKey);
    if (inFlight !== undefined) {
      return inFlight;
    }
    const promise = (async (): Promise<number> => {
      const jwt = await signAppJwt();
      const endpoint = `${baseUrl}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/installation`;
      const response = await fetchFn(endpoint, {
        method: "GET",
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
        headers: {
          Authorization: `Bearer ${jwt}`,
          Accept: "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28",
          "User-Agent": "wait-for-git",
        },
      });
      if (
        response.type === "opaqueredirect" ||
        (response.status >= 300 && response.status < 400)
      ) {
        await response.body?.cancel().catch(() => undefined);
        throw new Error(`GitHub API redirect response ${String(response.status)} rejected`);
      }
      if (!response.ok) {
        await response.body?.cancel().catch(() => undefined);
        throw new Error(
          `GitHub App installation lookup failed with status ${String(response.status)}`,
        );
      }
      const text = await readBoundedResponseText(response, MAX_INSTALLATION_AUTH_RESPONSE_BYTES);
      if (text === null) {
        throw new Error("GitHub App installation response exceeded size limit");
      }
      let decoded: unknown;
      try {
        decoded = JSON.parse(text);
      } catch {
        throw new Error("GitHub App installation response returned invalid JSON");
      }
      const parsed = GitHubInstallationLookupResponseSchema.safeParse(decoded);
      if (!parsed.success) {
        throw new Error("GitHub App installation response failed validation");
      }
      lruSet(installationIdCache, repoKey, parsed.data.id, MAX_INSTALLATION_TOKEN_CACHE_ENTRIES);
      onInstallationResolved?.(repoKey, parsed.data.id);
      return parsed.data.id;
    })().finally(() => {
      if (installationIdInFlight.get(repoKey) === promise) {
        installationIdInFlight.delete(repoKey);
      }
    });
    installationIdInFlight.set(repoKey, promise);
    return promise;
  }

  async function mintRepoInstallationToken(
    repoKey: string,
    repoName: string,
    resolvedInstallationId: number,
  ): Promise<RepoInstallationToken> {
    const jwt = await signAppJwt();
    const endpoint = `${baseUrl}/app/installations/${encodeURIComponent(String(resolvedInstallationId))}/access_tokens`;
    const response = await fetchFn(endpoint, {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "wait-for-git",
      },
      body: JSON.stringify({ repositories: [repoName] }),
    });
    if (
      response.type === "opaqueredirect" ||
      (response.status >= 300 && response.status < 400)
    ) {
      await response.body?.cancel().catch(() => undefined);
      throw new Error(`GitHub API redirect response ${String(response.status)} rejected`);
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      throw new InstallationTokenHttpError(response.status);
    }
    const text = await readBoundedResponseText(response, MAX_INSTALLATION_AUTH_RESPONSE_BYTES);
    if (text === null) {
      throw new Error("GitHub App installation token response exceeded size limit");
    }
    let decoded: unknown;
    try {
      decoded = JSON.parse(text);
    } catch {
      throw new Error("GitHub App installation token response returned invalid JSON");
    }
    const parsed = GitHubInstallationTokenResponseSchema.safeParse(decoded);
    if (!parsed.success) {
      throw new Error("GitHub App installation token response failed validation");
    }
    if (!PRINTABLE_NON_WS_ASCII_REGEX.test(parsed.data.token)) {
      throw new Error("GitHub App installation token format is invalid");
    }
    const permissionEntries = Object.entries(parsed.data.permissions);
    if (permissionEntries.length === 0) {
      throw new Error("GitHub App installation token must declare read-only permissions");
    }
    for (const [permission, level] of permissionEntries) {
      if (level !== "read") {
        throw new Error(
          `GitHub App installation token refused: permission ${permission} has non-read level ${level}`,
        );
      }
      if (!Object.hasOwn(SOVEREIGN_APP_PERMISSIONS, permission)) {
        throw new Error(
          `GitHub App installation token refused: permission ${permission} is outside read-only allowlist`,
        );
      }
    }
    const expiresAtMs = Date.parse(parsed.data.expires_at);
    if (!Number.isFinite(expiresAtMs)) {
      throw new Error("GitHub App installation token expiry timestamp is invalid");
    }
    const record: RepoInstallationToken = {
      token: parsed.data.token,
      expiresAtMs,
      installationId: resolvedInstallationId,
    };
    const cacheKey = `${String(resolvedInstallationId)}:${repoKey}`;
    lruSet(tokenCache, cacheKey, record, MAX_INSTALLATION_TOKEN_CACHE_ENTRIES);
    return record;
  }

  async function getRepoInstallationToken(
    repo: string,
    installationId?: number,
  ): Promise<RepoInstallationToken> {
    if (
      installationId !== undefined &&
      (!Number.isSafeInteger(installationId) || installationId <= 0)
    ) {
      throw new Error("installationId must be a positive safe integer");
    }
    const { repoKey, repoName } = splitRepoKey(repo);
    const now = nowMsFn();

    if (installationId !== undefined) {
      const cacheKey = `${String(installationId)}:${repoKey}`;
      const cached = lruGet(tokenCache, cacheKey);
      if (cached !== undefined && now < cached.expiresAtMs - INSTALLATION_TOKEN_REFRESH_SKEW_MS) {
        return cached;
      }
    } else {
      const cachedInstId = lruGet(installationIdCache, repoKey);
      if (cachedInstId !== undefined) {
        const cacheKey = `${String(cachedInstId)}:${repoKey}`;
        const cached = lruGet(tokenCache, cacheKey);
        if (cached !== undefined && now < cached.expiresAtMs - INSTALLATION_TOKEN_REFRESH_SKEW_MS) {
          return cached;
        }
      }
    }

    const flightKey = `${installationId !== undefined ? String(installationId) : "auto"}:${repoKey}`;
    const inFlight = tokenInFlight.get(flightKey);
    if (inFlight !== undefined) {
      return inFlight;
    }

    const promise = (async (): Promise<RepoInstallationToken> => {
      const cachedOrHinted =
        installationId !== undefined || installationIdCache.has(repoKey);
      const resolvedInstallationId =
        installationId ??
        lruGet(installationIdCache, repoKey) ??
        (await resolveRepoInstallationId(repoKey));
      const cacheKey = `${String(resolvedInstallationId)}:${repoKey}`;
      const cached = lruGet(tokenCache, cacheKey);
      if (
        cached !== undefined &&
        nowMsFn() < cached.expiresAtMs - INSTALLATION_TOKEN_REFRESH_SKEW_MS
      ) {
        return cached;
      }
      try {
        return await mintRepoInstallationToken(repoKey, repoName, resolvedInstallationId);
      } catch (err: unknown) {
        if (
          cachedOrHinted &&
          err instanceof InstallationTokenHttpError &&
          (err.status === 404 || err.status === 422)
        ) {
          installationIdCache.delete(repoKey);
          tokenCache.delete(cacheKey);
          const freshInstallationId = await resolveRepoInstallationId(repoKey);
          if (freshInstallationId !== resolvedInstallationId) {
            return mintRepoInstallationToken(repoKey, repoName, freshInstallationId);
          }
        }
        throw err;
      }
    })().finally(() => {
      if (tokenInFlight.get(flightKey) === promise) {
        tokenInFlight.delete(flightKey);
      }
    });
    tokenInFlight.set(flightKey, promise);
    return promise;
  }

  return {
    signAppJwt,
    resolveRepoInstallationId,
    getRepoInstallationToken,
  };
}
