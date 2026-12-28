import { PLATFORM_LIMITS } from "../policies/platform-limits.js";

export const DEFAULT_RELAY_TIMEOUT_MS = PLATFORM_LIMITS.relayFetchTimeoutMs;

export const DEFAULT_BLOCKED_ZONES: readonly string[] = ["waitforgit.dev"];

const INTERNAL_HOSTNAMES = new Set<string>([
  "localhost",
  "metadata.google.internal",
  "metadata.goog",
]);

const INTERNAL_SUFFIXES: readonly string[] = [
  ".localhost",
  ".local",
  ".internal",
];

const WILDCARD_LOOPBACK_ZONES: readonly string[] = [
  "nip.io",
  "sslip.io",
  "xip.io",
  "lvh.me",
  "localtest.me",
];

export type SsrfRejectionReason =
  | "invalid_url"
  | "invalid_protocol"
  | "invalid_port"
  | "credentials_forbidden"
  | "path_traversal"
  | "blocked_zone"
  | "internal_hostname"
  | "blocked_ip"
  | "invalid_ip_literal";

export type SsrfValidationResult =
  | { readonly ok: true; readonly url: URL; readonly hostname: string }
  | {
      readonly ok: false;
      readonly reason: SsrfRejectionReason;
      readonly detail: string;
    };

export interface SsrfGuardOptions {
  readonly blockedZones?: readonly string[];
}

export type SsrfFetchResult =
  | { readonly ok: true; readonly response: Response; readonly url: URL }
  | {
      readonly ok: false;
      readonly reason:
        | SsrfRejectionReason
        | "invalid_timeout"
        | "redirect_blocked"
        | "timeout"
        | "network_error";
      readonly detail: string;
      readonly status?: number;
    };

export interface SsrfFetchOptions extends SsrfGuardOptions {
  readonly timeoutMs?: number;
  readonly deadlineMs?: number;
}

const IPV4_CIDRS: readonly (readonly [number, number])[] = [
  [0x00000000, 8], // unspecified
  [0x0a000000, 8], // RFC1918
  [0x64400000, 10], // CGNAT
  [0x7f000000, 8], // loopback
  [0xa83f8110, 32], // Azure WireServer metadata (168.63.129.16)
  [0xa9fe0000, 16], // link-local and cloud metadata (169.254.169.254, 169.254.170.2)
  [0xac100000, 12], // RFC1918
  [0xc0000000, 24], // IETF protocol assignments
  [0xc0000200, 24], // TEST-NET-1
  [0xc0586300, 24], // 6to4 relay anycast (192.88.99.0/24)
  [0xc0a80000, 16], // RFC1918
  [0xc6120000, 15], // benchmarking
  [0xc6336400, 24], // TEST-NET-2
  [0xcb007100, 24], // TEST-NET-3
  [0xe0000000, 4], // multicast
  [0xf0000000, 4], // reserved and broadcast
];

function ipv4InCidr(addr: number, network: number, prefix: number): boolean {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (addr & mask) >>> 0 === (network & mask) >>> 0;
}

function isBlockedIpv4(addr: number): boolean {
  return IPV4_CIDRS.some(([network, prefix]) => ipv4InCidr(addr, network, prefix));
}

function parseIpv4Part(part: string): number | null {
  if (part.length === 0) {
    return null;
  }
  if (/^0[xX][0-9a-fA-F]+$/.test(part)) {
    const value = Number.parseInt(part.slice(2), 16);
    return Number.isFinite(value) && value >= 0 ? value : null;
  }
  if (/^0[0-7]+$/.test(part)) {
    const value = Number.parseInt(part, 8);
    return Number.isFinite(value) && value >= 0 ? value : null;
  }
  if (/^\d+$/.test(part)) {
    const value = Number.parseInt(part, 10);
    return Number.isFinite(value) && value >= 0 ? value : null;
  }
  return null;
}

function parseIpv4Literal(
  host: string,
):
  | { readonly kind: "ipv4"; readonly value: number }
  | { readonly kind: "invalid" }
  | { readonly kind: "not_ip" } {
  const parts = host.split(".");
  if (parts.length === 0 || parts.length > 4) {
    return { kind: "not_ip" };
  }

  const parsedParts: number[] = [];
  for (const part of parts) {
    const parsed = parseIpv4Part(part);
    if (parsed === null) {
      return { kind: "not_ip" };
    }
    parsedParts.push(parsed);
  }

  const lastIndex = parsedParts.length - 1;
  for (let i = 0; i < lastIndex; i += 1) {
    const octet = parsedParts[i];
    if (octet === undefined || octet > 255) {
      return { kind: "invalid" };
    }
  }

  const tail = parsedParts[lastIndex];
  if (tail === undefined) {
    return { kind: "invalid" };
  }

  const maxTail =
    parsedParts.length === 1
      ? 0xffffffff
      : parsedParts.length === 2
        ? 0xffffff
        : parsedParts.length === 3
          ? 0xffff
          : 0xff;
  if (tail > maxTail) {
    return { kind: "invalid" };
  }

  let value = tail;
  for (let i = 0; i < lastIndex; i += 1) {
    const octet = parsedParts[i] ?? 0;
    value += octet * 256 ** (3 - i);
  }
  return { kind: "ipv4", value: value >>> 0 };
}

function parseIpv6ToBigInt(rawHost: string): bigint | null {
  let host = rawHost;
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  if (!host.includes(":") || host.includes("%")) {
    return null;
  }

  const doubleColonParts = host.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const expandSide = (side: string): number[] | null => {
    if (side === "") {
      return [];
    }
    const tokens = side.split(":");
    const hextets: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i];
      if (!token) {
        return null;
      }
      if (token.includes(".")) {
        if (i !== tokens.length - 1) {
          return null;
        }
        const ipv4 = parseIpv4Literal(token);
        if (ipv4.kind !== "ipv4") {
          return null;
        }
        hextets.push((ipv4.value >>> 16) & 0xffff);
        hextets.push(ipv4.value & 0xffff);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(token)) {
          return null;
        }
        hextets.push(Number.parseInt(token, 16));
      }
    }
    return hextets;
  };

  const left = expandSide(doubleColonParts[0] ?? "");
  if (left === null) {
    return null;
  }

  let full: number[];
  if (doubleColonParts.length === 2) {
    const right = expandSide(doubleColonParts[1] ?? "");
    if (right === null) {
      return null;
    }
    const missing = 8 - (left.length + right.length);
    if (missing < 1) {
      return null;
    }
    full = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    if (left.length !== 8) {
      return null;
    }
    full = left;
  }

  let result = 0n;
  for (const hextet of full) {
    result = (result << 16n) | BigInt(hextet);
  }
  return result;
}

const IPV6_CIDRS: readonly (readonly [bigint, number])[] = [
  [0x00000000000000000000000000000000n, 128], // unspecified
  [0x00000000000000000000000000000001n, 128], // loopback
  [0x00000000000000000000000000000000n, 96], // IPv4-compatible IPv6
  [0x00000000000000000000ffff00000000n, 96], // IPv4-mapped IPv6
  [0x0000000000000000ffff000000000000n, 96], // IPv4-translated IPv6 (::ffff:0:0:0/96)
  [0x0064ff9b000000000000000000000000n, 96], // NAT64
  [0x0064ff9b000100000000000000000000n, 48], // local NAT64
  [0x01000000000000000000000000000000n, 64], // discard
  [0x20010000000000000000000000000000n, 32], // Teredo
  [0x20010002000000000000000000000000n, 48], // benchmarking (2001:2::/48)
  [0x20010010000000000000000000000000n, 28], // ORCHID (2001:10::/28)
  [0x20010020000000000000000000000000n, 28], // ORCHIDv2 (2001:20::/28)
  [0x20010db8000000000000000000000000n, 32], // documentation
  [0x20020000000000000000000000000000n, 16], // 6to4
  [0x2a0698c0000000000000000000000000n, 29], // Cloudflare shared Worker range
  [0x3fff0000000000000000000000000000n, 20], // RFC 9637 documentation (3fff::/20)
  [0xfc000000000000000000000000000000n, 7], // unique local IPv6 (includes fd00:ec2::254)
  [0xfe800000000000000000000000000000n, 10], // link-local IPv6
  [0xfec00000000000000000000000000000n, 10], // deprecated site-local IPv6 (fec0::/10)
  [0xff000000000000000000000000000000n, 8], // multicast IPv6
];

const IPV6_FULL_MASK = (1n << 128n) - 1n;

function ipv6InCidr(addr: bigint, network: bigint, prefix: number): boolean {
  const shift = BigInt(128 - prefix);
  const mask = prefix === 0 ? 0n : (IPV6_FULL_MASK << shift) & IPV6_FULL_MASK;
  return (addr & mask) === (network & mask);
}

function isBlockedIpv6(addr: bigint): boolean {
  return IPV6_CIDRS.some(([network, prefix]) => ipv6InCidr(addr, network, prefix));
}

function hasSingleTraversalOrBadChars(candidate: string): boolean {
  if (/[\u0000-\u001f\u007f]/.test(candidate)) {
    return true;
  }
  if (candidate.includes("\\")) {
    return true;
  }
  const lowered = candidate.toLowerCase();
  if (
    lowered.includes("%00") ||
    lowered.includes("%25") ||
    lowered.includes("%2e") ||
    lowered.includes("%2f") ||
    lowered.includes("%5c")
  ) {
    return true;
  }
  const schemeEnd = candidate.indexOf("://");
  const afterScheme = schemeEnd >= 0 ? candidate.slice(schemeEnd + 3) : candidate;
  const pathStart = afterScheme.search(/[/?#]/);
  if (pathStart === -1) {
    return false;
  }
  const rawPath = (afterScheme.slice(pathStart).split(/[?#]/, 1)[0] ?? "");
  const segments = rawPath.split("/");
  return segments.some((segment) => segment === "." || segment === "..");
}

function hasPathTraversal(rawUrl: string): boolean {
  if (hasSingleTraversalOrBadChars(rawUrl)) {
    return true;
  }
  let current = rawUrl;
  for (let pass = 0; pass < 2; pass += 1) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(current);
    } catch {
      return true;
    }
    if (decoded === current) {
      break;
    }
    if (hasSingleTraversalOrBadChars(decoded)) {
      return true;
    }
    current = decoded;
  }
  return false;
}

function extractRawAuthority(rawUrl: string): string {
  const afterScheme = rawUrl.slice("https://".length);
  const authorityEnd = afterScheme.search(/[/?#]/);
  return authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
}

function extractAuthorityPort(authority: string): string | null {
  if (authority.startsWith("[")) {
    const closeBracket = authority.indexOf("]");
    if (closeBracket === -1) {
      return null;
    }
    const rest = authority.slice(closeBracket + 1);
    return rest.startsWith(":") ? rest.slice(1) : null;
  }
  const colonIndex = authority.lastIndexOf(":");
  if (colonIndex === -1) {
    return null;
  }
  return authority.slice(colonIndex + 1);
}

function normalizeHostname(rawHostname: string): string {
  return rawHostname.toLowerCase().replace(/\.+$/, "");
}

function isZoneBlocked(hostname: string, zones: readonly string[]): boolean {
  for (const rawZone of zones) {
    const zone = normalizeHostname(rawZone);
    if (!zone) {
      continue;
    }
    if (hostname === zone || hostname.endsWith(`.${zone}`)) {
      return true;
    }
  }
  return false;
}

export function validateRelayUrl(
  rawUrl: string,
  options: SsrfGuardOptions = {},
): SsrfValidationResult {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    return { ok: false, reason: "invalid_url", detail: "URL must be a non-empty string" };
  }

  const trimmed = rawUrl.trim();
  if (hasPathTraversal(trimmed)) {
    return {
      ok: false,
      reason: "path_traversal",
      detail: "URL contains forbidden traversal sequences, backslashes, or encoded separators",
    };
  }

  if (!/^https:\/\//i.test(trimmed)) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(trimmed) && !/^https:/i.test(trimmed)) {
      return {
        ok: false,
        reason: "invalid_protocol",
        detail: "Relay target protocol must be https:",
      };
    }
    return {
      ok: false,
      reason: "invalid_url",
      detail: "Relay target URL must start with canonical https:// authority",
    };
  }

  if (!/^https:\/\/[^/?#@]/i.test(trimmed)) {
    const afterPrefix = trimmed.slice("https://".length);
    if (afterPrefix.startsWith("@")) {
      return {
        ok: false,
        reason: "credentials_forbidden",
        detail: "Relay target URL must not embed credentials or userinfo separator",
      };
    }
    return {
      ok: false,
      reason: "invalid_url",
      detail: "Relay target URL must include a canonical non-empty authority",
    };
  }

  const authority = extractRawAuthority(trimmed);
  if (authority.includes("@")) {
    return {
      ok: false,
      reason: "credentials_forbidden",
      detail: "Relay target URL must not embed credentials or userinfo separator",
    };
  }

  const rawPort = extractAuthorityPort(authority);
  if (rawPort !== null && rawPort !== "443") {
    return {
      ok: false,
      reason: "invalid_port",
      detail: `Relay target port must be 443, got ${rawPort}`,
    };
  }

  if (trimmed.includes("?") || trimmed.includes("#")) {
    return {
      ok: false,
      reason: "invalid_url",
      detail: "Relay target URL must not include query parameters or fragments",
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: "invalid_url", detail: "URL failed to parse" };
  }

  if (parsed.protocol !== "https:") {
    return {
      ok: false,
      reason: "invalid_protocol",
      detail: `Relay target protocol must be https:, got ${parsed.protocol}`,
    };
  }

  if (parsed.username !== "" || parsed.password !== "") {
    return {
      ok: false,
      reason: "credentials_forbidden",
      detail: "Relay target URL must not embed credentials",
    };
  }

  if (parsed.port !== "" && parsed.port !== "443") {
    return {
      ok: false,
      reason: "invalid_port",
      detail: `Relay target port must be 443, got ${parsed.port}`,
    };
  }

  if (parsed.search.length > 0 || parsed.hash.length > 0) {
    return {
      ok: false,
      reason: "invalid_url",
      detail: "Relay target URL must not include query parameters or fragments",
    };
  }

  const rawHost = parsed.hostname;
  const hostname = normalizeHostname(rawHost);
  if (!hostname) {
    return { ok: false, reason: "invalid_url", detail: "Relay target hostname is empty" };
  }

  const rawAuthorityHost = authority.startsWith("[")
    ? authority.slice(0, authority.indexOf("]") + 1)
    : (authority.split(":", 1)[0] ?? "");
  const normalizedRawHost = normalizeHostname(rawAuthorityHost);

  if (normalizedRawHost.includes("%") || rawHost.includes("%")) {
    return {
      ok: false,
      reason: "invalid_ip_literal",
      detail: "IPv6 zone identifiers are forbidden",
    };
  }

  if (rawAuthorityHost.startsWith("[") || hostname.includes(":")) {
    const ipv6Value = parseIpv6ToBigInt(
      rawAuthorityHost.startsWith("[") ? rawAuthorityHost : hostname,
    );
    if (ipv6Value === null) {
      return {
        ok: false,
        reason: "invalid_ip_literal",
        detail: "Invalid IPv6 literal in relay target URL",
      };
    }
    if (isBlockedIpv6(ipv6Value)) {
      return {
        ok: false,
        reason: "blocked_ip",
        detail: `Relay target IPv6 address ${hostname} is in a blocked range`,
      };
    }
    return { ok: true, url: parsed, hostname };
  }

  const rawIpv4 = parseIpv4Literal(normalizedRawHost);
  if (rawIpv4.kind === "invalid") {
    return {
      ok: false,
      reason: "invalid_ip_literal",
      detail: "Malformed IPv4 literal in relay target URL",
    };
  }
  if (rawIpv4.kind === "ipv4") {
    if (isBlockedIpv4(rawIpv4.value)) {
      return {
        ok: false,
        reason: "blocked_ip",
        detail: `Relay target IPv4 address ${hostname} is in a blocked range`,
      };
    }
    return { ok: true, url: parsed, hostname };
  }

  const normalizedIpv4 = parseIpv4Literal(hostname);
  if (normalizedIpv4.kind === "invalid") {
    return {
      ok: false,
      reason: "invalid_ip_literal",
      detail: "Malformed IPv4 literal in relay target URL",
    };
  }
  if (normalizedIpv4.kind === "ipv4") {
    if (isBlockedIpv4(normalizedIpv4.value)) {
      return {
        ok: false,
        reason: "blocked_ip",
        detail: `Relay target IPv4 address ${hostname} is in a blocked range`,
      };
    }
    return { ok: true, url: parsed, hostname };
  }

  if (
    INTERNAL_HOSTNAMES.has(hostname) ||
    INTERNAL_SUFFIXES.some((suffix) => hostname.endsWith(suffix)) ||
    WILDCARD_LOOPBACK_ZONES.some((zone) => hostname === zone || hostname.endsWith(`.${zone}`))
  ) {
    return {
      ok: false,
      reason: "internal_hostname",
      detail: `Relay target hostname ${hostname} is internal or reserved`,
    };
  }

  if (!hostname.includes(".")) {
    return {
      ok: false,
      reason: "internal_hostname",
      detail: `Single-label hostname ${hostname} is not allowed`,
    };
  }

  const blockedZones = [
    ...DEFAULT_BLOCKED_ZONES,
    ...(options.blockedZones ?? []),
  ];
  if (isZoneBlocked(hostname, blockedZones)) {
    return {
      ok: false,
      reason: "blocked_zone",
      detail: `Relay target hostname ${hostname} is inside a blocked zone`,
    };
  }

  if (parsed.hostname !== hostname) {
    parsed.hostname = hostname;
  }

  return { ok: true, url: parsed, hostname };
}

export async function ssrfGuardedFetch(
  rawUrl: string,
  init: RequestInit = {},
  fetchImpl: typeof fetch = fetch,
  options: SsrfFetchOptions = {},
): Promise<SsrfFetchResult> {
  const validated = validateRelayUrl(rawUrl, options);
  if (!validated.ok) {
    return validated;
  }

  const rawTimeout = options.timeoutMs ?? DEFAULT_RELAY_TIMEOUT_MS;
  if (!Number.isFinite(rawTimeout) || rawTimeout <= 0) {
    return {
      ok: false,
      reason: "invalid_timeout",
      detail: "Relay request timeoutMs must be a finite positive number",
    };
  }

  const remainingMs =
    options.deadlineMs !== undefined
      ? Math.min(rawTimeout, options.deadlineMs - Date.now())
      : rawTimeout;

  if (!Number.isFinite(remainingMs) || remainingMs <= 0) {
    return {
      ok: false,
      reason: "timeout",
      detail: "Relay request deadline expired before dispatch",
    };
  }

  const controller = new AbortController();
  let timedOut = false;

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, remainingMs);

  const callerSignal = init.signal;
  const onCallerAbort = (): void => {
    controller.abort();
  };
  if (callerSignal) {
    if (callerSignal.aborted) {
      clearTimeout(timer);
      return {
        ok: false,
        reason: "network_error",
        detail: "Caller aborted relay request",
      };
    }
    callerSignal.addEventListener("abort", onCallerAbort, { once: true });
  }

  try {
    const response = await fetchImpl(validated.url.toString(), {
      ...init,
      redirect: "manual",
      signal: controller.signal,
    });

    if (
      response.type === "opaqueredirect" ||
      (response.status >= 300 && response.status < 400)
    ) {
      await response.body?.cancel().catch(() => undefined);
      return {
        ok: false,
        reason: "redirect_blocked",
        detail:
          response.type === "opaqueredirect"
            ? "Upstream opaque redirect response rejected"
            : `Upstream redirect response ${String(response.status)} rejected`,
        status: response.status,
      };
    }

    return { ok: true, response, url: validated.url };
  } catch (error: unknown) {
    if (timedOut) {
      return {
        ok: false,
        reason: "timeout",
        detail: `Relay request timed out after ${String(rawTimeout)}ms`,
      };
    }
    const detail = error instanceof Error ? error.message : "Network request failed";
    return { ok: false, reason: "network_error", detail };
  } finally {
    clearTimeout(timer);
    if (callerSignal) {
      callerSignal.removeEventListener("abort", onCallerAbort);
    }
  }
}
