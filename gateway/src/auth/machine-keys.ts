import { z } from "zod";
import { PLATFORM_LIMITS } from "../policies/platform-limits.js";

export const MACHINE_KEY_PREFIX = "wfg_";
export const MACHINE_KEY_ID_PREFIX = "mk_";
export const MACHINE_KEY_RANDOM_BYTES = 32;
export const MACHINE_KEY_ID_RANDOM_BYTES = 18;
export const MACHINE_KEY_DISPLAY_SUFFIX_LENGTH = 6;

const MACHINE_KEY_TOKEN_REGEX = /^wfg_[A-Za-z0-9_-]{43}$/;
const MACHINE_KEY_ID_REGEX = /^mk_[A-Za-z0-9_-]{16,64}$/;
const MACHINE_KEY_PREFIX_DISPLAY_REGEX = /^wfg_[A-Za-z0-9_-]{6}$/;
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;
const BASE64URL_REGEX = /^[A-Za-z0-9_-]+$/;
const REPO_SEGMENT_REGEX = /^[a-z0-9_.-]+$/;
const BEARER_MACHINE_KEY_REGEX = /^[Bb][Ee][Aa][Rr][Ee][Rr] (wfg_[A-Za-z0-9_-]{43})$/;

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let index = 0; index < bytes.length; index += 1) {
    const byte = bytes[index] ?? 0;
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(encoded: string): Uint8Array<ArrayBuffer> | null {
  if (encoded.length === 0 || !BASE64URL_REGEX.test(encoded)) {
    return null;
  }
  const remainder = encoded.length % 4;
  if (remainder === 1) {
    return null;
  }
  const padding = remainder === 0 ? "" : "=".repeat(4 - remainder);
  const standard = `${encoded.replace(/-/g, "+").replace(/_/g, "/")}${padding}`;
  let binary: string;
  try {
    binary = atob(standard);
  } catch {
    return null;
  }
  const buffer = new ArrayBuffer(binary.length);
  const view = new Uint8Array(buffer);
  for (let index = 0; index < binary.length; index += 1) {
    view[index] = binary.charCodeAt(index);
  }
  if (bytesToBase64Url(view) !== encoded) {
    return null;
  }
  return view;
}

export function randomBase64Url(byteLength: number): string {
  if (!Number.isInteger(byteLength) || byteLength < 16) {
    throw new Error("CSPRNG byte length must be an integer >= 16");
  }
  const buffer = new ArrayBuffer(byteLength);
  const bytes = new Uint8Array(buffer);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

export function utf8ToBytes(value: string): Uint8Array<ArrayBuffer> {
  const encoded = new TextEncoder().encode(value);
  const buffer = new ArrayBuffer(encoded.byteLength);
  const view = new Uint8Array(buffer);
  view.set(encoded);
  return view;
}

export async function sha256Bytes(bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

export async function sha256Hex(value: string): Promise<string> {
  const digestBytes = await sha256Bytes(utf8ToBytes(value));
  let hex = "";
  for (let index = 0; index < digestBytes.length; index += 1) {
    const byte = digestBytes[index] ?? 0;
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

export function constantTimeEqualBytes(left: Uint8Array, right: Uint8Array): boolean {
  const maxLength = Math.max(left.length, right.length);
  let diff = left.length ^ right.length;
  for (let index = 0; index < maxLength; index += 1) {
    const leftByte = index < left.length ? (left[index] ?? 0) : 0;
    const rightByte = index < right.length ? (right[index] ?? 0) : 0;
    diff |= leftByte ^ rightByte;
  }
  return diff === 0;
}

export function constantTimeEqual(left: string, right: string): boolean {
  return constantTimeEqualBytes(utf8ToBytes(left), utf8ToBytes(right));
}

export function normalizeRepoSlug(raw: string): string | null {
  const normalized = raw.trim().toLowerCase();
  const slashIndex = normalized.indexOf("/");
  if (slashIndex <= 0 || slashIndex !== normalized.lastIndexOf("/")) {
    return null;
  }
  const owner = normalized.slice(0, slashIndex);
  const repo = normalized.slice(slashIndex + 1);
  if (owner === "." || owner === ".." || repo === "." || repo === "..") {
    return null;
  }
  if (!REPO_SEGMENT_REGEX.test(owner) || !REPO_SEGMENT_REGEX.test(repo)) {
    return null;
  }
  return `${owner}/${repo}`;
}

function dedupeStrings(values: readonly string[]): readonly string[] {
  return Array.from(new Set(values));
}

function dedupeNumbers(values: readonly number[]): readonly number[] {
  return Array.from(new Set(values));
}

const NormalizedRepoSchema = z
  .string()
  .trim()
  .transform((value, ctx) => {
    const normalized = normalizeRepoSlug(value);
    if (normalized === null) {
      ctx.addIssue({ code: "custom", message: "Expected owner/repo format" });
      return z.NEVER;
    }
    return normalized;
  });

const IsoUtcTimestampSchema = z.string().datetime();

export const MachineKeyRecordSchema = z
  .object({
    id: z.string().regex(MACHINE_KEY_ID_REGEX),
    tokenHash: z.string().regex(SHA256_HEX_REGEX),
    prefix: z.string().regex(MACHINE_KEY_PREFIX_DISPLAY_REGEX),
    ownerUserId: z.number().int().positive(),
    ownerLogin: z.string().trim().min(1).max(100),
    allowedInstallations: z.array(z.number().int().positive()).readonly(),
    allowedRepos: z.array(NormalizedRepoSchema).readonly(),
    label: z.string().trim().min(1).max(100),
    createdAt: IsoUtcTimestampSchema,
    lastUsedAt: IsoUtcTimestampSchema.nullable(),
    revoked: z.boolean(),
    revokedAt: IsoUtcTimestampSchema.nullable(),
  })
  .strict();

export type MachineKeyRecord = z.infer<typeof MachineKeyRecordSchema>;

export const CreateMachineKeyInputSchema = z
  .object({
    ownerUserId: z.number().int().positive(),
    ownerLogin: z.string().trim().min(1).max(100),
    allowedInstallations: z.array(z.number().int().positive()).default([]),
    allowedRepos: z.array(NormalizedRepoSchema).default([]),
    label: z.string().trim().min(1).max(100),
    nowIso: IsoUtcTimestampSchema.optional(),
  })
  .strict();

export type CreateMachineKeyInput = z.input<typeof CreateMachineKeyInputSchema>;

export interface MintedMachineKey {
  readonly token: string;
  readonly record: MachineKeyRecord;
}

export interface MachineKeyStore {
  put(record: MachineKeyRecord): Promise<void>;
  findByHash(tokenHash: string): Promise<MachineKeyRecord | null>;
  listByOwner(ownerUserId: number): Promise<readonly MachineKeyRecord[]>;
  revoke(id: string, ownerUserId: number, revokedAt: string): Promise<MachineKeyRecord | null>;
  touchLastUsed(id: string, lastUsedAt: string): Promise<void>;
}

export class InMemoryMachineKeyStore implements MachineKeyStore {
  private readonly recordsById = new Map<string, MachineKeyRecord>();
  private readonly idByHash = new Map<string, string>();

  public async put(record: MachineKeyRecord): Promise<void> {
    const validated = MachineKeyRecordSchema.parse(record);
    const existing = this.recordsById.get(validated.id);
    if (existing !== undefined && existing.tokenHash !== validated.tokenHash) {
      this.idByHash.delete(existing.tokenHash);
    }
    this.recordsById.set(validated.id, validated);
    this.idByHash.set(validated.tokenHash, validated.id);
  }

  public async findByHash(tokenHash: string): Promise<MachineKeyRecord | null> {
    const id = this.idByHash.get(tokenHash);
    if (id === undefined) {
      return null;
    }
    return this.recordsById.get(id) ?? null;
  }

  public async listByOwner(ownerUserId: number): Promise<readonly MachineKeyRecord[]> {
    const matches: MachineKeyRecord[] = [];
    for (const record of this.recordsById.values()) {
      if (record.ownerUserId === ownerUserId) {
        matches.push(record);
      }
    }
    return matches;
  }

  public async revoke(
    id: string,
    ownerUserId: number,
    revokedAt: string,
  ): Promise<MachineKeyRecord | null> {
    const existing = this.recordsById.get(id);
    if (existing === undefined || existing.ownerUserId !== ownerUserId) {
      return null;
    }
    const updated: MachineKeyRecord = {
      id: existing.id,
      tokenHash: existing.tokenHash,
      prefix: existing.prefix,
      ownerUserId: existing.ownerUserId,
      ownerLogin: existing.ownerLogin,
      allowedInstallations: existing.allowedInstallations,
      allowedRepos: existing.allowedRepos,
      label: existing.label,
      createdAt: existing.createdAt,
      lastUsedAt: existing.lastUsedAt,
      revoked: true,
      revokedAt: IsoUtcTimestampSchema.parse(revokedAt),
    };
    this.recordsById.set(id, updated);
    return updated;
  }

  public async touchLastUsed(id: string, lastUsedAt: string): Promise<void> {
    const existing = this.recordsById.get(id);
    if (existing === undefined) {
      return;
    }
    const updated: MachineKeyRecord = {
      id: existing.id,
      tokenHash: existing.tokenHash,
      prefix: existing.prefix,
      ownerUserId: existing.ownerUserId,
      ownerLogin: existing.ownerLogin,
      allowedInstallations: existing.allowedInstallations,
      allowedRepos: existing.allowedRepos,
      label: existing.label,
      createdAt: existing.createdAt,
      lastUsedAt: IsoUtcTimestampSchema.parse(lastUsedAt),
      revoked: existing.revoked,
      revokedAt: existing.revokedAt,
    };
    this.recordsById.set(id, updated);
  }
}

export async function mintMachineKey(input: CreateMachineKeyInput): Promise<MintedMachineKey> {
  const parsed = CreateMachineKeyInputSchema.parse(input);
  const payload = randomBase64Url(MACHINE_KEY_RANDOM_BYTES);
  const token = `${MACHINE_KEY_PREFIX}${payload}`;
  if (!MACHINE_KEY_TOKEN_REGEX.test(token)) {
    throw new Error("Generated Machine Key failed format verification");
  }
  const id = `${MACHINE_KEY_ID_PREFIX}${randomBase64Url(MACHINE_KEY_ID_RANDOM_BYTES)}`;
  const tokenHash = await sha256Hex(token);
  const prefix = `${MACHINE_KEY_PREFIX}${payload.slice(0, MACHINE_KEY_DISPLAY_SUFFIX_LENGTH)}`;
  const createdAt = parsed.nowIso ?? new Date().toISOString();

  const record = MachineKeyRecordSchema.parse({
    id,
    tokenHash,
    prefix,
    ownerUserId: parsed.ownerUserId,
    ownerLogin: parsed.ownerLogin,
    allowedInstallations: dedupeNumbers(parsed.allowedInstallations),
    allowedRepos: dedupeStrings(parsed.allowedRepos),
    label: parsed.label,
    createdAt,
    lastUsedAt: null,
    revoked: false,
    revokedAt: null,
  });

  return { token, record };
}

export function parseBearerMachineKey(authorizationHeader: string | null): string | null {
  if (authorizationHeader === null) {
    return null;
  }
  const match = BEARER_MACHINE_KEY_REGEX.exec(authorizationHeader);
  if (match === null) {
    return null;
  }
  const token = match[1];
  if (token === undefined || !MACHINE_KEY_TOKEN_REGEX.test(token)) {
    return null;
  }
  return token;
}

export type MachineKeyVerificationFailureReason = "missing_or_malformed" | "unknown_key" | "revoked";

export type MachineKeyVerificationResult =
  | { readonly ok: true; readonly record: MachineKeyRecord }
  | { readonly ok: false; readonly reason: MachineKeyVerificationFailureReason };

export async function verifyMachineKey(
  authorizationHeader: string | null,
  store: MachineKeyStore,
  nowIso?: string,
): Promise<MachineKeyVerificationResult> {
  const token = parseBearerMachineKey(authorizationHeader);
  if (token === null) {
    return { ok: false, reason: "missing_or_malformed" };
  }
  const computedHash = await sha256Hex(token);
  const record = await store.findByHash(computedHash);
  if (record === null) {
    return { ok: false, reason: "unknown_key" };
  }
  const parsed = MachineKeyRecordSchema.safeParse(record);
  if (!parsed.success || !constantTimeEqual(computedHash, parsed.data.tokenHash)) {
    return { ok: false, reason: "unknown_key" };
  }
  if (parsed.data.revoked || parsed.data.revokedAt !== null) {
    return { ok: false, reason: "revoked" };
  }
  if (nowIso !== undefined) {
    const validatedNow = IsoUtcTimestampSchema.parse(nowIso);
    const nowMs = Date.parse(validatedNow);
    const lastUsedMs =
      parsed.data.lastUsedAt !== null ? Date.parse(parsed.data.lastUsedAt) : Number.NaN;
    const shouldTouch =
      parsed.data.lastUsedAt === null ||
      !Number.isFinite(lastUsedMs) ||
      !Number.isFinite(nowMs) ||
      nowMs - lastUsedMs >= PLATFORM_LIMITS.machineKeyTouchMinIntervalMs;
    if (shouldTouch) {
      await store.touchLastUsed(parsed.data.id, validatedNow);
      return {
        ok: true,
        record: {
          id: parsed.data.id,
          tokenHash: parsed.data.tokenHash,
          prefix: parsed.data.prefix,
          ownerUserId: parsed.data.ownerUserId,
          ownerLogin: parsed.data.ownerLogin,
          allowedInstallations: parsed.data.allowedInstallations,
          allowedRepos: parsed.data.allowedRepos,
          label: parsed.data.label,
          createdAt: parsed.data.createdAt,
          lastUsedAt: validatedNow,
          revoked: parsed.data.revoked,
          revokedAt: parsed.data.revokedAt,
        },
      };
    }
    return { ok: true, record: parsed.data };
  }
  return { ok: true, record: parsed.data };
}

/**
 * Target repository authorization check input.
 *
 * Trust boundary invariant: callers MUST resolve `installationId` server-side
 * from authoritative RepoHub or GitHub state for `repo`, and never accept a
 * client-supplied `installationId`.
 */
export interface RepoSubscriptionTarget {
  readonly repo: string;
  readonly installationId?: number;
}

/**
 * Fail-closed subscription authorization check for a Machine Key.
 *
 * Trust boundary invariant: callers MUST resolve `target.installationId`
 * server-side from authoritative RepoHub or GitHub state for `target.repo`,
 * and never accept a client-supplied `installationId`.
 */
export function canSubscribeRepo(
  record: MachineKeyRecord,
  target: RepoSubscriptionTarget,
): boolean {
  if (record.revoked || record.revokedAt !== null) {
    return false;
  }
  if (
    target.installationId !== undefined &&
    (!Number.isInteger(target.installationId) || target.installationId <= 0)
  ) {
    return false;
  }
  const normalizedRepo = normalizeRepoSlug(target.repo);
  if (normalizedRepo === null) {
    return false;
  }
  const hasRepos = record.allowedRepos.length > 0;
  const hasInstallations = record.allowedInstallations.length > 0;
  if (!hasRepos && !hasInstallations) {
    return false;
  }
  const installationAllowed =
    hasInstallations &&
    target.installationId !== undefined &&
    record.allowedInstallations.includes(target.installationId);

  if (hasRepos) {
    const repoAllowed = record.allowedRepos.some(
      (allowed) => normalizeRepoSlug(allowed) === normalizedRepo,
    );
    if (!repoAllowed) {
      return false;
    }
    if (hasInstallations) {
      return installationAllowed;
    }
    return true;
  }
  return installationAllowed;
}
