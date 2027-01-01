import {
  WakeupDestinationRecordSchema,
  type WakeupDestinationRecord,
} from "@wfg/protocol";
import { z } from "zod";
import {
  MachineKeyRecordSchema,
  constantTimeEqual,
  normalizeRepoSlug,
  type MachineKeyRecord,
  type MachineKeyStore,
  type OAuthLoginChallenge,
  OAuthLoginChallengeSchema,
} from "../auth/index.js";
import type { SqlParam, SqlRow, SqlStorageAdapter } from "../do/index.js";
import type {
  OAuthChallengeStore,
  RelayChallengeStore,
  StoredRelayChallenge,
} from "../hub-runtime.js";
import {
  DEFAULT_CIRCUIT_COOLDOWN_MS,
  DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
  DEFAULT_CIRCUIT_PROBE_TIMEOUT_MS,
  SqlRelayQuotaStore,
  getUtcMonthKey,
  validateRelayUrl,
  type CircuitState,
  type RelayCircuitBreakerOptions,
  type RelayQuotaResult,
  type RelayQuotaUsage,
  type SsrfGuardOptions,
} from "../relay/index.js";
import {
  PLATFORM_LIMITS,
  computeUtcWindow,
  type RateBudgetWindowKind,
} from "../policies/platform-limits.js";

export const DEFAULT_MAX_ACTIVE_KEYS_PER_OWNER = PLATFORM_LIMITS.maxActiveKeysPerOwner;
export const DEFAULT_MAX_GLOBAL_REGISTERED_OWNERS = PLATFORM_LIMITS.maxGlobalRegisteredOwners;
export const REVOKED_MACHINE_KEY_RETENTION_MS = PLATFORM_LIMITS.revokedMachineKeyRetentionMs;
export const DEFAULT_MAX_RELAY_TARGETS_PER_OWNER = PLATFORM_LIMITS.maxRelayTargetsPerOwner;
export const DEFAULT_MAX_RELAY_TARGETS_PER_SCOPE = PLATFORM_LIMITS.maxRelayTargetsPerScope;
export const DEFAULT_MAX_PENDING_RELAY_CHALLENGES_PER_OWNER =
  PLATFORM_LIMITS.maxPendingRelayChallengesPerOwner;

const SQL_IN_CHUNK_SIZE = 99;
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;
const RAW_SECRET_PREFIXES: readonly string[] = [
  "wfg_",
  "ghu_",
  "gho_",
  "ghp_",
  "ghs_",
  "ghr_",
  "github_pat_",
];
const RAW_SECRET_PATTERN = /(?:wfg_|gh[uopsr]_|github_pat_)[A-Za-z0-9_-]+/;
const IsoUtcDatetimeSchema = z.string().datetime();

const StoredJsonStringArraySchema = z.array(z.string());
const StoredJsonNumberArraySchema = z.array(z.number().int().positive());

function runInTx<T>(sql: SqlStorageAdapter, fn: () => T): T {
  return sql.transactionSync ? sql.transactionSync(fn) : fn();
}

function readString(row: SqlRow | undefined, column: string): string | null {
  if (row === undefined) {
    return null;
  }
  const value = row[column];
  return typeof value === "string" ? value : null;
}

function readNullableString(row: SqlRow | undefined, column: string): string | null {
  if (row === undefined) {
    return null;
  }
  const value = row[column];
  return typeof value === "string" ? value : null;
}

function readNumber(row: SqlRow | undefined, column: string): number | null {
  if (row === undefined) {
    return null;
  }
  const value = row[column];
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === "string" && /^\d+$/.test(value)) {
    const parsed = Number(value);
    if (Number.isSafeInteger(parsed)) {
      return parsed;
    }
  }
  return null;
}

function readNullableNumber(row: SqlRow | undefined, column: string): number | null {
  if (row === undefined) {
    return null;
  }
  const value = row[column];
  if (value === null || value === undefined) {
    return null;
  }
  return readNumber(row, column);
}

function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.+$/, "");
}

function decodeValidPercentSequences(input: string): string {
  return input.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run.replace(/%([0-9A-Fa-f]{2})/g, (pair, hex: string) => {
        const code = Number.parseInt(hex, 16);
        return code >= 0x20 && code <= 0x7e ? String.fromCharCode(code) : pair;
      });
    }
  });
}

function containsRawSecretToken(raw: string): boolean {
  if (RAW_SECRET_PATTERN.test(raw)) {
    return true;
  }
  let current = raw;
  for (let pass = 0; pass < 2; pass += 1) {
    const decoded = decodeValidPercentSequences(current);
    if (decoded === current) {
      break;
    }
    if (RAW_SECRET_PATTERN.test(decoded)) {
      return true;
    }
    current = decoded;
  }
  return false;
}

export class CustodyViolationError extends Error {
  public readonly code: "custody_violation" = "custody_violation";

  public constructor(message: string) {
    super(message);
    this.name = "CustodyViolationError";
  }
}

export function isCustodyViolationError(error: unknown): error is CustodyViolationError {
  if (error instanceof CustodyViolationError) {
    return true;
  }
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "custody_violation"
  );
}

export class RelayTargetLimitError extends Error {
  public readonly code: "relay_target_limit_exceeded" = "relay_target_limit_exceeded";
  public readonly scope: "owner" | "scope";

  public constructor(scope: "owner" | "scope", limit: number) {
    super(`Active relay target ${scope} limit of ${String(limit)} reached`);
    this.name = "RelayTargetLimitError";
    this.scope = scope;
  }
}

export function isRelayTargetLimitError(error: unknown): error is RelayTargetLimitError {
  if (error instanceof RelayTargetLimitError) {
    return true;
  }
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "relay_target_limit_exceeded"
  );
}

export class RelayChallengeLimitError extends Error {
  public readonly code: "relay_challenge_limit_exceeded" = "relay_challenge_limit_exceeded";

  public constructor(limit: number) {
    super(`Pending relay challenge limit of ${String(limit)} reached`);
    this.name = "RelayChallengeLimitError";
  }
}

export function isRelayChallengeLimitError(error: unknown): error is RelayChallengeLimitError {
  if (error instanceof RelayChallengeLimitError) {
    return true;
  }
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "relay_challenge_limit_exceeded"
  );
}

function assertMachineKeyCustody(record: MachineKeyRecord): void {
  if (RAW_SECRET_PREFIXES.some((prefix) => record.tokenHash.startsWith(prefix))) {
    throw new CustodyViolationError("Raw secret token rejected from tokenHash storage");
  }
  if (!SHA256_HEX_REGEX.test(record.tokenHash)) {
    throw new CustodyViolationError(
      "Machine Key tokenHash must be a 64-character lowercase SHA-256 hex digest",
    );
  }
  if (containsRawSecretToken(record.id)) {
    throw new CustodyViolationError("Raw secret token rejected from Machine Key id");
  }
  if (containsRawSecretToken(record.ownerLogin)) {
    throw new CustodyViolationError("Raw secret token rejected from Machine Key ownerLogin");
  }
  if (containsRawSecretToken(record.label)) {
    throw new CustodyViolationError("Raw secret token rejected from Machine Key label");
  }
  for (const repo of record.allowedRepos) {
    if (containsRawSecretToken(repo)) {
      throw new CustodyViolationError("Raw secret token rejected from Machine Key allowedRepos");
    }
  }
}

export class MachineKeyLimitError extends Error {
  public readonly code: "key_limit_exceeded" = "key_limit_exceeded";

  public constructor(limit: number) {
    super(`Active Machine Key limit of ${String(limit)} reached`);
    this.name = "MachineKeyLimitError";
  }
}

export function isMachineKeyLimitError(error: unknown): error is MachineKeyLimitError {
  if (error instanceof MachineKeyLimitError) {
    return true;
  }
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "key_limit_exceeded"
  );
}

export class GlobalOwnerLimitError extends Error {
  public readonly code: "global_owner_limit_exceeded" = "global_owner_limit_exceeded";
  public readonly limit: number;

  public constructor(limit: number) {
    super(`Global registered owner limit of ${String(limit)} reached`);
    this.name = "GlobalOwnerLimitError";
    this.limit = limit;
  }
}

export function isGlobalOwnerLimitError(error: unknown): error is GlobalOwnerLimitError {
  if (error instanceof GlobalOwnerLimitError) {
    return true;
  }
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "global_owner_limit_exceeded"
  );
}

export interface SqlMachineKeyStoreOptions {
  readonly maxActiveKeysPerOwner?: number;
  readonly maxGlobalRegisteredOwners?: number;
  readonly revokedKeyRetentionMs?: number;
}

function parseMachineKeyRow(row: SqlRow | undefined): MachineKeyRecord | null {
  if (row === undefined) {
    return null;
  }
  const allowedReposRaw = readString(row, "allowed_repos_json");
  const allowedInstallsRaw = readString(row, "allowed_installations_json");
  if (allowedReposRaw === null || allowedInstallsRaw === null) {
    return null;
  }
  let reposDecoded: unknown;
  let installsDecoded: unknown;
  try {
    reposDecoded = JSON.parse(allowedReposRaw);
    installsDecoded = JSON.parse(allowedInstallsRaw);
  } catch {
    return null;
  }
  const parsedRepos = StoredJsonStringArraySchema.safeParse(reposDecoded);
  const parsedInstalls = StoredJsonNumberArraySchema.safeParse(installsDecoded);
  if (!parsedRepos.success || !parsedInstalls.success) {
    return null;
  }
  const revokedNum = readNumber(row, "revoked");
  const candidate = {
    id: readString(row, "id"),
    tokenHash: readString(row, "token_hash"),
    prefix: readString(row, "prefix"),
    ownerUserId: readNumber(row, "owner_user_id"),
    ownerLogin: readString(row, "owner_login"),
    allowedRepos: parsedRepos.data,
    allowedInstallations: parsedInstalls.data,
    label: readString(row, "label"),
    createdAt: readString(row, "created_at"),
    lastUsedAt: readNullableString(row, "last_used_at"),
    revoked: revokedNum === 1,
    revokedAt: readNullableString(row, "revoked_at"),
  };
  const parsed = MachineKeyRecordSchema.safeParse(candidate);
  return parsed.success ? parsed.data : null;
}

export class SqlMachineKeyStore implements MachineKeyStore {
  private readonly sql: SqlStorageAdapter;
  private readonly maxActiveKeysPerOwner: number;
  private readonly maxGlobalRegisteredOwners: number;
  private readonly revokedKeyRetentionMs: number;

  public constructor(sql: SqlStorageAdapter, options: SqlMachineKeyStoreOptions = {}) {
    const maxKeys = options.maxActiveKeysPerOwner ?? DEFAULT_MAX_ACTIVE_KEYS_PER_OWNER;
    if (!Number.isSafeInteger(maxKeys) || maxKeys <= 0) {
      throw new Error("maxActiveKeysPerOwner must be a positive safe integer");
    }
    const maxOwners = options.maxGlobalRegisteredOwners ?? DEFAULT_MAX_GLOBAL_REGISTERED_OWNERS;
    if (!Number.isSafeInteger(maxOwners) || maxOwners <= 0) {
      throw new Error("maxGlobalRegisteredOwners must be a positive safe integer");
    }
    const retentionMs = options.revokedKeyRetentionMs ?? REVOKED_MACHINE_KEY_RETENTION_MS;
    if (!Number.isSafeInteger(retentionMs) || retentionMs <= 0) {
      throw new Error("revokedKeyRetentionMs must be a positive safe integer");
    }
    this.sql = sql;
    this.maxActiveKeysPerOwner = maxKeys;
    this.maxGlobalRegisteredOwners = maxOwners;
    this.revokedKeyRetentionMs = retentionMs;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS cp_machine_keys (id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, prefix TEXT NOT NULL, owner_user_id INTEGER NOT NULL, owner_login TEXT NOT NULL, allowed_repos_json TEXT NOT NULL, allowed_installations_json TEXT NOT NULL, label TEXT NOT NULL, created_at TEXT NOT NULL, last_used_at TEXT, revoked INTEGER NOT NULL DEFAULT 0, revoked_at TEXT)",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_cp_machine_keys_owner ON cp_machine_keys (owner_user_id)",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_cp_machine_keys_revoked ON cp_machine_keys (revoked, revoked_at)",
    );
  }

  public async put(record: MachineKeyRecord): Promise<void> {
    assertMachineKeyCustody(record);
    const validated = MachineKeyRecordSchema.parse(record);
    assertMachineKeyCustody(validated);
    if (validated.revoked !== (validated.revokedAt !== null)) {
      throw new Error("Machine Key revocation flags must be consistent");
    }

    runInTx(this.sql, () => {
      const createdAtMs = Date.parse(validated.createdAt);
      if (Number.isFinite(createdAtMs)) {
        const pruneCutoffIso = new Date(
          Math.max(0, createdAtMs - this.revokedKeyRetentionMs),
        ).toISOString();
        this.sql.exec(
          "DELETE FROM cp_machine_keys WHERE revoked = 1 AND revoked_at IS NOT NULL AND revoked_at < ?",
          pruneCutoffIso,
        );
      }

      const existingRows = this.sql.exec(
        "SELECT owner_user_id, revoked, revoked_at FROM cp_machine_keys WHERE id = ?",
        validated.id,
      );
      const existingRow = existingRows[0];
      if (existingRow !== undefined) {
        if (readNumber(existingRow, "owner_user_id") !== validated.ownerUserId) {
          throw new Error("Cross-owner Machine Key overwrite rejected");
        }
        const existingRevoked =
          readNumber(existingRow, "revoked") === 1 ||
          readNullableString(existingRow, "revoked_at") !== null;
        if (existingRevoked && (!validated.revoked || validated.revokedAt === null)) {
          throw new Error("Revoked Machine Key cannot be reactivated");
        }
      }
      const existingActiveForOwner =
        existingRow !== undefined &&
        readNumber(existingRow, "owner_user_id") === validated.ownerUserId &&
        readNumber(existingRow, "revoked") === 0 &&
        readNullableString(existingRow, "revoked_at") === null;

      const incomingActive = !validated.revoked && validated.revokedAt === null;
      if (incomingActive && !existingActiveForOwner) {
        const countRows = this.sql.exec(
          "SELECT COUNT(*) AS ACTIVE_COUNT FROM cp_machine_keys WHERE owner_user_id = ? AND revoked = 0 AND revoked_at IS NULL",
          validated.ownerUserId,
        );
        const activeCount = readNumber(countRows[0], "ACTIVE_COUNT") ?? 0;
        if (activeCount === 0) {
          const ownerCountRows = this.sql.exec(
            "SELECT COUNT(DISTINCT owner_user_id) AS OWNER_COUNT FROM cp_machine_keys WHERE revoked = 0 AND revoked_at IS NULL",
          );
          const ownerCount = readNumber(ownerCountRows[0], "OWNER_COUNT") ?? 0;
          if (ownerCount >= this.maxGlobalRegisteredOwners) {
            throw new GlobalOwnerLimitError(this.maxGlobalRegisteredOwners);
          }
        }
        if (activeCount >= this.maxActiveKeysPerOwner) {
          throw new MachineKeyLimitError(this.maxActiveKeysPerOwner);
        }
      }

      this.sql.exec(
        "INSERT INTO cp_machine_keys (id, token_hash, prefix, owner_user_id, owner_login, allowed_repos_json, allowed_installations_json, label, created_at, last_used_at, revoked, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET token_hash = excluded.token_hash, prefix = excluded.prefix, owner_user_id = excluded.owner_user_id, owner_login = excluded.owner_login, allowed_repos_json = excluded.allowed_repos_json, allowed_installations_json = excluded.allowed_installations_json, label = excluded.label, created_at = excluded.created_at, last_used_at = excluded.last_used_at, revoked = excluded.revoked, revoked_at = excluded.revoked_at",
        validated.id,
        validated.tokenHash,
        validated.prefix,
        validated.ownerUserId,
        validated.ownerLogin,
        JSON.stringify(validated.allowedRepos),
        JSON.stringify(validated.allowedInstallations),
        validated.label,
        validated.createdAt,
        validated.lastUsedAt,
        validated.revoked ? 1 : 0,
        validated.revokedAt,
      );
    });
  }

  public async findByHash(tokenHash: string): Promise<MachineKeyRecord | null> {
    if (!SHA256_HEX_REGEX.test(tokenHash)) {
      return null;
    }
    const rows = this.sql.exec(
      "SELECT id, token_hash, prefix, owner_user_id, owner_login, allowed_repos_json, allowed_installations_json, label, created_at, last_used_at, revoked, revoked_at FROM cp_machine_keys WHERE token_hash = ?",
      tokenHash,
    );
    const parsed = parseMachineKeyRow(rows[0]);
    if (parsed === null) {
      return null;
    }
    if (!constantTimeEqual(tokenHash, parsed.tokenHash)) {
      return null;
    }
    return parsed;
  }

  public async listByOwner(ownerUserId: number): Promise<readonly MachineKeyRecord[]> {
    if (!Number.isSafeInteger(ownerUserId) || ownerUserId <= 0) {
      return [];
    }
    const rows = this.sql.exec(
      "SELECT id, token_hash, prefix, owner_user_id, owner_login, allowed_repos_json, allowed_installations_json, label, created_at, last_used_at, revoked, revoked_at FROM cp_machine_keys WHERE owner_user_id = ? ORDER BY created_at ASC, id ASC",
      ownerUserId,
    );
    const results: MachineKeyRecord[] = [];
    for (const row of rows) {
      const parsed = parseMachineKeyRow(row);
      if (parsed !== null) {
        results.push(parsed);
      }
    }
    return results;
  }

  public async revoke(
    id: string,
    ownerUserId: number,
    revokedAt: string,
  ): Promise<MachineKeyRecord | null> {
    const validatedRevokedAt = IsoUtcDatetimeSchema.parse(revokedAt);
    return runInTx(this.sql, () => {
      const existingRows = this.sql.exec(
        "SELECT id FROM cp_machine_keys WHERE id = ? AND owner_user_id = ?",
        id,
        ownerUserId,
      );
      if (existingRows.length === 0) {
        return null;
      }
      this.sql.exec(
        "UPDATE cp_machine_keys SET revoked = 1, revoked_at = COALESCE(revoked_at, ?) WHERE id = ? AND owner_user_id = ?",
        validatedRevokedAt,
        id,
        ownerUserId,
      );
      const updatedRows = this.sql.exec(
        "SELECT id, token_hash, prefix, owner_user_id, owner_login, allowed_repos_json, allowed_installations_json, label, created_at, last_used_at, revoked, revoked_at FROM cp_machine_keys WHERE id = ? AND owner_user_id = ?",
        id,
        ownerUserId,
      );
      return parseMachineKeyRow(updatedRows[0]);
    });
  }

  public async touchLastUsed(id: string, lastUsedAt: string): Promise<void> {
    const validatedLastUsedAt = IsoUtcDatetimeSchema.parse(lastUsedAt);
    this.sql.exec(
      "UPDATE cp_machine_keys SET last_used_at = ? WHERE id = ?",
      validatedLastUsedAt,
      id,
    );
  }

  public countActiveOwners(): number {
    const rows = this.sql.exec(
      "SELECT COUNT(DISTINCT owner_user_id) AS OWNER_COUNT FROM cp_machine_keys WHERE revoked = 0 AND revoked_at IS NULL",
    );
    return readNumber(rows[0], "OWNER_COUNT") ?? 0;
  }
}

export const DEFAULT_MAX_ACTIVE_OAUTH_CHALLENGES = 1000;

export class OAuthChallengeLimitError extends Error {
  public readonly code: "oauth_challenge_limit_exceeded" = "oauth_challenge_limit_exceeded";

  public constructor(limit: number) {
    super(`Active OAuth challenge limit of ${String(limit)} reached`);
    this.name = "OAuthChallengeLimitError";
  }
}

export function isOAuthChallengeLimitError(error: unknown): error is OAuthChallengeLimitError {
  if (error instanceof OAuthChallengeLimitError) {
    return true;
  }
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "oauth_challenge_limit_exceeded"
  );
}

export interface SqlOAuthChallengeStoreOptions {
  readonly maxActiveChallenges?: number;
}

function parseOAuthChallengeRow(row: SqlRow | undefined): OAuthLoginChallenge | null {
  if (row === undefined) {
    return null;
  }
  const returnOrigin = readNullableString(row, "return_origin");
  const mode = readNullableString(row, "mode");
  const candidate = {
    state: readString(row, "state"),
    codeVerifier: readString(row, "code_verifier"),
    codeChallenge: readString(row, "code_challenge"),
    createdAtMs: readNumber(row, "created_at_ms"),
    expiresAtMs: readNumber(row, "expires_at_ms"),
    ...(returnOrigin !== null && returnOrigin.length > 0 ? { returnOrigin } : {}),
    ...(mode !== null && mode.length > 0 ? { mode } : {}),
  };
  const parsed = OAuthLoginChallengeSchema.safeParse(candidate);
  return parsed.success ? parsed.data : null;
}

export class SqlOAuthChallengeStore implements OAuthChallengeStore {
  private readonly sql: SqlStorageAdapter;
  private readonly maxActiveChallenges: number;

  public constructor(
    sql: SqlStorageAdapter,
    options: SqlOAuthChallengeStoreOptions = {},
  ) {
    const maxActive = options.maxActiveChallenges ?? DEFAULT_MAX_ACTIVE_OAUTH_CHALLENGES;
    if (!Number.isSafeInteger(maxActive) || maxActive <= 0) {
      throw new Error("maxActiveChallenges must be a positive safe integer");
    }
    this.sql = sql;
    this.maxActiveChallenges = maxActive;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS cp_oauth_challenges (session_id TEXT PRIMARY KEY, state TEXT NOT NULL, code_verifier TEXT NOT NULL, code_challenge TEXT NOT NULL, created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, return_origin TEXT, mode TEXT)",
    );
    try {
      this.sql.exec("ALTER TABLE cp_oauth_challenges ADD COLUMN return_origin TEXT");
    } catch {
      // Column already exists on migrated Durable Objects.
    }
    try {
      this.sql.exec("ALTER TABLE cp_oauth_challenges ADD COLUMN mode TEXT");
    } catch {
      // Column already exists on migrated Durable Objects.
    }
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_cp_oauth_challenges_expires ON cp_oauth_challenges (expires_at_ms)",
    );
  }

  public async set(
    sessionId: string,
    challenge: OAuthLoginChallenge,
    nowMs?: number,
  ): Promise<void> {
    if (sessionId.length === 0 || sessionId.length > 256) {
      throw new Error("OAuth sessionId must be between 1 and 256 characters");
    }
    const validated = OAuthLoginChallengeSchema.parse(challenge);
    const effectiveNowMs =
      nowMs !== undefined && Number.isFinite(nowMs) ? nowMs : validated.createdAtMs;
    runInTx(this.sql, () => {
      this.sql.exec("DELETE FROM cp_oauth_challenges WHERE expires_at_ms <= ?", effectiveNowMs);
      const existing = this.sql.exec(
        "SELECT session_id FROM cp_oauth_challenges WHERE session_id = ?",
        sessionId,
      );
      if (existing.length === 0) {
        const countRows = this.sql.exec(
          "SELECT COUNT(*) AS ACTIVE_COUNT FROM cp_oauth_challenges",
        );
        const activeCount = readNumber(countRows[0], "ACTIVE_COUNT") ?? 0;
        if (activeCount >= this.maxActiveChallenges) {
          throw new OAuthChallengeLimitError(this.maxActiveChallenges);
        }
      }
      this.sql.exec(
        "INSERT INTO cp_oauth_challenges (session_id, state, code_verifier, code_challenge, created_at_ms, expires_at_ms, return_origin, mode) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(session_id) DO UPDATE SET state = excluded.state, code_verifier = excluded.code_verifier, code_challenge = excluded.code_challenge, created_at_ms = excluded.created_at_ms, expires_at_ms = excluded.expires_at_ms, return_origin = excluded.return_origin, mode = excluded.mode",
        sessionId,
        validated.state,
        validated.codeVerifier,
        validated.codeChallenge,
        validated.createdAtMs,
        validated.expiresAtMs,
        validated.returnOrigin ?? null,
        validated.mode,
      );
    });
  }

  public async get(
    sessionId: string,
    nowMs: number = Date.now(),
  ): Promise<OAuthLoginChallenge | null> {
    return runInTx(this.sql, () => {
      this.sql.exec("DELETE FROM cp_oauth_challenges WHERE expires_at_ms <= ?", nowMs);
      const rows = this.sql.exec(
        "SELECT state, code_verifier, code_challenge, created_at_ms, expires_at_ms, return_origin, mode FROM cp_oauth_challenges WHERE session_id = ? AND expires_at_ms > ?",
        sessionId,
        nowMs,
      );
      return parseOAuthChallengeRow(rows[0]);
    });
  }

  public async consume(
    sessionId: string,
    nowMs: number = Date.now(),
  ): Promise<OAuthLoginChallenge | null> {
    return runInTx(this.sql, () => {
      this.sql.exec("DELETE FROM cp_oauth_challenges WHERE expires_at_ms <= ?", nowMs);
      const rows = this.sql.exec(
        "DELETE FROM cp_oauth_challenges WHERE session_id = ? AND expires_at_ms > ? RETURNING state, code_verifier, code_challenge, created_at_ms, expires_at_ms, return_origin, mode",
        sessionId,
        nowMs,
      );
      return parseOAuthChallengeRow(rows[0]);
    });
  }

  public async delete(sessionId: string): Promise<void> {
    this.sql.exec("DELETE FROM cp_oauth_challenges WHERE session_id = ?", sessionId);
  }

  public async pruneExpired(nowMs: number): Promise<void> {
    this.sql.exec("DELETE FROM cp_oauth_challenges WHERE expires_at_ms <= ?", nowMs);
  }
}

export interface SqlRelayChallengeStoreOptions {
  readonly maxPendingChallengesPerOwner?: number;
}

export class SqlRelayChallengeStore implements RelayChallengeStore {
  private readonly sql: SqlStorageAdapter;
  private readonly maxPendingChallengesPerOwner: number;

  public constructor(
    sql: SqlStorageAdapter,
    options: SqlRelayChallengeStoreOptions = {},
  ) {
    const maxPending =
      options.maxPendingChallengesPerOwner ??
      DEFAULT_MAX_PENDING_RELAY_CHALLENGES_PER_OWNER;
    if (!Number.isSafeInteger(maxPending) || maxPending <= 0) {
      throw new Error("maxPendingChallengesPerOwner must be a positive safe integer");
    }
    this.sql = sql;
    this.maxPendingChallengesPerOwner = maxPending;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS cp_relay_challenges (owner_user_id INTEGER NOT NULL, host TEXT NOT NULL, token TEXT NOT NULL, expires_at_ms INTEGER NOT NULL, PRIMARY KEY (owner_user_id, host))",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_cp_relay_challenges_expires ON cp_relay_challenges (expires_at_ms)",
    );
  }

  private parseRow(row: SqlRow | undefined): StoredRelayChallenge | null {
    if (row === undefined) {
      return null;
    }
    const token = readString(row, "token");
    const host = readString(row, "host");
    const expiresAtMs = readNumber(row, "expires_at_ms");
    if (token === null || host === null || expiresAtMs === null) {
      return null;
    }
    return { token, host, expiresAtMs };
  }

  public async set(
    ownerUserId: number,
    host: string,
    challenge: StoredRelayChallenge,
    nowMs: number = Date.now(),
  ): Promise<void> {
    const normalizedHost = normalizeHost(host);
    if (!Number.isSafeInteger(ownerUserId) || ownerUserId <= 0) {
      throw new Error("ownerUserId must be a positive safe integer");
    }
    if (normalizedHost.length === 0) {
      throw new Error("Relay challenge host must be non-empty");
    }
    if (challenge.token.length === 0) {
      throw new Error("Relay challenge token must be non-empty");
    }
    if (!Number.isSafeInteger(challenge.expiresAtMs) || challenge.expiresAtMs <= 0) {
      throw new Error("Relay challenge expiresAtMs must be a positive safe integer");
    }
    const effectiveNowMs = Number.isFinite(nowMs) ? nowMs : Date.now();
    runInTx(this.sql, () => {
      this.sql.exec(
        "DELETE FROM cp_relay_challenges WHERE expires_at_ms <= ?",
        effectiveNowMs,
      );
      const existing = this.sql.exec(
        "SELECT host FROM cp_relay_challenges WHERE owner_user_id = ? AND host = ?",
        ownerUserId,
        normalizedHost,
      );
      if (existing.length === 0) {
        const countRows = this.sql.exec(
          "SELECT COUNT(*) AS PENDING_COUNT FROM cp_relay_challenges WHERE owner_user_id = ? AND expires_at_ms > ?",
          ownerUserId,
          effectiveNowMs,
        );
        const pendingCount = readNumber(countRows[0], "PENDING_COUNT") ?? 0;
        if (pendingCount >= this.maxPendingChallengesPerOwner) {
          throw new RelayChallengeLimitError(this.maxPendingChallengesPerOwner);
        }
      }
      this.sql.exec(
        "INSERT INTO cp_relay_challenges (owner_user_id, host, token, expires_at_ms) VALUES (?, ?, ?, ?) ON CONFLICT(owner_user_id, host) DO UPDATE SET token = excluded.token, expires_at_ms = excluded.expires_at_ms",
        ownerUserId,
        normalizedHost,
        challenge.token,
        challenge.expiresAtMs,
      );
    });
  }

  public async get(
    ownerUserId: number,
    host: string,
    nowMs: number,
  ): Promise<StoredRelayChallenge | null> {
    const normalizedHost = normalizeHost(host);
    return runInTx(this.sql, () => {
      this.sql.exec("DELETE FROM cp_relay_challenges WHERE expires_at_ms <= ?", nowMs);
      const rows = this.sql.exec(
        "SELECT host, token, expires_at_ms FROM cp_relay_challenges WHERE owner_user_id = ? AND host = ? AND expires_at_ms > ?",
        ownerUserId,
        normalizedHost,
        nowMs,
      );
      return this.parseRow(rows[0]);
    });
  }

  public async consume(
    ownerUserId: number,
    host: string,
    nowMs: number,
  ): Promise<StoredRelayChallenge | null> {
    const normalizedHost = normalizeHost(host);
    return runInTx(this.sql, () => {
      this.sql.exec("DELETE FROM cp_relay_challenges WHERE expires_at_ms <= ?", nowMs);
      const rows = this.sql.exec(
        "DELETE FROM cp_relay_challenges WHERE owner_user_id = ? AND host = ? AND expires_at_ms > ? RETURNING host, token, expires_at_ms",
        ownerUserId,
        normalizedHost,
        nowMs,
      );
      return this.parseRow(rows[0]);
    });
  }

  public async consumeMatching(
    ownerUserId: number,
    host: string,
    expectedToken: string,
    nowMs: number,
  ): Promise<boolean> {
    const normalizedHost = normalizeHost(host);
    if (!Number.isSafeInteger(ownerUserId) || ownerUserId <= 0) {
      return false;
    }
    if (normalizedHost.length === 0 || expectedToken.length === 0) {
      return false;
    }
    return runInTx(this.sql, () => {
      this.sql.exec("DELETE FROM cp_relay_challenges WHERE expires_at_ms <= ?", nowMs);
      const rows = this.sql.exec(
        "SELECT token FROM cp_relay_challenges WHERE owner_user_id = ? AND host = ? AND expires_at_ms > ?",
        ownerUserId,
        normalizedHost,
        nowMs,
      );
      const storedToken = readString(rows[0], "token");
      if (storedToken === null) {
        return false;
      }
      if (!constantTimeEqual(storedToken, expectedToken)) {
        return false;
      }
      this.sql.exec(
        "DELETE FROM cp_relay_challenges WHERE owner_user_id = ? AND host = ?",
        ownerUserId,
        normalizedHost,
      );
      return true;
    });
  }

  public async delete(ownerUserId: number, host: string): Promise<void> {
    const normalizedHost = normalizeHost(host);
    this.sql.exec(
      "DELETE FROM cp_relay_challenges WHERE owner_user_id = ? AND host = ?",
      ownerUserId,
      normalizedHost,
    );
  }

  public async pruneExpired(nowMs: number): Promise<void> {
    this.sql.exec("DELETE FROM cp_relay_challenges WHERE expires_at_ms <= ?", nowMs);
  }
}

const CircuitStateSchema = z.enum(["closed", "open", "half_open"]);

interface PersistedCircuitRow {
  readonly consecutiveFailures: number;
  readonly state: CircuitState;
  readonly openedUntilMs: number;
  readonly probeStartedAtMs: number | null;
  readonly lastUpdatedAtMs: number;
}

export class SqlRelayCircuitBreaker {
  private readonly sql: SqlStorageAdapter;
  private readonly failureThreshold: number;
  private readonly cooldownMs: number;
  private readonly halfOpenProbeTimeoutMs: number;

  public constructor(
    sql: SqlStorageAdapter,
    options: RelayCircuitBreakerOptions = {},
  ) {
    const failureThreshold =
      options.failureThreshold ?? DEFAULT_CIRCUIT_FAILURE_THRESHOLD;
    const cooldownMs = options.cooldownMs ?? DEFAULT_CIRCUIT_COOLDOWN_MS;
    const halfOpenProbeTimeoutMs =
      options.halfOpenProbeTimeoutMs ?? DEFAULT_CIRCUIT_PROBE_TIMEOUT_MS;

    if (!Number.isSafeInteger(failureThreshold) || failureThreshold <= 0) {
      throw new Error("SqlRelayCircuitBreaker failureThreshold must be a positive integer");
    }
    if (!Number.isFinite(cooldownMs) || cooldownMs <= 0) {
      throw new Error("SqlRelayCircuitBreaker cooldownMs must be a finite positive number");
    }
    if (!Number.isFinite(halfOpenProbeTimeoutMs) || halfOpenProbeTimeoutMs <= 0) {
      throw new Error(
        "SqlRelayCircuitBreaker halfOpenProbeTimeoutMs must be a finite positive number",
      );
    }

    this.sql = sql;
    this.failureThreshold = failureThreshold;
    this.cooldownMs = cooldownMs;
    this.halfOpenProbeTimeoutMs = halfOpenProbeTimeoutMs;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS cp_relay_circuits (target_id TEXT PRIMARY KEY, consecutive_failures INTEGER NOT NULL, state TEXT NOT NULL, opened_until_ms INTEGER NOT NULL, probe_started_at_ms INTEGER, last_updated_at_ms INTEGER NOT NULL)",
    );
  }

  private loadRow(targetId: string): PersistedCircuitRow | null {
    const rows = this.sql.exec(
      "SELECT consecutive_failures, state, opened_until_ms, probe_started_at_ms, last_updated_at_ms FROM cp_relay_circuits WHERE target_id = ?",
      targetId,
    );
    const row = rows[0];
    if (row === undefined) {
      return null;
    }
    const consecutiveFailures = readNumber(row, "consecutive_failures");
    const parsedState = CircuitStateSchema.safeParse(readString(row, "state"));
    const openedUntilMs = readNumber(row, "opened_until_ms");
    const probeStartedAtMs = readNullableNumber(row, "probe_started_at_ms");
    const lastUpdatedAtMs = readNumber(row, "last_updated_at_ms");
    if (
      consecutiveFailures === null ||
      !parsedState.success ||
      openedUntilMs === null ||
      lastUpdatedAtMs === null
    ) {
      return null;
    }
    return {
      consecutiveFailures,
      state: parsedState.data,
      openedUntilMs,
      probeStartedAtMs,
      lastUpdatedAtMs,
    };
  }

  private saveRow(targetId: string, entry: PersistedCircuitRow): void {
    this.sql.exec(
      "INSERT INTO cp_relay_circuits (target_id, consecutive_failures, state, opened_until_ms, probe_started_at_ms, last_updated_at_ms) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(target_id) DO UPDATE SET consecutive_failures = excluded.consecutive_failures, state = excluded.state, opened_until_ms = excluded.opened_until_ms, probe_started_at_ms = excluded.probe_started_at_ms, last_updated_at_ms = excluded.last_updated_at_ms",
      targetId,
      entry.consecutiveFailures,
      entry.state,
      entry.openedUntilMs,
      entry.probeStartedAtMs,
      entry.lastUpdatedAtMs,
    );
  }

  public getState(targetId: string, nowMs: number = Date.now()): CircuitState {
    const entry = this.loadRow(targetId);
    if (entry === null) {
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
    return runInTx(this.sql, () => {
      const entry = this.loadRow(targetId);
      if (entry === null) {
        return { allowed: true };
      }
      if (entry.state === "open") {
        if (nowMs >= entry.openedUntilMs) {
          this.saveRow(targetId, {
            ...entry,
            state: "half_open",
            probeStartedAtMs: nowMs,
            lastUpdatedAtMs: nowMs,
          });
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
        this.saveRow(targetId, {
          ...entry,
          probeStartedAtMs: nowMs,
          lastUpdatedAtMs: nowMs,
        });
        return { allowed: true };
      }
      return { allowed: true };
    });
  }

  public recordSuccess(targetId: string): void {
    this.sql.exec("DELETE FROM cp_relay_circuits WHERE target_id = ?", targetId);
  }

  public recordProbeSettled(targetId: string): void {
    runInTx(this.sql, () => {
      const entry = this.loadRow(targetId);
      if (entry !== null && entry.state === "half_open") {
        this.sql.exec("DELETE FROM cp_relay_circuits WHERE target_id = ?", targetId);
      }
    });
  }

  public recordFailure(targetId: string, nowMs: number = Date.now()): CircuitState {
    return runInTx(this.sql, () => {
      const existing = this.loadRow(targetId) ?? {
        consecutiveFailures: 0,
        state: "closed",
        openedUntilMs: 0,
        probeStartedAtMs: null,
        lastUpdatedAtMs: nowMs,
      };
      const nextFailures = existing.consecutiveFailures + 1;
      const shouldOpen =
        existing.state === "half_open" || nextFailures >= this.failureThreshold;
      const nextEntry: PersistedCircuitRow = {
        consecutiveFailures: nextFailures,
        state: shouldOpen ? "open" : existing.state,
        openedUntilMs: shouldOpen ? nowMs + this.cooldownMs : existing.openedUntilMs,
        probeStartedAtMs: shouldOpen ? null : existing.probeStartedAtMs,
        lastUpdatedAtMs: nowMs,
      };
      this.saveRow(targetId, nextEntry);
      return nextEntry.state;
    });
  }
}

export const RelayTargetBindingSchema = z
  .object({
    targetId: z.string().min(1).max(256),
    ownerUserId: z.number().int().positive(),
    installationId: z.number().int().positive().nullable(),
    repo: z.string().min(3).max(200).nullable(),
    targetUrl: z.string().min(1).max(2048),
    verifiedHost: z.string().min(1).max(255),
    monthlyLimit: z.number().int().positive(),
    verifiedAt: IsoUtcDatetimeSchema,
    updatedAt: IsoUtcDatetimeSchema,
    enabled: z.boolean(),
  })
  .strict();

export type RelayTargetBinding = z.infer<typeof RelayTargetBindingSchema>;

export const UpsertRelayTargetInputSchema = z
  .object({
    targetId: z.string().min(1).max(256),
    ownerUserId: z.number().int().positive(),
    installationId: z.number().int().positive().nullable().optional(),
    repo: z.string().min(3).max(200).nullable().optional(),
    targetUrl: z.string().min(1).max(2048),
    verifiedHost: z.string().min(1).max(255),
    monthlyLimit: z.number().int().positive(),
    verifiedAt: IsoUtcDatetimeSchema,
    updatedAt: IsoUtcDatetimeSchema,
    enabled: z.boolean().optional(),
  })
  .strict();

export type UpsertRelayTargetInput = z.infer<typeof UpsertRelayTargetInputSchema>;

function parseRelayTargetRow(row: SqlRow | undefined): RelayTargetBinding | null {
  if (row === undefined) {
    return null;
  }
  const candidate = {
    targetId: readString(row, "target_id"),
    ownerUserId: readNumber(row, "owner_user_id"),
    installationId: readNullableNumber(row, "installation_id"),
    repo: readNullableString(row, "repo"),
    targetUrl: readString(row, "target_url"),
    verifiedHost: readString(row, "verified_host"),
    monthlyLimit: readNumber(row, "monthly_limit"),
    verifiedAt: readString(row, "verified_at"),
    updatedAt: readString(row, "updated_at"),
    enabled: readNumber(row, "enabled") === 1,
  };
  const parsed = RelayTargetBindingSchema.safeParse(candidate);
  return parsed.success ? parsed.data : null;
}

export interface SqlRelayRegistryOptions extends RelayCircuitBreakerOptions {
  readonly maxTargetsPerOwner?: number;
  readonly maxTargetsPerScope?: number;
}

export class SqlRelayRegistry {
  private readonly sql: SqlStorageAdapter;
  private readonly quotaStore: SqlRelayQuotaStore;
  private readonly circuitBreaker: SqlRelayCircuitBreaker;
  private readonly maxTargetsPerOwner: number;
  private readonly maxTargetsPerScope: number;

  public constructor(
    sql: SqlStorageAdapter,
    options?: SqlRelayRegistryOptions,
  ) {
    const maxTargetsPerOwner =
      options?.maxTargetsPerOwner ?? DEFAULT_MAX_RELAY_TARGETS_PER_OWNER;
    const maxTargetsPerScope =
      options?.maxTargetsPerScope ?? DEFAULT_MAX_RELAY_TARGETS_PER_SCOPE;
    if (!Number.isSafeInteger(maxTargetsPerOwner) || maxTargetsPerOwner <= 0) {
      throw new Error("maxTargetsPerOwner must be a positive safe integer");
    }
    if (!Number.isSafeInteger(maxTargetsPerScope) || maxTargetsPerScope <= 0) {
      throw new Error("maxTargetsPerScope must be a positive safe integer");
    }
    this.sql = sql;
    this.maxTargetsPerOwner = maxTargetsPerOwner;
    this.maxTargetsPerScope = maxTargetsPerScope;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS cp_relay_targets (target_id TEXT PRIMARY KEY, owner_user_id INTEGER NOT NULL, installation_id INTEGER, repo TEXT, target_url TEXT NOT NULL, verified_host TEXT NOT NULL, monthly_limit INTEGER NOT NULL, verified_at TEXT NOT NULL, updated_at TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1)",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_cp_relay_targets_installation ON cp_relay_targets (installation_id)",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_cp_relay_targets_repo ON cp_relay_targets (repo)",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_cp_relay_targets_owner ON cp_relay_targets (owner_user_id)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS cp_repo_installations (repo TEXT PRIMARY KEY, installation_id INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL)",
    );
    this.quotaStore = new SqlRelayQuotaStore(sql);
    this.circuitBreaker = new SqlRelayCircuitBreaker(sql, options);
  }

  public upsertTarget(
    input: UpsertRelayTargetInput,
    ssrfOptions?: SsrfGuardOptions,
  ): RelayTargetBinding {
    const parsed = UpsertRelayTargetInputSchema.parse(input);
    if (containsRawSecretToken(parsed.targetId)) {
      throw new CustodyViolationError("Raw secret token rejected from relay targetId");
    }
    if (containsRawSecretToken(parsed.targetUrl)) {
      throw new CustodyViolationError("Raw secret token rejected from relay targetUrl");
    }
    if (containsRawSecretToken(parsed.verifiedHost)) {
      throw new CustodyViolationError("Raw secret token rejected from relay verifiedHost");
    }

    const validatedUrl = validateRelayUrl(parsed.targetUrl, ssrfOptions);
    if (!validatedUrl.ok) {
      throw new Error(`Invalid relay targetUrl: ${validatedUrl.reason} (${validatedUrl.detail})`);
    }
    const normalizedVerifiedHost = normalizeHost(parsed.verifiedHost);
    if (normalizedVerifiedHost !== validatedUrl.hostname) {
      throw new Error("Relay verifiedHost does not match validated targetUrl hostname");
    }
    if (!Number.isSafeInteger(parsed.monthlyLimit) || parsed.monthlyLimit <= 0) {
      throw new Error("Relay monthlyLimit must be a positive safe integer");
    }

    const installationId = parsed.installationId ?? null;
    let normalizedRepo: string | null = null;
    if (parsed.repo !== undefined && parsed.repo !== null) {
      if (containsRawSecretToken(parsed.repo)) {
        throw new CustodyViolationError("Raw secret token rejected from relay repo");
      }
      normalizedRepo = normalizeRepoSlug(parsed.repo);
      if (normalizedRepo === null) {
        throw new Error("Relay repo must use owner/repo format");
      }
    }
    if (installationId === null && normalizedRepo === null) {
      throw new Error("Relay target requires at least one of installationId or repo");
    }

    let effectiveVerifiedAt = parsed.verifiedAt;
    let binding: RelayTargetBinding = {
      targetId: parsed.targetId,
      ownerUserId: parsed.ownerUserId,
      installationId,
      repo: normalizedRepo,
      targetUrl: validatedUrl.url.toString(),
      verifiedHost: normalizedVerifiedHost,
      monthlyLimit: parsed.monthlyLimit,
      verifiedAt: effectiveVerifiedAt,
      updatedAt: parsed.updatedAt,
      enabled: parsed.enabled ?? true,
    };

    runInTx(this.sql, () => {
      const existingRows = this.sql.exec(
        "SELECT owner_user_id, enabled, repo, installation_id, verified_at FROM cp_relay_targets WHERE target_id = ?",
        binding.targetId,
      );
      const existingRow = existingRows[0];
      if (
        existingRow !== undefined &&
        readNumber(existingRow, "owner_user_id") !== binding.ownerUserId
      ) {
        throw new Error("Cross-owner relay target overwrite rejected");
      }
      const wasEnabled =
        existingRow !== undefined && readNumber(existingRow, "enabled") === 1;
      const scopeChanged =
        existingRow !== undefined &&
        (readNullableString(existingRow, "repo") !== binding.repo ||
          readNullableNumber(existingRow, "installation_id") !== binding.installationId);

      if (existingRow !== undefined && wasEnabled && binding.enabled && !scopeChanged) {
        const preservedVerifiedAt = readString(existingRow, "verified_at");
        if (preservedVerifiedAt !== null) {
          effectiveVerifiedAt = preservedVerifiedAt;
          binding = { ...binding, verifiedAt: effectiveVerifiedAt };
        }
      }

      if (binding.enabled && !wasEnabled) {
        const ownerCountRows = this.sql.exec(
          "SELECT COUNT(*) AS OWNER_COUNT FROM cp_relay_targets WHERE owner_user_id = ? AND enabled = 1",
          binding.ownerUserId,
        );
        const ownerCount = readNumber(ownerCountRows[0], "OWNER_COUNT") ?? 0;
        if (ownerCount >= this.maxTargetsPerOwner) {
          throw new RelayTargetLimitError("owner", this.maxTargetsPerOwner);
        }
      }

      if (binding.enabled && (!wasEnabled || scopeChanged)) {
        const scopeRows =
          binding.repo !== null && binding.installationId !== null
            ? this.sql.exec(
                "SELECT COUNT(*) AS SCOPE_COUNT FROM cp_relay_targets WHERE enabled = 1 AND target_id != ? AND ((repo = ? AND installation_id = ?) OR (repo = ? AND installation_id IS NULL) OR (repo IS NULL AND installation_id = ?))",
                binding.targetId,
                binding.repo,
                binding.installationId,
                binding.repo,
                binding.installationId,
              )
            : binding.repo !== null
              ? this.sql.exec(
                  "SELECT COUNT(*) AS SCOPE_COUNT FROM cp_relay_targets WHERE enabled = 1 AND target_id != ? AND (repo = ? OR (repo IS NULL AND installation_id IS NOT NULL AND EXISTS (SELECT 1 FROM cp_repo_installations WHERE cp_repo_installations.repo = ? AND cp_repo_installations.installation_id = cp_relay_targets.installation_id)))",
                  binding.targetId,
                  binding.repo,
                  binding.repo,
                )
              : this.sql.exec(
                  "SELECT COUNT(*) AS SCOPE_COUNT FROM cp_relay_targets WHERE enabled = 1 AND target_id != ? AND (installation_id = ? OR (installation_id IS NULL AND repo IS NOT NULL AND EXISTS (SELECT 1 FROM cp_repo_installations WHERE cp_repo_installations.repo = cp_relay_targets.repo AND cp_repo_installations.installation_id = ?)))",
                  binding.targetId,
                  binding.installationId,
                  binding.installationId,
                );
        const scopeCount = readNumber(scopeRows[0], "SCOPE_COUNT") ?? 0;
        if (scopeCount >= this.maxTargetsPerScope) {
          throw new RelayTargetLimitError("scope", this.maxTargetsPerScope);
        }
      }

      this.sql.exec(
        "INSERT INTO cp_relay_targets (target_id, owner_user_id, installation_id, repo, target_url, verified_host, monthly_limit, verified_at, updated_at, enabled) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(target_id) DO UPDATE SET owner_user_id = excluded.owner_user_id, installation_id = excluded.installation_id, repo = excluded.repo, target_url = excluded.target_url, verified_host = excluded.verified_host, monthly_limit = excluded.monthly_limit, verified_at = excluded.verified_at, updated_at = excluded.updated_at, enabled = excluded.enabled",
        binding.targetId,
        binding.ownerUserId,
        binding.installationId,
        binding.repo,
        binding.targetUrl,
        binding.verifiedHost,
        binding.monthlyLimit,
        binding.verifiedAt,
        binding.updatedAt,
        binding.enabled ? 1 : 0,
      );
    });

    return binding;
  }

  public findTargetsForEvent(query: {
    readonly repo?: string;
    readonly installationId?: number;
  }): readonly RelayTargetBinding[] {
    const normalizedRepo = query.repo !== undefined ? normalizeRepoSlug(query.repo) : null;
    if (query.repo !== undefined && normalizedRepo === null) {
      return [];
    }
    const validInstallationId =
      query.installationId !== undefined &&
      Number.isSafeInteger(query.installationId) &&
      query.installationId > 0
        ? query.installationId
        : null;
    if (query.installationId !== undefined && validInstallationId === null) {
      return [];
    }
    if (normalizedRepo === null && validInstallationId === null) {
      return [];
    }

    const rows =
      normalizedRepo !== null && validInstallationId !== null
        ? this.sql.exec(
            "SELECT target_id, owner_user_id, installation_id, repo, target_url, verified_host, monthly_limit, verified_at, updated_at, enabled FROM cp_relay_targets WHERE enabled = 1 AND ((repo = ? AND installation_id = ?) OR (repo = ? AND installation_id IS NULL) OR (repo IS NULL AND installation_id = ?)) ORDER BY verified_at ASC, target_id ASC",
            normalizedRepo,
            validInstallationId,
            normalizedRepo,
            validInstallationId,
          )
        : normalizedRepo !== null
          ? this.sql.exec(
              "SELECT target_id, owner_user_id, installation_id, repo, target_url, verified_host, monthly_limit, verified_at, updated_at, enabled FROM cp_relay_targets WHERE enabled = 1 AND repo = ? AND installation_id IS NULL ORDER BY verified_at ASC, target_id ASC",
              normalizedRepo,
            )
          : this.sql.exec(
              "SELECT target_id, owner_user_id, installation_id, repo, target_url, verified_host, monthly_limit, verified_at, updated_at, enabled FROM cp_relay_targets WHERE enabled = 1 AND installation_id = ? AND repo IS NULL ORDER BY verified_at ASC, target_id ASC",
              validInstallationId,
            );

    const seen = new Set<string>();
    const matches: RelayTargetBinding[] = [];
    for (const row of rows) {
      const parsed = parseRelayTargetRow(row);
      if (parsed !== null && !seen.has(parsed.targetId)) {
        seen.add(parsed.targetId);
        matches.push(parsed);
      }
    }
    return matches;
  }

  public listByOwner(ownerUserId: number): readonly RelayTargetBinding[] {
    if (!Number.isSafeInteger(ownerUserId) || ownerUserId <= 0) {
      return [];
    }
    const rows = this.sql.exec(
      "SELECT target_id, owner_user_id, installation_id, repo, target_url, verified_host, monthly_limit, verified_at, updated_at, enabled FROM cp_relay_targets WHERE owner_user_id = ? ORDER BY target_id ASC",
      ownerUserId,
    );
    const results: RelayTargetBinding[] = [];
    for (const row of rows) {
      const parsed = parseRelayTargetRow(row);
      if (parsed !== null) {
        results.push(parsed);
      }
    }
    return results;
  }

  public getTarget(targetId: string): RelayTargetBinding | null {
    const rows = this.sql.exec(
      "SELECT target_id, owner_user_id, installation_id, repo, target_url, verified_host, monthly_limit, verified_at, updated_at, enabled FROM cp_relay_targets WHERE target_id = ?",
      targetId,
    );
    return parseRelayTargetRow(rows[0]);
  }

  public disableTarget(
    targetId: string,
    ownerUserId: number,
    nowIso: string,
  ): RelayTargetBinding | null {
    const validatedIso = IsoUtcDatetimeSchema.parse(nowIso);
    return runInTx(this.sql, () => {
      const existing = this.sql.exec(
        "SELECT target_id FROM cp_relay_targets WHERE target_id = ? AND owner_user_id = ?",
        targetId,
        ownerUserId,
      );
      if (existing.length === 0) {
        return null;
      }
      this.sql.exec(
        "UPDATE cp_relay_targets SET enabled = 0, updated_at = ? WHERE target_id = ? AND owner_user_id = ?",
        validatedIso,
        targetId,
        ownerUserId,
      );
      const updated = this.sql.exec(
        "SELECT target_id, owner_user_id, installation_id, repo, target_url, verified_host, monthly_limit, verified_at, updated_at, enabled FROM cp_relay_targets WHERE target_id = ? AND owner_user_id = ?",
        targetId,
        ownerUserId,
      );
      return parseRelayTargetRow(updated[0]);
    });
  }

  public consumeQuota(
    targetId: string,
    limit: number,
    nowMs: number = Date.now(),
  ): RelayQuotaResult {
    return this.quotaStore.consume(targetId, limit, nowMs);
  }

  public getQuotaUsage(
    targetId: string,
    nowMs: number = Date.now(),
  ): RelayQuotaUsage {
    return this.quotaStore.getUsage(targetId, nowMs);
  }

  public prunePastQuotaMonths(nowMs: number = Date.now()): void {
    const { month } = getUtcMonthKey(nowMs);
    this.sql.exec("DELETE FROM relay_quota_usage WHERE month < ?", month);
  }

  public checkCircuit(
    targetId: string,
    nowMs: number = Date.now(),
  ): { readonly allowed: true } | { readonly allowed: false; readonly retryAfterMs: number } {
    return this.circuitBreaker.check(targetId, nowMs);
  }

  public getCircuitState(targetId: string, nowMs: number = Date.now()): CircuitState {
    return this.circuitBreaker.getState(targetId, nowMs);
  }

  public recordCircuitSuccess(targetId: string): void {
    this.circuitBreaker.recordSuccess(targetId);
  }

  public recordCircuitProbeSettled(targetId: string): void {
    this.circuitBreaker.recordProbeSettled(targetId);
  }

  public recordCircuitFailure(targetId: string, nowMs: number = Date.now()): CircuitState {
    return this.circuitBreaker.recordFailure(targetId, nowMs);
  }
}

export class SqlRepoInstallationStore {
  private readonly sql: SqlStorageAdapter;

  public constructor(sql: SqlStorageAdapter) {
    this.sql = sql;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS cp_repo_installations (repo TEXT PRIMARY KEY, installation_id INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL)",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_cp_repo_installations_inst ON cp_repo_installations (installation_id)",
    );
  }

  public record(
    repo: string,
    installationId: number,
    nowMs: number = Date.now(),
  ): void {
    const normalized = normalizeRepoSlug(repo);
    if (
      normalized === null ||
      !Number.isSafeInteger(installationId) ||
      installationId <= 0
    ) {
      return;
    }
    const ts = Number.isSafeInteger(nowMs) && nowMs >= 0 ? nowMs : Date.now();
    this.sql.exec(
      "INSERT INTO cp_repo_installations (repo, installation_id, updated_at_ms) VALUES (?, ?, ?) ON CONFLICT(repo) DO UPDATE SET installation_id = excluded.installation_id, updated_at_ms = excluded.updated_at_ms",
      normalized,
      installationId,
      ts,
    );
  }

  public recordIfChanged(
    repo: string,
    installationId: number,
    nowMs: number = Date.now(),
  ): boolean {
    const normalized = normalizeRepoSlug(repo);
    if (
      normalized === null ||
      !Number.isSafeInteger(installationId) ||
      installationId <= 0
    ) {
      return false;
    }
    return runInTx(this.sql, () => {
      const current = this.get(normalized);
      if (current === installationId) {
        return false;
      }
      this.record(normalized, installationId, nowMs);
      return true;
    });
  }

  public get(repo: string): number | undefined {
    const normalized = normalizeRepoSlug(repo);
    if (normalized === null) {
      return undefined;
    }
    const rows = this.sql.exec(
      "SELECT installation_id FROM cp_repo_installations WHERE repo = ?",
      normalized,
    );
    const id = readNumber(rows[0], "installation_id");
    return id !== null && Number.isSafeInteger(id) && id > 0 ? id : undefined;
  }

  public getAll(repo: string): readonly number[] {
    const current = this.get(repo);
    return current === undefined ? [] : [current];
  }

  public getBatch(repos: readonly string[]): Record<string, readonly number[]> {
    const out: Record<string, readonly number[]> = {};
    const seen = new Set<string>();
    const uniqueRepos: string[] = [];
    for (const repo of repos) {
      const normalized = normalizeRepoSlug(repo);
      if (normalized !== null && !seen.has(normalized)) {
        seen.add(normalized);
        uniqueRepos.push(normalized);
      }
    }
    for (let offset = 0; offset < uniqueRepos.length; offset += SQL_IN_CHUNK_SIZE) {
      const chunk = uniqueRepos.slice(offset, offset + SQL_IN_CHUNK_SIZE);
      const placeholders = chunk.map(() => "?").join(", ");
      const rows = this.sql.exec(
        `SELECT repo, installation_id FROM cp_repo_installations WHERE repo IN (${placeholders})`,
        ...chunk,
      );
      for (const row of rows) {
        const repoKey = readString(row, "repo");
        const id = readNumber(row, "installation_id");
        if (repoKey !== null && id !== null && Number.isSafeInteger(id) && id > 0) {
          Object.defineProperty(out, repoKey, {
            value: [id],
            enumerable: true,
            configurable: true,
            writable: true,
          });
        }
      }
    }
    return out;
  }

  public getByInstallations(
    installationIds: readonly number[],
  ): Record<string, readonly number[]> {
    const out: Record<string, readonly number[]> = {};
    const seen = new Set<number>();
    const uniqueIds: number[] = [];
    for (const id of installationIds) {
      if (Number.isSafeInteger(id) && id > 0 && !seen.has(id)) {
        seen.add(id);
        uniqueIds.push(id);
      }
    }
    for (let offset = 0; offset < uniqueIds.length; offset += SQL_IN_CHUNK_SIZE) {
      const chunk = uniqueIds.slice(offset, offset + SQL_IN_CHUNK_SIZE);
      const placeholders = chunk.map(() => "?").join(", ");
      const rows = this.sql.exec(
        `SELECT repo, installation_id FROM cp_repo_installations WHERE installation_id IN (${placeholders})`,
        ...chunk,
      );
      for (const row of rows) {
        const repoKey = readString(row, "repo");
        const id = readNumber(row, "installation_id");
        if (repoKey !== null && id !== null && Number.isSafeInteger(id) && id > 0) {
          Object.defineProperty(out, repoKey, {
            value: [id],
            enumerable: true,
            configurable: true,
            writable: true,
          });
        }
      }
    }
    return out;
  }
}

export type RateBudgetResult =
  | {
      readonly allowed: true;
      readonly used: number;
      readonly limit: number;
      readonly remaining: number;
      readonly retryAfterSeconds: number;
      readonly resetAt: string;
    }
  | {
      readonly allowed: false;
      readonly used: number;
      readonly limit: number;
      readonly remaining: 0;
      readonly retryAfterSeconds: number;
      readonly resetAt: string;
    };

export const DEFAULT_MAX_WAKEUP_DESTINATIONS_PER_OWNER =
  PLATFORM_LIMITS.maxWakeupDestinationsPerOwner;

const WAKEUP_SIGNING_SECRET_HEX_REGEX = /^[0-9a-f]{64}$/;

export class WakeupDestinationLimitError extends Error {
  public readonly code: "wakeup_destination_limit_exceeded" =
    "wakeup_destination_limit_exceeded";

  public constructor(limit: number) {
    super(`Active wakeup destination limit of ${String(limit)} reached`);
    this.name = "WakeupDestinationLimitError";
  }
}

export function isWakeupDestinationLimitError(
  error: unknown,
): error is WakeupDestinationLimitError {
  if (error instanceof WakeupDestinationLimitError) {
    return true;
  }
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "wakeup_destination_limit_exceeded"
  );
}

export interface CreateWakeupChallengeInput {
  readonly destinationId: string;
  readonly ownerUserId: number;
  readonly url: string;
  readonly host: string;
  readonly label: string;
  readonly challengeToken: string;
  readonly challengeExpiresAtMs: number;
  readonly nowIso: string;
  readonly ssrfOptions?: SsrfGuardOptions;
}

export interface WakeupDestinationChallengeResult {
  readonly destination: WakeupDestinationRecord;
  readonly challengeToken: string;
  readonly challengeExpiresAtMs: number;
}

export interface WakeupDestinationPendingChallenge {
  readonly destination: WakeupDestinationRecord;
  readonly challengeToken: string;
  readonly challengeExpiresAtMs: number;
}

export interface WakeupDestinationVerifiedInternal {
  readonly destination: WakeupDestinationRecord;
  readonly signingSecret: string;
}

export interface WakeupDestinationMarkVerifiedResult {
  readonly destination: WakeupDestinationRecord;
  readonly signingSecret: string;
}

export interface WakeupDestinationStore {
  createOrResetChallenge(
    input: CreateWakeupChallengeInput,
    nowMs?: number,
  ): Promise<WakeupDestinationChallengeResult>;
  getForOwner(
    ownerUserId: number,
    destinationId: string,
  ): Promise<WakeupDestinationRecord | null>;
  getPendingChallenge(
    ownerUserId: number,
    destinationId: string,
    nowMs?: number,
  ): Promise<WakeupDestinationPendingChallenge | null>;
  getInternalVerified(
    ownerUserId: number,
    destinationId: string,
  ): Promise<WakeupDestinationVerifiedInternal | null>;
  markVerified(
    ownerUserId: number,
    destinationId: string,
    verifiedAtIso: string,
  ): Promise<WakeupDestinationMarkVerifiedResult | null>;
  listByOwner(ownerUserId: number): Promise<readonly WakeupDestinationRecord[]>;
  disable(
    ownerUserId: number,
    destinationId: string,
    disabledAtIso: string,
  ): Promise<WakeupDestinationRecord | null>;
}

export function generateWakeupSigningSecret(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

function assertWakeupDestinationCustody(input: {
  readonly destinationId: string;
  readonly url: string;
  readonly label: string;
  readonly challengeToken?: string | null;
  readonly signingSecret?: string | null;
}): void {
  if (containsRawSecretToken(input.destinationId)) {
    throw new CustodyViolationError("Raw secret token rejected from destinationId");
  }
  if (containsRawSecretToken(input.url)) {
    throw new CustodyViolationError("Raw secret token rejected from destination url");
  }
  if (containsRawSecretToken(input.label)) {
    throw new CustodyViolationError("Raw secret token rejected from destination label");
  }
  if (
    input.challengeToken !== undefined &&
    input.challengeToken !== null &&
    containsRawSecretToken(input.challengeToken)
  ) {
    throw new CustodyViolationError("Raw secret token rejected from destination challengeToken");
  }
  if (
    input.signingSecret !== undefined &&
    input.signingSecret !== null &&
    !WAKEUP_SIGNING_SECRET_HEX_REGEX.test(input.signingSecret)
  ) {
    throw new CustodyViolationError(
      "Wakeup signing secret must be 64 lowercase hexadecimal characters",
    );
  }
}

export interface SqlWakeupDestinationStoreOptions {
  readonly maxDestinationsPerOwner?: number;
}

function parseWakeupDestinationRow(row: SqlRow | undefined): WakeupDestinationRecord | null {
  if (row === undefined) {
    return null;
  }
  const candidate = {
    destinationId: readString(row, "destination_id"),
    ownerUserId: readNumber(row, "owner_user_id"),
    url: readString(row, "url"),
    host: readString(row, "host"),
    label: readString(row, "label"),
    status: readString(row, "status"),
    createdAt: readString(row, "created_at"),
    verifiedAt: readNullableString(row, "verified_at"),
    disabledAt: readNullableString(row, "disabled_at"),
  };
  const parsed = WakeupDestinationRecordSchema.safeParse(candidate);
  return parsed.success ? parsed.data : null;
}

export class SqlWakeupDestinationStore implements WakeupDestinationStore {
  private readonly sql: SqlStorageAdapter;
  private readonly maxDestinationsPerOwner: number;

  public constructor(
    sql: SqlStorageAdapter,
    options: SqlWakeupDestinationStoreOptions = {},
  ) {
    const maxDestinations =
      options.maxDestinationsPerOwner ?? DEFAULT_MAX_WAKEUP_DESTINATIONS_PER_OWNER;
    if (!Number.isSafeInteger(maxDestinations) || maxDestinations <= 0) {
      throw new Error("maxDestinationsPerOwner must be a positive safe integer");
    }
    this.sql = sql;
    this.maxDestinationsPerOwner = maxDestinations;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS cp_wakeup_destinations (destination_id TEXT PRIMARY KEY, owner_user_id INTEGER NOT NULL, url TEXT NOT NULL, host TEXT NOT NULL, label TEXT NOT NULL, status TEXT NOT NULL, challenge_token TEXT, challenge_expires_at_ms INTEGER, signing_secret TEXT, created_at TEXT NOT NULL, verified_at TEXT, disabled_at TEXT)",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_cp_wakeup_destinations_owner ON cp_wakeup_destinations (owner_user_id, status)",
    );
  }

  public async createOrResetChallenge(
    input: CreateWakeupChallengeInput,
    nowMs: number = Date.now(),
  ): Promise<WakeupDestinationChallengeResult> {
    if (!Number.isSafeInteger(input.ownerUserId) || input.ownerUserId <= 0) {
      throw new Error("ownerUserId must be a positive safe integer");
    }
    const validatedUrl = validateRelayUrl(input.url, input.ssrfOptions);
    if (!validatedUrl.ok) {
      throw new Error(`Invalid wakeup destination URL: ${validatedUrl.reason}`);
    }
    const normalizedHost = normalizeHost(input.host);
    if (normalizedHost !== validatedUrl.hostname) {
      throw new Error("Wakeup destination host does not match URL host");
    }
    const trimmedLabel = input.label.trim();
    if (trimmedLabel.length === 0 || trimmedLabel.length > 200) {
      throw new Error("Wakeup destination label must be between 1 and 200 characters");
    }
    const createdAtIso = IsoUtcDatetimeSchema.parse(input.nowIso);
    assertWakeupDestinationCustody({
      destinationId: input.destinationId,
      url: validatedUrl.url.toString(),
      label: trimmedLabel,
      challengeToken: input.challengeToken,
    });

    return runInTx(this.sql, () => {
      this.sql.exec(
        "DELETE FROM cp_wakeup_destinations WHERE status = 'pending' AND challenge_expires_at_ms IS NOT NULL AND challenge_expires_at_ms <= ?",
        nowMs,
      );
      const existingRows = this.sql.exec(
        "SELECT destination_id, owner_user_id, status FROM cp_wakeup_destinations WHERE destination_id = ?",
        input.destinationId,
      );
      const existing = existingRows[0];
      if (existing !== undefined) {
        if (readNumber(existing, "owner_user_id") !== input.ownerUserId) {
          throw new Error("Cross-owner wakeup destination overwrite rejected");
        }
      }
      const existingActive =
        existing !== undefined &&
        (readString(existing, "status") === "pending" ||
          readString(existing, "status") === "verified");
      if (!existingActive) {
        const countRows = this.sql.exec(
          "SELECT COUNT(*) AS ACTIVE_COUNT FROM cp_wakeup_destinations WHERE owner_user_id = ? AND status IN ('pending', 'verified')",
          input.ownerUserId,
        );
        const activeCount = readNumber(countRows[0], "ACTIVE_COUNT") ?? 0;
        if (activeCount >= this.maxDestinationsPerOwner) {
          throw new WakeupDestinationLimitError(this.maxDestinationsPerOwner);
        }
      }

      this.sql.exec(
        "INSERT INTO cp_wakeup_destinations (destination_id, owner_user_id, url, host, label, status, challenge_token, challenge_expires_at_ms, signing_secret, created_at, verified_at, disabled_at) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, NULL, ?, NULL, NULL) ON CONFLICT(destination_id) DO UPDATE SET url = excluded.url, host = excluded.host, label = excluded.label, status = 'pending', challenge_token = excluded.challenge_token, challenge_expires_at_ms = excluded.challenge_expires_at_ms, signing_secret = NULL, verified_at = NULL, disabled_at = NULL",
        input.destinationId,
        input.ownerUserId,
        validatedUrl.url.toString(),
        normalizedHost,
        trimmedLabel,
        input.challengeToken,
        input.challengeExpiresAtMs,
        createdAtIso,
      );

      const savedRows = this.sql.exec(
        "SELECT destination_id, owner_user_id, url, host, label, status, created_at, verified_at, disabled_at FROM cp_wakeup_destinations WHERE destination_id = ? AND owner_user_id = ?",
        input.destinationId,
        input.ownerUserId,
      );
      const destination = parseWakeupDestinationRow(savedRows[0]);
      if (destination === null) {
        throw new Error("Failed to read stored wakeup destination");
      }
      return {
        destination,
        challengeToken: input.challengeToken,
        challengeExpiresAtMs: input.challengeExpiresAtMs,
      };
    });
  }

  public async getForOwner(
    ownerUserId: number,
    destinationId: string,
  ): Promise<WakeupDestinationRecord | null> {
    const rows = this.sql.exec(
      "SELECT destination_id, owner_user_id, url, host, label, status, created_at, verified_at, disabled_at FROM cp_wakeup_destinations WHERE destination_id = ? AND owner_user_id = ?",
      destinationId,
      ownerUserId,
    );
    return parseWakeupDestinationRow(rows[0]);
  }

  public async getPendingChallenge(
    ownerUserId: number,
    destinationId: string,
    nowMs: number = Date.now(),
  ): Promise<WakeupDestinationPendingChallenge | null> {
    const rows = this.sql.exec(
      "SELECT destination_id, owner_user_id, url, host, label, status, challenge_token, challenge_expires_at_ms, created_at, verified_at, disabled_at FROM cp_wakeup_destinations WHERE destination_id = ? AND owner_user_id = ? AND status = 'pending'",
      destinationId,
      ownerUserId,
    );
    const row = rows[0];
    if (row === undefined) {
      return null;
    }
    const token = readNullableString(row, "challenge_token");
    const expiresAtMs = readNullableNumber(row, "challenge_expires_at_ms");
    if (token === null || expiresAtMs === null || expiresAtMs <= nowMs) {
      return null;
    }
    const destination = parseWakeupDestinationRow(row);
    if (destination === null) {
      return null;
    }
    return { destination, challengeToken: token, challengeExpiresAtMs: expiresAtMs };
  }

  public async getInternalVerified(
    ownerUserId: number,
    destinationId: string,
  ): Promise<WakeupDestinationVerifiedInternal | null> {
    const rows = this.sql.exec(
      "SELECT destination_id, owner_user_id, url, host, label, status, signing_secret, created_at, verified_at, disabled_at FROM cp_wakeup_destinations WHERE destination_id = ? AND owner_user_id = ? AND status = 'verified'",
      destinationId,
      ownerUserId,
    );
    const row = rows[0];
    if (row === undefined) {
      return null;
    }
    const secret = readNullableString(row, "signing_secret");
    if (secret === null || !WAKEUP_SIGNING_SECRET_HEX_REGEX.test(secret)) {
      return null;
    }
    const destination = parseWakeupDestinationRow(row);
    if (destination === null) {
      return null;
    }
    return { destination, signingSecret: secret };
  }

  public async markVerified(
    ownerUserId: number,
    destinationId: string,
    verifiedAtIso: string,
  ): Promise<WakeupDestinationMarkVerifiedResult | null> {
    const verifiedAt = IsoUtcDatetimeSchema.parse(verifiedAtIso);
    const signingSecret = generateWakeupSigningSecret();
    assertWakeupDestinationCustody({
      destinationId,
      url: "https://example.invalid/",
      label: "verify",
      signingSecret,
    });
    return runInTx(this.sql, () => {
      const existing = this.sql.exec(
        "SELECT destination_id, status FROM cp_wakeup_destinations WHERE destination_id = ? AND owner_user_id = ? AND status = 'pending'",
        destinationId,
        ownerUserId,
      );
      if (existing.length === 0) {
        return null;
      }
      this.sql.exec(
        "UPDATE cp_wakeup_destinations SET status = 'verified', challenge_token = NULL, challenge_expires_at_ms = NULL, signing_secret = ?, verified_at = ?, disabled_at = NULL WHERE destination_id = ? AND owner_user_id = ? AND status = 'pending'",
        signingSecret,
        verifiedAt,
        destinationId,
        ownerUserId,
      );
      const updated = this.sql.exec(
        "SELECT destination_id, owner_user_id, url, host, label, status, created_at, verified_at, disabled_at FROM cp_wakeup_destinations WHERE destination_id = ? AND owner_user_id = ?",
        destinationId,
        ownerUserId,
      );
      const destination = parseWakeupDestinationRow(updated[0]);
      if (destination === null) {
        return null;
      }
      return { destination, signingSecret };
    });
  }

  public async listByOwner(
    ownerUserId: number,
  ): Promise<readonly WakeupDestinationRecord[]> {
    const rows = this.sql.exec(
      "SELECT destination_id, owner_user_id, url, host, label, status, created_at, verified_at, disabled_at FROM cp_wakeup_destinations WHERE owner_user_id = ? ORDER BY created_at ASC, destination_id ASC",
      ownerUserId,
    );
    const out: WakeupDestinationRecord[] = [];
    for (const row of rows) {
      const parsed = parseWakeupDestinationRow(row);
      if (parsed !== null) {
        out.push(parsed);
      }
    }
    return out;
  }

  public async disable(
    ownerUserId: number,
    destinationId: string,
    disabledAtIso: string,
  ): Promise<WakeupDestinationRecord | null> {
    const disabledAt = IsoUtcDatetimeSchema.parse(disabledAtIso);
    return runInTx(this.sql, () => {
      const existing = this.sql.exec(
        "SELECT destination_id FROM cp_wakeup_destinations WHERE destination_id = ? AND owner_user_id = ?",
        destinationId,
        ownerUserId,
      );
      if (existing.length === 0) {
        return null;
      }
      this.sql.exec(
        "UPDATE cp_wakeup_destinations SET status = 'disabled', challenge_token = NULL, challenge_expires_at_ms = NULL, signing_secret = NULL, disabled_at = COALESCE(disabled_at, ?) WHERE destination_id = ? AND owner_user_id = ?",
        disabledAt,
        destinationId,
        ownerUserId,
      );
      const updated = this.sql.exec(
        "SELECT destination_id, owner_user_id, url, host, label, status, created_at, verified_at, disabled_at FROM cp_wakeup_destinations WHERE destination_id = ? AND owner_user_id = ?",
        destinationId,
        ownerUserId,
      );
      return parseWakeupDestinationRow(updated[0]);
    });
  }
}

export class InMemoryWakeupDestinationStore implements WakeupDestinationStore {
  private readonly rows = new Map<
    string,
    {
      destination: WakeupDestinationRecord;
      challengeToken: string | null;
      challengeExpiresAtMs: number | null;
      signingSecret: string | null;
    }
  >();
  private readonly maxDestinationsPerOwner: number;

  public constructor(maxDestinationsPerOwner: number = DEFAULT_MAX_WAKEUP_DESTINATIONS_PER_OWNER) {
    this.maxDestinationsPerOwner = maxDestinationsPerOwner;
  }

  public async createOrResetChallenge(
    input: CreateWakeupChallengeInput,
    nowMs: number = Date.now(),
  ): Promise<WakeupDestinationChallengeResult> {
    const validatedUrl = validateRelayUrl(input.url, input.ssrfOptions);
    if (!validatedUrl.ok) {
      throw new Error(`Invalid wakeup destination URL: ${validatedUrl.reason}`);
    }
    const normalizedHost = normalizeHost(input.host);
    if (normalizedHost !== validatedUrl.hostname) {
      throw new Error("Wakeup destination host does not match URL host");
    }
    const trimmedLabel = input.label.trim();
    assertWakeupDestinationCustody({
      destinationId: input.destinationId,
      url: validatedUrl.url.toString(),
      label: trimmedLabel,
      challengeToken: input.challengeToken,
    });
    for (const [id, entry] of Array.from(this.rows.entries())) {
      if (
        entry.destination.status === "pending" &&
        entry.challengeExpiresAtMs !== null &&
        entry.challengeExpiresAtMs <= nowMs
      ) {
        this.rows.delete(id);
      }
    }
    const existing = this.rows.get(input.destinationId);
    if (existing !== undefined && existing.destination.ownerUserId !== input.ownerUserId) {
      throw new Error("Cross-owner wakeup destination overwrite rejected");
    }
    const existingActive =
      existing !== undefined &&
      (existing.destination.status === "pending" || existing.destination.status === "verified");
    if (!existingActive) {
      let activeCount = 0;
      for (const entry of this.rows.values()) {
        if (
          entry.destination.ownerUserId === input.ownerUserId &&
          (entry.destination.status === "pending" || entry.destination.status === "verified")
        ) {
          activeCount += 1;
        }
      }
      if (activeCount >= this.maxDestinationsPerOwner) {
        throw new WakeupDestinationLimitError(this.maxDestinationsPerOwner);
      }
    }
    const destination: WakeupDestinationRecord = {
      destinationId: input.destinationId,
      ownerUserId: input.ownerUserId,
      url: validatedUrl.url.toString(),
      host: normalizedHost,
      label: trimmedLabel,
      status: "pending",
      createdAt: existing?.destination.createdAt ?? input.nowIso,
      verifiedAt: null,
      disabledAt: null,
    };
    this.rows.set(input.destinationId, {
      destination,
      challengeToken: input.challengeToken,
      challengeExpiresAtMs: input.challengeExpiresAtMs,
      signingSecret: null,
    });
    return {
      destination,
      challengeToken: input.challengeToken,
      challengeExpiresAtMs: input.challengeExpiresAtMs,
    };
  }

  public async getForOwner(
    ownerUserId: number,
    destinationId: string,
  ): Promise<WakeupDestinationRecord | null> {
    const entry = this.rows.get(destinationId);
    if (entry === undefined || entry.destination.ownerUserId !== ownerUserId) {
      return null;
    }
    return entry.destination;
  }

  public async getPendingChallenge(
    ownerUserId: number,
    destinationId: string,
    nowMs: number = Date.now(),
  ): Promise<WakeupDestinationPendingChallenge | null> {
    const entry = this.rows.get(destinationId);
    if (
      entry === undefined ||
      entry.destination.ownerUserId !== ownerUserId ||
      entry.destination.status !== "pending" ||
      entry.challengeToken === null ||
      entry.challengeExpiresAtMs === null ||
      entry.challengeExpiresAtMs <= nowMs
    ) {
      return null;
    }
    return {
      destination: entry.destination,
      challengeToken: entry.challengeToken,
      challengeExpiresAtMs: entry.challengeExpiresAtMs,
    };
  }

  public async getInternalVerified(
    ownerUserId: number,
    destinationId: string,
  ): Promise<WakeupDestinationVerifiedInternal | null> {
    const entry = this.rows.get(destinationId);
    if (
      entry === undefined ||
      entry.destination.ownerUserId !== ownerUserId ||
      entry.destination.status !== "verified" ||
      entry.signingSecret === null
    ) {
      return null;
    }
    return { destination: entry.destination, signingSecret: entry.signingSecret };
  }

  public async markVerified(
    ownerUserId: number,
    destinationId: string,
    verifiedAtIso: string,
  ): Promise<WakeupDestinationMarkVerifiedResult | null> {
    const entry = this.rows.get(destinationId);
    if (
      entry === undefined ||
      entry.destination.ownerUserId !== ownerUserId ||
      entry.destination.status !== "pending"
    ) {
      return null;
    }
    const signingSecret = generateWakeupSigningSecret();
    const destination: WakeupDestinationRecord = {
      ...entry.destination,
      status: "verified",
      verifiedAt: verifiedAtIso,
      disabledAt: null,
    };
    this.rows.set(destinationId, {
      destination,
      challengeToken: null,
      challengeExpiresAtMs: null,
      signingSecret,
    });
    return { destination, signingSecret };
  }

  public async listByOwner(
    ownerUserId: number,
  ): Promise<readonly WakeupDestinationRecord[]> {
    return Array.from(this.rows.values())
      .filter((entry) => entry.destination.ownerUserId === ownerUserId)
      .map((entry) => entry.destination)
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt) || a.destinationId.localeCompare(b.destinationId));
  }

  public async disable(
    ownerUserId: number,
    destinationId: string,
    disabledAtIso: string,
  ): Promise<WakeupDestinationRecord | null> {
    const entry = this.rows.get(destinationId);
    if (entry === undefined || entry.destination.ownerUserId !== ownerUserId) {
      return null;
    }
    const destination: WakeupDestinationRecord = {
      ...entry.destination,
      status: "disabled",
      disabledAt: entry.destination.disabledAt ?? disabledAtIso,
    };
    this.rows.set(destinationId, {
      destination,
      challengeToken: null,
      challengeExpiresAtMs: null,
      signingSecret: null,
    });
    return destination;
  }
}

export interface ReserveActiveWaitInput {
  readonly waitId: string;
  readonly ownerUserId: number;
  readonly repo: string;
  readonly clientIntentId?: string;
  readonly timeoutAtMs: number;
  readonly maxActive: number;
  readonly nowMs: number;
}

export type ReserveActiveWaitResult =
  | { readonly reserved: true; readonly existingWaitId?: string }
  | { readonly reserved: false; readonly activeCount: number; readonly limit: number };

export class SqlActiveDetachedWaitStore {
  private readonly sql: SqlStorageAdapter;

  public constructor(sql: SqlStorageAdapter) {
    this.sql = sql;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS cp_active_detached_waits (wait_id TEXT PRIMARY KEY, owner_user_id INTEGER NOT NULL, repo TEXT NOT NULL, client_intent_id TEXT, timeout_at_ms INTEGER NOT NULL)",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_cp_active_waits_owner ON cp_active_detached_waits (owner_user_id, timeout_at_ms)",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_cp_active_waits_intent ON cp_active_detached_waits (owner_user_id, repo, client_intent_id)",
    );
  }

  public reserveActiveWait(input: ReserveActiveWaitInput): ReserveActiveWaitResult {
    const normalizedRepo = normalizeRepoSlug(input.repo) ?? input.repo.toLowerCase();
    return runInTx(this.sql, () => {
      this.sql.exec(
        "DELETE FROM cp_active_detached_waits WHERE timeout_at_ms <= ?",
        input.nowMs,
      );
      if (input.clientIntentId !== undefined) {
        const existing = this.sql.exec(
          "SELECT wait_id FROM cp_active_detached_waits WHERE owner_user_id = ? AND repo = ? AND client_intent_id = ?",
          input.ownerUserId,
          normalizedRepo,
          input.clientIntentId,
        );
        const existingWaitId = readString(existing[0], "wait_id");
        if (existingWaitId !== null) {
          return { reserved: true, existingWaitId };
        }
      }
      const sameId = this.sql.exec(
        "SELECT wait_id FROM cp_active_detached_waits WHERE wait_id = ?",
        input.waitId,
      );
      if (sameId.length > 0) {
        return { reserved: true, existingWaitId: input.waitId };
      }
      const countRows = this.sql.exec(
        "SELECT COUNT(*) AS ACTIVE_COUNT FROM cp_active_detached_waits WHERE owner_user_id = ? AND timeout_at_ms > ?",
        input.ownerUserId,
        input.nowMs,
      );
      const activeCount = readNumber(countRows[0], "ACTIVE_COUNT") ?? 0;
      if (activeCount >= input.maxActive) {
        return { reserved: false, activeCount, limit: input.maxActive };
      }
      this.sql.exec(
        "INSERT INTO cp_active_detached_waits (wait_id, owner_user_id, repo, client_intent_id, timeout_at_ms) VALUES (?, ?, ?, ?, ?)",
        input.waitId,
        input.ownerUserId,
        normalizedRepo,
        input.clientIntentId ?? null,
        input.timeoutAtMs,
      );
      return { reserved: true };
    });
  }

  public releaseActiveWait(waitId: string): void {
    this.sql.exec("DELETE FROM cp_active_detached_waits WHERE wait_id = ?", waitId);
  }
}

export class SqlRateBudgetStore {
  private readonly sql: SqlStorageAdapter;

  public constructor(sql: SqlStorageAdapter) {
    this.sql = sql;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS cp_rate_counters (bucket_key TEXT NOT NULL, window_id TEXT NOT NULL, count INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, PRIMARY KEY (bucket_key, window_id))",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_cp_rate_counters_expires ON cp_rate_counters (expires_at_ms)",
    );
  }

  public readCount(
    bucketKey: string,
    windowKind: RateBudgetWindowKind,
    nowMs: number = Date.now(),
  ): number {
    const trimmedKey = bucketKey.trim();
    if (trimmedKey.length === 0 || trimmedKey.length > 256) {
      throw new Error("Rate budget bucketKey must be between 1 and 256 characters");
    }
    const effectiveNowMs = Number.isFinite(nowMs) && nowMs >= 0 ? nowMs : Date.now();
    const { windowId } = computeUtcWindow(windowKind, effectiveNowMs);
    const rows = this.sql.exec(
      "SELECT count FROM cp_rate_counters WHERE bucket_key = ? AND window_id = ?",
      trimmedKey,
      windowId,
    );
    return readNumber(rows[0], "count") ?? 0;
  }

  public peek(
    bucketKey: string,
    windowKind: RateBudgetWindowKind,
    limit: number,
    nowMs: number = Date.now(),
  ): RateBudgetResult {
    const trimmedKey = bucketKey.trim();
    if (trimmedKey.length === 0 || trimmedKey.length > 256) {
      throw new Error("Rate budget bucketKey must be between 1 and 256 characters");
    }
    const effectiveNowMs = Number.isFinite(nowMs) && nowMs >= 0 ? nowMs : Date.now();
    const { windowId, resetAt, retryAfterSeconds } = computeUtcWindow(
      windowKind,
      effectiveNowMs,
    );
    const rows = this.sql.exec(
      "SELECT count FROM cp_rate_counters WHERE bucket_key = ? AND window_id = ?",
      trimmedKey,
      windowId,
    );
    const used = readNumber(rows[0], "count") ?? 0;
    if (!Number.isSafeInteger(limit) || limit <= 0 || used >= limit) {
      return {
        allowed: false,
        used,
        limit,
        remaining: 0,
        retryAfterSeconds,
        resetAt,
      };
    }
    return {
      allowed: true,
      used,
      limit,
      remaining: Math.max(0, limit - used),
      retryAfterSeconds,
      resetAt,
    };
  }

  public consume(
    bucketKey: string,
    windowKind: RateBudgetWindowKind,
    limit: number,
    nowMs: number = Date.now(),
  ): RateBudgetResult {
    const trimmedKey = bucketKey.trim();
    if (trimmedKey.length === 0 || trimmedKey.length > 256) {
      throw new Error("Rate budget bucketKey must be between 1 and 256 characters");
    }
    const effectiveNowMs = Number.isFinite(nowMs) && nowMs >= 0 ? nowMs : Date.now();
    const { windowId, resetAtMs, resetAt, retryAfterSeconds } = computeUtcWindow(
      windowKind,
      effectiveNowMs,
    );

    return runInTx(this.sql, () => {
      this.sql.exec(
        "DELETE FROM cp_rate_counters WHERE expires_at_ms <= ?",
        effectiveNowMs,
      );
      const rows = this.sql.exec(
        "SELECT count FROM cp_rate_counters WHERE bucket_key = ? AND window_id = ?",
        trimmedKey,
        windowId,
      );
      const used = readNumber(rows[0], "count") ?? 0;
      if (!Number.isSafeInteger(limit) || limit <= 0 || used >= limit) {
        return {
          allowed: false,
          used,
          limit,
          remaining: 0,
          retryAfterSeconds,
          resetAt,
        };
      }
      this.sql.exec(
        "INSERT INTO cp_rate_counters (bucket_key, window_id, count, expires_at_ms) VALUES (?, ?, 1, ?) ON CONFLICT(bucket_key, window_id) DO UPDATE SET count = count + 1, expires_at_ms = excluded.expires_at_ms",
        trimmedKey,
        windowId,
        resetAtMs,
      );
      const nextUsed = used + 1;
      return {
        allowed: true,
        used: nextUsed,
        limit,
        remaining: Math.max(0, limit - nextUsed),
        retryAfterSeconds,
        resetAt,
      };
    });
  }
}
