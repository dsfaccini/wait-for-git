import { WfgEventSchema, type WfgEvent } from "@wfg/protocol";
import { z } from "zod";
import { PLATFORM_LIMITS } from "../policies/platform-limits.js";

export const DEFAULT_RING_BUFFER_TTL_MS = 24 * 60 * 60 * 1000;
export const DEFAULT_RING_BUFFER_MAX_EVENTS = 5000;
export const DEFAULT_MAX_REPLAY_EVENTS = PLATFORM_LIMITS.maxReplayEventsPerSync;

export type SqlParam = ArrayBuffer | string | number | null;
export type SqlRow = Record<string, SqlParam>;

export interface SqlStorageAdapter {
  exec(query: string, ...bindings: readonly SqlParam[]): readonly SqlRow[];
  transactionSync?<T>(fn: () => T): T;
}

export function fromCloudflareSqlStorage(
  sql: SqlStorage,
  transactionSync?: <T>(fn: () => T) => T,
): SqlStorageAdapter {
  const adapter: SqlStorageAdapter = {
    exec(query: string, ...bindings: readonly SqlParam[]): readonly SqlRow[] {
      return sql.exec<SqlRow>(query, ...bindings).toArray();
    },
    ...(transactionSync !== undefined ? { transactionSync } : {}),
  };
  return adapter;
}

const SEQUENCE_CURSOR_REGEX = /^seq_(\d+)$/;

export function formatSequenceCursor(seq: number): string {
  if (!Number.isSafeInteger(seq) || seq < 0) {
    throw new Error(`Invalid sequence number: ${String(seq)}`);
  }
  return `seq_${seq}`;
}

export function parseSequenceCursor(cursor: string): number | null {
  const match = SEQUENCE_CURSOR_REGEX.exec(cursor);
  if (!match || !match[1]) {
    return null;
  }
  const value = Number(match[1]);
  if (!Number.isSafeInteger(value) || value < 0) {
    return null;
  }
  return value;
}

const SECRET_TOKEN_PATTERN = /(?:gh[uopsr]_|github_pat_|wfg_)[A-Za-z0-9_]{8,}/;
const MAX_SCAN_DEPTH = 16;

const FORBIDDEN_FIELD_NAMES = new Set<string>([
  "diff",
  "patch",
  "body",
  "content",
  "contents",
  "source",
  "sourcecode",
  "filecontents",
  "files",
  "rawpayload",
  "token",
  "accesstoken",
  "oauthtoken",
  "password",
  "secret",
  "authorization",
]);

function stringContainsSecretToken(raw: string): boolean {
  if (SECRET_TOKEN_PATTERN.test(raw)) {
    return true;
  }
  let current = raw;
  for (let pass = 0; pass < 2; pass += 1) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(current);
    } catch {
      return false;
    }
    if (decoded === current) {
      break;
    }
    if (SECRET_TOKEN_PATTERN.test(decoded)) {
      return true;
    }
    current = decoded;
  }
  return false;
}

function containsOAuthToken(
  value: unknown,
  depth: number = 0,
  visited: WeakSet<object> = new WeakSet<object>(),
): boolean {
  if (depth > MAX_SCAN_DEPTH) {
    throw new Error("Event payload exceeded maximum nesting depth");
  }
  if (typeof value === "string") {
    return stringContainsSecretToken(value);
  }
  if (value === null || typeof value !== "object") {
    return false;
  }
  if (visited.has(value)) {
    return false;
  }
  visited.add(value);
  if (Array.isArray(value)) {
    return value.some((item) => containsOAuthToken(item, depth + 1, visited));
  }
  return Object.values(value).some((item) => containsOAuthToken(item, depth + 1, visited));
}

function normalizeFieldName(key: string): string {
  return key.toLowerCase().replace(/[_-]/g, "");
}

function findForbiddenField(
  value: unknown,
  depth: number = 0,
  visited: WeakSet<object> = new WeakSet<object>(),
): string | null {
  if (depth > MAX_SCAN_DEPTH) {
    throw new Error("Event payload exceeded maximum nesting depth");
  }
  if (value === null || typeof value !== "object") {
    return null;
  }
  if (visited.has(value)) {
    return null;
  }
  visited.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      const hit = findForbiddenField(item, depth + 1, visited);
      if (hit !== null) {
        return hit;
      }
    }
    return null;
  }
  for (const [key, nested] of Object.entries(value)) {
    if (FORBIDDEN_FIELD_NAMES.has(normalizeFieldName(key))) {
      return key;
    }
    const hit = findForbiddenField(nested, depth + 1, visited);
    if (hit !== null) {
      return hit;
    }
  }
  return null;
}

const SINGLE_LINE_ID = /^[^\r\n]*$/;

function boundedSingleLineString(maxLen: number): z.ZodString {
  return z.string().min(1).max(maxLen).regex(SINGLE_LINE_ID);
}

export const IncomingWfgEventSchema = WfgEventSchema.omit({ seq: true })
  .extend({
    deliveryId: boundedSingleLineString(256),
    repo: z
      .string()
      .min(1)
      .max(256)
      .regex(/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/i),
    event: boundedSingleLineString(128),
    action: boundedSingleLineString(128).optional(),
    prNumbers: z.array(z.number().int().positive()).max(256),
    headSha: boundedSingleLineString(128).optional(),
    actor: boundedSingleLineString(128).optional(),
    state: boundedSingleLineString(128).optional(),
    conclusion: boundedSingleLineString(128).nullable().optional(),
    context: boundedSingleLineString(256).optional(),
    label: boundedSingleLineString(128).optional(),
    marker: boundedSingleLineString(256).optional(),
    url: z
      .string()
      .url()
      .max(2048)
      .refine((value) => /^https:\/\//i.test(value), {
        message: "Event url must use https://",
      })
      .optional(),
  })
  .strict();

export type IncomingWfgEvent = z.infer<typeof IncomingWfgEventSchema>;

export interface AppendEventResult {
  readonly event: WfgEvent;
  readonly cursor: string;
  readonly deduplicated: boolean;
}

export interface ReplayResult {
  readonly events: readonly WfgEvent[];
  readonly gapDetected: boolean;
  readonly oldestSeq: number | null;
  readonly latestSeq: number;
  readonly latestCursor: string;
}

export interface EventRingBufferOptions {
  readonly ttlMs?: number;
  readonly maxEvents?: number;
  readonly nowMs?: () => number;
}

const StoredEventSchema = WfgEventSchema;

function readNumericParam(row: SqlRow | undefined, column: string): number | null {
  if (!row) {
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

function readStringParam(row: SqlRow | undefined, column: string): string | null {
  if (!row) {
    return null;
  }
  const value = row[column];
  return typeof value === "string" ? value : null;
}

export class EventRingBuffer {
  private readonly sql: SqlStorageAdapter;
  private readonly ttlMs: number;
  private readonly maxEvents: number;
  private readonly nowMs: () => number;

  public constructor(sql: SqlStorageAdapter, options: EventRingBufferOptions = {}) {
    const ttlMs = options.ttlMs ?? DEFAULT_RING_BUFFER_TTL_MS;
    const maxEvents = options.maxEvents ?? DEFAULT_RING_BUFFER_MAX_EVENTS;
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
      throw new Error("EventRingBuffer ttlMs must be a finite positive number");
    }
    if (!Number.isSafeInteger(maxEvents) || maxEvents <= 0) {
      throw new Error("EventRingBuffer maxEvents must be a positive integer");
    }
    this.sql = sql;
    this.ttlMs = ttlMs;
    this.maxEvents = maxEvents;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.initSchema();
  }

  private initSchema(): void {
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_events (seq INTEGER PRIMARY KEY, delivery_id TEXT NOT NULL UNIQUE, received_at_ms INTEGER NOT NULL, payload_json TEXT NOT NULL, repo TEXT)",
    );
    try {
      this.sql.exec("ALTER TABLE repo_hub_events ADD COLUMN repo TEXT");
    } catch {
      // Column already exists on migrated Durable Objects.
    }
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_repo_hub_events_received_at ON repo_hub_events (received_at_ms)",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_repo_hub_events_repo_seq ON repo_hub_events (repo, seq DESC)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_socket_interests (socket_id TEXT NOT NULL, principal_id TEXT NOT NULL, interest_id TEXT NOT NULL, interest_json TEXT NOT NULL, created_at_ms INTEGER, composite_state_json TEXT, PRIMARY KEY (socket_id, interest_id))",
    );
    try {
      this.sql.exec("ALTER TABLE repo_hub_socket_interests ADD COLUMN created_at_ms INTEGER");
    } catch {
      // Column already exists on migrated Durable Objects.
    }
    try {
      this.sql.exec("ALTER TABLE repo_hub_socket_interests ADD COLUMN composite_state_json TEXT");
    } catch {
      // Column already exists on migrated Durable Objects.
    }
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_composite_states (subscription_key TEXT PRIMARY KEY, interest_sig TEXT NOT NULL, state_json TEXT NOT NULL, updated_at_ms INTEGER NOT NULL)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_pending_digests (interest_id TEXT NOT NULL, seq INTEGER NOT NULL, payload_json TEXT NOT NULL, PRIMARY KEY (interest_id, seq))",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_schedules (subscription_key TEXT PRIMARY KEY, due_at_ms INTEGER NOT NULL, morning_digest INTEGER NOT NULL, interest_json TEXT NOT NULL)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_wake_history (subscription_key TEXT PRIMARY KEY, timestamps_json TEXT NOT NULL)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS repo_hub_suppressed_counts (subscription_key TEXT PRIMARY KEY, count INTEGER NOT NULL)",
    );
  }

  public getLatestSeq(): number {
    const rows = this.sql.exec(
      "SELECT value FROM repo_hub_meta WHERE key = ?",
      "last_seq",
    );
    return readNumericParam(rows[0], "value") ?? 0;
  }

  public getLatestCursor(): string {
    return formatSequenceCursor(this.getLatestSeq());
  }

  public getOldestSeq(): number | null {
    const rows = this.sql.exec("SELECT MIN(seq) AS oldest_seq FROM repo_hub_events");
    return readNumericParam(rows[0], "oldest_seq");
  }

  public getCount(): number {
    const rows = this.sql.exec("SELECT COUNT(*) AS total FROM repo_hub_events");
    return readNumericParam(rows[0], "total") ?? 0;
  }

  public hasDelivery(deliveryId: string): boolean {
    const rows = this.sql.exec(
      "SELECT 1 AS found FROM repo_hub_events WHERE delivery_id = ? LIMIT 1",
      deliveryId,
    );
    return rows.length > 0;
  }

  public prune(nowMs: number = this.nowMs()): void {
    const cutoffMs = nowMs - this.ttlMs;
    this.sql.exec("DELETE FROM repo_hub_events WHERE received_at_ms < ?", cutoffMs);

    const thresholdRows = this.sql.exec(
      "SELECT seq FROM repo_hub_events ORDER BY seq DESC LIMIT 1 OFFSET ?",
      this.maxEvents - 1,
    );
    const thresholdSeq = readNumericParam(thresholdRows[0], "seq");
    if (thresholdSeq !== null) {
      this.sql.exec("DELETE FROM repo_hub_events WHERE seq < ?", thresholdSeq);
    }
  }

  public append(input: unknown, nowMs: number = this.nowMs()): AppendEventResult {
    const forbidden = findForbiddenField(input);
    if (forbidden !== null) {
      throw new Error(`Forbidden event payload field rejected: ${forbidden}`);
    }
    if (containsOAuthToken(input)) {
      throw new Error("Raw GitHub OAuth or secret token rejected from event storage");
    }

    const parsed = IncomingWfgEventSchema.parse(input);
    const eventTimeMs = Date.parse(parsed.receivedAt);
    if (!Number.isFinite(eventTimeMs)) {
      throw new Error("Invalid receivedAt timestamp");
    }

    const run = (): AppendEventResult => {
      const existingRows = this.sql.exec(
        "SELECT payload_json FROM repo_hub_events WHERE delivery_id = ?",
        parsed.deliveryId,
      );
      const existingJson = readStringParam(existingRows[0], "payload_json");
      if (existingJson !== null) {
        const existingEvent = StoredEventSchema.parse(JSON.parse(existingJson));
        return {
          event: existingEvent,
          cursor: formatSequenceCursor(existingEvent.seq),
          deduplicated: true,
        };
      }

      const prevIngestRows = this.sql.exec(
        "SELECT value FROM repo_hub_meta WHERE key = ?",
        "last_ingest_ms",
      );
      const prevIngestMs = readNumericParam(prevIngestRows[0], "value") ?? 0;
      const ingestedAtMs = Math.max(prevIngestMs, nowMs);

      const nextSeq = this.getLatestSeq() + 1;
      const event: WfgEvent = {
        ...parsed,
        seq: nextSeq,
      };

      const payloadJson = JSON.stringify(event);
      this.sql.exec(
        "INSERT INTO repo_hub_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        "last_seq",
        String(nextSeq),
      );
      this.sql.exec(
        "INSERT INTO repo_hub_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        "last_ingest_ms",
        String(ingestedAtMs),
      );
      this.sql.exec(
        "INSERT INTO repo_hub_events (seq, delivery_id, received_at_ms, payload_json, repo) VALUES (?, ?, ?, ?, ?)",
        nextSeq,
        event.deliveryId,
        ingestedAtMs,
        payloadJson,
        event.repo.toLowerCase(),
      );

      this.prune(ingestedAtMs);

      return {
        event,
        cursor: formatSequenceCursor(nextSeq),
        deduplicated: false,
      };
    };

    return this.sql.transactionSync ? this.sql.transactionSync(run) : run();
  }

  public replaySince(
    cursorOrSeq: string | number,
    nowMs: number = this.nowMs(),
    maxReplayEvents: number = DEFAULT_MAX_REPLAY_EVENTS,
  ): ReplayResult {
    const sinceSeq =
      typeof cursorOrSeq === "number"
        ? cursorOrSeq
        : parseSequenceCursor(cursorOrSeq);
    if (sinceSeq === null || !Number.isSafeInteger(sinceSeq) || sinceSeq < 0) {
      throw new Error(`Invalid Sequence Cursor: ${String(cursorOrSeq)}`);
    }
    if (!Number.isSafeInteger(maxReplayEvents) || maxReplayEvents <= 0) {
      throw new Error(`Invalid maxReplayEvents: ${String(maxReplayEvents)}`);
    }

    this.prune(nowMs);

    const latestSeq = this.getLatestSeq();
    const oldestSeq = this.getOldestSeq();

    const rows = this.sql.exec(
      "SELECT payload_json FROM repo_hub_events WHERE seq > ? ORDER BY seq DESC LIMIT ?",
      sinceSeq,
      maxReplayEvents,
    );
    const events: WfgEvent[] = [];
    for (let index = rows.length - 1; index >= 0; index -= 1) {
      const payloadJson = readStringParam(rows[index], "payload_json");
      if (payloadJson !== null) {
        events.push(StoredEventSchema.parse(JSON.parse(payloadJson)));
      }
    }

    const firstReturnedSeq = events[0]?.seq;
    const truncatedByLimit =
      rows.length === maxReplayEvents &&
      firstReturnedSeq !== undefined &&
      firstReturnedSeq > Math.max(sinceSeq + 1, oldestSeq ?? 0);

    const gapDetected =
      sinceSeq > latestSeq ||
      (oldestSeq === null ? latestSeq > sinceSeq : sinceSeq < oldestSeq - 1) ||
      truncatedByLimit;

    return {
      events,
      gapDetected,
      oldestSeq,
      latestSeq,
      latestCursor: formatSequenceCursor(latestSeq),
    };
  }
}

interface StoredEventRow {
  readonly seq: number;
  readonly deliveryId: string;
  readonly receivedAtMs: number;
  readonly payloadJson: string;
  readonly repo: string | null;
}

interface SocketInterestRow {
  readonly socketId: string;
  readonly principalId: string;
  readonly interestId: string;
  readonly interestJson: string;
  readonly createdAtMs: number | null;
  readonly compositeStateJson: string | null;
}

interface PendingDigestRow {
  readonly interestId: string;
  readonly seq: number;
  readonly payloadJson: string;
}

interface ScheduleRow {
  readonly subscriptionKey: string;
  readonly dueAtMs: number;
  readonly morningDigest: number;
  readonly interestJson: string;
}

interface WakeHistoryRow {
  readonly subscriptionKey: string;
  readonly timestampsJson: string;
}

interface QuotaRow {
  readonly targetId: string;
  readonly month: string;
  readonly count: number;
}

function normalizeSql(query: string): string {
  return query.replace(/\s+/g, " ").trim().toUpperCase();
}

function expectStringParam(param: SqlParam | undefined, label: string): string {
  if (typeof param !== "string") {
    throw new Error(`Expected string SQL binding for ${label}`);
  }
  return param;
}

function expectNumberParam(param: SqlParam | undefined, label: string): number {
  if (typeof param !== "number" || !Number.isFinite(param)) {
    throw new Error(`Expected number SQL binding for ${label}`);
  }
  return param;
}

export class InMemoryRepoHubSqlAdapter implements SqlStorageAdapter {
  private readonly meta = new Map<string, string>();
  private readonly events = new Map<number, StoredEventRow>();
  private readonly deliveryIndex = new Map<string, number>();
  private readonly socketInterests = new Map<string, SocketInterestRow>();
  private readonly pendingDigests = new Map<string, PendingDigestRow>();
  private readonly schedules = new Map<string, ScheduleRow>();
  private readonly wakeHistory = new Map<string, WakeHistoryRow>();
  private readonly suppressedCounts = new Map<string, number>();
  private readonly suppressedWatermarks = new Map<string, number>();
  private readonly digestOverflows = new Map<
    string,
    { readonly droppedCount: number; readonly lastEvictedSeq: number }
  >();
  private readonly principalRates = new Map<
    string,
    { readonly windowStartMs: number; readonly framesCount: number; readonly syncsCount: number }
  >();
  private readonly relayQuota = new Map<string, QuotaRow>();
  private readonly waitChecks = new Map<
    string,
    { readonly socketId: string; readonly interestId: string; readonly checkAtMs: number }
  >();
  private readonly compositeStates = new Map<
    string,
    {
      readonly subscriptionKey: string;
      readonly interestSig: string;
      readonly stateJson: string;
      readonly updatedAtMs: number;
    }
  >();

  public transactionSync<T>(fn: () => T): T {
    return fn();
  }

  public exec(query: string, ...bindings: readonly SqlParam[]): readonly SqlRow[] {
    const normalized = normalizeSql(query);

    if (
      normalized.startsWith("CREATE TABLE") ||
      normalized.startsWith("CREATE INDEX") ||
      normalized.startsWith("ALTER TABLE")
    ) {
      return [];
    }

    if (normalized === "SELECT VALUE FROM REPO_HUB_META WHERE KEY = ?") {
      const key = expectStringParam(bindings[0], "meta.key");
      const value = this.meta.get(key);
      return value === undefined ? [] : [{ value }];
    }

    if (
      normalized ===
      "INSERT INTO REPO_HUB_META (KEY, VALUE) VALUES (?, ?) ON CONFLICT(KEY) DO UPDATE SET VALUE = EXCLUDED.VALUE"
    ) {
      const key = expectStringParam(bindings[0], "meta.key");
      const value = expectStringParam(bindings[1], "meta.value");
      this.meta.set(key, value);
      return [];
    }

    if (normalized === "DELETE FROM REPO_HUB_META WHERE KEY = ?") {
      const key = expectStringParam(bindings[0], "meta.key");
      this.meta.delete(key);
      return [];
    }

    if (normalized === "SELECT MIN(SEQ) AS OLDEST_SEQ FROM REPO_HUB_EVENTS") {
      if (this.events.size === 0) {
        return [{ oldest_seq: null }];
      }
      let oldest = Number.POSITIVE_INFINITY;
      for (const seq of this.events.keys()) {
        if (seq < oldest) {
          oldest = seq;
        }
      }
      return [{ oldest_seq: oldest }];
    }

    if (normalized === "SELECT COUNT(*) AS TOTAL FROM REPO_HUB_EVENTS") {
      return [{ total: this.events.size }];
    }

    if (
      normalized ===
      "SELECT SEQ FROM REPO_HUB_EVENTS ORDER BY SEQ DESC LIMIT 1 OFFSET ?"
    ) {
      const offset = expectNumberParam(bindings[0], "offset");
      const ordered = Array.from(this.events.keys()).sort((a, b) => b - a);
      const seq = ordered[offset];
      return seq === undefined ? [] : [{ seq }];
    }

    if (normalized === "DELETE FROM REPO_HUB_EVENTS WHERE RECEIVED_AT_MS < ?") {
      const cutoff = expectNumberParam(bindings[0], "cutoff");
      for (const [seq, row] of this.events.entries()) {
        if (row.receivedAtMs < cutoff) {
          this.events.delete(seq);
          this.deliveryIndex.delete(row.deliveryId);
        }
      }
      return [];
    }

    if (normalized === "DELETE FROM REPO_HUB_EVENTS WHERE SEQ < ?") {
      const threshold = expectNumberParam(bindings[0], "threshold");
      for (const [seq, row] of this.events.entries()) {
        if (seq < threshold) {
          this.events.delete(seq);
          this.deliveryIndex.delete(row.deliveryId);
        }
      }
      return [];
    }

    if (
      normalized ===
      "SELECT PAYLOAD_JSON FROM REPO_HUB_EVENTS WHERE DELIVERY_ID = ?"
    ) {
      const deliveryId = expectStringParam(bindings[0], "delivery_id");
      const seq = this.deliveryIndex.get(deliveryId);
      if (seq === undefined) {
        return [];
      }
      const row = this.events.get(seq);
      return row ? [{ payload_json: row.payloadJson }] : [];
    }

    if (
      normalized ===
      "INSERT INTO REPO_HUB_EVENTS (SEQ, DELIVERY_ID, RECEIVED_AT_MS, PAYLOAD_JSON, REPO) VALUES (?, ?, ?, ?, ?)"
    ) {
      const seq = expectNumberParam(bindings[0], "seq");
      const deliveryId = expectStringParam(bindings[1], "delivery_id");
      const receivedAtMs = expectNumberParam(bindings[2], "received_at_ms");
      const payloadJson = expectStringParam(bindings[3], "payload_json");
      const repo = expectStringParam(bindings[4], "repo");
      if (this.deliveryIndex.has(deliveryId)) {
        throw new Error(
          `UNIQUE constraint failed: repo_hub_events.delivery_id (${deliveryId})`,
        );
      }
      this.events.set(seq, { seq, deliveryId, receivedAtMs, payloadJson, repo });
      this.deliveryIndex.set(deliveryId, seq);
      return [];
    }

    if (
      normalized ===
      "INSERT INTO REPO_HUB_EVENTS (SEQ, DELIVERY_ID, RECEIVED_AT_MS, PAYLOAD_JSON) VALUES (?, ?, ?, ?)"
    ) {
      const seq = expectNumberParam(bindings[0], "seq");
      const deliveryId = expectStringParam(bindings[1], "delivery_id");
      const receivedAtMs = expectNumberParam(bindings[2], "received_at_ms");
      const payloadJson = expectStringParam(bindings[3], "payload_json");
      if (this.deliveryIndex.has(deliveryId)) {
        throw new Error(
          `UNIQUE constraint failed: repo_hub_events.delivery_id (${deliveryId})`,
        );
      }
      this.events.set(seq, {
        seq,
        deliveryId,
        receivedAtMs,
        payloadJson,
        repo: null,
      });
      this.deliveryIndex.set(deliveryId, seq);
      return [];
    }

    if (
      normalized ===
      "SELECT PAYLOAD_JSON FROM REPO_HUB_EVENTS WHERE REPO = ? ORDER BY SEQ DESC LIMIT ?"
    ) {
      const repo = expectStringParam(bindings[0], "repo");
      const limit = expectNumberParam(bindings[1], "limit");
      return Array.from(this.events.values())
        .filter((row) => row.repo === repo)
        .sort((a, b) => b.seq - a.seq)
        .slice(0, Math.max(0, limit))
        .map((row) => ({ payload_json: row.payloadJson }));
    }

    if (
      normalized ===
      "SELECT PAYLOAD_JSON FROM REPO_HUB_EVENTS WHERE REPO IS NULL ORDER BY SEQ DESC"
    ) {
      return Array.from(this.events.values())
        .filter((row) => row.repo === null)
        .sort((a, b) => b.seq - a.seq)
        .map((row) => ({ payload_json: row.payloadJson }));
    }

    if (
      normalized ===
      "SELECT PAYLOAD_JSON FROM REPO_HUB_EVENTS ORDER BY SEQ DESC"
    ) {
      return Array.from(this.events.values())
        .sort((a, b) => b.seq - a.seq)
        .map((row) => ({ payload_json: row.payloadJson }));
    }

    if (
      normalized ===
      "SELECT PAYLOAD_JSON FROM REPO_HUB_EVENTS WHERE SEQ > ? ORDER BY SEQ ASC"
    ) {
      const sinceSeq = expectNumberParam(bindings[0], "sinceSeq");
      return Array.from(this.events.values())
        .filter((row) => row.seq > sinceSeq)
        .sort((a, b) => a.seq - b.seq)
        .map((row) => ({ payload_json: row.payloadJson }));
    }

    if (
      normalized ===
      "SELECT PAYLOAD_JSON FROM REPO_HUB_EVENTS WHERE SEQ > ? ORDER BY SEQ DESC LIMIT ?"
    ) {
      const sinceSeq = expectNumberParam(bindings[0], "sinceSeq");
      const limit = expectNumberParam(bindings[1], "limit");
      return Array.from(this.events.values())
        .filter((row) => row.seq > sinceSeq)
        .sort((a, b) => b.seq - a.seq)
        .slice(0, Math.max(0, limit))
        .map((row) => ({ payload_json: row.payloadJson }));
    }

    if (
      normalized ===
      "INSERT INTO REPO_HUB_SOCKET_INTERESTS (SOCKET_ID, PRINCIPAL_ID, INTEREST_ID, INTEREST_JSON, CREATED_AT_MS, COMPOSITE_STATE_JSON) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(SOCKET_ID, INTEREST_ID) DO UPDATE SET PRINCIPAL_ID = EXCLUDED.PRINCIPAL_ID, INTEREST_JSON = EXCLUDED.INTEREST_JSON, CREATED_AT_MS = EXCLUDED.CREATED_AT_MS, COMPOSITE_STATE_JSON = EXCLUDED.COMPOSITE_STATE_JSON"
    ) {
      const socketId = expectStringParam(bindings[0], "socket_id");
      const principalId = expectStringParam(bindings[1], "principal_id");
      const interestId = expectStringParam(bindings[2], "interest_id");
      const interestJson = expectStringParam(bindings[3], "interest_json");
      const rawCreatedAt = bindings[4];
      const createdAtMs =
        typeof rawCreatedAt === "number" && Number.isFinite(rawCreatedAt) ? rawCreatedAt : null;
      const rawComposite = bindings[5];
      const compositeStateJson = typeof rawComposite === "string" ? rawComposite : null;
      this.socketInterests.set(`${socketId}\0${interestId}`, {
        socketId,
        principalId,
        interestId,
        interestJson,
        createdAtMs,
        compositeStateJson,
      });
      return [];
    }

    if (
      normalized ===
      "INSERT INTO REPO_HUB_SOCKET_INTERESTS (SOCKET_ID, PRINCIPAL_ID, INTEREST_ID, INTEREST_JSON, CREATED_AT_MS) VALUES (?, ?, ?, ?, ?) ON CONFLICT(SOCKET_ID, INTEREST_ID) DO UPDATE SET PRINCIPAL_ID = EXCLUDED.PRINCIPAL_ID, INTEREST_JSON = EXCLUDED.INTEREST_JSON, CREATED_AT_MS = EXCLUDED.CREATED_AT_MS"
    ) {
      const socketId = expectStringParam(bindings[0], "socket_id");
      const principalId = expectStringParam(bindings[1], "principal_id");
      const interestId = expectStringParam(bindings[2], "interest_id");
      const interestJson = expectStringParam(bindings[3], "interest_json");
      const rawCreatedAt = bindings[4];
      const createdAtMs =
        typeof rawCreatedAt === "number" && Number.isFinite(rawCreatedAt) ? rawCreatedAt : null;
      this.socketInterests.set(`${socketId}\0${interestId}`, {
        socketId,
        principalId,
        interestId,
        interestJson,
        createdAtMs,
        compositeStateJson: null,
      });
      return [];
    }

    if (
      normalized ===
      "INSERT INTO REPO_HUB_SOCKET_INTERESTS (SOCKET_ID, PRINCIPAL_ID, INTEREST_ID, INTEREST_JSON) VALUES (?, ?, ?, ?) ON CONFLICT(SOCKET_ID, INTEREST_ID) DO UPDATE SET PRINCIPAL_ID = EXCLUDED.PRINCIPAL_ID, INTEREST_JSON = EXCLUDED.INTEREST_JSON"
    ) {
      const socketId = expectStringParam(bindings[0], "socket_id");
      const principalId = expectStringParam(bindings[1], "principal_id");
      const interestId = expectStringParam(bindings[2], "interest_id");
      const interestJson = expectStringParam(bindings[3], "interest_json");
      this.socketInterests.set(`${socketId}\0${interestId}`, {
        socketId,
        principalId,
        interestId,
        interestJson,
        createdAtMs: null,
        compositeStateJson: null,
      });
      return [];
    }

    if (
      normalized ===
      "UPDATE REPO_HUB_SOCKET_INTERESTS SET COMPOSITE_STATE_JSON = ? WHERE SOCKET_ID = ? AND INTEREST_ID = ?"
    ) {
      const rawComposite = bindings[0];
      const compositeStateJson = typeof rawComposite === "string" ? rawComposite : null;
      const socketId = expectStringParam(bindings[1], "socket_id");
      const interestId = expectStringParam(bindings[2], "interest_id");
      const key = `${socketId}\0${interestId}`;
      const existing = this.socketInterests.get(key);
      if (existing !== undefined) {
        this.socketInterests.set(key, {
          ...existing,
          compositeStateJson,
        });
      }
      return [];
    }

    if (
      normalized ===
      "SELECT INTEREST_JSON, CREATED_AT_MS, COMPOSITE_STATE_JSON FROM REPO_HUB_SOCKET_INTERESTS WHERE SOCKET_ID = ?"
    ) {
      const socketId = expectStringParam(bindings[0], "socket_id");
      return Array.from(this.socketInterests.values())
        .filter((row) => row.socketId === socketId)
        .map((row) => ({
          interest_json: row.interestJson,
          created_at_ms: row.createdAtMs,
          composite_state_json: row.compositeStateJson,
        }));
    }

    if (
      normalized ===
      "SELECT INTEREST_JSON, CREATED_AT_MS FROM REPO_HUB_SOCKET_INTERESTS WHERE SOCKET_ID = ?"
    ) {
      const socketId = expectStringParam(bindings[0], "socket_id");
      return Array.from(this.socketInterests.values())
        .filter((row) => row.socketId === socketId)
        .map((row) => ({
          interest_json: row.interestJson,
          created_at_ms: row.createdAtMs,
        }));
    }

    if (
      normalized ===
      "SELECT INTEREST_JSON FROM REPO_HUB_SOCKET_INTERESTS WHERE SOCKET_ID = ?"
    ) {
      const socketId = expectStringParam(bindings[0], "socket_id");
      return Array.from(this.socketInterests.values())
        .filter((row) => row.socketId === socketId)
        .map((row) => ({ interest_json: row.interestJson }));
    }

    if (
      normalized ===
      "SELECT PRINCIPAL_ID, INTEREST_JSON FROM REPO_HUB_SOCKET_INTERESTS WHERE SOCKET_ID = ?"
    ) {
      const socketId = expectStringParam(bindings[0], "socket_id");
      return Array.from(this.socketInterests.values())
        .filter((row) => row.socketId === socketId)
        .map((row) => ({
          principal_id: row.principalId,
          interest_json: row.interestJson,
        }));
    }

    if (
      normalized ===
      "DELETE FROM REPO_HUB_SOCKET_INTERESTS WHERE SOCKET_ID = ?"
    ) {
      const socketId = expectStringParam(bindings[0], "socket_id");
      for (const [key, row] of this.socketInterests.entries()) {
        if (row.socketId === socketId) {
          this.socketInterests.delete(key);
        }
      }
      return [];
    }

    if (
      normalized ===
      "DELETE FROM REPO_HUB_SOCKET_INTERESTS WHERE SOCKET_ID = ? AND INTEREST_ID = ?"
    ) {
      const socketId = expectStringParam(bindings[0], "socket_id");
      const interestId = expectStringParam(bindings[1], "interest_id");
      this.socketInterests.delete(`${socketId}\0${interestId}`);
      return [];
    }

    if (
      normalized ===
      "INSERT INTO REPO_HUB_PENDING_DIGESTS (INTEREST_ID, SEQ, PAYLOAD_JSON) VALUES (?, ?, ?) ON CONFLICT(INTEREST_ID, SEQ) DO UPDATE SET PAYLOAD_JSON = EXCLUDED.PAYLOAD_JSON"
    ) {
      const interestId = expectStringParam(bindings[0], "interest_id");
      const seq = expectNumberParam(bindings[1], "seq");
      const payloadJson = expectStringParam(bindings[2], "payload_json");
      this.pendingDigests.set(`${interestId}\0${seq}`, {
        interestId,
        seq,
        payloadJson,
      });
      return [];
    }

    if (
      normalized ===
      "SELECT PAYLOAD_JSON FROM REPO_HUB_PENDING_DIGESTS WHERE INTEREST_ID = ? ORDER BY SEQ ASC"
    ) {
      const interestId = expectStringParam(bindings[0], "interest_id");
      return Array.from(this.pendingDigests.values())
        .filter((row) => row.interestId === interestId)
        .sort((a, b) => a.seq - b.seq)
        .map((row) => ({ payload_json: row.payloadJson }));
    }

    if (normalized === "DELETE FROM REPO_HUB_PENDING_DIGESTS WHERE INTEREST_ID = ?") {
      const interestId = expectStringParam(bindings[0], "interest_id");
      for (const [key, row] of this.pendingDigests.entries()) {
        if (row.interestId === interestId) {
          this.pendingDigests.delete(key);
        }
      }
      return [];
    }

    if (
      normalized ===
      "SELECT COUNT(*) AS TOTAL FROM REPO_HUB_PENDING_DIGESTS WHERE INTEREST_ID = ?"
    ) {
      const interestId = expectStringParam(bindings[0], "interest_id");
      let total = 0;
      for (const row of this.pendingDigests.values()) {
        if (row.interestId === interestId) {
          total += 1;
        }
      }
      return [{ TOTAL: total }];
    }

    if (
      normalized ===
      "SELECT SEQ FROM REPO_HUB_PENDING_DIGESTS WHERE INTEREST_ID = ? ORDER BY SEQ ASC LIMIT ?"
    ) {
      const interestId = expectStringParam(bindings[0], "interest_id");
      const limit = expectNumberParam(bindings[1], "limit");
      return Array.from(this.pendingDigests.values())
        .filter((row) => row.interestId === interestId)
        .sort((a, b) => a.seq - b.seq)
        .slice(0, Math.max(0, limit))
        .map((row) => ({ seq: row.seq }));
    }

    if (
      normalized ===
      "DELETE FROM REPO_HUB_PENDING_DIGESTS WHERE INTEREST_ID = ? AND SEQ <= ?"
    ) {
      const interestId = expectStringParam(bindings[0], "interest_id");
      const maxSeq = expectNumberParam(bindings[1], "max_seq");
      for (const [key, row] of this.pendingDigests.entries()) {
        if (row.interestId === interestId && row.seq <= maxSeq) {
          this.pendingDigests.delete(key);
        }
      }
      return [];
    }

    if (
      normalized ===
      "INSERT INTO REPO_HUB_SCHEDULES (SUBSCRIPTION_KEY, DUE_AT_MS, MORNING_DIGEST, INTEREST_JSON) VALUES (?, ?, ?, ?) ON CONFLICT(SUBSCRIPTION_KEY) DO UPDATE SET DUE_AT_MS = EXCLUDED.DUE_AT_MS, MORNING_DIGEST = EXCLUDED.MORNING_DIGEST, INTEREST_JSON = EXCLUDED.INTEREST_JSON"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      const dueAtMs = expectNumberParam(bindings[1], "due_at_ms");
      const morningDigest = expectNumberParam(bindings[2], "morning_digest");
      const interestJson = expectStringParam(bindings[3], "interest_json");
      this.schedules.set(subscriptionKey, {
        subscriptionKey,
        dueAtMs,
        morningDigest,
        interestJson,
      });
      return [];
    }

    if (
      normalized ===
      "SELECT SUBSCRIPTION_KEY, DUE_AT_MS, MORNING_DIGEST, INTEREST_JSON FROM REPO_HUB_SCHEDULES WHERE SUBSCRIPTION_KEY = ?"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      const row = this.schedules.get(subscriptionKey);
      return row
        ? [
            {
              subscription_key: row.subscriptionKey,
              due_at_ms: row.dueAtMs,
              morning_digest: row.morningDigest,
              interest_json: row.interestJson,
            },
          ]
        : [];
    }

    if (
      normalized ===
      "SELECT SUBSCRIPTION_KEY, DUE_AT_MS, MORNING_DIGEST, INTEREST_JSON FROM REPO_HUB_SCHEDULES"
    ) {
      return Array.from(this.schedules.values()).map((row) => ({
        subscription_key: row.subscriptionKey,
        due_at_ms: row.dueAtMs,
        morning_digest: row.morningDigest,
        interest_json: row.interestJson,
      }));
    }

    if (
      normalized ===
      "DELETE FROM REPO_HUB_SCHEDULES WHERE SUBSCRIPTION_KEY = ?"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      this.schedules.delete(subscriptionKey);
      return [];
    }

    if (
      normalized ===
      "SELECT TIMESTAMPS_JSON FROM REPO_HUB_WAKE_HISTORY WHERE SUBSCRIPTION_KEY = ?"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      const row = this.wakeHistory.get(subscriptionKey);
      return row ? [{ timestamps_json: row.timestampsJson }] : [];
    }

    if (
      normalized ===
      "INSERT INTO REPO_HUB_WAKE_HISTORY (SUBSCRIPTION_KEY, TIMESTAMPS_JSON) VALUES (?, ?) ON CONFLICT(SUBSCRIPTION_KEY) DO UPDATE SET TIMESTAMPS_JSON = EXCLUDED.TIMESTAMPS_JSON"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      const timestampsJson = expectStringParam(bindings[1], "timestamps_json");
      this.wakeHistory.set(subscriptionKey, { subscriptionKey, timestampsJson });
      return [];
    }

    if (
      normalized ===
      "DELETE FROM REPO_HUB_WAKE_HISTORY WHERE SUBSCRIPTION_KEY = ?"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      this.wakeHistory.delete(subscriptionKey);
      return [];
    }

    if (
      normalized ===
      "SELECT COUNT FROM REPO_HUB_SUPPRESSED_COUNTS WHERE SUBSCRIPTION_KEY = ?"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      const count = this.suppressedCounts.get(subscriptionKey);
      return count === undefined ? [] : [{ count }];
    }

    if (
      normalized ===
      "INSERT INTO REPO_HUB_SUPPRESSED_COUNTS (SUBSCRIPTION_KEY, COUNT) VALUES (?, ?) ON CONFLICT(SUBSCRIPTION_KEY) DO UPDATE SET COUNT = COUNT + EXCLUDED.COUNT"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      const delta = expectNumberParam(bindings[1], "count");
      const prev = this.suppressedCounts.get(subscriptionKey) ?? 0;
      this.suppressedCounts.set(subscriptionKey, prev + delta);
      return [];
    }

    if (
      normalized ===
      "DELETE FROM REPO_HUB_SUPPRESSED_COUNTS WHERE SUBSCRIPTION_KEY = ?"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      this.suppressedCounts.delete(subscriptionKey);
      return [];
    }

    if (
      normalized ===
      "SELECT LAST_SEQ FROM REPO_HUB_SUPPRESSED_WATERMARKS WHERE SUBSCRIPTION_KEY = ?"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      const lastSeq = this.suppressedWatermarks.get(subscriptionKey);
      return lastSeq === undefined ? [] : [{ last_seq: lastSeq }];
    }

    if (
      normalized ===
      "INSERT INTO REPO_HUB_SUPPRESSED_WATERMARKS (SUBSCRIPTION_KEY, LAST_SEQ) VALUES (?, ?) ON CONFLICT(SUBSCRIPTION_KEY) DO UPDATE SET LAST_SEQ = MAX(LAST_SEQ, EXCLUDED.LAST_SEQ)"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      const lastSeq = expectNumberParam(bindings[1], "last_seq");
      const prev = this.suppressedWatermarks.get(subscriptionKey) ?? 0;
      this.suppressedWatermarks.set(subscriptionKey, Math.max(prev, lastSeq));
      return [];
    }

    if (
      normalized ===
      "DELETE FROM REPO_HUB_SUPPRESSED_WATERMARKS WHERE SUBSCRIPTION_KEY = ?"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      this.suppressedWatermarks.delete(subscriptionKey);
      return [];
    }

    if (
      normalized ===
      "SELECT DROPPED_COUNT, LAST_EVICTED_SEQ FROM REPO_HUB_DIGEST_OVERFLOWS WHERE SUBSCRIPTION_KEY = ?"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      const row = this.digestOverflows.get(subscriptionKey);
      return row === undefined
        ? []
        : [{ dropped_count: row.droppedCount, last_evicted_seq: row.lastEvictedSeq }];
    }

    if (
      normalized ===
      "INSERT INTO REPO_HUB_DIGEST_OVERFLOWS (SUBSCRIPTION_KEY, DROPPED_COUNT, LAST_EVICTED_SEQ) VALUES (?, ?, ?) ON CONFLICT(SUBSCRIPTION_KEY) DO UPDATE SET DROPPED_COUNT = DROPPED_COUNT + EXCLUDED.DROPPED_COUNT, LAST_EVICTED_SEQ = MAX(LAST_EVICTED_SEQ, EXCLUDED.LAST_EVICTED_SEQ)"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      const droppedDelta = expectNumberParam(bindings[1], "dropped_count");
      const evictedSeq = expectNumberParam(bindings[2], "last_evicted_seq");
      const prev = this.digestOverflows.get(subscriptionKey);
      this.digestOverflows.set(subscriptionKey, {
        droppedCount: (prev?.droppedCount ?? 0) + droppedDelta,
        lastEvictedSeq: Math.max(prev?.lastEvictedSeq ?? 0, evictedSeq),
      });
      return [];
    }

    if (
      normalized ===
      "DELETE FROM REPO_HUB_DIGEST_OVERFLOWS WHERE SUBSCRIPTION_KEY = ?"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      this.digestOverflows.delete(subscriptionKey);
      return [];
    }

    if (
      normalized ===
      "DELETE FROM REPO_HUB_PRINCIPAL_RATES WHERE WINDOW_START_MS <= ?"
    ) {
      const cutoffMs = expectNumberParam(bindings[0], "window_start_ms");
      for (const [principalId, row] of this.principalRates.entries()) {
        if (row.windowStartMs <= cutoffMs) {
          this.principalRates.delete(principalId);
        }
      }
      return [];
    }

    if (
      normalized ===
      "SELECT WINDOW_START_MS, FRAMES_COUNT, SYNCS_COUNT FROM REPO_HUB_PRINCIPAL_RATES WHERE PRINCIPAL_ID = ?"
    ) {
      const principalId = expectStringParam(bindings[0], "principal_id");
      const row = this.principalRates.get(principalId);
      return row === undefined
        ? []
        : [
            {
              window_start_ms: row.windowStartMs,
              frames_count: row.framesCount,
              syncs_count: row.syncsCount,
            },
          ];
    }

    if (
      normalized ===
      "INSERT INTO REPO_HUB_PRINCIPAL_RATES (PRINCIPAL_ID, WINDOW_START_MS, FRAMES_COUNT, SYNCS_COUNT) VALUES (?, ?, ?, ?) ON CONFLICT(PRINCIPAL_ID) DO UPDATE SET WINDOW_START_MS = EXCLUDED.WINDOW_START_MS, FRAMES_COUNT = EXCLUDED.FRAMES_COUNT, SYNCS_COUNT = EXCLUDED.SYNCS_COUNT"
    ) {
      const principalId = expectStringParam(bindings[0], "principal_id");
      const windowStartMs = expectNumberParam(bindings[1], "window_start_ms");
      const framesCount = expectNumberParam(bindings[2], "frames_count");
      const syncsCount = expectNumberParam(bindings[3], "syncs_count");
      this.principalRates.set(principalId, {
        windowStartMs,
        framesCount,
        syncsCount,
      });
      return [];
    }

    if (
      normalized ===
      "SELECT COUNT FROM RELAY_QUOTA_USAGE WHERE TARGET_ID = ? AND MONTH = ?"
    ) {
      const targetId = expectStringParam(bindings[0], "target_id");
      const month = expectStringParam(bindings[1], "month");
      const row = this.relayQuota.get(`${targetId}::${month}`);
      return row ? [{ count: row.count }] : [];
    }

    if (
      normalized ===
      "INSERT INTO RELAY_QUOTA_USAGE (TARGET_ID, MONTH, COUNT) VALUES (?, ?, 1) ON CONFLICT(TARGET_ID, MONTH) DO UPDATE SET COUNT = COUNT + 1"
    ) {
      const targetId = expectStringParam(bindings[0], "target_id");
      const month = expectStringParam(bindings[1], "month");
      const key = `${targetId}::${month}`;
      const existing = this.relayQuota.get(key);
      this.relayQuota.set(key, {
        targetId,
        month,
        count: (existing?.count ?? 0) + 1,
      });
      return [];
    }

    if (
      normalized ===
      "SELECT 1 AS FOUND FROM REPO_HUB_EVENTS WHERE DELIVERY_ID = ? LIMIT 1"
    ) {
      const deliveryId = expectStringParam(bindings[0], "delivery_id");
      return this.deliveryIndex.has(deliveryId) ? [{ found: 1 }] : [];
    }

    if (
      normalized ===
      "SELECT SOCKET_ID, INTEREST_ID, CHECK_AT_MS FROM REPO_HUB_WAIT_CHECKS"
    ) {
      return Array.from(this.waitChecks.values()).map((row) => ({
        socket_id: row.socketId,
        interest_id: row.interestId,
        check_at_ms: row.checkAtMs,
      }));
    }

    if (
      normalized ===
      "INSERT INTO REPO_HUB_WAIT_CHECKS (SOCKET_ID, INTEREST_ID, CHECK_AT_MS) VALUES (?, ?, ?) ON CONFLICT(SOCKET_ID, INTEREST_ID) DO UPDATE SET CHECK_AT_MS = EXCLUDED.CHECK_AT_MS"
    ) {
      const socketId = expectStringParam(bindings[0], "socket_id");
      const interestId = expectStringParam(bindings[1], "interest_id");
      const checkAtMs = expectNumberParam(bindings[2], "check_at_ms");
      this.waitChecks.set(`${socketId}\0${interestId}`, {
        socketId,
        interestId,
        checkAtMs,
      });
      return [];
    }

    if (
      normalized ===
      "DELETE FROM REPO_HUB_WAIT_CHECKS WHERE SOCKET_ID = ? AND INTEREST_ID = ?"
    ) {
      const socketId = expectStringParam(bindings[0], "socket_id");
      const interestId = expectStringParam(bindings[1], "interest_id");
      this.waitChecks.delete(`${socketId}\0${interestId}`);
      return [];
    }

    if (normalized === "DELETE FROM REPO_HUB_WAIT_CHECKS WHERE SOCKET_ID = ?") {
      const socketId = expectStringParam(bindings[0], "socket_id");
      const prefix = `${socketId}\0`;
      for (const key of Array.from(this.waitChecks.keys())) {
        if (key.startsWith(prefix)) {
          this.waitChecks.delete(key);
        }
      }
      return [];
    }

    if (
      normalized ===
      "SELECT INTEREST_SIG, STATE_JSON, UPDATED_AT_MS FROM REPO_HUB_COMPOSITE_STATES WHERE SUBSCRIPTION_KEY = ?"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      const row = this.compositeStates.get(subscriptionKey);
      return row === undefined
        ? []
        : [
            {
              interest_sig: row.interestSig,
              state_json: row.stateJson,
              updated_at_ms: row.updatedAtMs,
            },
          ];
    }

    if (
      normalized ===
      "INSERT INTO REPO_HUB_COMPOSITE_STATES (SUBSCRIPTION_KEY, INTEREST_SIG, STATE_JSON, UPDATED_AT_MS) VALUES (?, ?, ?, ?) ON CONFLICT(SUBSCRIPTION_KEY) DO UPDATE SET INTEREST_SIG = EXCLUDED.INTEREST_SIG, STATE_JSON = EXCLUDED.STATE_JSON, UPDATED_AT_MS = EXCLUDED.UPDATED_AT_MS"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      const interestSig = expectStringParam(bindings[1], "interest_sig");
      const stateJson = expectStringParam(bindings[2], "state_json");
      const updatedAtMs = expectNumberParam(bindings[3], "updated_at_ms");
      this.compositeStates.set(subscriptionKey, {
        subscriptionKey,
        interestSig,
        stateJson,
        updatedAtMs,
      });
      return [];
    }

    if (
      normalized ===
      "DELETE FROM REPO_HUB_COMPOSITE_STATES WHERE SUBSCRIPTION_KEY = ?"
    ) {
      const subscriptionKey = expectStringParam(bindings[0], "subscription_key");
      this.compositeStates.delete(subscriptionKey);
      return [];
    }

    if (
      normalized ===
      "DELETE FROM REPO_HUB_COMPOSITE_STATES WHERE UPDATED_AT_MS < ?"
    ) {
      const cutoffMs = expectNumberParam(bindings[0], "cutoff_ms");
      for (const [key, row] of this.compositeStates.entries()) {
        if (row.updatedAtMs < cutoffMs) {
          this.compositeStates.delete(key);
        }
      }
      return [];
    }

    throw new Error(`Unsupported SQL query in InMemoryRepoHubSqlAdapter: ${query}`);
  }
}
