import type { SqlStorageAdapter } from "../do/ring-buffer.js";

export interface RelayQuotaUsage {
  readonly month: string;
  readonly used: number;
  readonly resetAt: string;
}

export type RelayQuotaResult =
  | {
      readonly allowed: true;
      readonly used: number;
      readonly limit: number;
      readonly remaining: number;
      readonly month: string;
      readonly resetAt: string;
    }
  | {
      readonly allowed: false;
      readonly status: "quota_exceeded";
      readonly used: number;
      readonly limit: number;
      readonly remaining: 0;
      readonly month: string;
      readonly resetAt: string;
    };

export interface RelayQuotaStore {
  consume(targetId: string, limit: number, nowMs?: number): RelayQuotaResult;
  getUsage(targetId: string, nowMs?: number): RelayQuotaUsage;
}

export function getUtcMonthKey(nowMs: number): {
  readonly month: string;
  readonly resetAt: string;
} {
  const date = new Date(nowMs);
  const year = date.getUTCFullYear();
  const monthIndex = date.getUTCMonth();
  const month = `${String(year).padStart(4, "0")}-${String(monthIndex + 1).padStart(2, "0")}`;
  const nextMonth = new Date(Date.UTC(year, monthIndex + 1, 1, 0, 0, 0, 0));
  return { month, resetAt: nextMonth.toISOString() };
}

function isValidLimit(limit: number): boolean {
  return Number.isSafeInteger(limit) && limit > 0;
}

export class InMemoryRelayQuotaStore implements RelayQuotaStore {
  private readonly counts = new Map<string, number>();

  private prunePastMonths(currentMonth: string): void {
    for (const key of this.counts.keys()) {
      const separator = key.lastIndexOf("::");
      if (separator === -1) {
        continue;
      }
      const entryMonth = key.slice(separator + 2);
      if (entryMonth < currentMonth) {
        this.counts.delete(key);
      }
    }
  }

  public getUsage(targetId: string, nowMs: number = Date.now()): RelayQuotaUsage {
    const { month, resetAt } = getUtcMonthKey(nowMs);
    const used = this.counts.get(`${targetId}::${month}`) ?? 0;
    return { month, used, resetAt };
  }

  public consume(
    targetId: string,
    limit: number,
    nowMs: number = Date.now(),
  ): RelayQuotaResult {
    const { month, resetAt } = getUtcMonthKey(nowMs);
    this.prunePastMonths(month);
    const key = `${targetId}::${month}`;
    const used = this.counts.get(key) ?? 0;
    if (!isValidLimit(limit) || used >= limit) {
      return {
        allowed: false,
        status: "quota_exceeded",
        used,
        limit,
        remaining: 0,
        month,
        resetAt,
      };
    }
    const nextUsed = used + 1;
    this.counts.set(key, nextUsed);
    return {
      allowed: true,
      used: nextUsed,
      limit,
      remaining: limit - nextUsed,
      month,
      resetAt,
    };
  }
}

export class SqlRelayQuotaStore implements RelayQuotaStore {
  private readonly sql: SqlStorageAdapter;

  public constructor(sql: SqlStorageAdapter) {
    this.sql = sql;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS relay_quota_usage (target_id TEXT NOT NULL, month TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY (target_id, month))",
    );
  }

  public getUsage(targetId: string, nowMs: number = Date.now()): RelayQuotaUsage {
    const { month, resetAt } = getUtcMonthKey(nowMs);
    const rows = this.sql.exec(
      "SELECT count FROM relay_quota_usage WHERE target_id = ? AND month = ?",
      targetId,
      month,
    );
    const rawCount = rows[0]?.["count"];
    const used =
      typeof rawCount === "number" && Number.isFinite(rawCount) ? rawCount : 0;
    return { month, used, resetAt };
  }

  public consume(
    targetId: string,
    limit: number,
    nowMs: number = Date.now(),
  ): RelayQuotaResult {
    const run = (): RelayQuotaResult => {
      const { month, resetAt, used } = this.getUsage(targetId, nowMs);
      if (!isValidLimit(limit) || used >= limit) {
        return {
          allowed: false,
          status: "quota_exceeded",
          used,
          limit,
          remaining: 0,
          month,
          resetAt,
        };
      }
      this.sql.exec(
        "INSERT INTO relay_quota_usage (target_id, month, count) VALUES (?, ?, 1) ON CONFLICT(target_id, month) DO UPDATE SET count = count + 1",
        targetId,
        month,
      );
      const updated = this.getUsage(targetId, nowMs).used;
      return {
        allowed: true,
        used: updated,
        limit,
        remaining: Math.max(0, limit - updated),
        month,
        resetAt,
      };
    };

    return this.sql.transactionSync ? this.sql.transactionSync(run) : run();
  }
}
