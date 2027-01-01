/// <reference types="node" />

import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import { createOAuthLoginChallenge, mintMachineKey, sha256Hex } from "../auth/index.js";
import type { SqlParam, SqlRow, SqlStorageAdapter } from "../do/index.js";
import {
  ControlPlaneDO,
  CustodyViolationError,
  DEFAULT_MAX_PENDING_RELAY_CHALLENGES_PER_OWNER,
  DEFAULT_MAX_RELAY_TARGETS_PER_OWNER,
  DEFAULT_MAX_RELAY_TARGETS_PER_SCOPE,
  GlobalOwnerLimitError,
  MAX_CONTROL_PLANE_BODY_BYTES,
  MAX_RELAY_TARGETS_PER_EVENT,
  MachineKeyLimitError,
  RelayChallengeLimitError,
  RelayTargetLimitError,
  RemoteControlPlaneClient,
  SqlMachineKeyStore,
  SqlOAuthChallengeStore,
  SqlRateBudgetStore,
  SqlRelayChallengeStore,
  SqlRelayCircuitBreaker,
  SqlRelayRegistry,
  SqlRepoInstallationStore,
  forwardOfficialAppRelay,
  type ControlPlaneContextLike,
} from "./index.js";

function toSqlParam(value: unknown): SqlParam {
  if (value === null || typeof value === "string" || typeof value === "number") {
    return value;
  }
  if (typeof value === "bigint") {
    return Number(value);
  }
  if (value instanceof Uint8Array) {
    const buf = new ArrayBuffer(value.byteLength);
    new Uint8Array(buf).set(value);
    return buf;
  }
  if (value instanceof ArrayBuffer) {
    return value;
  }
  return null;
}

function toSqlRow(raw: unknown): SqlRow {
  const row: SqlRow = {};
  if (typeof raw === "object" && raw !== null) {
    for (const [key, val] of Object.entries(raw)) {
      Object.defineProperty(row, key, {
        value: toSqlParam(val),
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
  }
  return row;
}

function createSqliteHarness(): {
  readonly db: DatabaseSync;
  readonly sql: SqlStorageAdapter;
  readonly ctx: ControlPlaneContextLike;
} {
  const db = new DatabaseSync(":memory:");
  let txDepth = 0;

  const execRows = (query: string, ...bindings: readonly SqlParam[]): SqlRow[] => {
    const stmt = db.prepare(query);
    const normalizedBindings = bindings.map((item) =>
      item instanceof ArrayBuffer ? new Uint8Array(item) : item,
    );
    const returnsRows =
      /^\s*(SELECT|PRAGMA|WITH)\b/i.test(query) || /\bRETURNING\b/i.test(query);
    if (returnsRows) {
      return stmt.all(...normalizedBindings).map(toSqlRow);
    }
    stmt.run(...normalizedBindings);
    return [];
  };

  const transactionSync = <T>(fn: () => T): T => {
    const isOuter = txDepth === 0;
    const savepoint = `sp_${String(txDepth)}`;
    db.exec(isOuter ? "BEGIN IMMEDIATE" : `SAVEPOINT ${savepoint}`);
    txDepth += 1;
    try {
      const result = fn();
      txDepth -= 1;
      db.exec(isOuter ? "COMMIT" : `RELEASE SAVEPOINT ${savepoint}`);
      return result;
    } catch (error: unknown) {
      txDepth -= 1;
      db.exec(
        isOuter
          ? "ROLLBACK"
          : `ROLLBACK TO SAVEPOINT ${savepoint}; RELEASE SAVEPOINT ${savepoint}`,
      );
      throw error;
    }
  };

  const sql: SqlStorageAdapter = {
    exec: execRows,
    transactionSync,
  };

  const ctx: ControlPlaneContextLike = {
    storage: {
      sql: {
        exec: (query: string, ...bindings: readonly SqlParam[]) => ({
          toArray: () => execRows(query, ...bindings),
        }),
      },
      transactionSync,
    },
  };

  return { db, sql, ctx };
}

describe("Control-plane SQLite stores", () => {
  it("persists Machine Keys across restarts, verifies hashes in constant time, isolates revocation, and enforces atomic owner caps", async () => {
    const { db, sql } = createSqliteHarness();
    const store1 = new SqlMachineKeyStore(sql, { maxActiveKeysPerOwner: 2 });

    const keyA = await mintMachineKey({
      ownerUserId: 11,
      ownerLogin: "alice",
      allowedInstallations: [101],
      allowedRepos: ["acme/app"],
      label: "laptop",
      nowIso: "2026-12-01T10:00:00.000Z",
    });
    const keyB = await mintMachineKey({
      ownerUserId: 11,
      ownerLogin: "alice",
      allowedInstallations: [101],
      allowedRepos: ["acme/app"],
      label: "ci",
      nowIso: "2026-12-01T11:00:00.000Z",
    });
    const keyC = await mintMachineKey({
      ownerUserId: 11,
      ownerLogin: "alice",
      allowedInstallations: [101],
      allowedRepos: ["acme/app"],
      label: "overflow",
      nowIso: "2026-12-01T12:00:00.000Z",
    });

    await store1.put(keyA.record);
    await store1.put(keyB.record);
    await expect(store1.put(keyC.record)).rejects.toBeInstanceOf(MachineKeyLimitError);

    // Updating an existing active key succeeds even at the cap.
    await store1.put({ ...keyB.record, label: "ci-renamed" });
    await store1.touchLastUsed(keyA.record.id, "2026-12-02T00:00:00.000Z");

    // Cross-owner revocation fails closed.
    expect(
      await store1.revoke(keyA.record.id, 999, "2026-12-02T01:00:00.000Z"),
    ).toBeNull();

    // Re-instantiate store over the same SQLite DB (simulates restart).
    const store2 = new SqlMachineKeyStore(sql, { maxActiveKeysPerOwner: 2 });
    const foundA = await store2.findByHash(keyA.record.tokenHash);
    expect(foundA?.id).toBe(keyA.record.id);
    expect(foundA?.lastUsedAt).toBe("2026-12-02T00:00:00.000Z");
    expect(await store2.findByHash("not-a-sha256")).toBeNull();
    expect(await store2.findByHash(keyA.token)).toBeNull();

    const listed = await store2.listByOwner(11);
    expect(listed.map((k) => k.id)).toEqual([keyA.record.id, keyB.record.id]);
    expect(listed[1]?.label).toBe("ci-renamed");

    // Revoking frees one slot so keyC can be stored.
    const revokedA = await store2.revoke(keyA.record.id, 11, "2026-12-02T01:00:00.000Z");
    expect(revokedA?.revoked).toBe(true);
    expect(revokedA?.revokedAt).toBe("2026-12-02T01:00:00.000Z");
    await store2.put(keyC.record);
    expect((await store2.listByOwner(11)).length).toBe(3);

    db.close();
  });

  it("rejects raw secret tokens in Machine Key and relay target fields", async () => {
    const { db, sql } = createSqliteHarness();
    const keys = new SqlMachineKeyStore(sql);
    const base = await mintMachineKey({
      ownerUserId: 1,
      ownerLogin: "alice",
      allowedInstallations: [10],
      allowedRepos: ["acme/app"],
      label: "clean",
    });

    await expect(
      keys.put({ ...base.record, tokenHash: base.token }),
    ).rejects.toThrow();
    await expect(
      keys.put({ ...base.record, tokenHash: "ghu_1234567890abcdef" }),
    ).rejects.toThrow();
    await expect(
      keys.put({ ...base.record, label: "leaked ghu_1234567890abcdef" }),
    ).rejects.toThrow();
    await expect(
      keys.put({ ...base.record, ownerLogin: "github_pat_1234567890" }),
    ).rejects.toThrow();
    await expect(
      keys.put({ ...base.record, allowedRepos: ["acme/wfg_secret12345"] }),
    ).rejects.toThrow();

    const relays = new SqlRelayRegistry(sql);
    expect(() =>
      relays.upsertTarget({
        targetId: "t1",
        ownerUserId: 1,
        repo: "acme/app",
        targetUrl: "https://relay.example.org/hook?tok=ghu_secret12345",
        verifiedHost: "relay.example.org",
        monthlyLimit: 100,
        verifiedAt: "2026-12-01T00:00:00.000Z",
        updatedAt: "2026-12-01T00:00:00.000Z",
      }),
    ).toThrow();
    expect(() =>
      relays.upsertTarget({
        targetId: "t2",
        ownerUserId: 1,
        repo: "acme/app",
        targetUrl: "https://relay.example.org/hook",
        verifiedHost: "other.example.org",
        monthlyLimit: 100,
        verifiedAt: "2026-12-01T00:00:00.000Z",
        updatedAt: "2026-12-01T00:00:00.000Z",
      }),
    ).toThrow();
    expect(() =>
      relays.upsertTarget({
        targetId: "t3",
        ownerUserId: 1,
        targetUrl: "https://relay.example.org/hook",
        verifiedHost: "relay.example.org",
        monthlyLimit: 100,
        verifiedAt: "2026-12-01T00:00:00.000Z",
        updatedAt: "2026-12-01T00:00:00.000Z",
      }),
    ).toThrow();

    // Valid SHA-256 digest and display prefix are accepted.
    const digest = await sha256Hex("unique-clean-token");
    await keys.put({ ...base.record, tokenHash: digest });
    expect((await keys.findByHash(digest))?.id).toBe(base.record.id);

    db.close();
  });

  it("enforces atomic single-use consume and TTL pruning for OAuth and relay challenges", async () => {
    const { db, sql } = createSqliteHarness();
    const oauth = new SqlOAuthChallengeStore(sql);
    const nowMs = Date.parse("2026-12-26T12:00:00.000Z");
    const challenge = await createOAuthLoginChallenge({ nowMs, ttlMs: 60_000 });
    await oauth.set("sess-1", challenge, nowMs);

    const raceOAuth = await Promise.all([
      oauth.consume("sess-1", nowMs + 1000),
      oauth.consume("sess-1", nowMs + 1000),
      oauth.consume("sess-1", nowMs + 1000),
    ]);
    expect(raceOAuth.filter((item) => item !== null).length).toBe(1);

    await oauth.set("sess-expired", challenge, nowMs);
    expect(await oauth.get("sess-expired", nowMs + 60_000)).toBeNull();

    const relayChallenges = new SqlRelayChallengeStore(sql);
    await relayChallenges.set(7, "RELAY.EXAMPLE.ORG.", {
      token: "wfg-challenge-abc123",
      host: "RELAY.EXAMPLE.ORG.",
      expiresAtMs: nowMs + 60_000,
    });
    expect(
      await relayChallenges.consumeMatching(7, "relay.example.org", "wrong-token", nowMs + 10),
    ).toBe(false);
    const raceRelay = await Promise.all([
      relayChallenges.consumeMatching(7, "relay.example.org", "wfg-challenge-abc123", nowMs + 10),
      relayChallenges.consumeMatching(7, "relay.example.org", "wfg-challenge-abc123", nowMs + 10),
    ]);
    expect(raceRelay.filter(Boolean).length).toBe(1);

    db.close();
  });

  it("persists relay targets, monthly UTC quota caps, circuit transitions, and repo installations across restarts", () => {
    const { db, sql } = createSqliteHarness();
    const relays1 = new SqlRelayRegistry(sql, { failureThreshold: 2, cooldownMs: 5_000 });
    const installs1 = new SqlRepoInstallationStore(sql);

    installs1.record("Acme/App", 101, 1000);
    installs1.record("acme/app", 202, 2000);
    const installs2 = new SqlRepoInstallationStore(sql);
    expect(installs2.get("acme/app")).toBe(202);
    expect(installs2.getBatch(["acme/app", "acme/missing"])).toEqual({
      "acme/app": [202],
    });

    const target = relays1.upsertTarget({
      targetId: "relay-1",
      ownerUserId: 7,
      repo: "Acme/App",
      installationId: 202,
      targetUrl: "https://relay.example.org/hook",
      verifiedHost: "RELAY.EXAMPLE.ORG.",
      monthlyLimit: 2,
      verifiedAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });
    expect(target.repo).toBe("acme/app");
    expect(target.verifiedHost).toBe("relay.example.org");

    const decMs = Date.parse("2026-12-15T00:00:00.000Z");
    const janMs = Date.parse("2027-01-01T00:00:00.000Z");
    expect(relays1.consumeQuota("relay-1", 2, decMs).allowed).toBe(true);
    expect(relays1.consumeQuota("relay-1", 2, decMs).allowed).toBe(true);
    const capped = relays1.consumeQuota("relay-1", 2, decMs);
    expect(capped.allowed).toBe(false);
    if (!capped.allowed) {
      expect(capped.status).toBe("quota_exceeded");
    }

    // Re-instantiate after restart: quota cap and target lookup persist, month rollover resets.
    const relays2 = new SqlRelayRegistry(sql, { failureThreshold: 2, cooldownMs: 5_000 });
    expect(relays2.findTargetsForEvent({ repo: "acme/app", installationId: 202 }).length).toBe(1);
    expect(relays2.consumeQuota("relay-1", 2, decMs).allowed).toBe(false);
    expect(relays2.consumeQuota("relay-1", 2, janMs).allowed).toBe(true);
    relays2.prunePastQuotaMonths(janMs);
    expect(relays2.getQuotaUsage("relay-1", decMs).used).toBe(0);

    // Circuit breaker: closed -> open -> half_open -> open -> half_open -> closed.
    const cb1 = new SqlRelayCircuitBreaker(sql, { failureThreshold: 2, cooldownMs: 5_000 });
    expect(cb1.recordFailure("relay-1", 10_000)).toBe("closed");
    expect(cb1.recordFailure("relay-1", 10_500)).toBe("open");

    const cb2 = new SqlRelayCircuitBreaker(sql, { failureThreshold: 2, cooldownMs: 5_000 });
    expect(cb2.check("relay-1", 12_000).allowed).toBe(false);
    expect(cb2.getState("relay-1", 15_500)).toBe("half_open");
    expect(cb2.check("relay-1", 15_500).allowed).toBe(true);
    expect(cb2.recordFailure("relay-1", 16_000)).toBe("open");
    expect(cb2.check("relay-1", 21_500).allowed).toBe(true);
    cb2.recordSuccess("relay-1");
    expect(cb2.getState("relay-1", 22_000)).toBe("closed");

    // Disable target removes it from lookup.
    expect(relays2.disableTarget("relay-1", 999, "2027-01-02T00:00:00.000Z")).toBeNull();
    expect(relays2.disableTarget("relay-1", 7, "2027-01-02T00:00:00.000Z")?.enabled).toBe(false);
    expect(relays2.findTargetsForEvent({ repo: "acme/app" }).length).toBe(0);

    db.close();
  });

  it("round-trips ControlPlaneDO RPCs and handles 400, 404, 429, and forwardOfficialAppRelay", async () => {
    const { db, ctx } = createSqliteHarness();
    const doInstance = new ControlPlaneDO(ctx, {});
    const client = new RemoteControlPlaneClient({
      fetch: (input, init) => doInstance.fetch(new Request(input, init)),
    });

    const unknownRes = await doInstance.fetch(
      new Request("https://control-plane.internal/unknown", {
        method: "POST",
        body: "{}",
      }),
    );
    expect(unknownRes.status).toBe(404);

    const invalidRes = await doInstance.fetch(
      new Request("https://control-plane.internal/internal/keys/put", {
        method: "POST",
        body: JSON.stringify({ wrong: true }),
      }),
    );
    expect(invalidRes.status).toBe(400);

    const key = await mintMachineKey({
      ownerUserId: 5,
      ownerLogin: "dev",
      allowedInstallations: [101],
      allowedRepos: ["acme/app"],
      label: "rpc",
    });
    await client.put(key.record);
    expect((await client.findByHash(key.record.tokenHash))?.id).toBe(key.record.id);

    // Fill remaining 63 slots, then verify 429 throws MachineKeyLimitError.
    for (let i = 0; i < 63; i += 1) {
      const filler = await mintMachineKey({
        ownerUserId: 5,
        ownerLogin: "dev",
        allowedInstallations: [101],
        allowedRepos: ["acme/app"],
        label: `f-${String(i)}`,
      });
      await client.put(filler.record);
    }
    const overflow = await mintMachineKey({
      ownerUserId: 5,
      ownerLogin: "dev",
      allowedInstallations: [101],
      allowedRepos: ["acme/app"],
      label: "overflow",
    });
    await expect(client.put(overflow.record)).rejects.toBeInstanceOf(MachineKeyLimitError);

    const target = await client.upsertRelayTarget({
      targetId: "rpc-relay",
      ownerUserId: 5,
      repo: "acme/app",
      targetUrl: "https://relay.example.org/hook",
      verifiedHost: "relay.example.org",
      monthlyLimit: 1,
      verifiedAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });

    const delivered = await forwardOfficialAppRelay(
      {
        targets: [target],
        rawBody: new TextEncoder().encode('{"ok":true}'),
        relaySecret: "relay-secret-123",
        githubSignature256: "sha256=abc",
        githubEvent: "status",
        githubDelivery: "del-1",
        nowMs: Date.parse("2026-12-26T12:00:00.000Z"),
      },
      {
        checkRelayCircuit: (id, ts) => client.checkRelayCircuit(id, ts),
        consumeRelayQuota: (id, limit, ts) => client.consumeRelayQuota(id, limit, ts),
        recordRelaySuccess: (id) => client.recordRelaySuccess(id),
        recordRelayProbeSettled: (id) => client.recordRelayProbeSettled(id),
        recordRelayFailure: (id, ts) => client.recordRelayFailure(id, ts),
        fetchImpl: async () => new Response("ok", { status: 200 }),
      },
    );
    expect(delivered[0]?.result.ok).toBe(true);

    const overQuota = await forwardOfficialAppRelay(
      {
        targets: [target],
        rawBody: new TextEncoder().encode('{"ok":true}'),
        relaySecret: "relay-secret-123",
        nowMs: Date.parse("2026-12-26T12:01:00.000Z"),
      },
      {
        checkRelayCircuit: (id, ts) => client.checkRelayCircuit(id, ts),
        consumeRelayQuota: (id, limit, ts) => client.consumeRelayQuota(id, limit, ts),
        recordRelaySuccess: (id) => client.recordRelaySuccess(id),
        recordRelayProbeSettled: (id) => client.recordRelayProbeSettled(id),
        recordRelayFailure: (id, ts) => client.recordRelayFailure(id, ts),
        fetchImpl: async () => new Response("ok", { status: 200 }),
      },
    );
    expect(overQuota[0]?.result.ok).toBe(false);
    if (overQuota[0] && !overQuota[0].result.ok) {
      expect(overQuota[0].result.status).toBe("quota_exceeded");
    }

    db.close();
  });

  it("enforces conjunction scoping and fail-closed filters on findTargetsForEvent", () => {
    const { db, sql } = createSqliteHarness();
    const relays = new SqlRelayRegistry(sql, { maxTargetsPerScope: 4 });

    // Target 1: repo + installation 101 (stale after migration to 202).
    relays.upsertTarget({
      targetId: "t-repo-inst-101",
      ownerUserId: 1,
      repo: "acme/app",
      installationId: 101,
      targetUrl: "https://a.example.org/hook",
      verifiedHost: "a.example.org",
      monthlyLimit: 10,
      verifiedAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });
    // Target 2: repo + installation 202 (current).
    relays.upsertTarget({
      targetId: "t-repo-inst-202",
      ownerUserId: 1,
      repo: "acme/app",
      installationId: 202,
      targetUrl: "https://b.example.org/hook",
      verifiedHost: "b.example.org",
      monthlyLimit: 10,
      verifiedAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });
    // Target 3: repo only.
    relays.upsertTarget({
      targetId: "t-repo-only",
      ownerUserId: 1,
      repo: "acme/app",
      targetUrl: "https://c.example.org/hook",
      verifiedHost: "c.example.org",
      monthlyLimit: 10,
      verifiedAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });
    // Target 4: installation 202 only.
    relays.upsertTarget({
      targetId: "t-inst-only-202",
      ownerUserId: 1,
      installationId: 202,
      targetUrl: "https://d.example.org/hook",
      verifiedHost: "d.example.org",
      monthlyLimit: 10,
      verifiedAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });
    // Target 5: different repo sharing installation 202 (distinct owner respects 4/owner cap).
    relays.upsertTarget({
      targetId: "t-other-repo-202",
      ownerUserId: 2,
      repo: "acme/other",
      installationId: 202,
      targetUrl: "https://e.example.org/hook",
      verifiedHost: "e.example.org",
      monthlyLimit: 10,
      verifiedAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });

    // Both repo + installation 202: matches repo+202, repo-only, inst-only-202; excludes stale 101 and acme/other.
    expect(
      relays.findTargetsForEvent({ repo: "acme/app", installationId: 202 }).map((t) => t.targetId),
    ).toEqual(["t-inst-only-202", "t-repo-inst-202", "t-repo-only"]);

    // Repo only: matches repo-only target.
    expect(
      relays.findTargetsForEvent({ repo: "acme/app" }).map((t) => t.targetId),
    ).toEqual(["t-repo-only"]);

    // Installation only: matches inst-only target.
    expect(
      relays.findTargetsForEvent({ installationId: 202 }).map((t) => t.targetId),
    ).toEqual(["t-inst-only-202"]);

    // Invalid filters fail closed.
    expect(relays.findTargetsForEvent({})).toEqual([]);
    expect(relays.findTargetsForEvent({ repo: "not-a-slug" })).toEqual([]);
    expect(relays.findTargetsForEvent({ repo: "not-a-slug", installationId: 202 })).toEqual([]);
    expect(relays.findTargetsForEvent({ repo: "acme/app", installationId: -1 })).toEqual([]);
    expect(relays.findTargetsForEvent({ installationId: 0 })).toEqual([]);

    db.close();
  });

  it("rejects cross-owner overwrites, revoked-key reactivation, preserves first revoked_at, and catches malformed-percent secrets", async () => {
    const { db, sql } = createSqliteHarness();
    const keys = new SqlMachineKeyStore(sql);
    const key = await mintMachineKey({
      ownerUserId: 10,
      ownerLogin: "owner",
      allowedInstallations: [101],
      allowedRepos: ["acme/app"],
      label: "orig",
      nowIso: "2026-12-01T00:00:00.000Z",
    });
    await keys.put(key.record);

    // Cross-owner overwrite rejected.
    await expect(
      keys.put({ ...key.record, ownerUserId: 99, label: "hijacked" }),
    ).rejects.toThrow(/Cross-owner/);

    // Inconsistent revocation flags rejected.
    await expect(
      keys.put({ ...key.record, revoked: true, revokedAt: null }),
    ).rejects.toThrow(/consistent/);

    // Revocation preserves first revoked_at.
    const nowMs = Date.now();
    const firstRevokedAt = new Date(nowMs - 5 * 24 * 3600 * 1000).toISOString();
    const secondRevokedAt = new Date(nowMs - 1 * 24 * 3600 * 1000).toISOString();
    const firstRevoke = await keys.revoke(key.record.id, 10, firstRevokedAt);
    const secondRevoke = await keys.revoke(key.record.id, 10, secondRevokedAt);
    expect(firstRevoke?.revokedAt).toBe(firstRevokedAt);
    expect(secondRevoke?.revokedAt).toBe(firstRevokedAt);

    // Revoked key cannot be reactivated.
    await expect(
      keys.put({ ...key.record, revoked: false, revokedAt: null }),
    ).rejects.toThrow(/reactivated/);

    // Malformed percent sequence obfuscating a raw secret is still rejected with CustodyViolationError.
    const other = await mintMachineKey({
      ownerUserId: 10,
      ownerLogin: "owner",
      allowedInstallations: [101],
      allowedRepos: ["acme/app"],
      label: "clean",
    });
    await expect(
      keys.put({ ...other.record, label: "%ZZ%67hu_testtoken123" }),
    ).rejects.toBeInstanceOf(CustodyViolationError);
    await expect(
      keys.put({ ...other.record, label: "%FF%67hu_testtoken123" }),
    ).rejects.toBeInstanceOf(CustodyViolationError);

    // Cross-owner relay target overwrite rejected.
    const relays = new SqlRelayRegistry(sql);
    relays.upsertTarget({
      targetId: "shared-target",
      ownerUserId: 10,
      repo: "acme/app",
      targetUrl: "https://a.example.org/hook",
      verifiedHost: "a.example.org",
      monthlyLimit: 10,
      verifiedAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });
    expect(() =>
      relays.upsertTarget({
        targetId: "shared-target",
        ownerUserId: 20,
        repo: "acme/app",
        targetUrl: "https://b.example.org/hook",
        verifiedHost: "b.example.org",
        monthlyLimit: 10,
        verifiedAt: "2026-12-01T00:00:00.000Z",
        updatedAt: "2026-12-01T00:00:00.000Z",
      }),
    ).toThrow(/Cross-owner/);

    db.close();
  });

  it("enforces relay target caps, challenge caps with expiry pruning, event fan-out cap, and oversized DO body 413", async () => {
    const { db, sql, ctx } = createSqliteHarness();
    const doInstance = new ControlPlaneDO(ctx, {});
    const client = new RemoteControlPlaneClient({
      fetch: (input, init) => doInstance.fetch(new Request(input, init)),
    });

    // Oversized ControlPlaneDO body returns 413.
    const huge = await doInstance.fetch(
      new Request("https://control-plane.internal/internal/keys/list-by-owner", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pad: "x".repeat(MAX_CONTROL_PLANE_BODY_BYTES + 16) }),
      }),
    );
    expect(huge.status).toBe(413);

    // Per-scope cap (2 targets on the same repo).
    for (let i = 0; i < DEFAULT_MAX_RELAY_TARGETS_PER_SCOPE; i += 1) {
      await client.upsertRelayTarget({
        targetId: `scope-${String(i)}`,
        ownerUserId: 1,
        repo: "acme/same",
        targetUrl: `https://s${String(i)}.example.org/hook`,
        verifiedHost: `s${String(i)}.example.org`,
        monthlyLimit: 10,
        verifiedAt: "2026-12-01T00:00:00.000Z",
        updatedAt: "2026-12-01T00:00:00.000Z",
      });
    }
    await expect(
      client.upsertRelayTarget({
        targetId: "scope-overflow",
        ownerUserId: 1,
        repo: "acme/same",
        targetUrl: "https://so.example.org/hook",
        verifiedHost: "so.example.org",
        monthlyLimit: 10,
        verifiedAt: "2026-12-01T00:00:00.000Z",
        updatedAt: "2026-12-01T00:00:00.000Z",
      }),
    ).rejects.toBeInstanceOf(RelayTargetLimitError);

    // Per-owner cap (4 total across distinct repos).
    for (let i = DEFAULT_MAX_RELAY_TARGETS_PER_SCOPE; i < DEFAULT_MAX_RELAY_TARGETS_PER_OWNER; i += 1) {
      await client.upsertRelayTarget({
        targetId: `owner-${String(i)}`,
        ownerUserId: 1,
        repo: `acme/repo-${String(i)}`,
        targetUrl: `https://o${String(i)}.example.org/hook`,
        verifiedHost: `o${String(i)}.example.org`,
        monthlyLimit: 10,
        verifiedAt: "2026-12-01T00:00:00.000Z",
        updatedAt: "2026-12-01T00:00:00.000Z",
      });
    }
    await expect(
      client.upsertRelayTarget({
        targetId: "owner-overflow",
        ownerUserId: 1,
        repo: "acme/overflow",
        targetUrl: "https://ov.example.org/hook",
        verifiedHost: "ov.example.org",
        monthlyLimit: 10,
        verifiedAt: "2026-12-01T00:00:00.000Z",
        updatedAt: "2026-12-01T00:00:00.000Z",
      }),
    ).rejects.toBeInstanceOf(RelayTargetLimitError);

    // Pending relay challenge cap prunes expired rows first, then rejects at 16 with 429.
    const baseMs = Date.parse("2026-12-26T12:00:00.000Z");
    await client.set(
      2,
      "expired.example.org",
      { token: "tok-exp", host: "expired.example.org", expiresAtMs: baseMs - 10 },
      baseMs - 100,
    );
    for (let i = 0; i < DEFAULT_MAX_PENDING_RELAY_CHALLENGES_PER_OWNER; i += 1) {
      await client.set(
        2,
        `h${String(i)}.example.org`,
        {
          token: `tok-${String(i)}`,
          host: `h${String(i)}.example.org`,
          expiresAtMs: baseMs + 60_000,
        },
        baseMs,
      );
    }
    await expect(
      client.set(
        2,
        "overflow.example.org",
        { token: "tok-over", host: "overflow.example.org", expiresAtMs: baseMs + 60_000 },
        baseMs,
      ),
    ).rejects.toBeInstanceOf(RelayChallengeLimitError);

    // forwardOfficialAppRelay caps fan-out at MAX_RELAY_TARGETS_PER_EVENT (2).
    const allTargets = await client.listRelayTargetsByOwner(1);
    expect(allTargets.length).toBeGreaterThan(MAX_RELAY_TARGETS_PER_EVENT);
    let dispatched = 0;
    const fanout = await forwardOfficialAppRelay(
      {
        targets: allTargets,
        rawBody: new TextEncoder().encode("{}"),
        relaySecret: "secret-123",
        nowMs: baseMs,
      },
      {
        checkRelayCircuit: async () => ({ allowed: true }),
        consumeRelayQuota: async (_id, limit) => ({
          allowed: true,
          used: 1,
          limit,
          remaining: limit - 1,
          month: "2026-12",
          resetAt: "2027-01-01T00:00:00.000Z",
        }),
        recordRelaySuccess: async () => undefined,
        recordRelayProbeSettled: async () => undefined,
        recordRelayFailure: async () => "closed",
        fetchImpl: async () => {
          dispatched += 1;
          return new Response("ok", { status: 200 });
        },
      },
    );
    expect(fanout.length).toBe(MAX_RELAY_TARGETS_PER_EVENT);
    expect(dispatched).toBe(MAX_RELAY_TARGETS_PER_EVENT);

    // Verify half_open single probe rejection, probe timeout retry, and recordProbeSettled.
    const cb = new SqlRelayCircuitBreaker(sql, {
      failureThreshold: 1,
      cooldownMs: 5_000,
      halfOpenProbeTimeoutMs: 2_000,
    });
    expect(cb.recordFailure("t-probe", 1_000)).toBe("open");
    expect(cb.check("t-probe", 6_000).allowed).toBe(true);
    expect(cb.check("t-probe", 6_500).allowed).toBe(false);
    expect(cb.check("t-probe", 8_100).allowed).toBe(true);
    cb.recordProbeSettled("t-probe");
    expect(cb.getState("t-probe", 8_200)).toBe("closed");

    db.close();
  });

  it("chunks getBatch across 520 repos with duplicates, mixed case, and invalid slugs", async () => {
    const { db, sql, ctx } = createSqliteHarness();
    const doInstance = new ControlPlaneDO(ctx, {});
    const client = new RemoteControlPlaneClient({
      fetch: (input, init) => doInstance.fetch(new Request(input, init)),
    });
    const directStore = new SqlRepoInstallationStore(sql);

    const queries: string[] = [];
    for (let i = 0; i < 520; i += 1) {
      const slug = `acme/repo-${String(i)}`;
      directStore.record(slug, i + 1, 1000);
      queries.push(i % 2 === 0 ? slug.toUpperCase() : slug);
    }
    queries.push("acme/repo-0", "invalid-slug", "");

    const batchDirect = directStore.getBatch(queries);
    expect(Object.keys(batchDirect).length).toBe(520);
    expect(batchDirect["acme/repo-0"]).toEqual([1]);
    expect(batchDirect["acme/repo-519"]).toEqual([520]);

    const batchRemote = await client.getBatch(queries);
    expect(Object.keys(batchRemote).length).toBe(520);
    expect(batchRemote["acme/repo-0"]).toEqual([1]);
    expect(batchRemote["acme/repo-519"]).toEqual([520]);

    db.close();
  });

  it("chunks getByInstallations across >99 SQL params and >500 RPC params", async () => {
    const { db, sql, ctx } = createSqliteHarness();
    const doInstance = new ControlPlaneDO(ctx, {});
    const client = new RemoteControlPlaneClient({
      fetch: (input, init) => doInstance.fetch(new Request(input, init)),
    });
    const directStore = new SqlRepoInstallationStore(sql);

    const instIds: number[] = [];
    for (let i = 1; i <= 520; i += 1) {
      directStore.record(`org-${String(i)}/repo-a`, i, 1000);
      instIds.push(i);
    }
    directStore.record("org-1/repo-b", 1, 1000);
    // Include duplicates and invalid IDs (direct store ignores invalid IDs).
    const directResult = directStore.getByInstallations([...instIds, 1, 0, -3]);
    expect(Object.keys(directResult).length).toBe(521);
    expect(directResult["org-1/repo-a"]).toEqual([1]);
    expect(directResult["org-1/repo-b"]).toEqual([1]);
    expect(directResult["org-520/repo-a"]).toEqual([520]);

    const remoteResult = await client.getByInstallations([...instIds, 1, 0, -3]);
    expect(Object.keys(remoteResult).length).toBe(521);
    expect(remoteResult["org-1/repo-a"]).toEqual([1]);
    expect(remoteResult["org-1/repo-b"]).toEqual([1]);
    expect(remoteResult["org-520/repo-a"]).toEqual([520]);

    db.close();
  });

  it("enforces windowed rate budgets, owner-cap pruning, admitWebhook single-RPC, and owner-scoped parallel relay quotas", async () => {
    const { db, sql, ctx } = createSqliteHarness();
    const budgetStore = new SqlRateBudgetStore(sql);
    const dayStart = Date.UTC(2026, 11, 28, 12, 0, 0);
    const nextMin = dayStart + 60_000;
    const nextDay = Date.UTC(2026, 11, 29, 0, 0, 0);

    expect(budgetStore.consume("b:min", "utc_minute", 2, dayStart).allowed).toBe(true);
    expect(budgetStore.consume("b:min", "utc_minute", 2, dayStart).allowed).toBe(true);
    const minBlocked = budgetStore.consume("b:min", "utc_minute", 2, dayStart);
    expect(minBlocked.allowed).toBe(false);
    expect(minBlocked.retryAfterSeconds).toBe(60);

    // Next minute prunes expired minute row and resets counter.
    expect(budgetStore.consume("b:min", "utc_minute", 2, nextMin).allowed).toBe(true);
    expect(budgetStore.consume("b:day", "utc_day", 1, dayStart).allowed).toBe(true);
    expect(budgetStore.consume("b:day", "utc_day", 1, dayStart + 1000).allowed).toBe(false);
    expect(budgetStore.consume("b:day", "utc_day", 1, nextDay).allowed).toBe(true);

    // 30d revoked key pruning + maxGlobalRegisteredOwners cap.
    const keyStore = new SqlMachineKeyStore(sql, {
      maxGlobalRegisteredOwners: 2,
      revokedKeyRetentionMs: 30 * 24 * 3600 * 1000,
    });
    const k1 = await mintMachineKey({
      ownerUserId: 101,
      ownerLogin: "owner-1",
      allowedInstallations: [1],
      allowedRepos: ["o1/r1"],
      label: "k1",
      nowIso: "2026-10-01T00:00:00.000Z",
    });
    const k2 = await mintMachineKey({
      ownerUserId: 102,
      ownerLogin: "owner-2",
      allowedInstallations: [2],
      allowedRepos: ["o2/r1"],
      label: "k2",
      nowIso: "2026-10-01T00:00:00.000Z",
    });
    const k3 = await mintMachineKey({
      ownerUserId: 103,
      ownerLogin: "owner-3",
      allowedInstallations: [3],
      allowedRepos: ["o3/r1"],
      label: "k3",
      nowIso: "2026-11-15T00:00:00.000Z",
    });
    await keyStore.put(k1.record);
    await keyStore.put(k2.record);
    await expect(keyStore.put(k3.record)).rejects.toBeInstanceOf(GlobalOwnerLimitError);

    // Revoking owner 101 and waiting >30d prunes the row and frees a global owner slot.
    await keyStore.revoke(k1.record.id, 101, "2026-10-02T00:00:00.000Z");
    await keyStore.put(k3.record);
    expect(await keyStore.findByHash(k1.record.tokenHash)).toBeNull();

    // recordIfChanged skips writes when installationId is unchanged.
    const installStore = new SqlRepoInstallationStore(sql);
    expect(installStore.recordIfChanged("acme/unchanged", 42, dayStart)).toBe(true);
    expect(installStore.recordIfChanged("acme/unchanged", 42, dayStart + 5000)).toBe(false);
    expect(installStore.recordIfChanged("acme/unchanged", 99, dayStart + 6000)).toBe(true);

    // /internal/webhooks/admit enforces global daily limit without writing installation.
    const doInstance = new ControlPlaneDO(ctx, {});
    const client = new RemoteControlPlaneClient({
      fetch: (input, init) => doInstance.fetch(new Request(input, init)),
    });
    const targetA = await client.upsertRelayTarget({
      targetId: "t-host-a",
      ownerUserId: 77,
      repo: "acme/shared",
      targetUrl: "https://a.example.org/hook",
      verifiedHost: "a.example.org",
      monthlyLimit: 2,
      verifiedAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });
    const targetB = await client.upsertRelayTarget({
      targetId: "t-host-b",
      ownerUserId: 77,
      repo: "acme/shared",
      targetUrl: "https://b.example.org/hook",
      verifiedHost: "b.example.org",
      monthlyLimit: 2,
      verifiedAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });

    const admit1 = await client.admitWebhook({
      owner: "acme",
      repo: "acme/shared",
      installationId: 500,
      includeRelayTargets: true,
      ownerMinuteLimit: 300,
      ownerDailyLimit: 10_000,
      globalDailyLimit: 1,
      nowMs: dayStart,
    });
    expect(admit1.allowed).toBe(true);
    if (admit1.allowed) {
      expect(admit1.relayTargets.map((t) => t.targetId)).toEqual(["t-host-a", "t-host-b"]);
    }
    const admit2 = await client.admitWebhook({
      owner: "acme",
      repo: "acme/new-repo",
      installationId: 600,
      includeRelayTargets: true,
      ownerMinuteLimit: 300,
      ownerDailyLimit: 10_000,
      globalDailyLimit: 1,
      nowMs: dayStart + 1000,
    });
    expect(admit2.allowed).toBe(false);
    if (!admit2.allowed) {
      expect(admit2.reason).toBe("global_budget_exceeded");
    }
    expect(await client.getInstallation("acme/new-repo")).toBeUndefined();

    // Owner-scoped monthly quota blocks target-rotation bypass across two distinct hostnames.
    const inFlightUrls: string[] = [];
    const seenQuotaKeys: string[] = [];
    const fanoutRes = await forwardOfficialAppRelay(
      {
        targets: [targetA, targetB],
        rawBody: new TextEncoder().encode("{}"),
        relaySecret: "secret-abc",
        nowMs: dayStart,
      },
      {
        checkRelayCircuit: async () => ({ allowed: true }),
        consumeRelayQuota: async (quotaKey, limit, ts) => {
          seenQuotaKeys.push(quotaKey);
          return client.consumeRelayQuota(quotaKey, limit, ts);
        },
        recordRelaySuccess: async () => undefined,
        recordRelayProbeSettled: async () => undefined,
        recordRelayFailure: async () => "closed",
        fetchImpl: async (input) => {
          inFlightUrls.push(String(input));
          return new Response("ok", { status: 200 });
        },
      },
    );
    expect(seenQuotaKeys).toEqual(["owner:77", "owner:77"]);
    expect(fanoutRes.every((entry) => entry.result.ok)).toBe(true);
    expect(inFlightUrls.length).toBe(2);

    // Disable targetA and add targetC on a third hostname; owner:77 quota of 2 is already exhausted.
    await client.disableRelayTarget("t-host-a", 77, "2026-12-28T12:00:00.000Z");
    const targetC = await client.upsertRelayTarget({
      targetId: "t-host-c",
      ownerUserId: 77,
      repo: "acme/shared",
      targetUrl: "https://c.example.org/hook",
      verifiedHost: "c.example.org",
      monthlyLimit: 2,
      verifiedAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });
    const blockedRotate = await forwardOfficialAppRelay(
      {
        targets: [targetC],
        rawBody: new TextEncoder().encode("{}"),
        relaySecret: "secret-abc",
        nowMs: dayStart + 2000,
      },
      {
        checkRelayCircuit: async () => ({ allowed: true }),
        consumeRelayQuota: (quotaKey, limit, ts) => client.consumeRelayQuota(quotaKey, limit, ts),
        recordRelaySuccess: async () => undefined,
        recordRelayProbeSettled: async () => undefined,
        recordRelayFailure: async () => "closed",
        fetchImpl: async () => new Response("unexpected", { status: 200 }),
      },
    );
    expect(blockedRotate[0]?.result).toMatchObject({ ok: false, status: "quota_exceeded" });

    db.close();
  });

  it("orders relay targets by verified_at seniority, preserves verifiedAt on re-verify, and enforces overlapping scope caps", () => {
    const { db, sql } = createSqliteHarness();
    const relays = new SqlRelayRegistry(sql);

    // Older target has lexicographically larger targetId ("z-older") than newer target ("a-newer").
    relays.upsertTarget({
      targetId: "z-older",
      ownerUserId: 1,
      repo: "acme/prio",
      targetUrl: "https://older.example.org/hook",
      verifiedHost: "older.example.org",
      monthlyLimit: 100,
      verifiedAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });
    relays.upsertTarget({
      targetId: "a-newer",
      ownerUserId: 2,
      repo: "acme/prio",
      installationId: 777,
      targetUrl: "https://newer.example.org/hook",
      verifiedHost: "newer.example.org",
      monthlyLimit: 100,
      verifiedAt: "2026-12-10T00:00:00.000Z",
      updatedAt: "2026-12-10T00:00:00.000Z",
    });

    // Re-verifying the same scope preserves existing verifiedAt seniority.
    const reverified = relays.upsertTarget({
      targetId: "z-older",
      ownerUserId: 1,
      repo: "acme/prio",
      targetUrl: "https://older.example.org/hook",
      verifiedHost: "older.example.org",
      monthlyLimit: 100,
      verifiedAt: "2026-12-20T00:00:00.000Z",
      updatedAt: "2026-12-20T00:00:00.000Z",
    });
    expect(reverified.verifiedAt).toBe("2026-12-01T00:00:00.000Z");

    expect(
      relays.findTargetsForEvent({ repo: "acme/prio", installationId: 777 }).map((t) => t.targetId),
    ).toEqual(["z-older", "a-newer"]);

    // Third target on overlapping scope (repo + instId OR repo-only) fails maxTargetsPerScope (2).
    expect(() =>
      relays.upsertTarget({
        targetId: "0-third",
        ownerUserId: 3,
        repo: "acme/prio",
        installationId: 777,
        targetUrl: "https://third.example.org/hook",
        verifiedHost: "third.example.org",
        monthlyLimit: 100,
        verifiedAt: "2026-12-15T00:00:00.000Z",
        updatedAt: "2026-12-15T00:00:00.000Z",
      }),
    ).toThrow(RelayTargetLimitError);

    db.close();
  });

  it("atomically checks global relay budget before charging owner quota, clamps maxMonthlyLimit, and isolates failing targets", async () => {
    const { db, ctx } = createSqliteHarness();
    const doInstance = new ControlPlaneDO(ctx, {});
    const client = new RemoteControlPlaneClient({
      fetch: (input, init) => doInstance.fetch(new Request(input, init)),
    });
    const nowMs = Date.UTC(2026, 11, 28, 12, 0, 0);

    // Exhaust global daily relay budget first.
    expect(
      (await client.consumeBudget("global:relay_deliveries", "utc_day", 1, nowMs)).allowed,
    ).toBe(true);

    const rejected = await client.admitRelayQuota({
      quotaKey: "owner:501",
      monthlyLimit: 5,
      globalDailyLimit: 1,
      nowMs,
    });
    expect(rejected.allowed).toBe(false);
    if (!rejected.allowed) {
      expect(rejected.reason).toBe("global_budget_exceeded");
    }
    expect((await client.getRelayQuotaUsage("owner:501", nowMs)).used).toBe(0);

    // Live maxMonthlyLimit clamps persisted higher target.monthlyLimit.
    const highLimitTarget = await client.upsertRelayTarget({
      targetId: "t-high",
      ownerUserId: 502,
      repo: "acme/clamp",
      targetUrl: "https://clamp.example.org/hook",
      verifiedHost: "clamp.example.org",
      monthlyLimit: 500,
      verifiedAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });
    await client.consumeRelayQuota("owner:502", 500, nowMs);
    const clampedOutcome = await forwardOfficialAppRelay(
      {
        targets: [highLimitTarget],
        rawBody: new TextEncoder().encode("{}"),
        relaySecret: "secret-clamp",
        maxMonthlyLimit: 1,
        nowMs,
      },
      {
        checkRelayCircuit: async () => ({ allowed: true }),
        consumeRelayQuota: (qKey, lim, ts) => client.consumeRelayQuota(qKey, lim, ts),
        admitRelayQuota: (qKey, lim, ts) =>
          client.admitRelayQuota({
            quotaKey: qKey,
            monthlyLimit: lim,
            globalDailyLimit: 100,
            nowMs: ts,
          }),
        recordRelaySuccess: async () => undefined,
        recordRelayProbeSettled: async () => undefined,
        recordRelayFailure: async () => "closed",
        fetchImpl: async () => new Response("unexpected", { status: 200 }),
      },
    );
    expect(clampedOutcome[0]?.result).toMatchObject({ ok: false, status: "quota_exceeded" });

    // One throwing target in forwardOfficialAppRelay does not abort sibling delivery.
    const sibA = await client.upsertRelayTarget({
      targetId: "t-sib-throw",
      ownerUserId: 503,
      repo: "acme/sib",
      targetUrl: "https://throw.example.org/hook",
      verifiedHost: "throw.example.org",
      monthlyLimit: 10,
      verifiedAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });
    const sibB = await client.upsertRelayTarget({
      targetId: "t-sib-ok",
      ownerUserId: 504,
      repo: "acme/sib",
      targetUrl: "https://ok.example.org/hook",
      verifiedHost: "ok.example.org",
      monthlyLimit: 10,
      verifiedAt: "2026-12-02T00:00:00.000Z",
      updatedAt: "2026-12-02T00:00:00.000Z",
    });
    const settled: string[] = [];
    const succeeded: string[] = [];
    const isoOutcomes = await forwardOfficialAppRelay(
      {
        targets: [sibA, sibB],
        rawBody: new TextEncoder().encode("{}"),
        relaySecret: "secret-iso",
        nowMs,
      },
      {
        checkRelayCircuit: async () => ({ allowed: true }),
        consumeRelayQuota: async (qKey, lim, ts) => {
          if (qKey === "owner:503") {
            throw new Error("simulated DO failure");
          }
          return client.consumeRelayQuota(qKey, lim, ts);
        },
        recordRelaySuccess: async (id) => {
          succeeded.push(id);
        },
        recordRelayProbeSettled: async (id) => {
          settled.push(id);
        },
        recordRelayFailure: async () => "closed",
        fetchImpl: async () => new Response("ok", { status: 200 }),
      },
    );
    expect(isoOutcomes.find((o) => o.targetId === "t-sib-throw")?.result.ok).toBe(false);
    expect(isoOutcomes.find((o) => o.targetId === "t-sib-ok")?.result.ok).toBe(true);
    expect(settled).toEqual(["t-sib-throw"]);
    expect(succeeded).toEqual(["t-sib-ok"]);

    db.close();
  });

  it("peeks rate budgets read-only and atomically admits auth and webhook budgets without leaking counter mutations", async () => {
    const { db, sql, ctx } = createSqliteHarness();
    const budgets = new SqlRateBudgetStore(sql);
    const doInstance = new ControlPlaneDO(ctx, {});
    const client = new RemoteControlPlaneClient({
      fetch: (input, init) => doInstance.fetch(new Request(input, init)),
    });
    const nowMs = Date.UTC(2026, 11, 28, 12, 0, 0);

    const readCounter = (bucketKey: string): number => {
      const row = db
        .prepare("SELECT count FROM cp_rate_counters WHERE bucket_key = ?")
        .get(bucketKey);
      if (row === undefined || typeof row !== "object" || row === null || !("count" in row)) {
        return 0;
      }
      return typeof row.count === "number" ? row.count : 0;
    };

    // peek is strictly non-mutating.
    const peek1 = budgets.peek("peek:test", "utc_day", 2, nowMs);
    expect(peek1.allowed).toBe(true);
    expect(peek1.used).toBe(0);
    expect(readCounter("peek:test")).toBe(0);

    // /internal/auth/admit checks owner before global without cross-mutating on rejection.
    const authA1 = await client.admitAuthExchange({
      ownerUserId: 1001,
      ownerDailyLimit: 1,
      globalDailyLimit: 2,
      nowMs,
    });
    expect(authA1.allowed).toBe(true);
    expect(readCounter("owner:1001:auth_exchanges")).toBe(1);
    expect(readCounter("global:auth_exchanges")).toBe(1);

    const authA2 = await client.admitAuthExchange({
      ownerUserId: 1001,
      ownerDailyLimit: 1,
      globalDailyLimit: 2,
      nowMs,
    });
    expect(authA2).toMatchObject({ allowed: false, reason: "owner_quota_exceeded" });
    expect(readCounter("owner:1001:auth_exchanges")).toBe(1);
    expect(readCounter("global:auth_exchanges")).toBe(1);

    const authB1 = await client.admitAuthExchange({
      ownerUserId: 1002,
      ownerDailyLimit: 1,
      globalDailyLimit: 2,
      nowMs,
    });
    expect(authB1.allowed).toBe(true);
    expect(readCounter("owner:1002:auth_exchanges")).toBe(1);
    expect(readCounter("global:auth_exchanges")).toBe(2);

    const authC1 = await client.admitAuthExchange({
      ownerUserId: 1003,
      ownerDailyLimit: 1,
      globalDailyLimit: 2,
      nowMs,
    });
    expect(authC1).toMatchObject({ allowed: false, reason: "global_budget_exceeded" });
    expect(readCounter("owner:1003:auth_exchanges")).toBe(0);
    expect(readCounter("global:auth_exchanges")).toBe(2);

    // /internal/webhooks/admit checks owner_min, owner_day, global_day read-only before mutating.
    const whMinOk = await client.admitWebhook({
      owner: "BurstOrg",
      repo: "burstorg/r1",
      installationId: 700,
      includeRelayTargets: false,
      ownerMinuteLimit: 1,
      ownerDailyLimit: 2,
      globalDailyLimit: 3,
      nowMs,
    });
    expect(whMinOk.allowed).toBe(true);
    expect(readCounter("owner:burstorg:webhooks_min")).toBe(1);
    expect(readCounter("owner:burstorg:webhooks_day")).toBe(1);
    expect(readCounter("global:webhooks")).toBe(1);

    const whMinBlocked = await client.admitWebhook({
      owner: "BurstOrg",
      repo: "burstorg/r2",
      installationId: 701,
      includeRelayTargets: false,
      ownerMinuteLimit: 1,
      ownerDailyLimit: 2,
      globalDailyLimit: 3,
      nowMs,
    });
    expect(whMinBlocked).toMatchObject({
      allowed: false,
      reason: "owner_quota_exceeded",
      scope: "minute",
    });
    expect(readCounter("owner:burstorg:webhooks_min")).toBe(1);
    expect(readCounter("owner:burstorg:webhooks_day")).toBe(1);
    expect(readCounter("global:webhooks")).toBe(1);
    expect(await client.getInstallation("burstorg/r2")).toBeUndefined();

    // Advance one minute: owner_min resets, owner_day reaches cap 2/2.
    const nextMinute = nowMs + 60_000;
    const whDayOk = await client.admitWebhook({
      owner: "burstorg",
      repo: "burstorg/r2",
      installationId: 701,
      includeRelayTargets: false,
      ownerMinuteLimit: 1,
      ownerDailyLimit: 2,
      globalDailyLimit: 3,
      nowMs: nextMinute,
    });
    expect(whDayOk.allowed).toBe(true);
    expect(readCounter("owner:burstorg:webhooks_day")).toBe(2);
    expect(readCounter("global:webhooks")).toBe(2);

    // Advance another minute: owner_day blocks without incrementing owner_min or global.
    const thirdMinute = nowMs + 120_000;
    const whDayBlocked = await client.admitWebhook({
      owner: "burstorg",
      repo: "burstorg/r3",
      installationId: 702,
      includeRelayTargets: false,
      ownerMinuteLimit: 1,
      ownerDailyLimit: 2,
      globalDailyLimit: 3,
      nowMs: thirdMinute,
    });
    expect(whDayBlocked).toMatchObject({
      allowed: false,
      reason: "owner_quota_exceeded",
      scope: "day",
    });
    expect(readCounter("owner:burstorg:webhooks_day")).toBe(2);
    expect(readCounter("global:webhooks")).toBe(2);
    expect(await client.getInstallation("burstorg/r3")).toBeUndefined();

    // Healthy owner uses final global slot 3/3, then fourth webhook hits global without charging owner.
    const whHealthyOk = await client.admitWebhook({
      owner: "healthy",
      repo: "healthy/r1",
      installationId: 800,
      includeRelayTargets: false,
      ownerMinuteLimit: 10,
      ownerDailyLimit: 10,
      globalDailyLimit: 3,
      nowMs: thirdMinute,
    });
    expect(whHealthyOk.allowed).toBe(true);
    expect(readCounter("global:webhooks")).toBe(3);

    const whGlobalBlocked = await client.admitWebhook({
      owner: "other",
      repo: "other/r1",
      installationId: 900,
      includeRelayTargets: false,
      ownerMinuteLimit: 10,
      ownerDailyLimit: 10,
      globalDailyLimit: 3,
      nowMs: thirdMinute,
    });
    expect(whGlobalBlocked).toMatchObject({
      allowed: false,
      reason: "global_budget_exceeded",
    });
    expect(readCounter("owner:other:webhooks_min")).toBe(0);
    expect(readCounter("owner:other:webhooks_day")).toBe(0);
    expect(readCounter("global:webhooks")).toBe(3);
    expect(await client.getInstallation("other/r1")).toBeUndefined();

    db.close();
  });
});
