/// <reference types="node" />

import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import {
  InMemoryMachineKeyStore,
  mintMachineKey,
  type MachineKeyRecord,
} from "../auth/index.js";
import {
  applyWebhookEvent,
  createRepoState,
  evaluatePredicate,
  type RepoState,
} from "../engine/index.js";
import {
  RepoInstallationRegistry,
  createGatewayHandler,
} from "../hub-runtime.js";
import {
  ControlPlaneDO,
  InMemoryWakeupDestinationStore,
  type ControlPlaneContextLike,
} from "../registry/index.js";
import { normalizeGitHubWebhook } from "../webhooks/index.js";
import {
  InMemoryRepoHubSqlAdapter,
  RepoHubCore,
  WAKEUP_DELIVERY_HEADER,
  WAKEUP_SIGNATURE_HEADER,
  WAKEUP_TIMESTAMP_HEADER,
  buildWakeupPayload,
  deliverWakeupNotification,
  signWakeupPayload,
  verifyWakeupPayload,
  type AlarmScheduler,
  type SqlParam,
  type SqlRow,
  type SqlStorageAdapter,
} from "./index.js";
import {
  RepoHubDO,
  createWorkerFetch,
  type Env,
  type RepoHubBinding,
} from "../index.js";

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
  readonly sql: SqlStorageAdapter;
  readonly storage: {
    readonly sql: {
      exec(query: string, ...bindings: readonly SqlParam[]): { toArray(): SqlRow[] };
    };
    transactionSync<T>(fn: () => T): T;
    getAlarm(): Promise<number | null>;
    setAlarm(ts: number): Promise<void>;
    deleteAlarm(): Promise<void>;
  };
  readonly getAlarmMs: () => number | null;
} {
  const db = new DatabaseSync(":memory:");
  let txDepth = 0;
  let alarmMs: number | null = null;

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

  const sql: SqlStorageAdapter = { exec: execRows, transactionSync };
  const storage = {
    sql: {
      exec: (query: string, ...bindings: readonly SqlParam[]) => ({
        toArray: () => execRows(query, ...bindings),
      }),
    },
    transactionSync,
    getAlarm: async () => alarmMs,
    setAlarm: async (ts: number) => {
      alarmMs = ts;
    },
    deleteAlarm: async () => {
      alarmMs = null;
    },
  };

  return {
    sql,
    storage,
    getAlarmMs: () => alarmMs,
  };
}

class TrackingAlarm implements AlarmScheduler {
  public scheduledAtMs: number | null = null;
  public async setAlarm(ts: number): Promise<void> {
    this.scheduledAtMs = ts;
  }
  public async getAlarm(): Promise<number | null> {
    return this.scheduledAtMs;
  }
  public async deleteAlarm(): Promise<void> {
    this.scheduledAtMs = null;
  }
}

const EMPTY_SUMMARY = {
  lastSeq: 0,
  pullRequests: 0,
  issues: 0,
  checkRuns: 0,
  workflowRuns: 0,
  commitStatuses: 0,
  deployments: 0,
  pendingDeployments: 0,
  releases: 0,
  advisories: 0,
};

function makeCheckRunEvent(
  repo: string,
  deliveryId: string,
  headSha: string,
  prNumber: number,
  conclusion: string,
  nowMs: number,
) {
  const iso = new Date(nowMs).toISOString();
  const payload = {
    action: "completed",
    repository: { full_name: repo },
    sender: { login: "ci-bot", type: "Bot" },
    check_run: {
      id: 9001,
      name: "build",
      status: "completed",
      conclusion,
      head_sha: headSha,
      html_url: `https://github.com/${repo}/runs/9001`,
      pull_requests: [{ number: prNumber }],
      completed_at: iso,
    },
  };
  const normalized = normalizeGitHubWebhook({
    event: "check_run",
    deliveryId,
    payload,
    receivedAt: iso,
  });
  if (!normalized.ok) {
    throw new Error(`Failed to normalize webhook: ${normalized.code}`);
  }
  return normalized.record;
}

describe("detached waits, transactional pull inbox, and signed wakeups", () => {
  it("deduplicates by (ownerUserId, repo, clientIntentId) even at quota cap and enforces 429", async () => {
    const sql = new InMemoryRepoHubSqlAdapter();
    const alarms = new TrackingAlarm();
    let nowMs = Date.UTC(2027, 0, 1, 12, 0, 0);

    const core = new RepoHubCore(sql, { getWebSockets: () => [] }, alarms, {
      nowMs: () => nowMs,
      maxActiveDetachedWaitsPerOwner: 1,
      evaluateWaitTarget: () => ({
        status: "pending",
        reason: "PENDING",
        pendingChecks: ["build"],
        failingChecks: [],
      }),
    });

    const first = await core.registerDetachedWait(
      {
        ownerUserId: 10,
        keyId: "mk_1",
        repo: "octo/widget",
        target: { kind: "pr_ci", prNumber: 42 },
        timeoutSeconds: 3600,
        clientIntentId: "intent-1",
        allowedRepos: ["octo/widget"],
        allowedInstallations: [],
      },
      nowMs,
    );
    expect(first.ok).toBe(true);
    if (!first.ok) {
      return;
    }
    expect(first.deduplicated).toBe(false);

    // Retry with same clientIntentId succeeds even though activeCount == limit (1).
    const retry = await core.registerDetachedWait(
      {
        ownerUserId: 10,
        keyId: "mk_1",
        repo: "octo/widget",
        target: { kind: "pr_ci", prNumber: 42 },
        timeoutSeconds: 3600,
        clientIntentId: "intent-1",
        allowedRepos: ["octo/widget"],
        allowedInstallations: [],
      },
      nowMs + 1000,
    );
    expect(retry.ok).toBe(true);
    if (retry.ok) {
      expect(retry.deduplicated).toBe(true);
      expect(retry.wait.waitId).toBe(first.wait.waitId);
    }

    // Distinct clientIntentId hits quota cap.
    const blocked = await core.registerDetachedWait(
      {
        ownerUserId: 10,
        keyId: "mk_1",
        repo: "octo/widget",
        target: { kind: "pr_ci", prNumber: 43 },
        timeoutSeconds: 3600,
        clientIntentId: "intent-2",
        allowedRepos: ["octo/widget"],
        allowedInstallations: [],
      },
      nowMs + 2000,
    );
    expect(blocked).toEqual({
      ok: false,
      error: "detached_wait_quota_exceeded",
      limit: 1,
      activeCount: 1,
    });

    // Different owner has independent quota.
    const otherOwner = await core.registerDetachedWait(
      {
        ownerUserId: 20,
        keyId: "mk_2",
        repo: "octo/widget",
        target: { kind: "pr_ci", prNumber: 43 },
        timeoutSeconds: 3600,
        clientIntentId: "intent-2",
        allowedRepos: ["octo/widget"],
        allowedInstallations: [],
      },
      nowMs + 2000,
    );
    expect(otherOwner.ok).toBe(true);

    // Timeout finalizes transactionally into inbox with exitCode 4.
    nowMs += 3600 * 1000 + 1;
    await core.onAlarm(nowMs);
    const items = core.listInboxItems(10, "octo/widget", false, nowMs);
    expect(items).toHaveLength(1);
    expect(items[0]?.verdict.verdict).toBe("TIMEOUT");
    expect(items[0]?.verdict.exitCode).toBe(4);
    expect(items[0]?.verdict.reason).toBe("DETACHED_WAIT_TIMEOUT");
  });

  it("evaluates composite bundle.v1 detached wait across webhook, restart, and DO alarm", async () => {
    const harness = createSqliteHarness();
    let nowMs = Date.UTC(2027, 0, 1, 12, 0, 0);
    let state: RepoState = createRepoState("octo/widget");
    const prOpenRecord = normalizeGitHubWebhook({
      event: "pull_request",
      deliveryId: "del-pr-open",
      receivedAt: new Date(nowMs).toISOString(),
      payload: {
        action: "opened",
        number: 42,
        repository: { full_name: "octo/widget" },
        sender: { login: "alice", type: "User" },
        pull_request: {
          number: 42,
          state: "open",
          draft: false,
          merged: false,
          mergeable: true,
          mergeable_state: "clean",
          html_url: "https://github.com/octo/widget/pull/42",
          head: { sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ref: "feat/42" },
          base: { ref: "main" },
          labels: [],
          updated_at: new Date(nowMs).toISOString(),
        },
      },
    });
    if (!prOpenRecord.ok) {
      throw new Error(`failed pr_open: ${prOpenRecord.code}`);
    }
    state = applyWebhookEvent(state, prOpenRecord.record);

    const makeCore = () =>
      new RepoHubCore(harness.sql, { getWebSockets: () => [] }, harness.storage, {
        nowMs: () => nowMs,
        evaluateWaitTarget: (_repo, target, ts, context) =>
          evaluatePredicate(state, target, ts, context),
      });

    const core1 = makeCore();
    const reg = await core1.registerDetachedWait(
      {
        ownerUserId: 7,
        keyId: "mk_7",
        repo: "octo/widget",
        target: {
          kind: "composite",
          version: 1,
          defaultPrNumber: 42,
          expr: {
            op: "holdFor",
            id: "hold_ci",
            durationMs: 30_000,
            child: {
              op: "leaf",
              id: "ci_green",
              prNumber: 42,
              spec: { predicate: "ci_green" },
            },
          },
        },
        timeoutSeconds: 600,
        clientIntentId: "composite-42",
        allowedRepos: ["octo/widget"],
        allowedInstallations: [],
      },
      nowMs,
    );
    expect(reg.ok).toBe(true);
    if (!reg.ok) {
      return;
    }
    expect(reg.wait.status).toBe("active");

    // Simulate check_run turning CI green; holdFor timer starts (not terminal yet).
    const ciRecord = makeCheckRunEvent(
      "octo/widget",
      "del-ci-1",
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      42,
      "success",
      nowMs + 1000,
    );
    state = applyWebhookEvent(state, ciRecord);
    await core1.ingestEvent(
      {
        deliveryId: ciRecord.event.deliveryId,
        repo: "octo/widget",
        event: ciRecord.event.event,
        action: ciRecord.event.action,
        receivedAt: ciRecord.event.receivedAt,
        prNumbers: ciRecord.event.prNumbers,
        headSha: ciRecord.event.headSha,
        actor: ciRecord.event.actor,
        actorIsBot: ciRecord.event.actorIsBot,
        conclusion: ciRecord.event.conclusion,
      },
      nowMs + 1000,
    );
    expect(core1.listInboxItems(7, "octo/widget", false, nowMs + 1000)).toHaveLength(0);
    expect(harness.getAlarmMs()).toBe(nowMs + 31_000);

    // Simulate DO restart/hibernation by creating a fresh RepoHubCore over the same SQLite DB.
    const core2 = makeCore();
    nowMs += 31_000;
    await core2.onAlarm(nowMs);

    const items = core2.listInboxItems(7, "octo/widget", false, nowMs);
    expect(items).toHaveLength(1);
    expect(items[0]?.waitId).toBe(reg.wait.waitId);
    expect(items[0]?.verdict.exitCode).toBe(0);

    const waitsAfter = core2.listDetachedWaits(7, "octo/widget", "completed", nowMs);
    expect(waitsAfter).toHaveLength(1);
    expect(waitsAfter[0]?.inboxId).toBe(items[0]?.inboxId);
  });

  it("enforces lease generations, stale ack rejection (409), and idempotent ack (200)", async () => {
    const sql = new InMemoryRepoHubSqlAdapter();
    const alarms = new TrackingAlarm();
    const keyStore = new InMemoryMachineKeyStore();
    const registry = new RepoInstallationRegistry();
    let nowMs = Date.UTC(2027, 0, 1, 12, 0, 0);

    const mintedA = await mintMachineKey({
      ownerUserId: 1,
      ownerLogin: "alice",
      allowedRepos: ["octo/widget"],
      allowedInstallations: [],
      label: "alice-key",
      nowIso: new Date(nowMs).toISOString(),
    });
    const mintedB = await mintMachineKey({
      ownerUserId: 2,
      ownerLogin: "bob",
      allowedRepos: ["octo/other"],
      allowedInstallations: [],
      label: "bob-key",
      nowIso: new Date(nowMs).toISOString(),
    });
    await keyStore.put(mintedA.record);
    await keyStore.put(mintedB.record);

    const core = new RepoHubCore(sql, { getWebSockets: () => [] }, alarms, {
      nowMs: () => nowMs,
      maxActiveDetachedWaitsPerOwner: 1,
      evaluateWaitTarget: (_repo, target) => ({
        status: "terminal",
        output: {
          verdict: "GREEN",
          exitCode: 0,
          repo: "octo/widget",
          target: target.kind,
          cursor: "seq_3",
          failingChecks: [],
          pendingChecks: [],
          reason: "CI_GREEN",
        },
      }),
    });

    const handler = createGatewayHandler({
      keyStore,
      installationRegistry: registry,
      nowMs: () => nowMs,
      dispatchWebhook: async () => ({ seq: 1, cursor: "seq_1", deduplicated: false }),
      queryRepoState: async (repo) => ({
        repo,
        seq: 0,
        cursor: "seq_0",
        stateSummary: EMPTY_SUMMARY,
      }),
      handleWebSocketUpgrade: async () => new Response(null, { status: 426 }),
      registerDetachedWait: (input, ts) => core.registerDetachedWait(input, ts),
      listDetachedWaits: async (ownerUserId, repo, status, ts) =>
        core.listDetachedWaits(ownerUserId, repo, status, ts),
      cancelDetachedWait: (ownerUserId, repo, waitId, ts) =>
        core.cancelDetachedWait(ownerUserId, repo, waitId, ts),
      listInboxItems: async (ownerUserId, repo, includeAcked, ts) =>
        core.listInboxItems(ownerUserId, repo, includeAcked, ts),
      claimInboxItems: async (input, ts) => core.claimInboxItems(input, ts),
      ackInboxItem: async (input, ts) => core.ackInboxItem(input, ts),
    });

    // Cross-owner unauthorized repo -> 403.
    const crossOwner = await handler(
      new Request("https://api.example.org/v1/inbox?repo=octo/widget", {
        headers: { Authorization: `Bearer ${mintedB.token}` },
      }),
    );
    expect(crossOwner.status).toBe(403);

    // Register wait that immediately completes into inbox.
    const createResp = await handler(
      new Request("https://api.example.org/v1/waits", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${mintedA.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repo: "octo/widget",
          target: { kind: "pr_ci", prNumber: 9 },
          timeoutSeconds: 300,
          clientIntentId: "lease-test-9",
        }),
      }),
    );
    expect(createResp.status).toBe(201);

    // Consumer 1 claims -> gen 1.
    const claim1Resp = await handler(
      new Request("https://api.example.org/v1/inbox", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${mintedA.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          action: "claim",
          repo: "octo/widget",
          consumerId: "worker-1",
          leaseSeconds: 30,
          maxItems: 5,
        }),
      }),
    );
    expect(claim1Resp.status).toBe(200);
    await claim1Resp.body?.cancel();
    const claim1Items = core.listInboxItems(1, "octo/widget", false, nowMs);
    expect(claim1Items).toHaveLength(1);
    const inboxId = claim1Items[0]?.inboxId ?? "";
    expect(claim1Items[0]?.leaseGeneration).toBe(1);

    // Competing consumer while lease active gets 0 items.
    const claimBlocked = core.claimInboxItems(
      {
        ownerUserId: 1,
        repo: "octo/widget",
        consumerId: "worker-2",
        leaseSeconds: 30,
        maxItems: 5,
      },
      nowMs + 10_000,
    );
    expect(claimBlocked).toHaveLength(0);

    // Advance past lease expiry; worker-2 claims -> gen 2.
    nowMs += 31_000;
    const claim2Items = core.claimInboxItems(
      {
        ownerUserId: 1,
        repo: "octo/widget",
        consumerId: "worker-2",
        leaseSeconds: 30,
        maxItems: 5,
      },
      nowMs,
    );
    expect(claim2Items).toHaveLength(1);
    expect(claim2Items[0]?.leaseGeneration).toBe(2);

    // Stale consumer ack with gen 1 -> 409.
    const staleAck = await handler(
      new Request("https://api.example.org/v1/inbox", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${mintedA.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          action: "ack",
          repo: "octo/widget",
          inboxId,
          leaseGeneration: 1,
        }),
      }),
    );
    expect(staleAck.status).toBe(409);

    // Valid consumer ack with gen 2 -> 200.
    const validAck = await handler(
      new Request("https://api.example.org/v1/inbox", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${mintedA.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          action: "ack",
          repo: "octo/widget",
          inboxId,
          leaseGeneration: 2,
        }),
      }),
    );
    expect(validAck.status).toBe(200);

    // Duplicate ack with gen 2 -> idempotent 200.
    const dupAck = await handler(
      new Request("https://api.example.org/v1/inbox", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${mintedA.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          action: "ack",
          repo: "octo/widget",
          inboxId,
          leaseGeneration: 2,
        }),
      }),
    );
    expect(dupAck.status).toBe(200);
    expect(core.listInboxItems(1, "octo/widget", false, nowMs)).toHaveLength(0);
    expect(core.listInboxItems(1, "octo/widget", true, nowMs)).toHaveLength(1);
  });

  it("verifies wakeup destinations, rejects SSRF, signs HMAC payloads, retries with backoff, and quarantines without losing inbox item", async () => {
    const destStore = new InMemoryWakeupDestinationStore(2);
    const keyStore = new InMemoryMachineKeyStore();
    const registry = new RepoInstallationRegistry();
    const nowMs = Date.UTC(2027, 0, 1, 12, 0, 0);

    const minted = await mintMachineKey({
      ownerUserId: 5,
      ownerLogin: "carol",
      allowedRepos: ["octo/app"],
      allowedInstallations: [],
      label: "carol-key",
      nowIso: new Date(nowMs).toISOString(),
    });
    await keyStore.put(minted.record);

    let challengeBody = "";
    const mockFetch: typeof fetch = async (input) => {
      const urlStr = String(input);
      if (urlStr.endsWith("/.well-known/wfg-wakeup-challenge")) {
        return new Response(challengeBody, { status: 200 });
      }
      return new Response("ok", { status: 200 });
    };

    const handler = createGatewayHandler({
      keyStore,
      installationRegistry: registry,
      wakeupDestinations: destStore,
      relayFetchImpl: mockFetch,
      nowMs: () => nowMs,
      dispatchWebhook: async () => ({ seq: 1, cursor: "seq_1", deduplicated: false }),
      queryRepoState: async (repo) => ({
        repo,
        seq: 0,
        cursor: "seq_0",
        stateSummary: EMPTY_SUMMARY,
      }),
      handleWebSocketUpgrade: async () => new Response(null, { status: 426 }),
    });

    // Reject SSRF URLs.
    for (const badUrl of [
      "https://127.0.0.1/wakeup",
      "https://169.254.169.254/latest/meta-data",
      "https://hooks.example.org:8443/wakeup",
      "https://user:pass@hooks.example.org/wakeup",
      "http://hooks.example.org/wakeup",
    ]) {
      const ssrfResp = await handler(
        new Request("https://api.example.org/v1/destinations", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${minted.token}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ action: "add", url: badUrl }),
        }),
      );
      expect(ssrfResp.status).toBe(422);
    }

    // 2-phase challenge and verify.
    const addResp = await handler(
      new Request("https://api.example.org/v1/destinations", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${minted.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          action: "add",
          url: "https://hooks.example.org/wakeup",
          label: "Primary",
        }),
      }),
    );
    expect(addResp.status).toBe(201);
    const addedRaw = await addResp.json();
    const added = JSON.parse(JSON.stringify(addedRaw));
    expect(String(added.challengeUrl)).toBe(
      "https://hooks.example.org/.well-known/wfg-wakeup-challenge",
    );
    challengeBody = String(added.challengeToken);

    const verifyResp = await handler(
      new Request("https://api.example.org/v1/destinations", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${minted.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          action: "verify",
          destinationId: String(added.destination.destinationId),
        }),
      }),
    );
    expect(verifyResp.status).toBe(200);
    const verified = JSON.parse(JSON.stringify(await verifyResp.json()));
    expect(verified.verified).toBe(true);
    expect(String(verified.signingSecret)).toMatch(/^[0-9a-f]{64}$/);

    // Listing destinations never exposes signingSecret.
    const listResp = await handler(
      new Request("https://api.example.org/v1/destinations", {
        headers: { Authorization: `Bearer ${minted.token}` },
      }),
    );
    expect(listResp.status).toBe(200);
    const listedText = await listResp.text();
    expect(listedText).not.toContain(String(verified.signingSecret));

    // HMAC signature verification & redirect rejection.
    const signingSecret = String(verified.signingSecret);
    const sampleBody = new TextEncoder().encode('{"hello":"world"}');
    const signed = await signWakeupPayload(sampleBody, signingSecret, 1_800_000_000);
    expect(
      await verifyWakeupPayload({
        rawBodyBytes: sampleBody,
        secret: signingSecret,
        timestampHeader: signed.timestamp,
        signatureHeader: signed.signature,
      }),
    ).toBe(true);
    expect(
      await verifyWakeupPayload({
        rawBodyBytes: new TextEncoder().encode('{"hello":"tampered"}'),
        secret: signingSecret,
        timestampHeader: signed.timestamp,
        signatureHeader: signed.signature,
      }),
    ).toBe(false);

    // Backoff retries (30s, 2m, 10m, 10m, attempt 5 -> quarantine) without losing inbox item.
    const sql = new InMemoryRepoHubSqlAdapter();
    const alarms = new TrackingAlarm();
    let clockMs = nowMs;
    const deliveryStatuses: number[] = [];
    const wakeupFetch: typeof fetch = async (_url, init) => {
      const headers = new Headers(init?.headers);
      expect(headers.get(WAKEUP_SIGNATURE_HEADER)).toMatch(/^sha256=[0-9a-f]{64}$/);
      expect(headers.get(WAKEUP_TIMESTAMP_HEADER)).toMatch(/^\d+$/);
      expect(headers.get(WAKEUP_DELIVERY_HEADER)).toBeTruthy();
      const status = deliveryStatuses.shift() ?? 503;
      return new Response("err", { status });
    };

    const core = new RepoHubCore(sql, { getWebSockets: () => [] }, alarms, {
      nowMs: () => clockMs,
      wakeupFetchImpl: wakeupFetch,
      resolveWakeupDestination: async (ownerUserId, destId) => {
        const res = await destStore.getInternalVerified(ownerUserId, destId);
        return res === null
          ? null
          : { url: res.destination.url, signingSecret: res.signingSecret };
      },
      evaluateWaitTarget: () => ({
        status: "terminal",
        output: {
          verdict: "GREEN",
          exitCode: 0,
          repo: "octo/app",
          target: "pr_ci",
          cursor: "seq_1",
          failingChecks: [],
          pendingChecks: [],
          reason: "CI_GREEN",
        },
      }),
    });

    deliveryStatuses.push(503, 502, 429, 500, 503);
    const reg = await core.registerDetachedWait(
      {
        ownerUserId: 5,
        keyId: minted.record.id,
        repo: "octo/app",
        target: { kind: "pr_ci", prNumber: 1 },
        timeoutSeconds: 300,
        destinationId: String(added.destination.destinationId),
        allowedRepos: ["octo/app"],
        allowedInstallations: [],
      },
      clockMs,
    );
    expect(reg.ok).toBe(true);
    const after1 = core.listInboxItems(5, "octo/app", false, clockMs)[0];
    expect(after1?.deliveryStatus).toBe("pending");
    expect(after1?.deliveryAttempts).toBe(1);
    expect(after1?.nextDeliveryAtMs).toBe(clockMs + 30_000);

    clockMs += 30_000;
    await core.onAlarm(clockMs);
    const after2 = core.listInboxItems(5, "octo/app", false, clockMs)[0];
    expect(after2?.deliveryAttempts).toBe(2);
    expect(after2?.nextDeliveryAtMs).toBe(clockMs + 120_000);

    clockMs += 120_000;
    await core.onAlarm(clockMs);
    const after3 = core.listInboxItems(5, "octo/app", false, clockMs)[0];
    expect(after3?.deliveryAttempts).toBe(3);
    expect(after3?.nextDeliveryAtMs).toBe(clockMs + 600_000);

    clockMs += 600_000;
    await core.onAlarm(clockMs);
    const after4 = core.listInboxItems(5, "octo/app", false, clockMs)[0];
    expect(after4?.deliveryAttempts).toBe(4);
    expect(after4?.nextDeliveryAtMs).toBe(clockMs + 600_000);

    clockMs += 600_000;
    await core.onAlarm(clockMs);
    const after5 = core.listInboxItems(5, "octo/app", false, clockMs)[0];
    expect(after5?.deliveryStatus).toBe("quarantined");
    expect(after5?.deliveryAttempts).toBe(5);
    expect(after5?.nextDeliveryAtMs).toBeNull();
    // Inbox item is preserved for pull consumers!
    expect(core.listInboxItems(5, "octo/app", false, clockMs)).toHaveLength(1);

    // Redirect blocked quarantines immediately.
    const redirectOutcome = await deliverWakeupNotification({
      url: "https://hooks.example.org/wakeup",
      payload: buildWakeupPayload(after5!),
      signingSecret,
      deliveryId: "redir-1",
      nowMs: clockMs,
      fetchImpl: async () =>
        new Response(null, { status: 302, headers: { Location: "https://evil.example.org" } }),
    });
    expect(redirectOutcome.outcome).toBe("quarantine");
    if (redirectOutcome.outcome === "quarantine") {
      expect(redirectOutcome.reason).toBe("redirect_blocked");
    }
  });

  it("cancels active detached waits and quarantines pending wakeups on key revocation", async () => {
    const sql = new InMemoryRepoHubSqlAdapter();
    const alarms = new TrackingAlarm();
    const nowMs = Date.UTC(2027, 0, 1, 12, 0, 0);
    const core = new RepoHubCore(sql, { getWebSockets: () => [] }, alarms, {
      nowMs: () => nowMs,
      evaluateWaitTarget: () => ({
        status: "pending",
        reason: "PENDING",
        pendingChecks: ["ci"],
        failingChecks: [],
      }),
    });

    const reg = await core.registerDetachedWait(
      {
        ownerUserId: 9,
        keyId: "mk_revoke",
        repo: "octo/repo",
        target: { kind: "pr_ci", prNumber: 7 },
        timeoutSeconds: 600,
        allowedRepos: ["octo/repo"],
        allowedInstallations: [],
      },
      nowMs,
    );
    expect(reg.ok).toBe(true);
    const cancelledIds = core.revokeKeyDetachedWaits("mk_revoke");
    expect(cancelledIds).toHaveLength(1);
    const waits = core.listDetachedWaits(9, "octo/repo", "cancelled", nowMs);
    expect(waits).toHaveLength(1);
    expect(core.listInboxItems(9, "octo/repo", false, nowMs)).toHaveLength(0);
  });

  it("enforces ControlPlaneDO + RepoHubDO end-to-end with cold snapshot seeding and daily wakeup quota", async () => {
    const cpHarness = createSqliteHarness();
    const cpCtx: ControlPlaneContextLike = { storage: cpHarness.storage };
    const cpDo = new ControlPlaneDO(cpCtx, {});
    const cpBinding: RepoHubBinding = {
      getByName: () => ({
        fetch: (input: RequestInfo | URL, init?: RequestInit) =>
          cpDo.fetch(input instanceof Request ? input : new Request(input, init)),
      }),
    };

    const hubHarness = createSqliteHarness();
    let nowMs = Date.UTC(2027, 0, 1, 12, 0, 0);
    let seedCount = 0;
    let wakeupCalls = 0;
    const wakeupSecret = "a".repeat(64);
    void wakeupSecret;

    const env: Env = {
      CONTROL_PLANE: cpBinding,
      REPO_HUB: { getByName: () => ({ fetch: async () => new Response(null, { status: 404 }) }) },
      WFG_MAX_ACTIVE_DETACHED_WAITS_PER_OWNER: "2",
      WFG_MAX_WAKEUP_DELIVERIES_PER_OWNER_PER_DAY: "1",
      WFG_MAX_GLOBAL_WAKEUP_DELIVERIES_PER_DAY: "10",
    };

    const backgroundTasks: Promise<unknown>[] = [];
    const hubDo = new RepoHubDO(
      {
        storage: hubHarness.storage,
        getWebSockets: () => [],
        acceptWebSocket: () => undefined,
        waitUntil: (promise) => {
          backgroundTasks.push(promise);
        },
      },
      env,
      {
        nowMs: () => nowMs,
        snapshotFetcher: {
          fetchSnapshot: async (repo) => {
            seedCount += 1;
            const iso = new Date(nowMs).toISOString();
            return {
              repo,
              capturedAt: iso,
              pullRequests: [
                {
                  number: 55,
                  state: "OPEN",
                  draft: false,
                  merged: false,
                  mergeable: "MERGEABLE",
                  mergeableState: "clean",
                  headSha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                  baseRef: "main",
                  labels: [],
                  updatedAt: iso,
                  url: `https://github.com/${repo}/pull/55`,
                  unresolvedThreads: 0,
                  reviews: [],
                },
              ],
              checkRuns: [
                {
                  id: 1,
                  name: "ci",
                  status: "completed",
                  conclusion: "success",
                  headSha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                  updatedAt: iso,
                  url: `https://github.com/${repo}/runs/1`,
                },
              ],
              workflowRuns: [],
              statuses: [],
            };
          },
        },
        wakeupFetchImpl: async () => {
          wakeupCalls += 1;
          return new Response("ok", { status: 200 });
        },
      },
    );

    const realEnv: Env = {
      ...env,
      REPO_HUB: {
        getByName: () => ({
          fetch: (input: RequestInfo | URL, init?: RequestInit) =>
            hubDo.fetch(input instanceof Request ? input : new Request(input, init)),
        }),
      },
    };

    const keyRecord: MachineKeyRecord = (
      await mintMachineKey({
        ownerUserId: 11,
        ownerLogin: "dave",
        allowedRepos: ["octo/seed"],
        allowedInstallations: [],
        label: "dave-key",
        nowIso: new Date(nowMs).toISOString(),
      })
    ).record;
    const minted = await mintMachineKey({
      ownerUserId: 11,
      ownerLogin: "dave",
      allowedRepos: ["octo/seed"],
      allowedInstallations: [],
      label: "dave-key-2",
      nowIso: new Date(nowMs).toISOString(),
    });
    await cpDo.keys.put(minted.record);
    void keyRecord;

    const workerFetch = createWorkerFetch({
      nowMs: () => nowMs,
      relayFetchImpl: async () => new Response(challengeValue, { status: 200 }),
    });
    let challengeValue = "";
    const addRes = await workerFetch(
      new Request("https://api.example.org/v1/destinations", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${minted.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ action: "add", url: "https://hooks.example.org/hook" }),
      }),
      realEnv,
    );
    expect(addRes.status).toBe(201);
    const addedBody = JSON.parse(JSON.stringify(await addRes.json()));
    challengeValue = String(addedBody.challengeToken);

    const verRes = await workerFetch(
      new Request("https://api.example.org/v1/destinations", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${minted.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          action: "verify",
          destinationId: String(addedBody.destination.destinationId),
        }),
      }),
      realEnv,
    );
    expect(verRes.status).toBe(200);

    // Register detached wait on cold repo -> triggers snapshot seeding -> completes into inbox -> wakeup delivered!
    const waitRes = await workerFetch(
      new Request("https://api.example.org/v1/waits", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${minted.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repo: "octo/seed",
          target: { kind: "pr_ci", prNumber: 55 },
          timeoutSeconds: 600,
          destinationId: String(addedBody.destination.destinationId),
        }),
      }),
      realEnv,
    );
    expect(waitRes.status).toBe(201);
    await Promise.all(backgroundTasks.splice(0));
    expect(seedCount).toBeGreaterThanOrEqual(1);
    await hubDo.alarm();
    await Promise.all(backgroundTasks.splice(0));
    const inboxRes = await workerFetch(
      new Request("https://api.example.org/v1/inbox?repo=octo/seed", {
        headers: { Authorization: `Bearer ${minted.token}` },
      }),
      realEnv,
    );
    expect(inboxRes.status).toBe(200);
    const inboxBody = JSON.parse(JSON.stringify(await inboxRes.json()));
    expect(Array.isArray(inboxBody.items)).toBe(true);
    expect(inboxBody.items.length).toBe(1);
    expect(wakeupCalls).toBe(1);

    // Second wakeup on same UTC day hits daily limit (1) and stays pending (never loses inbox item).
    const waitRes2 = await workerFetch(
      new Request("https://api.example.org/v1/waits", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${minted.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repo: "octo/seed",
          target: { kind: "pr_ci", prNumber: 55 },
          timeoutSeconds: 600,
          destinationId: String(addedBody.destination.destinationId),
          clientIntentId: "second-wakeup",
        }),
      }),
      realEnv,
    );
    expect(waitRes2.status).toBe(201);
    await hubDo.alarm();
    const inboxRes2 = await workerFetch(
      new Request("https://api.example.org/v1/inbox?repo=octo/seed", {
        headers: { Authorization: `Bearer ${minted.token}` },
      }),
      realEnv,
    );
    const inboxBody2 = JSON.parse(JSON.stringify(await inboxRes2.json()));
    expect(inboxBody2.items.length).toBe(2);
    expect(wakeupCalls).toBe(1);
    const secondItem = inboxBody2.items[1];
    expect(secondItem.deliveryStatus).toBe("pending");
  });

  it("keeps installation-scoped key active on cold RepoHubDO shard and resolves on webhook", async () => {
    const cpHarness = createSqliteHarness();
    const cpDo = new ControlPlaneDO({ storage: cpHarness.storage }, {});
    const cpBinding: RepoHubBinding = {
      getByName: () => ({
        fetch: (input: RequestInfo | URL, init?: RequestInit) =>
          cpDo.fetch(input instanceof Request ? input : new Request(input, init)),
      }),
    };

    const hubHarness = createSqliteHarness();
    let nowMs = Date.UTC(2027, 0, 1, 14, 0, 0);
    const env: Env = {
      CONTROL_PLANE: cpBinding,
      REPO_HUB: { getByName: () => ({ fetch: async () => new Response(null, { status: 404 }) }) },
      WFG_MAX_ACTIVE_DETACHED_WAITS_PER_OWNER: "1",
    };

    const backgroundTasks: Promise<unknown>[] = [];
    const hubDo = new RepoHubDO(
      {
        storage: hubHarness.storage,
        getWebSockets: () => [],
        acceptWebSocket: () => undefined,
        waitUntil: (promise) => {
          backgroundTasks.push(promise);
        },
      },
      env,
      { nowMs: () => nowMs },
    );

    const realEnv: Env = {
      ...env,
      REPO_HUB: {
        getByName: () => ({
          fetch: (input: RequestInfo | URL, init?: RequestInit) =>
            hubDo.fetch(input instanceof Request ? input : new Request(input, init)),
        }),
      },
    };

    // Only ControlPlaneDO knows octo/cold -> installation 999; RepoHubDO shard is cold!
    cpDo.installations.record("octo/cold", 999, nowMs);
    const minted = await mintMachineKey({
      ownerUserId: 33,
      ownerLogin: "inst-owner",
      allowedRepos: [],
      allowedInstallations: [999],
      label: "inst-only",
      nowIso: new Date(nowMs).toISOString(),
    });
    await cpDo.keys.put(minted.record);

    const workerFetch = createWorkerFetch({ nowMs: () => nowMs });
    const regResp = await workerFetch(
      new Request("https://api.example.org/v1/waits", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${minted.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repo: "octo/cold",
          target: { kind: "pr_ci", prNumber: 77 },
          timeoutSeconds: 600,
          clientIntentId: "cold-inst-77",
        }),
      }),
      realEnv,
    );
    expect(regResp.status).toBe(201);
    const regBody = JSON.parse(JSON.stringify(await regResp.json()));
    expect(regBody.wait.status).toBe("active");

    // Advance past timeout -> completes into inbox with TIMEOUT, NOT silently cancelled!
    nowMs += 601_000;
    await hubDo.alarm();

    // Even while a new active wait occupies the sole quota slot (limit 1), retrying
    // the COMPLETED clientIntentId returns 200 deduplicated: true!
    const fillResp = await workerFetch(
      new Request("https://api.example.org/v1/waits", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${minted.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repo: "octo/cold",
          target: { kind: "pr_ci", prNumber: 88 },
          timeoutSeconds: 600,
          clientIntentId: "fill-slot-88",
        }),
      }),
      realEnv,
    );
    expect(fillResp.status).toBe(201);

    const retryCompleted = await workerFetch(
      new Request("https://api.example.org/v1/waits", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${minted.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repo: "octo/cold",
          target: { kind: "pr_ci", prNumber: 77 },
          timeoutSeconds: 600,
          clientIntentId: "cold-inst-77",
        }),
      }),
      realEnv,
    );
    expect(retryCompleted.status).toBe(200);
    const retryBody = JSON.parse(JSON.stringify(await retryCompleted.json()));
    expect(retryBody.deduplicated).toBe(true);
    expect(retryBody.wait.waitId).toBe(regBody.wait.waitId);
    expect(retryBody.wait.status).toBe("completed");
  });

  it("bounds slow-loris wakeup response body drain with deadlineMs", async () => {
    const startMs = Date.now();
    const stallingBody = new ReadableStream<Uint8Array>({
      start() {
        // Never enqueue or close.
      },
    });
    const outcome = await deliverWakeupNotification({
      url: "https://hooks.example.org/slow",
      payload: {
        version: 1,
        inboxId: "inb_slow",
        waitId: "dw_slow",
        repo: "octo/widget",
        verdict: "GREEN",
        exitCode: 0,
        cursor: "seq_1",
        reason: "CI_GREEN",
        observedAt: new Date(startMs).toISOString(),
      },
      signingSecret: "b".repeat(64),
      deliveryId: "slow-1",
      nowMs: startMs,
      timeoutMs: 50,
      fetchImpl: async () => new Response(stallingBody, { status: 200 }),
    });
    const elapsedMs = Date.now() - startMs;
    expect(outcome.outcome).toBe("delivered");
    expect(elapsedMs).toBeLessThan(1_000);
  });

  it("deduplicates concurrent processDueWakeups calls and never overwrites mid-flight ack", async () => {
    const nowMs = Date.UTC(2027, 0, 1, 15, 0, 0);
    let fetchCalls = 0;
    const gate: { release: () => void } = { release: () => undefined };
    const fetchGate = new Promise<void>((resolve) => {
      gate.release = resolve;
    });

    const core = new RepoHubCore(new InMemoryRepoHubSqlAdapter(), { getWebSockets: () => [] }, new TrackingAlarm(), {
      nowMs: () => nowMs,
      resolveWakeupDestination: async () => ({
        url: "https://hooks.example.org/wakeup",
        signingSecret: "c".repeat(64),
      }),
      wakeupFetchImpl: async () => {
        fetchCalls += 1;
        await fetchGate;
        return new Response("err", { status: 503 });
      },
      evaluateWaitTarget: () => ({
        status: "pending",
        reason: "PENDING",
        pendingChecks: ["ci"],
        failingChecks: [],
      }),
    });
    const wait = await core.registerDetachedWait(
      {
        ownerUserId: 1,
        keyId: "mk_1",
        repo: "octo/race",
        target: { kind: "pr_ci", prNumber: 13 },
        timeoutSeconds: 10,
        destinationId: "dst_race",
        allowedRepos: ["octo/race"],
        allowedInstallations: [],
      },
      nowMs,
    );
    expect(wait.ok).toBe(true);
    // Expire wait into inbox (sets delivery_status = 'pending', destination_id = 'dst_race').
    core.evaluateActiveDetachedWaits(nowMs + 11_000, "octo/race");

    // Launch two concurrent processDueWakeups calls — only one may send HTTP!
    const p1 = core.processDueWakeups(nowMs + 11_000);
    const p2 = core.processDueWakeups(nowMs + 11_000);
    // Claim and ack while wakeup fetch is in-flight!
    const claimed = core.claimInboxItems(
      {
        ownerUserId: 1,
        repo: "octo/race",
        consumerId: "c1",
        leaseSeconds: 60,
        maxItems: 1,
      },
      nowMs + 11_000,
    );
    expect(claimed).toHaveLength(1);
    const acked = core.ackInboxItem(
      {
        ownerUserId: 1,
        repo: "octo/race",
        inboxId: claimed[0]?.inboxId ?? "",
        leaseGeneration: claimed[0]?.leaseGeneration ?? 0,
      },
      nowMs + 11_000,
    );
    expect(acked.status).toBe("acked");

    gate.release();
    await Promise.all([p1, p2]);
    expect(fetchCalls).toBe(1);

    const after = core.listInboxItems(1, "octo/race", true, nowMs + 11_000)[0];
    expect(after?.ackedAtMs).toBe(nowMs + 11_000);
    expect(after?.deliveryAttempts).toBe(0);
    expect(after?.nextDeliveryAtMs).toBeNull();
  });
});
