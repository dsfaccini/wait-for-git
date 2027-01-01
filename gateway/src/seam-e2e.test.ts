/// <reference types="node" />

import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { createHmac } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
} from "node:fs";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { WebSocketServer, type RawData, type WebSocket } from "ws";
import { z } from "zod";
import {
  InMemoryMachineKeyStore,
  mintMachineKey,
  type GitHubAuthClient,
} from "./auth/index.js";
import type {
  AlarmScheduler,
  HibernatableSocketLike,
  Interest,
  SocketAttachment,
} from "./do/index.js";
import {
  LocalGatewayHub,
  RepoInstallationRegistry,
  createGatewayHandler,
} from "./hub-runtime.js";
import { InMemoryWakeupDestinationStore } from "./registry/index.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const SKILL_MD_PATH = resolve(REPO_ROOT, "skills/wfg/SKILL.md");
const WEBHOOK_SECRET = "seam-e2e-webhook-secret-9876543210";
const SHA_1 = "1111111111111111111111111111111111111111";

const AuthExchangeBodySchema = z.object({
  token: z.string().min(1),
  key: z.object({
    id: z.string().min(1),
    ownerLogin: z.string().min(1),
    allowedRepos: z.array(z.string()),
    allowedInstallations: z.array(z.number().int().positive()),
  }),
});

const VerdictLineSchema = z.object({
  verdict: z.string(),
  exitCode: z.number().int(),
  repo: z.string(),
  target: z.string(),
  headSha: z.string().optional(),
  decidedBy: z.array(z.string()).optional(),
});

const DigestLineSchema = z.object({
  repo: z.string(),
  windowStartCursor: z.string().regex(/^seq_\d+$/),
  windowEndCursor: z.string().regex(/^seq_\d+$/),
  urgent: z.boolean(),
  urgentTriggers: z.array(z.string()),
  droppedCount: z.number().int().nonnegative(),
  checksSummary: z.object({
    passedCount: z.number().int().nonnegative(),
  }),
  commentSummaries: z.array(
    z.object({
      marker: z.string().optional(),
      editCount: z.number().int().nonnegative(),
    }),
  ),
});

interface RunningProcess {
  readonly child: ChildProcess;
  readonly stdout: () => string;
  readonly stderr: () => string;
  readonly waitForExit: (timeoutMs?: number) => Promise<number | null>;
  readonly exited: () => boolean;
}

interface ArmedWaiter {
  readonly predicate: (interests: readonly Interest[]) => boolean;
  readonly resolve: () => void;
  readonly reject: (err: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

function locateWfgBinary(): string {
  const overrideBin = process.env["WFG_E2E_BIN"];
  if (overrideBin !== undefined && overrideBin.length > 0 && existsSync(overrideBin)) {
    return overrideBin;
  }
  const debugPath = resolve(REPO_ROOT, "cli/target/debug/wfg");
  execFileSync(
    "cargo",
    ["build", "--manifest-path", resolve(REPO_ROOT, "cli/Cargo.toml"), "--bin", "wfg"],
    { stdio: "inherit" },
  );
  if (!existsSync(debugPath)) {
    throw new Error(`Expected compiled wfg binary at ${debugPath}`);
  }
  return debugPath;
}

function decodeWsRawData(data: RawData): string {
  if (typeof data === "string") {
    return data;
  }
  if (Buffer.isBuffer(data)) {
    return data.toString("utf8");
  }
  if (Array.isArray(data)) {
    return Buffer.concat(data).toString("utf8");
  }
  return Buffer.from(data).toString("utf8");
}

function buildIsolatedEnv(rootDir: string): NodeJS.ProcessEnv {
  const home = join(rootDir, "home");
  const xdgConfig = join(rootDir, "xdg-config");
  const xdgRuntime = join(rootDir, "xdg-runtime");
  execFileSync("mkdir", ["-p", "-m", "700", home, xdgConfig, xdgRuntime]);
  chmodSync(xdgRuntime, 0o700);

  const cleanEnv: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    const upper = key.toUpperCase();
    if (
      upper === "HTTP_PROXY" ||
      upper === "HTTPS_PROXY" ||
      upper === "ALL_PROXY" ||
      upper === "WFG_API_KEY" ||
      upper === "WFG_GATEWAY_URL"
    ) {
      continue;
    }
    cleanEnv[key] = value;
  }
  cleanEnv["HOME"] = home;
  cleanEnv["XDG_CONFIG_HOME"] = xdgConfig;
  cleanEnv["XDG_RUNTIME_DIR"] = xdgRuntime;
  cleanEnv["NO_PROXY"] = "127.0.0.1,localhost";
  cleanEnv["no_proxy"] = "127.0.0.1,localhost";
  return cleanEnv;
}

async function readNodeRequestBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    if (Buffer.isBuffer(chunk)) {
      chunks.push(chunk);
    } else if (typeof chunk === "string") {
      chunks.push(Buffer.from(chunk, "utf8"));
    }
  }
  return Buffer.concat(chunks);
}

function toWebHeaders(req: IncomingMessage): Headers {
  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    if (typeof value === "string") {
      headers.set(key, value);
    } else if (Array.isArray(value)) {
      for (const item of value) {
        headers.append(key, item);
      }
    }
  }
  return headers;
}

function writeWebResponse(res: ServerResponse, webResp: Response): Promise<void> {
  return webResp.arrayBuffer().then((buf) => {
    res.statusCode = webResp.status;
    webResp.headers.forEach((value, key) => {
      res.setHeader(key, value);
    });
    res.end(Buffer.from(buf));
  });
}

function wrapWsSocket(ws: WebSocket, log?: string[]): HibernatableSocketLike {
  let attachment: unknown = null;
  return {
    send(message: string): void {
      log?.push(`S->C: ${message}`);
      if (ws.readyState === ws.OPEN) {
        ws.send(message);
      }
    },
    close(code?: number, reason?: string): void {
      if (ws.readyState === ws.OPEN || ws.readyState === ws.CONNECTING) {
        ws.close(code, reason);
      }
    },
    serializeAttachment(next: SocketAttachment): void {
      attachment = next;
    },
    deserializeAttachment(): unknown {
      return attachment;
    },
  };
}

function signWebhookPayload(secret: string, rawBody: string): string {
  const digest = createHmac("sha256", secret).update(rawBody, "utf8").digest("hex");
  return `sha256=${digest}`;
}

async function sendSignedWebhook(
  baseUrl: string,
  event: string,
  deliveryId: string,
  payload: unknown,
): Promise<Response> {
  const rawBody = JSON.stringify(payload);
  const signature = signWebhookPayload(WEBHOOK_SECRET, rawBody);
  const res = await fetch(`${baseUrl}/webhooks/github`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-GitHub-Event": event,
      "X-GitHub-Delivery": deliveryId,
      "X-Hub-Signature-256": signature,
    },
    body: rawBody,
  });
  expect(res.status).toBe(202);
  return res;
}

describe("live cross-process seam E2E (TS Gateway + compiled Rust wfg)", () => {
  let wfgBin = "";
  let tempRoot = "";
  let childEnv: NodeJS.ProcessEnv = {};
  let server: Server | null = null;
  let wss: WebSocketServer | null = null;
  let alarmTimer: ReturnType<typeof setTimeout> | null = null;
  let baseUrl = "";
  let activeWsClients = new Set<WebSocket>();
  let spawnedProcesses: RunningProcess[] = [];
  let armedWaiters: ArmedWaiter[] = [];
  let armedHistory: (readonly Interest[])[] = [];
  let muxStarted = false;
  let nextSocketSeq = 1;
  let hub: LocalGatewayHub;
  let installationRegistry: RepoInstallationRegistry;
  let keyStore: InMemoryMachineKeyStore;
  let wsDebugLog: string[] = [];

  function spawnWfg(args: readonly string[], stdinData?: string): RunningProcess {
    const child = spawn(wfgBin, args, {
      env: childEnv,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let outBuf = "";
    let errBuf = "";
    let isExited = false;
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      outBuf += chunk;
    });
    child.stderr.on("data", (chunk: string) => {
      errBuf += chunk;
    });
    const exitPromise = new Promise<number | null>((resolveExit) => {
      child.once("exit", (code) => {
        isExited = true;
        resolveExit(code);
      });
      child.once("error", () => {
        isExited = true;
        resolveExit(null);
      });
    });

    if (stdinData !== undefined) {
      child.stdin.write(stdinData);
      child.stdin.end();
    } else {
      child.stdin.end();
    }

    const handle: RunningProcess = {
      child,
      stdout: () => outBuf,
      stderr: () => errBuf,
      exited: () => isExited,
      waitForExit: async (timeoutMs: number = 25_000) => {
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          const timeoutPromise = new Promise<number | null>((_, reject) => {
            timer = setTimeout(() => {
              reject(
                new Error(
                  `wfg ${args.join(" ")} timed out after ${String(timeoutMs)}ms (stderr=${errBuf})`,
                ),
              );
            }, timeoutMs);
          });
          return await Promise.race([exitPromise, timeoutPromise]);
        } finally {
          if (timer !== undefined) {
            clearTimeout(timer);
          }
        }
      },
    };
    spawnedProcesses.push(handle);
    return handle;
  }

  function waitForArmed(
    predicate: (interests: readonly Interest[]) => boolean,
    timeoutMs: number = 15_000,
  ): Promise<void> {
    if (armedHistory.some((interests) => predicate(interests))) {
      return Promise.resolve();
    }
    return new Promise<void>((resolveWait, rejectWait) => {
      const timer = setTimeout(() => {
        armedWaiters = armedWaiters.filter((entry) => entry.timer !== timer);
        const procDiag = spawnedProcesses
          .map((p) => `[out=${p.stdout().trim()} err=${p.stderr().trim()}]`)
          .join(" ");
        rejectWait(
          new Error(
            `Timed out waiting for WebSocket interest arming | wsLog=${wsDebugLog.join(" ; ")} | procs=${procDiag}`,
          ),
        );
      }, timeoutMs);
      armedWaiters.push({
        predicate,
        resolve: resolveWait,
        reject: rejectWait,
        timer,
      });
    });
  }

  async function terminateProcess(proc: RunningProcess): Promise<void> {
    if (proc.exited()) {
      return;
    }
    proc.child.kill("SIGTERM");
    try {
      await proc.waitForExit(2_000);
    } catch {
      if (!proc.exited()) {
        proc.child.kill("SIGKILL");
        await proc.waitForExit(2_000).catch(() => undefined);
      }
    }
  }

  beforeAll(async () => {
    wfgBin = locateWfgBinary();
    tempRoot = mkdtempSync(join(tmpdir(), "wfg-seam-e2e-"));
    childEnv = buildIsolatedEnv(tempRoot);

    keyStore = new InMemoryMachineKeyStore();
    installationRegistry = new RepoInstallationRegistry();
    let scheduledAlarmMs: number | null = null;
    const clearAlarmTimer = (): void => {
      if (alarmTimer !== null) {
        clearTimeout(alarmTimer);
        alarmTimer = null;
      }
    };
    const timerAlarms: AlarmScheduler = {
      async setAlarm(timestampMs: number): Promise<void> {
        clearAlarmTimer();
        scheduledAlarmMs = timestampMs;
        const delayMs = Math.max(0, Math.min(timestampMs - Date.now(), 2_147_483_647));
        alarmTimer = setTimeout(() => {
          alarmTimer = null;
          scheduledAlarmMs = null;
          void hub.onAlarm(Date.now()).catch((err: unknown) => {
            wsDebugLog.push(`ALARM_ERR: ${err instanceof Error ? err.message : String(err)}`);
          });
        }, delayMs);
        alarmTimer.unref();
      },
      async getAlarm(): Promise<number | null> {
        return scheduledAlarmMs;
      },
      async deleteAlarm(): Promise<void> {
        clearAlarmTimer();
        scheduledAlarmMs = null;
      },
    };
    hub = new LocalGatewayHub(installationRegistry, {
      alarms: timerAlarms,
      onInterestArmed: (_socketId, _ids, interests) => {
        armedHistory.push(interests);
        const remaining: ArmedWaiter[] = [];
        for (const waiter of armedWaiters) {
          if (waiter.predicate(interests)) {
            clearTimeout(waiter.timer);
            waiter.resolve();
          } else {
            remaining.push(waiter);
          }
        }
        armedWaiters = remaining;
      },
    });

    const github: GitHubAuthClient = {
      getAuthenticatedUser: async (token) => {
        if (token !== "ghu_seam_e2e_valid_token_001") {
          throw new Error("unauthorized");
        }
        return { id: 1001, login: "octocat" };
      },
      listUserInstallations: async () => ({
        total_count: 1,
        installations: [{ id: 101, account: { login: "acme" } }],
      }),
      listInstallationRepositories: async (_token, installationId) => {
        if (installationId !== 101) {
          return { total_count: 0, repositories: [] };
        }
        return {
          total_count: 1,
          repositories: [{ id: 501, full_name: "acme/app" }],
        };
      },
    };

    const socketAuthByRequest = new WeakMap<
      Request,
      {
        readonly ownerUserId: number;
        readonly record: Parameters<LocalGatewayHub["attachSocket"]>[2];
      }
    >();

    const gatewayHandler = createGatewayHandler({
      webhookSecret: WEBHOOK_SECRET,
      keyStore,
      installationRegistry,
      github,
      dispatchWebhook: async (repo, record, nowMs) => {
        const res = await hub.ingestWebhook(repo, record, nowMs);
        return {
          seq: res.outcome.appendResult.event.seq,
          cursor: res.outcome.appendResult.cursor,
          deduplicated: res.outcome.appendResult.deduplicated,
        };
      },
      queryRepoState: async (repo, target, nowMs, explain) =>
        hub.queryState(repo, target, nowMs, explain),
      handleWebSocketUpgrade: async (request, record) => {
        socketAuthByRequest.set(request, {
          ownerUserId: record.ownerUserId,
          record,
        });
        // Node undici forbids status 101 on Response; return 200 with upgrade marker header.
        return new Response(null, {
          status: 200,
          headers: { "X-Wfg-Upgrade-Accepted": "1" },
        });
      },
    });

    wss = new WebSocketServer({ noServer: true });
    server = createServer((req, res) => {
      void (async () => {
        const addr = server?.address();
        const port = addr !== null && typeof addr === "object" ? addr.port : 0;
        const fullUrl = `http://127.0.0.1:${String(port)}${req.url ?? "/"}`;
        const method = req.method ?? "GET";
        const body =
          method === "GET" || method === "HEAD" ? undefined : await readNodeRequestBody(req);
        const init: RequestInit = {
          method,
          headers: toWebHeaders(req),
          ...(body !== undefined ? { body: new Uint8Array(body) } : {}),
        };
        const webResp = await gatewayHandler(new Request(fullUrl, init));
        await writeWebResponse(res, webResp);
      })().catch((err: unknown) => {
        res.statusCode = 500;
        res.end(err instanceof Error ? err.message : "internal error");
      });
    });

    server.on("upgrade", (req, socket, head) => {
      void (async () => {
        const addr = server?.address();
        const port = addr !== null && typeof addr === "object" ? addr.port : 0;
        const fullUrl = `http://127.0.0.1:${String(port)}${req.url ?? "/"}`;
        const webReq = new Request(fullUrl, {
          method: "GET",
          headers: toWebHeaders(req),
        });
        const checkResp = await gatewayHandler(webReq);
        if (checkResp.headers.get("X-Wfg-Upgrade-Accepted") !== "1" && checkResp.status !== 101) {
          socket.write(
            `HTTP/1.1 ${String(checkResp.status)} Error\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`,
          );
          socket.destroy();
          return;
        }
        const authInfo = socketAuthByRequest.get(webReq);
        if (authInfo === undefined || wss === null) {
          socket.destroy();
          return;
        }
        wss.handleUpgrade(req, socket, head, (ws) => {
          activeWsClients.add(ws);
          const socketId = `sock_${String(nextSocketSeq)}`;
          nextSocketSeq += 1;
          const wrapped = wrapWsSocket(ws, wsDebugLog);
          let messageChain: Promise<void> = hub.attachSocket(
            wrapped,
            {
              socketId,
              principalId: `key:${authInfo.record.id}`,
            },
            authInfo.record,
          );
          ws.on("message", (data: RawData) => {
            const raw = decodeWsRawData(data);
            wsDebugLog.push(`C->S: ${raw}`);
            messageChain = messageChain
              .then(() => hub.handleClientMessage(wrapped, raw))
              .catch((err: unknown) => {
                wsDebugLog.push(
                  `MSG_ERR: ${err instanceof Error ? err.message : String(err)}`,
                );
              });
          });
          ws.on("close", () => {
            activeWsClients.delete(ws);
            hub.detachSocket(wrapped, socketId);
          });
        });
      })().catch((err: unknown) => {
        wsDebugLog.push(`UPGRADE_ERR: ${err instanceof Error ? err.message : String(err)}`);
        socket.destroy();
      });
    });

    await new Promise<void>((resolveListen) => {
      server?.listen(0, "127.0.0.1", () => resolveListen());
    });
    const addr = server.address();
    if (addr === null || typeof addr !== "object") {
      throw new Error("Failed to bind ephemeral loopback server");
    }
    const info: AddressInfo = addr;
    baseUrl = `http://127.0.0.1:${String(info.port)}`;
  }, 120_000);

  afterEach(() => {
    armedHistory = [];
    for (const waiter of armedWaiters) {
      clearTimeout(waiter.timer);
      waiter.reject(new Error("test ended before interest armed"));
    }
    armedWaiters = [];
  });

  afterAll(async () => {
    if (alarmTimer !== null) {
      clearTimeout(alarmTimer);
      alarmTimer = null;
    }
    if (muxStarted) {
      const stopProc = spawnWfg(["mux", "stop"]);
      await stopProc.waitForExit(5_000).catch(() => undefined);
    }
    for (const proc of spawnedProcesses) {
      await terminateProcess(proc);
    }
    spawnedProcesses = [];
    for (const ws of activeWsClients) {
      try {
        ws.terminate();
      } catch {
        // already closed
      }
    }
    activeWsClients.clear();
    if (wss !== null) {
      await new Promise<void>((resolveClose) => wss?.close(() => resolveClose()));
      wss = null;
    }
    if (server !== null) {
      const closing = new Promise<void>((resolveClose) => server?.close(() => resolveClose()));
      server.closeAllConnections();
      await closing;
      server = null;
    }
    if (tempRoot.length > 0) {
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  it("exchanges GitHub token, runs wfg setup, waits across Startup Gap + Commit-Status Hold, coalesces digest watch, and isolates repo scope", async () => {
    // 1. Auth exchange & wfg setup
    const exchangeRes = await fetch(`${baseUrl}/v1/auth/exchange`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        githubAccessToken: "ghu_seam_e2e_valid_token_001",
        label: "seam-e2e-cli",
      }),
    });
    expect(exchangeRes.status).toBe(201);
    const exchanged = AuthExchangeBodySchema.parse(await exchangeRes.json());
    expect(exchanged.token.startsWith("wfg_")).toBe(true);
    expect(exchanged.key.allowedRepos).toEqual(["acme/app"]);

    const setupProc = spawnWfg(
      [
        "setup",
        "--gateway-url",
        baseUrl,
        "--non-interactive",
        "--api-key-stdin",
        "--json",
      ],
      `${exchanged.token}\n`,
    );
    const setupCode = await setupProc.waitForExit(15_000);
    expect(setupCode, `setup stderr=${setupProc.stderr()}`).toBe(0);

    const xdgConfig = childEnv["XDG_CONFIG_HOME"] ?? "";
    const homeDir = childEnv["HOME"] ?? "";
    const credsDir = join(xdgConfig, "wfg");
    const credsFile = join(credsDir, "credentials.json");
    expect(statSync(credsDir).mode & 0o777).toBe(0o700);
    expect(statSync(credsFile).mode & 0o777).toBe(0o600);

    const expectedSkill = readFileSync(SKILL_MD_PATH, "utf8");
    const agentsSkill = readFileSync(join(homeDir, ".agents/skills/wfg/SKILL.md"), "utf8");
    const claudeSkill = readFileSync(join(homeDir, ".claude/skills/wfg/SKILL.md"), "utf8");
    expect(agentsSkill).toBe(expectedSkill);
    expect(claudeSkill).toBe(expectedSkill);

    const keysRes = await fetch(`${baseUrl}/v1/keys`, {
      headers: { Authorization: `Bearer ${exchanged.token}` },
    });
    expect(keysRes.status).toBe(200);
    const keysText = await keysRes.text();
    expect(keysText).not.toContain("tokenHash");

    const allowedStateRes = await fetch(`${baseUrl}/v1/state?repo=acme/app`, {
      headers: { Authorization: `Bearer ${exchanged.token}` },
    });
    expect(allowedStateRes.status).toBe(200);

    const forbiddenStateRes = await fetch(`${baseUrl}/v1/state?repo=other/secret-repo`, {
      headers: { Authorization: `Bearer ${exchanged.token}` },
    });
    expect(forbiddenStateRes.status).toBe(403);

    // 2. Start local wfg-mux daemon and test one-shot wait across Startup Gap + Commit-Status Hold
    const muxProc = spawnWfg(["mux", "start"]);
    muxStarted = true;
    const statusDeadline = Date.now() + 10_000;
    let muxReady = false;
    while (Date.now() < statusDeadline) {
      const statusCheck = spawnWfg(["mux", "status", "--json"]);
      const statusCode = await statusCheck.waitForExit(5_000);
      if (statusCode === 0) {
        muxReady = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    expect(muxReady, `mux stderr=${muxProc.stderr()}`).toBe(true);

    const prOpenRes = await sendSignedWebhook(baseUrl, "pull_request", "del-pr42-open", {
      action: "opened",
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sender: { login: "octocat", type: "User" },
      pull_request: {
        number: 42,
        state: "open",
        draft: false,
        merged: false,
        mergeable: true,
        head: { sha: SHA_1, ref: "feat/seam" },
        base: { ref: "main" },
        labels: [],
        updated_at: new Date().toISOString(),
        html_url: "https://github.com/acme/app/pull/42",
      },
    });
    expect(prOpenRes.status).toBe(202);

    const holdTarget = encodeURIComponent(JSON.stringify({ kind: "pr_ready", prNumber: 42 }));
    const EvalEnvelopeSchema = z.object({
      evaluation: z.object({
        status: z.string(),
        reason: z.string().optional(),
      }),
    });
    const gapStateRes = await fetch(
      `${baseUrl}/v1/state?repo=acme/app&target=${holdTarget}`,
      { headers: { Authorization: `Bearer ${exchanged.token}` } },
    );
    expect(gapStateRes.status).toBe(200);
    const gapEval = EvalEnvelopeSchema.parse(await gapStateRes.json());
    expect(gapEval.evaluation.status).toBe("pending");
    expect(gapEval.evaluation.reason).toBe("NO_CHECKS");

    const prWaitProc = spawnWfg([
      "pr",
      "42",
      "ready",
      "--repo",
      "acme/app",
      "--timeout",
      "30s",
      "--json",
    ]);
    await waitForArmed((interests) =>
      interests.some(
        (item) => item.repo === "acme/app" && item.waitTarget?.kind === "pr_ready",
      ),
    );

    // Send in_progress check_run + failing commit status -> must stay pending (Commit-Status Hold)
    await sendSignedWebhook(baseUrl, "check_run", "del-ci-prog", {
      action: "in_progress",
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sender: { login: "github-actions[bot]", type: "Bot" },
      check_run: {
        id: 7001,
        name: "CI / test",
        head_sha: SHA_1,
        status: "in_progress",
        conclusion: null,
        updated_at: new Date().toISOString(),
        pull_requests: [{ number: 42 }],
      },
    });
    await sendSignedWebhook(baseUrl, "status", "del-st-fail", {
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sender: { login: "preview[bot]", type: "Bot" },
      sha: SHA_1,
      context: "deploy/preview",
      state: "failure",
      updated_at: new Date().toISOString(),
    });

    const holdStateRes = await fetch(
      `${baseUrl}/v1/state?repo=acme/app&target=${holdTarget}`,
      { headers: { Authorization: `Bearer ${exchanged.token}` } },
    );
    expect(holdStateRes.status).toBe(200);
    const holdEval = EvalEnvelopeSchema.parse(await holdStateRes.json());
    expect(holdEval.evaluation.status).toBe("pending");
    expect(holdEval.evaluation.reason).toBe("COMMIT_STATUS_HOLD");
    expect(prWaitProc.exited()).toBe(false);

    // Resolve commit status to success while CI check is still in progress, then finish CI -> READY immediately
    await sendSignedWebhook(baseUrl, "status", "del-st-ok", {
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sender: { login: "preview[bot]", type: "Bot" },
      sha: SHA_1,
      context: "deploy/preview",
      state: "success",
      updated_at: new Date().toISOString(),
    });
    expect(prWaitProc.exited()).toBe(false);
    await sendSignedWebhook(baseUrl, "check_run", "del-ci-ok", {
      action: "completed",
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sender: { login: "github-actions[bot]", type: "Bot" },
      check_run: {
        id: 7001,
        name: "CI / test",
        head_sha: SHA_1,
        status: "completed",
        conclusion: "success",
        updated_at: new Date().toISOString(),
        pull_requests: [{ number: 42 }],
      },
    });

    const prExitCode = await prWaitProc.waitForExit(15_000);
    expect(prExitCode, `pr wait stderr=${prWaitProc.stderr()}`).toBe(0);
    const prLines = prWaitProc
      .stdout()
      .trim()
      .split("\n")
      .filter((line) => line.length > 0);
    expect(prLines.length).toBe(1);
    const verdict = VerdictLineSchema.parse(JSON.parse(prLines[0] ?? "{}"));
    expect(verdict.verdict).toBe("READY");
    expect(verdict.exitCode).toBe(0);
    expect(verdict.repo).toBe("acme/app");
    expect(verdict.target).toBe("pr#42");
    expect(verdict.headSha).toBe(SHA_1);

    // 3. Continuous coalesced digest watch
    armedHistory = [];
    const watchProc = spawnWfg([
      "watch",
      "--repo",
      "acme/app",
      "--urgent-on",
      "pr.conflicting",
      "--exit-on-batch",
      "--timeout",
      "30s",
      "--json",
    ]);
    await waitForArmed((interests) =>
      interests.some(
        (item) =>
          item.repo === "acme/app" &&
          item.mode === "digest" &&
          item.urgentOn.includes("pr.conflicting"),
      ),
    );

    const nowIso = new Date().toISOString();
    await sendSignedWebhook(baseUrl, "check_run", "del-linux-q", {
      action: "queued",
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sender: { login: "github-actions[bot]", type: "Bot" },
      check_run: {
        id: 8001,
        name: "matrix/linux",
        head_sha: SHA_1,
        status: "queued",
        conclusion: null,
        updated_at: nowIso,
        pull_requests: [{ number: 42 }],
      },
    });
    await sendSignedWebhook(baseUrl, "check_run", "del-linux-ip", {
      action: "in_progress",
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sender: { login: "github-actions[bot]", type: "Bot" },
      check_run: {
        id: 8001,
        name: "matrix/linux",
        head_sha: SHA_1,
        status: "in_progress",
        conclusion: null,
        updated_at: nowIso,
        pull_requests: [{ number: 42 }],
      },
    });
    await sendSignedWebhook(baseUrl, "check_run", "del-linux-ok", {
      action: "completed",
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sender: { login: "github-actions[bot]", type: "Bot" },
      check_run: {
        id: 8001,
        name: "matrix/linux",
        head_sha: SHA_1,
        status: "completed",
        conclusion: "success",
        updated_at: nowIso,
        pull_requests: [{ number: 42 }],
      },
    });
    await sendSignedWebhook(baseUrl, "check_run", "del-mac-ip", {
      action: "in_progress",
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sender: { login: "github-actions[bot]", type: "Bot" },
      check_run: {
        id: 8002,
        name: "matrix/macos",
        head_sha: SHA_1,
        status: "in_progress",
        conclusion: null,
        updated_at: nowIso,
        pull_requests: [{ number: 42 }],
      },
    });
    await sendSignedWebhook(baseUrl, "check_run", "del-mac-ok", {
      action: "completed",
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sender: { login: "github-actions[bot]", type: "Bot" },
      check_run: {
        id: 8002,
        name: "matrix/macos",
        head_sha: SHA_1,
        status: "completed",
        conclusion: "success",
        updated_at: nowIso,
        pull_requests: [{ number: 42 }],
      },
    });

    const commentActions: readonly string[] = ["created", "edited", "edited"];
    for (let i = 0; i < commentActions.length; i += 1) {
      await sendSignedWebhook(baseUrl, "issue_comment", `del-cov-${String(i)}`, {
        action: commentActions[i],
        installation: { id: 101 },
        repository: { full_name: "acme/app" },
        sender: { login: "coverage[bot]", type: "Bot" },
        issue: {
          number: 42,
          pull_request: { url: "https://api.github.com/repos/acme/app/pulls/42" },
        },
        comment: {
          id: 99001,
          user: { login: "coverage[bot]", type: "Bot" },
          created_at: nowIso,
          updated_at: nowIso,
          body: "<!-- coverage-bot -->\nCoverage: 92%",
          html_url: "https://github.com/acme/app/pull/42#issuecomment-99001",
        },
      });
    }

    expect(watchProc.exited()).toBe(false);

    // Trigger urgent pr.conflicting flush
    await sendSignedWebhook(baseUrl, "pull_request", "del-pr42-conflict", {
      action: "edited",
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sender: { login: "octocat", type: "User" },
      pull_request: {
        number: 42,
        state: "open",
        draft: false,
        merged: false,
        mergeable: false,
        head: { sha: SHA_1, ref: "feat/seam" },
        base: { ref: "main" },
        labels: [],
        updated_at: nowIso,
        html_url: "https://github.com/acme/app/pull/42",
      },
    });

    const watchExitCode = await watchProc.waitForExit(15_000);
    expect(watchExitCode, `watch stderr=${watchProc.stderr()}`).toBe(0);
    const watchLines = watchProc
      .stdout()
      .trim()
      .split("\n")
      .filter((line) => line.length > 0);
    expect(watchLines.length).toBe(1);
    const batch = DigestLineSchema.parse(JSON.parse(watchLines[0] ?? "{}"));
    expect(batch.urgent).toBe(true);
    expect(batch.urgentTriggers).toContain("pr.conflicting");
    expect(batch.droppedCount).toBeGreaterThan(0);
    expect(batch.checksSummary.passedCount).toBeGreaterThanOrEqual(2);
    expect(
      batch.commentSummaries.some(
        (entry) => entry.marker === "coverage-bot" && entry.editCount >= 2,
      ),
    ).toBe(true);

    // 4. Repo scope isolation
    const isolatedProc = spawnWfg([
      "pr",
      "1",
      "ready",
      "--repo",
      "other/secret-repo",
      "--timeout",
      "15s",
      "--json",
    ]);
    const isolatedExitCode = await isolatedProc.waitForExit(15_000);
    expect(isolatedExitCode, `isolated stderr=${isolatedProc.stderr()}`).toBe(6);
    const isolatedLines = isolatedProc
      .stdout()
      .trim()
      .split("\n")
      .filter((line) => line.length > 0);
    expect(isolatedLines.length).toBe(1);
    const isolatedVerdict = VerdictLineSchema.parse(JSON.parse(isolatedLines[0] ?? "{}"));
    expect(isolatedVerdict.verdict).toBe("UNAVAILABLE");
    expect(isolatedVerdict.exitCode).toBe(6);

    // 5. wfg explain --pr 42 --json, wfg pr 42 explain, and wfg pr 42 quiet
    const explainProc = spawnWfg([
      "explain",
      "--repo",
      "acme/app",
      "--pr",
      "42",
      "--json",
    ]);
    const explainExitCode = await explainProc.waitForExit(15_000);
    expect(explainExitCode, `explain stderr=${explainProc.stderr()}`).toBe(0);
    const explainJson = z
      .object({
        repo: z.string(),
        pr: z.object({
          number: z.number().int().positive(),
          evaluatedVerdict: z.string(),
          headSha: z.string(),
        }),
      })
      .parse(JSON.parse(explainProc.stdout().trim()));
    expect(explainJson.repo).toBe("acme/app");
    expect(explainJson.pr.number).toBe(42);
    expect(explainJson.pr.headSha).toBe(SHA_1);

    const prExplainProc = spawnWfg([
      "pr",
      "42",
      "explain",
      "--repo",
      "acme/app",
    ]);
    const prExplainExitCode = await prExplainProc.waitForExit(15_000);
    expect(prExplainExitCode, `pr explain stderr=${prExplainProc.stderr()}`).toBe(0);
    expect(prExplainProc.stdout()).toContain("PR acme/app#42");

    armedHistory = [];
    const quietProc = spawnWfg([
      "pr",
      "42",
      "quiet",
      "--repo",
      "acme/app",
      "--quiet",
      "comments=1s",
      "--timeout",
      "15s",
      "--json",
    ]);
    await waitForArmed((interests) =>
      interests.some(
        (item) => item.repo === "acme/app" && item.waitTarget?.kind === "pr_quiet",
      ),
    );
    await hub.onAlarm(Date.now() + 2_000);
    const quietExitCode = await quietProc.waitForExit(15_000);
    expect(quietExitCode, `quiet stderr=${quietProc.stderr()}`).toBe(0);
    const quietLines = quietProc
      .stdout()
      .trim()
      .split("\n")
      .filter((line) => line.length > 0);
    expect(quietLines.length).toBe(1);
    const quietVerdict = VerdictLineSchema.parse(JSON.parse(quietLines[0] ?? "{}"));
    expect(quietVerdict.verdict).toBe("QUIET");
    expect(quietVerdict.exitCode).toBe(0);
    expect(quietVerdict.target).toBe("pr#42:quiet");

    // 6. Reactive composite expressions end-to-end across Rust CLI -> TS Gateway.
    const compositePrProc = spawnWfg([
      "pr",
      "42",
      'ci green except "Gate: *" and threads resolved',
      "--repo",
      "acme/app",
      "--timeout",
      "15s",
      "--json",
    ]);
    const compositePrExit = await compositePrProc.waitForExit(15_000);
    expect(compositePrExit, `composite pr stderr=${compositePrProc.stderr()}`).toBe(0);
    const compositePrVerdict = VerdictLineSchema.parse(
      JSON.parse(compositePrProc.stdout().trim()),
    );
    expect(compositePrVerdict.verdict).toBe("READY");
    expect(compositePrVerdict.exitCode).toBe(0);

    // Multi-PR shorthand: wfg 'pr 10 merged and pr 11 mergeable'
    await sendSignedWebhook(baseUrl, "pull_request", "del-pr10-open", {
      action: "opened",
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sender: { login: "alice", type: "User" },
      pull_request: {
        number: 10,
        state: "open",
        draft: false,
        merged: false,
        mergeable: true,
        head: { sha: SHA_1 },
        updated_at: new Date().toISOString(),
      },
    });
    await sendSignedWebhook(baseUrl, "pull_request", "del-pr11-open", {
      action: "opened",
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sender: { login: "alice", type: "User" },
      pull_request: {
        number: 11,
        state: "open",
        draft: false,
        merged: false,
        mergeable: true,
        head: { sha: SHA_1 },
        updated_at: new Date().toISOString(),
      },
    });
    armedHistory = [];
    const multiPrProc = spawnWfg([
      "pr 10 merged and pr 11 mergeable",
      "--repo",
      "acme/app",
      "--timeout",
      "15s",
      "--json",
    ]);
    await waitForArmed((interests) =>
      interests.some(
        (item) =>
          item.repo === "acme/app" &&
          item.waitTarget?.kind === "composite" &&
          item.prNumbers?.includes(10) &&
          item.prNumbers?.includes(11),
      ),
    );
    await sendSignedWebhook(baseUrl, "pull_request", "del-pr10-merged", {
      action: "closed",
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sender: { login: "alice", type: "User" },
      pull_request: {
        number: 10,
        state: "closed",
        draft: false,
        merged: true,
        mergeable: true,
        head: { sha: SHA_1 },
        updated_at: new Date().toISOString(),
      },
    });
    const multiPrExit = await multiPrProc.waitForExit(15_000);
    expect(multiPrExit, `multi pr stderr=${multiPrProc.stderr()}`).toBe(0);
    const multiPrVerdict = VerdictLineSchema.parse(JSON.parse(multiPrProc.stdout().trim()));
    expect(multiPrVerdict.verdict).toBe("READY");
    expect(multiPrVerdict.decidedBy).toContain("pr10_merged");
    expect(multiPrVerdict.decidedBy).toContain("pr11_mergeable");

    // Disjunction with decidedBy identifying the winning clause
    armedHistory = [];
    const orProc = spawnWfg([
      "pr",
      "42",
      "ci failed or comment new",
      "--repo",
      "acme/app",
      "--timeout",
      "15s",
      "--json",
    ]);
    await waitForArmed((interests) =>
      interests.some(
        (item) => item.repo === "acme/app" && item.waitTarget?.kind === "composite",
      ),
    );
    await sendSignedWebhook(baseUrl, "issue_comment", "del-or-comment", {
      action: "created",
      installation: { id: 101 },
      repository: { full_name: "acme/app" },
      sender: { login: "bob", type: "User" },
      issue: {
        number: 42,
        pull_request: { url: "https://api.github.com/repos/acme/app/pulls/42" },
      },
      comment: {
        id: 888,
        user: { login: "bob", type: "User" },
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
        body: "ping",
      },
    });
    const orExit = await orProc.waitForExit(15_000);
    expect(orExit, `or stderr=${orProc.stderr()}`).toBe(0);
    const orVerdict = VerdictLineSchema.parse(JSON.parse(orProc.stdout().trim()));
    expect(orVerdict.verdict).toBe("READY");
    expect(orVerdict.decidedBy).toEqual(["pr42_comment_new"]);
  }, 120_000);

  it("supports detached waits, idempotency, fenced pull inbox lease expiry, --ack, and quota 429 cross-process", async () => {
    const keyStore = new InMemoryMachineKeyStore();
    const registry = new RepoInstallationRegistry();
    registry.record("acme/widget", 101);
    const destStore = new InMemoryWakeupDestinationStore(8);
    let clockMs = Date.UTC(2027, 0, 1, 18, 0, 0);

    const hub = new LocalGatewayHub(registry, {
      nowMs: () => clockMs,
      maxActiveDetachedWaitsPerOwner: 5,
      wakeupDestinations: destStore,
    });

    const minted = await mintMachineKey({
      ownerUserId: 42,
      ownerLogin: "seam-user",
      allowedRepos: ["acme/widget"],
      allowedInstallations: [101],
      label: "detached-seam",
      nowIso: new Date(clockMs).toISOString(),
    });
    await keyStore.put(minted.record);

    const handler = createGatewayHandler({
      webhookSecret: WEBHOOK_SECRET,
      keyStore,
      installationRegistry: registry,
      wakeupDestinations: destStore,
      nowMs: () => clockMs,
      dispatchWebhook: async (repo, record, ts) => {
        const { outcome } = await hub.ingestWebhook(repo, record, ts);
        return {
          seq: outcome.appendResult.event.seq,
          cursor: outcome.appendResult.cursor,
          deduplicated: outcome.appendResult.deduplicated,
        };
      },
      queryRepoState: async (repo, target, ts, explain) =>
        hub.queryState(repo, target, ts, explain),
      handleWebSocketUpgrade: async () => new Response(null, { status: 426 }),
      registerDetachedWait: (input, ts) => hub.core.registerDetachedWait(input, ts),
      listDetachedWaits: async (ownerUserId, repo, status, ts) =>
        hub.core.listDetachedWaits(ownerUserId, repo, status, ts),
      cancelDetachedWait: (ownerUserId, repo, waitId, ts) =>
        hub.core.cancelDetachedWait(ownerUserId, repo, waitId, ts),
      listInboxItems: async (ownerUserId, repo, includeAcked, ts) =>
        hub.core.listInboxItems(ownerUserId, repo, includeAcked, ts),
      claimInboxItems: async (input, ts) => hub.core.claimInboxItems(input, ts),
      ackInboxItem: async (input, ts) => hub.core.ackInboxItem(input, ts),
    });

    const detachedServer = createServer(async (req, res) => {
      try {
        const addr = detachedServer.address();
        const port = addr !== null && typeof addr !== "string" ? addr.port : 80;
        const rawUrl = `http://127.0.0.1:${String(port)}${req.url ?? "/"}`;
        const method = req.method ?? "GET";
        const body =
          method === "GET" || method === "HEAD"
            ? undefined
            : await readNodeRequestBody(req);
        const init: RequestInit = {
          method,
          headers: toWebHeaders(req),
          ...(body !== undefined && body.byteLength > 0
            ? { body: new Uint8Array(body) }
            : {}),
        };
        const webResp = await handler(new Request(rawUrl, init));
        await writeWebResponse(res, webResp);
      } catch (error: unknown) {
        res.statusCode = 500;
        res.end(error instanceof Error ? error.message : "internal error");
      }
    });

    await new Promise<void>((resolveReady) => {
      detachedServer.listen(0, "127.0.0.1", () => resolveReady());
    });
    const addr = detachedServer.address();
    if (addr === null || typeof addr === "string") {
      throw new Error("Expected TCP address for detached seam server");
    }
    const detachedUrl = `http://127.0.0.1:${String(addr.port)}`;

    const runCli = (args: readonly string[]): Promise<{ readonly status: number | null; readonly stdout: string; readonly stderr: string }> => {
      const env: NodeJS.ProcessEnv = {
        ...childEnv,
        WFG_API_KEY: minted.token,
        WFG_GATEWAY_URL: detachedUrl,
      };
      return runWfgAsync(wfgBin, args, env);
    };

    try {
      // 1. Register detached wait and exit with zero WebSockets.
      const reg1 = await runCli([
        "pr",
        "42",
        "ready",
        "--repo",
        "acme/widget",
        "--detach",
        "--intent-id",
        "seam-intent-1",
        "--label",
        "pr42",
        "--json",
      ]);
      expect(reg1.status, `reg1 stderr=${reg1.stderr}`).toBe(0);
      const reg1Body = z
        .object({
          wait: z.object({ waitId: z.string(), status: z.string() }),
          deduplicated: z.boolean(),
        })
        .parse(JSON.parse(reg1.stdout.trim()));
      expect(reg1Body.deduplicated).toBe(false);
      expect(reg1Body.wait.status).toBe("active");

      // 2. Retry with same clientIntentId -> deduplicated: true, same waitId.
      const reg2 = await runCli([
        "pr",
        "42",
        "ready",
        "--repo",
        "acme/widget",
        "--detach",
        "--intent-id",
        "seam-intent-1",
        "--json",
      ]);
      expect(reg2.status, `reg2 stderr=${reg2.stderr}`).toBe(0);
      const reg2Body = z
        .object({
          wait: z.object({ waitId: z.string() }),
          deduplicated: z.boolean(),
        })
        .parse(JSON.parse(reg2.stdout.trim()));
      expect(reg2Body.deduplicated).toBe(true);
      expect(reg2Body.wait.waitId).toBe(reg1Body.wait.waitId);

      // 3. `wfg waits list` lists the active wait.
      const listRes = await runCli(["waits", "list", "--repo", "acme/widget", "--json"]);
      expect(listRes.status, `list stderr=${listRes.stderr}`).toBe(0);
      const listBody = z
        .object({ waits: z.array(z.object({ waitId: z.string(), status: z.string() })) })
        .parse(JSON.parse(listRes.stdout.trim()));
      expect(listBody.waits.some((w) => w.waitId === reg1Body.wait.waitId && w.status === "active")).toBe(true);

      // 4. Deliver signed GitHub webhooks while NO CLI process is connected.
      const isoNow = new Date(clockMs).toISOString();
      await sendSignedWebhook(detachedUrl, "pull_request", "dw-pr-open", {
        action: "opened",
        installation: { id: 101 },
        repository: { full_name: "acme/widget" },
        sender: { login: "alice", type: "User" },
        pull_request: {
          number: 42,
          state: "open",
          draft: false,
          merged: false,
          mergeable: true,
          mergeable_state: "clean",
          head: { sha: SHA_1, ref: "feat/42" },
          base: { ref: "main" },
          labels: [],
          updated_at: isoNow,
          html_url: "https://github.com/acme/widget/pull/42",
        },
      });
      await sendSignedWebhook(detachedUrl, "check_run", "dw-check-ok", {
        action: "completed",
        installation: { id: 101 },
        repository: { full_name: "acme/widget" },
        sender: { login: "ci-bot", type: "Bot" },
        check_run: {
          id: 5001,
          name: "build",
          status: "completed",
          conclusion: "success",
          head_sha: SHA_1,
          html_url: "https://github.com/acme/widget/runs/5001",
          pull_requests: [{ number: 42 }],
          completed_at: isoNow,
        },
      });
      await sendSignedWebhook(detachedUrl, "status", "dw-status-ok", {
        installation: { id: 101 },
        repository: { full_name: "acme/widget" },
        sender: { login: "ci-bot", type: "Bot" },
        sha: SHA_1,
        context: "ci/lint",
        state: "success",
        target_url: "https://github.com/acme/widget/status/1",
        updated_at: isoNow,
      });

      // 5. Claim item with worker-1 -> leaseGeneration 1.
      const claim1 = await runCli([
        "inbox",
        "claim",
        "--repo",
        "acme/widget",
        "--consumer",
        "worker-1",
        "--lease",
        "15s",
        "--json",
      ]);
      expect(claim1.status, `claim1 stderr=${claim1.stderr}`).toBe(0);
      const claim1Body = z
        .object({
          items: z.array(
            z.object({
              inboxId: z.string(),
              leaseGeneration: z.number().int(),
              verdict: z.object({ verdict: z.string() }),
            }),
          ),
        })
        .parse(JSON.parse(claim1.stdout.trim()));
      expect(claim1Body.items).toHaveLength(1);
      const inboxId = claim1Body.items[0]?.inboxId ?? "";
      expect(claim1Body.items[0]?.leaseGeneration).toBe(1);
      expect(claim1Body.items[0]?.verdict.verdict).toBe("READY");

      // 6. Competing consumer while lease active -> exit 4 (empty).
      const claimBusy = await runCli([
        "inbox",
        "claim",
        "--repo",
        "acme/widget",
        "--consumer",
        "worker-2",
        "--json",
      ]);
      expect(claimBusy.status).toBe(4);

      // 7. Advance clock past 15s lease expiry -> worker-2 claims gen 2.
      clockMs += 16_000;
      const claim2 = await runCli([
        "inbox",
        "claim",
        "--repo",
        "acme/widget",
        "--consumer",
        "worker-2",
        "--lease",
        "60s",
        "--json",
      ]);
      expect(claim2.status, `claim2 stderr=${claim2.stderr}`).toBe(0);
      const claim2Body = z
        .object({ items: z.array(z.object({ leaseGeneration: z.number().int() })) })
        .parse(JSON.parse(claim2.stdout.trim()));
      expect(claim2Body.items[0]?.leaseGeneration).toBe(2);

      // 8. Stale worker-1 ack with gen 1 -> exit 3 (lease_generation_mismatch).
      const staleAck = await runCli([
        "inbox",
        "ack",
        inboxId,
        "--repo",
        "acme/widget",
        "--generation",
        "1",
        "--json",
      ]);
      expect(staleAck.status).toBe(3);
      expect(staleAck.stdout).toContain("lease_generation_mismatch");

      // 9. Active worker-2 ack with gen 2 -> exit 0.
      const validAck = await runCli([
        "inbox",
        "ack",
        inboxId,
        "--repo",
        "acme/widget",
        "--generation",
        "2",
        "--json",
      ]);
      expect(validAck.status, `validAck stderr=${validAck.stderr}`).toBe(0);

      // 10. --ack end-to-end: register another wait, complete via immediate evaluation, claim --ack.
      const regAck = await runCli([
        "pr",
        "42",
        "ready",
        "--repo",
        "acme/widget",
        "--detach",
        "--intent-id",
        "seam-ack-flag",
        "--json",
      ]);
      expect(regAck.status, `regAck stderr=${regAck.stderr}`).toBe(0);
      const claimAck = await runCli([
        "inbox",
        "claim",
        "--repo",
        "acme/widget",
        "--ack",
        "--json",
      ]);
      expect(claimAck.status, `claimAck stderr=${claimAck.stderr}`).toBe(0);
      const claimAckBody = z
        .object({ acked: z.boolean(), claimed: z.number().int() })
        .parse(JSON.parse(claimAck.stdout.trim()));
      expect(claimAckBody.acked).toBe(true);
      expect(claimAckBody.claimed).toBe(1);
      const afterAck = await runCli(["inbox", "claim", "--repo", "acme/widget", "--json"]);
      expect(afterAck.status).toBe(4);

      // 11. Quota enforcement: 5 active waits succeed, 6th exits 3 with detached_wait_quota_exceeded.
      for (let prNum = 100; prNum < 105; prNum += 1) {
        const res = await runCli([
          "pr",
          String(prNum),
          "ready",
          "--repo",
          "acme/widget",
          "--detach",
          "--json",
        ]);
        expect(res.status, `pr ${String(prNum)} stderr=${res.stderr}`).toBe(0);
      }
      const quotaRes = await runCli([
        "pr",
        "105",
        "ready",
        "--repo",
        "acme/widget",
        "--detach",
        "--json",
      ]);
      expect(quotaRes.status).toBe(3);
      expect(quotaRes.stdout).toContain("detached_wait_quota_exceeded");
    } finally {
      await new Promise<void>((resolveClosed) => {
        detachedServer.close(() => resolveClosed());
      });
    }
  }, 60_000);
});

function runWfgAsync(
  bin: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
): Promise<{ readonly status: number | null; readonly stdout: string; readonly stderr: string }> {
  return new Promise((resolveDone, rejectDone) => {
    const child = spawn(bin, [...args], {
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout?.setEncoding("utf8");
    child.stderr?.setEncoding("utf8");
    child.stdout?.on("data", (chunk: string) => {
      stdout += chunk;
    });
    child.stderr?.on("data", (chunk: string) => {
      stderr += chunk;
    });
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      rejectDone(new Error(`wfg timed out: ${args.join(" ")}`));
    }, 15_000);
    child.once("error", (err) => {
      clearTimeout(timer);
      rejectDone(err);
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      resolveDone({ status: code, stdout, stderr });
    });
  });
}
