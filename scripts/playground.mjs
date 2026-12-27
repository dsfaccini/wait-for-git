#!/usr/bin/env node
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, "..");

const DEFAULT_GATEWAY_PORT = 18787;
const DEFAULT_SITE_PORT = 18788;
const DEFAULT_MOCK_PORT = 19418;
const MAX_BODY_BYTES = 64 * 1024;
const MAX_EVENT_LOG = 200;
const MAX_DEVICE_SESSIONS = 100;
const MAX_OAUTH_TOKENS = 100;
const MAX_CHECK_RUN_KEYS = 500;
const MAX_REPOS = 200;
const REPO_SLUG_REGEX = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SHA_REGEX = /^[0-9a-fA-F]{7,64}$/;
const CURSOR_REGEX = /^seq_\d+$/;

const SECURITY_HEADERS = Object.freeze({
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
});

const CSP_HEADER =
  "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'self'; frame-ancestors 'none'";

const MOCK_USERS = Object.freeze({
  alice: Object.freeze({ id: 101, login: "alice", installationId: 1001 }),
  bob: Object.freeze({ id: 102, login: "bob", installationId: 1001 }),
});

function printHelp() {
  process.stdout.write(`wait-for-git local workerd playground

Usage:
  node scripts/playground.mjs [options]

Options:
  --gateway-port <port>   Gateway Worker port (default: ${DEFAULT_GATEWAY_PORT}, 0 = free port)
  --site-port <port>      Site/Console Worker port (default: ${DEFAULT_SITE_PORT}, 0 = free port)
  --mock-port <port>      Mock GitHub + Dashboard port (default: ${DEFAULT_MOCK_PORT}, 0 = free port)
  --smoke-test            Run automated E2E smoke test on ephemeral ports and exit
  --help                  Show this help text
`);
}

function parsePortValue(raw, flagName) {
  if (raw === undefined || !/^\d+$/.test(raw)) {
    throw new Error(`${flagName} requires an integer port between 0 and 65535`);
  }
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 0 || value > 65535) {
    throw new Error(`${flagName} requires an integer port between 0 and 65535`);
  }
  return value;
}

function parseArgs(argv) {
  let gatewayPort = null;
  let sitePort = null;
  let mockPort = null;
  let smokeTest = false;
  let help = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      help = true;
    } else if (arg === "--smoke-test") {
      smokeTest = true;
    } else if (arg === "--gateway-port") {
      gatewayPort = parsePortValue(argv[i + 1], "--gateway-port");
      i += 1;
    } else if (arg.startsWith("--gateway-port=")) {
      gatewayPort = parsePortValue(arg.slice("--gateway-port=".length), "--gateway-port");
    } else if (arg === "--site-port") {
      sitePort = parsePortValue(argv[i + 1], "--site-port");
      i += 1;
    } else if (arg.startsWith("--site-port=")) {
      sitePort = parsePortValue(arg.slice("--site-port=".length), "--site-port");
    } else if (arg === "--mock-port") {
      mockPort = parsePortValue(argv[i + 1], "--mock-port");
      i += 1;
    } else if (arg.startsWith("--mock-port=")) {
      mockPort = parsePortValue(arg.slice("--mock-port=".length), "--mock-port");
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  const resolvedGatewayPort = gatewayPort ?? (smokeTest ? 0 : DEFAULT_GATEWAY_PORT);
  const resolvedSitePort = sitePort ?? (smokeTest ? 0 : DEFAULT_SITE_PORT);
  const resolvedMockPort = mockPort ?? (smokeTest ? 0 : DEFAULT_MOCK_PORT);

  const explicitPorts = [
    ["--gateway-port", resolvedGatewayPort],
    ["--site-port", resolvedSitePort],
    ["--mock-port", resolvedMockPort],
  ].filter(([, value]) => value !== 0);

  const seen = new Map();
  for (const [flagName, value] of explicitPorts) {
    const priorFlag = seen.get(value);
    if (priorFlag !== undefined) {
      throw new Error(`Port conflict: ${priorFlag} and ${flagName} both use port ${value}`);
    }
    seen.set(value, flagName);
  }

  return {
    help,
    smokeTest,
    gatewayPort: resolvedGatewayPort,
    sitePort: resolvedSitePort,
    mockPort: resolvedMockPort,
  };
}

function getFreePort(reservedPorts = new Set()) {
  return new Promise((resolve, reject) => {
    const attempt = () => {
      const server = net.createServer();
      server.unref();
      server.on("error", reject);
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address();
        if (addr === null || typeof addr === "string") {
          server.close(() => reject(new Error("Failed to resolve ephemeral port")));
          return;
        }
        const port = addr.port;
        server.close((err) => {
          if (err) {
            reject(err);
            return;
          }
          if (reservedPorts.has(port)) {
            attempt();
            return;
          }
          reservedPorts.add(port);
          resolve(port);
        });
      });
    };
    attempt();
  });
}

async function resolvePort(requestedPort, reservedPorts) {
  if (requestedPort === 0) {
    return getFreePort(reservedPorts);
  }
  return requestedPort;
}

function createLoopbackEnv() {
  const env = { ...process.env };
  for (const key of [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "NODE_USE_ENV_PROXY",
  ]) {
    delete env[key];
  }
  env.CHOKIDAR_USEPOLLING = "1";
  env.CHOKIDAR_INTERVAL = "2000";
  env.WRANGLER_SEND_METRICS = "false";
  env.NO_PROXY = "127.0.0.1,localhost";
  env.no_proxy = "127.0.0.1,localhost";
  return env;
}

function loopbackRequest({
  port,
  path: reqPath,
  method = "GET",
  headers = {},
  body = null,
  timeoutMs = 15000,
}) {
  return new Promise((resolve, reject) => {
    const reqHeaders = { ...headers };
    let payloadBuffer = null;
    if (body !== null) {
      payloadBuffer = Buffer.isBuffer(body) ? body : Buffer.from(body, "utf8");
      if (reqHeaders["Content-Length"] === undefined) {
        reqHeaders["Content-Length"] = String(payloadBuffer.byteLength);
      }
    }

    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        path: reqPath,
        method,
        headers: reqHeaders,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );

    req.on("timeout", () => {
      req.destroy(
        new Error(`Loopback request timed out: ${method} http://127.0.0.1:${port}${reqPath}`),
      );
    });
    req.on("error", reject);

    if (payloadBuffer !== null) {
      req.write(payloadBuffer);
    }
    req.end();
  });
}

async function waitForHttpReady(port, checkPath, proc, timeoutMs = 60000) {
  const deadline = Date.now() + timeoutMs;
  let lastError = "not ready yet";
  while (Date.now() < deadline) {
    if (proc.exited) {
      throw new Error(
        `${proc.label} exited prematurely (code=${String(proc.exitCode)}, signal=${String(proc.exitSignal)})`,
      );
    }
    if (proc.spawnError !== null) {
      throw new Error(`${proc.label} failed to spawn: ${proc.spawnError.message}`);
    }
    try {
      const res = await loopbackRequest({ port, path: checkPath, timeoutMs: 2000 });
      if (res.status === 200) {
        return;
      }
      lastError = `status ${res.status}`;
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    await new Promise((r) => setTimeout(r, 350));
  }
  throw new Error(
    `${proc.label} on http://127.0.0.1:${port}${checkPath} did not become ready: ${lastError}`,
  );
}

function randomUserCode() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.randomBytes(8);
  let out = "";
  for (let i = 0; i < 8; i += 1) {
    if (i === 4) {
      out += "-";
    }
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

function randomSha() {
  return crypto.randomBytes(20).toString("hex");
}

function sendResponse(
  res,
  status,
  contentType,
  body,
  includeCsp = false,
  extraHeaders = {},
  method = "GET",
) {
  const headers = {
    ...SECURITY_HEADERS,
    "Content-Type": contentType,
    "Content-Length": String(Buffer.byteLength(body, "utf8")),
    ...extraHeaders,
  };
  if (includeCsp) {
    headers["Content-Security-Policy"] = CSP_HEADER;
  }
  res.writeHead(status, headers);
  if (method === "HEAD") {
    res.end();
    return;
  }
  res.end(body);
}

function sendJson(res, status, payload, extraHeaders = {}, method = "GET") {
  sendResponse(
    res,
    status,
    "application/json; charset=utf-8",
    JSON.stringify(payload),
    false,
    extraHeaders,
    method,
  );
}

function makeHttpError(statusCode, message) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
}

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function getMediaType(contentTypeHeader) {
  if (typeof contentTypeHeader !== "string") {
    return "";
  }
  return contentTypeHeader.split(";", 1)[0].trim().toLowerCase();
}

function readBoundedBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const contentLength = req.headers["content-length"];
    if (contentLength !== undefined) {
      const parsed = Number(contentLength);
      if (Number.isFinite(parsed) && parsed > maxBytes) {
        req.resume();
        reject(makeHttpError(413, "Payload too large"));
        return;
      }
    }

    const chunks = [];
    let total = 0;
    let settled = false;

    const cleanup = () => {
      req.removeListener("data", onData);
      req.removeListener("end", onEnd);
      req.removeListener("error", onError);
      req.removeListener("aborted", onAborted);
    };

    const fail = (err) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      reject(err);
    };

    const onData = (chunk) => {
      if (settled) {
        return;
      }
      total += chunk.byteLength;
      if (total > maxBytes) {
        req.resume();
        fail(makeHttpError(413, "Payload too large"));
        return;
      }
      chunks.push(chunk);
    };

    const onEnd = () => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      resolve(Buffer.concat(chunks).toString("utf8"));
    };

    const onError = (err) => fail(err);
    const onAborted = () => fail(makeHttpError(400, "Request aborted"));

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
  });
}

function parseJsonObjectStrict(raw) {
  if (raw.trim().length === 0) {
    return {};
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    if (err instanceof SyntaxError) {
      throw makeHttpError(400, "invalid_json");
    }
    throw err;
  }
  if (!isPlainObject(parsed)) {
    throw makeHttpError(400, "invalid_json_object");
  }
  return parsed;
}

function parseBodyFlexible(raw, contentType) {
  const media = getMediaType(contentType);
  if (media === "application/x-www-form-urlencoded") {
    const params = new URLSearchParams(raw);
    const out = Object.create(null);
    for (const [k, v] of params.entries()) {
      out[k] = v;
    }
    return out;
  }
  return parseJsonObjectStrict(raw);
}

function isAllowedHostHeader(req, mockPort) {
  const host = req.headers.host;
  if (typeof host !== "string") {
    return false;
  }
  return host === `127.0.0.1:${mockPort}` || host === `localhost:${mockPort}`;
}

function isAllowedSecFetchSite(req) {
  const site = req.headers["sec-fetch-site"];
  if (site === undefined) {
    return true;
  }
  return site === "same-origin" || site === "none";
}

function isAllowedOriginHeader(req, mockPort) {
  const origin = req.headers.origin;
  if (origin === undefined) {
    return true;
  }
  return origin === `http://127.0.0.1:${mockPort}` || origin === `http://localhost:${mockPort}`;
}

function parsePaginationParams(searchParams) {
  const rawPage = searchParams.get("page");
  const rawPerPage = searchParams.get("per_page");
  const pageNum = rawPage !== null && /^\d+$/.test(rawPage) ? Number(rawPage) : 1;
  const perPageNum = rawPerPage !== null && /^\d+$/.test(rawPerPage) ? Number(rawPerPage) : 100;
  const page = Math.max(1, pageNum);
  const perPage = Math.min(100, Math.max(1, perPageNum));
  return { page, perPage };
}

function buildNextLinkHeader(pathname, page, perPage, totalCount, mockPort) {
  if (page * perPage >= totalCount) {
    return undefined;
  }
  const nextUrl = `http://127.0.0.1:${mockPort}${pathname}?per_page=${perPage}&page=${page + 1}`;
  return `<${nextUrl}>; rel="next"`;
}

function pruneMapCap(map, maxEntries) {
  while (map.size > maxEntries) {
    const oldestKey = map.keys().next().value;
    if (oldestKey === undefined) {
      break;
    }
    map.delete(oldestKey);
  }
}

function pruneDeviceSessions(state) {
  const now = Date.now();
  for (const [key, session] of state.deviceSessions.entries()) {
    if (now >= session.expiresAtMs || session.status === "expired") {
      state.deviceSessions.delete(key);
    }
  }
  pruneMapCap(state.deviceSessions, MAX_DEVICE_SESSIONS);
}

function buildDashboardHtml(config) {
  const oauthCmd = `WFG_GITHUB_OAUTH_BASE_URL=http://127.0.0.1:${config.mockPort} wfg setup --gateway-url http://127.0.0.1:${config.gatewayPort}`;
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>wait-for-git Local Playground</title>
    <link rel="stylesheet" href="/playground.css" />
    <script src="/playground.js" defer></script>
  </head>
  <body>
    <header class="topbar">
      <div>
        <h1>wait-for-git Local Playground</h1>
        <p class="subtitle">Mock GitHub OAuth, REST, signed webhooks, and live RepoHub delivery log</p>
      </div>
      <nav class="quick-links" aria-label="Local service links">
        <a id="link-site" href="http://localhost:${config.sitePort}/" target="_blank" rel="noopener noreferrer">Local Site</a>
        <a id="link-console" href="http://localhost:${config.sitePort}/console/" target="_blank" rel="noopener noreferrer">Console</a>
        <a id="link-health" href="http://localhost:${config.gatewayPort}/healthz" target="_blank" rel="noopener noreferrer">Gateway /healthz</a>
      </nav>
    </header>

    <main class="container">
      <section class="panel" aria-labelledby="device-heading">
        <div class="panel-header">
          <h2 id="device-heading">Pending Device Flow Approvals</h2>
          <label class="toggle">
            <input id="auto-approve-toggle" type="checkbox" checked />
            <span>Auto-approve Device Flow on poll #2</span>
          </label>
        </div>
        <div id="device-list" class="stack"></div>
      </section>

      <section class="panel" aria-labelledby="quickstart-heading">
        <h2 id="quickstart-heading">Terminal Quickstart</h2>
        <pre><code id="quickstart-commands">${oauthCmd}
wfg pr 42 ready --repo acme/demo --json
wfg watch --repo acme/demo --window 1m --urgent-on pull_request.closed --json
wfg issue 77 --on closed --repo acme/demo --json</code></pre>
      </section>

      <section class="panel" aria-labelledby="scenarios-heading">
        <h2 id="scenarios-heading">Webhook Scenario Controls</h2>
        <div class="controls-grid">
          <div>
            <label for="target-repo">Repository</label>
            <input id="target-repo" type="text" value="${config.defaultRepo}" autocomplete="off" spellcheck="false" />
          </div>
          <div>
            <label for="target-pr">PR Number</label>
            <input id="target-pr" type="number" min="1" value="${String(config.defaultPrNumber)}" />
          </div>
          <div>
            <label for="target-sha">Head SHA</label>
            <div class="sha-row">
              <input id="target-sha" type="text" value="${config.defaultHeadSha}" autocomplete="off" spellcheck="false" />
              <button id="randomize-sha-btn" type="button" class="btn">New SHA</button>
            </div>
          </div>
        </div>
        <p id="scenario-status" class="status-line" aria-live="polite"></p>
        <div class="scenario-grid">
          <button type="button" class="btn btn-primary" data-scenario="pr_open">Open PR #42 (clean)</button>
          <button type="button" class="btn" data-scenario="ci_start">Start CI Check (in_progress)</button>
          <button type="button" class="btn btn-ok" data-scenario="ci_pass">Pass CI Check (success -&gt; READY)</button>
          <button type="button" class="btn btn-warn" data-scenario="ci_fail">Fail CI Check (failure -&gt; CI_FAILED)</button>
          <button type="button" class="btn" data-scenario="thread_open">Open Unresolved Review Thread</button>
          <button type="button" class="btn" data-scenario="thread_resolve">Resolve Review Thread</button>
          <button type="button" class="btn" data-scenario="bot_comment">Post Bot Comment &lt;!-- preview-ready --&gt;</button>
          <button type="button" class="btn" data-scenario="pr_push">Push New Commit (Supersede Head SHA)</button>
          <button type="button" class="btn" data-scenario="watch_storm">Emit 18-Event Matrix + Bot Edit Storm</button>
          <button type="button" class="btn" data-scenario="pr_merge">Close PR #42 (Merged)</button>
          <button type="button" class="btn" data-scenario="issue_open_label">Open &amp; Label Issue #77</button>
          <button type="button" class="btn" data-scenario="issue_close">Close Issue #77</button>
          <button type="button" class="btn" data-scenario="release_publish">Publish Release v1.0.0</button>
        </div>
      </section>

      <section class="panel" aria-labelledby="log-heading">
        <div class="panel-header">
          <h2 id="log-heading">Live Event Delivery Log</h2>
          <button id="refresh-btn" type="button" class="btn">Refresh</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Event</th>
                <th>Delivery ID</th>
                <th>Repo</th>
                <th>Status</th>
                <th>Cursor</th>
              </tr>
            </thead>
            <tbody id="delivery-log-body"></tbody>
          </table>
        </div>
      </section>
    </main>
  </body>
</html>
`;
}

const PLAYGROUND_CSS = `:root {
  color-scheme: light dark;
  --bg: #f6f8fa;
  --surface: #ffffff;
  --border: #d0d7de;
  --text: #1f2328;
  --muted: #59636e;
  --accent: #0969da;
  --ok-bg: #dafbe1;
  --ok-text: #116329;
  --warn-bg: #fff8c5;
  --warn-text: #6f4c00;
  --err-bg: #ffebe9;
  --err-text: #a40e26;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}

@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d1117;
    --surface: #161b22;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #9198a1;
    --accent: #58a6ff;
    --ok-bg: #0f2d1a;
    --ok-text: #7ee787;
    --warn-bg: #322400;
    --warn-text: #e3b341;
    --err-bg: #3d1114;
    --err-text: #ff9b96;
  }
}

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}

.topbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
  padding: 1rem 1.5rem;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
}

.topbar h1 {
  margin: 0;
  font-size: 1.25rem;
}

.subtitle {
  margin: 0.2rem 0 0;
  color: var(--muted);
  font-size: 0.9rem;
}

.quick-links {
  display: flex;
  flex-wrap: wrap;
  gap: 0.85rem;
}

.quick-links a {
  color: var(--accent);
  text-decoration: none;
  font-weight: 600;
  font-size: 0.9rem;
}

.quick-links a:hover {
  text-decoration: underline;
}

.container {
  max-width: 1080px;
  margin: 1.5rem auto;
  padding: 0 1.25rem 2.5rem;
  display: grid;
  gap: 1.25rem;
}

.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1rem 1.25rem;
}

.panel h2 {
  margin: 0 0 0.75rem;
  font-size: 1.05rem;
}

.panel-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 0.75rem;
  margin-bottom: 0.75rem;
}

.panel-header h2 {
  margin: 0;
}

.toggle {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  font-size: 0.9rem;
  cursor: pointer;
}

pre {
  margin: 0;
  padding: 0.85rem 1rem;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--bg);
  overflow-x: auto;
  font-family: var(--mono);
  font-size: 0.86rem;
}

.controls-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 0.85rem;
  margin-bottom: 0.75rem;
}

label {
  display: block;
  font-size: 0.85rem;
  font-weight: 600;
  margin-bottom: 0.25rem;
}

input[type="text"],
input[type="number"] {
  width: 100%;
  padding: 0.45rem 0.6rem;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--bg);
  color: var(--text);
  font-family: var(--mono);
  font-size: 0.86rem;
}

.sha-row {
  display: flex;
  gap: 0.5rem;
}

.scenario-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 0.6rem;
  margin-top: 0.75rem;
}

.btn {
  padding: 0.48rem 0.8rem;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--bg);
  color: var(--text);
  font-weight: 600;
  font-size: 0.86rem;
  cursor: pointer;
  white-space: nowrap;
}

.btn:hover {
  border-color: var(--accent);
}

.btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

.btn-primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #ffffff;
}

@media (prefers-color-scheme: dark) {
  .btn-primary {
    color: #0d1117;
  }
}

.btn-ok {
  background: var(--ok-bg);
  color: var(--ok-text);
}

.btn-warn {
  background: var(--warn-bg);
  color: var(--warn-text);
}

.btn-danger {
  background: var(--err-bg);
  color: var(--err-text);
}

.status-line {
  min-height: 1.3rem;
  margin: 0.35rem 0;
  font-size: 0.88rem;
  color: var(--muted);
}

.stack {
  display: grid;
  gap: 0.6rem;
}

.device-row {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 0.75rem;
  padding: 0.65rem 0.8rem;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--bg);
}

.device-meta {
  font-family: var(--mono);
  font-size: 0.86rem;
}

.device-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 0.45rem;
}

.muted {
  color: var(--muted);
  font-size: 0.88rem;
  margin: 0;
}

.table-wrap {
  overflow-x: auto;
}

table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.85rem;
  font-family: var(--mono);
}

th,
td {
  text-align: left;
  padding: 0.45rem 0.6rem;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}

th {
  font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
  font-weight: 600;
  color: var(--muted);
}
`;

const PLAYGROUND_JS = `(() => {
  "use strict";

  const statusEl = document.getElementById("scenario-status");
  const deviceListEl = document.getElementById("device-list");
  const logBodyEl = document.getElementById("delivery-log-body");
  const autoApproveToggle = document.getElementById("auto-approve-toggle");
  const repoInput = document.getElementById("target-repo");
  const prInput = document.getElementById("target-pr");
  const shaInput = document.getElementById("target-sha");
  const refreshBtn = document.getElementById("refresh-btn");
  const randomShaBtn = document.getElementById("randomize-sha-btn");

  function setStatus(message) {
    if (statusEl) {
      statusEl.textContent = message;
    }
  }

  function makeRandomHexSha() {
    const bytes = new Uint8Array(20);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  async function apiJson(url, options) {
    const res = await fetch(url, options);
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || ("HTTP " + res.status));
    }
    return data;
  }

  function renderDevices(devices) {
    if (!deviceListEl) {
      return;
    }
    deviceListEl.textContent = "";
    if (!devices || devices.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No Device Flow sessions yet. Run wfg setup with WFG_GITHUB_OAUTH_BASE_URL from the quickstart below.";
      deviceListEl.appendChild(empty);
      return;
    }

    for (const dev of devices) {
      const row = document.createElement("div");
      row.className = "device-row";

      const meta = document.createElement("div");
      meta.className = "device-meta";
      const approvedPart = dev.approvedAs ? (" as " + dev.approvedAs) : "";
      meta.textContent = dev.userCode + "  |  " + dev.status + approvedPart + "  |  polls: " + dev.pollCount;
      row.appendChild(meta);

      if (dev.status === "pending") {
        const actions = document.createElement("div");
        actions.className = "device-actions";

        const approveAlice = document.createElement("button");
        approveAlice.type = "button";
        approveAlice.className = "btn btn-ok";
        approveAlice.textContent = "Approve as alice";
        approveAlice.addEventListener("click", () => handleDeviceAction(dev.userCode, "approve", "alice"));

        const approveBob = document.createElement("button");
        approveBob.type = "button";
        approveBob.className = "btn btn-primary";
        approveBob.textContent = "Approve as bob";
        approveBob.addEventListener("click", () => handleDeviceAction(dev.userCode, "approve", "bob"));

        const denyBtn = document.createElement("button");
        denyBtn.type = "button";
        denyBtn.className = "btn btn-danger";
        denyBtn.textContent = "Deny";
        denyBtn.addEventListener("click", () => handleDeviceAction(dev.userCode, "deny", null));

        actions.appendChild(approveAlice);
        actions.appendChild(approveBob);
        actions.appendChild(denyBtn);
        row.appendChild(actions);
      }

      deviceListEl.appendChild(row);
    }
  }

  function renderDeliveryLog(deliveries) {
    if (!logBodyEl) {
      return;
    }
    logBodyEl.textContent = "";
    if (!deliveries || deliveries.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "muted";
      td.textContent = "No webhook deliveries recorded yet.";
      tr.appendChild(td);
      logBodyEl.appendChild(tr);
      return;
    }

    for (const entry of deliveries) {
      const tr = document.createElement("tr");
      const fields = [
        entry.timestamp,
        entry.event,
        entry.deliveryId,
        entry.repo,
        String(entry.gatewayStatus),
        entry.cursor || "-",
      ];
      for (const value of fields) {
        const td = document.createElement("td");
        td.textContent = value;
        tr.appendChild(td);
      }
      logBodyEl.appendChild(tr);
    }
  }

  async function refreshState() {
    try {
      const state = await apiJson("/_sim/state");
      if (autoApproveToggle) {
        autoApproveToggle.checked = Boolean(state.config.autoApprove);
      }
      renderDevices(state.deviceCodes);
      renderDeliveryLog(state.deliveries);
    } catch (err) {
      setStatus("Failed to refresh state: " + (err instanceof Error ? err.message : String(err)));
    }
  }

  async function handleDeviceAction(userCode, action, user) {
    try {
      await apiJson("/login/device/approve", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ userCode, action, user }),
      });
      setStatus("Device code " + userCode + " updated (" + action + (user ? " as " + user : "") + ").");
      await refreshState();
    } catch (err) {
      setStatus("Device action failed: " + (err instanceof Error ? err.message : String(err)));
    }
  }

  async function runScenario(scenario) {
    const repo = repoInput ? repoInput.value.trim() : "acme/demo";
    const prNumber = prInput ? Number(prInput.value) : 42;
    const headSha = shaInput ? shaInput.value.trim() : "";
    setStatus("Running scenario: " + scenario + "...");
    try {
      const result = await apiJson("/_sim/scenario", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario, repo, prNumber, headSha }),
      });
      if (result.headSha && shaInput) {
        shaInput.value = result.headSha;
      }
      const deliveries = Array.isArray(result.deliveries) ? result.deliveries : [];
      const failed = deliveries.filter(
        (d) => typeof d.gatewayStatus !== "number" || d.gatewayStatus < 200 || d.gatewayStatus >= 300,
      );
      if (failed.length > 0) {
        const statuses = failed.map((d) => String(d.gatewayStatus)).join(", ");
        setStatus(
          "Scenario " + scenario + " had " + failed.length + " rejected delivery(ies) (HTTP " + statuses + ").",
        );
      } else {
        const count = deliveries.length;
        const lastCursor = count > 0 ? (deliveries[count - 1].cursor || "-") : "-";
        setStatus(
          "Scenario " + scenario + " delivered " + count + " event(s). Latest cursor: " + lastCursor,
        );
      }
      await refreshState();
    } catch (err) {
      setStatus("Scenario failed: " + (err instanceof Error ? err.message : String(err)));
    }
  }

  if (autoApproveToggle) {
    autoApproveToggle.addEventListener("change", async () => {
      try {
        await apiJson("/_sim/config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ autoApprove: Boolean(autoApproveToggle.checked) }),
        });
        setStatus("Auto-approve updated.");
      } catch (err) {
        setStatus("Failed to update config: " + (err instanceof Error ? err.message : String(err)));
      }
    });
  }

  if (refreshBtn) {
    refreshBtn.addEventListener("click", refreshState);
  }

  if (randomShaBtn && shaInput) {
    randomShaBtn.addEventListener("click", () => {
      shaInput.value = makeRandomHexSha();
      setStatus("Generated new head SHA: " + shaInput.value);
    });
  }

  for (const button of Array.from(document.querySelectorAll("button[data-scenario]"))) {
    button.addEventListener("click", () => {
      const scenario = button.getAttribute("data-scenario");
      if (scenario) {
        runScenario(scenario);
      }
    });
  }

  refreshState();
  window.setInterval(refreshState, 2000);
})();
`;

function createPlaygroundState({ gatewayPort, sitePort, mockPort, webhookSecret }) {
  const defaultHeadSha = randomSha();
  return {
    gatewayPort,
    sitePort,
    mockPort,
    webhookSecret,
    autoApprove: true,
    defaultRepo: "acme/demo",
    defaultPrNumber: 42,
    headSha: defaultHeadSha,
    repos: new Set(["acme/demo"]),
    deviceSessions: new Map(),
    oauthTokens: new Map(),
    deliveries: [],
    nextCheckRunSeq: 500000,
    checkRunIdsByKey: new Map(),
    nextDeliverySeq: 1,
  };
}

function getCheckRunMeta(state, repo, headSha, name, { isStart, isCompleted }) {
  const key = `${repo}\0${headSha}\0${name}`;
  const existing = state.checkRunIdsByKey.get(key);
  if (existing !== undefined) {
    if (isStart && existing.completed) {
      existing.runAttempt += 1;
      existing.completed = false;
    } else if (isCompleted) {
      existing.completed = true;
    }
    return { id: existing.id, runAttempt: existing.runAttempt };
  }
  state.nextCheckRunSeq += 1;
  const entry = { id: state.nextCheckRunSeq, runAttempt: 1, completed: isCompleted };
  state.checkRunIdsByKey.set(key, entry);
  pruneMapCap(state.checkRunIdsByKey, MAX_CHECK_RUN_KEYS);
  return { id: entry.id, runAttempt: entry.runAttempt };
}

function recordDelivery(state, entry) {
  state.deliveries.unshift(entry);
  if (state.deliveries.length > MAX_EVENT_LOG) {
    state.deliveries.length = MAX_EVENT_LOG;
  }
}

async function signAndSendWebhook(state, event, payload, customDeliveryId) {
  const deliveryId =
    customDeliveryId || `pg_${state.nextDeliverySeq++}_${crypto.randomBytes(4).toString("hex")}`;
  const rawBody = JSON.stringify(payload);
  const sig = crypto.createHmac("sha256", state.webhookSecret).update(rawBody).digest("hex");
  const repoObj = isPlainObject(payload.repository) ? payload.repository : null;
  const repo =
    repoObj !== null && typeof repoObj.full_name === "string"
      ? repoObj.full_name
      : state.defaultRepo;

  const res = await loopbackRequest({
    port: state.gatewayPort,
    path: "/webhooks/github",
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-GitHub-Event": event,
      "X-GitHub-Delivery": deliveryId,
      "X-Hub-Signature-256": `sha256=${sig}`,
    },
    body: rawBody,
  });

  let cursor = null;
  let seq = null;
  try {
    const parsed = JSON.parse(res.body);
    if (isPlainObject(parsed)) {
      if (typeof parsed.cursor === "string") {
        cursor = parsed.cursor;
      }
      if (typeof parsed.seq === "number") {
        seq = parsed.seq;
      }
    }
  } catch {
    // Non-JSON error response
  }

  const record = {
    timestamp: new Date().toISOString(),
    event,
    deliveryId,
    repo,
    gatewayStatus: res.status,
    seq,
    cursor,
  };
  recordDelivery(state, record);
  return { ...record, responseBody: res.body };
}

function buildInstallationBlock() {
  return { id: MOCK_USERS.alice.installationId };
}

async function executeScenario(state, scenario, params) {
  const repo =
    typeof params.repo === "string" && REPO_SLUG_REGEX.test(params.repo.trim())
      ? params.repo.trim()
      : state.defaultRepo;
  const prNumber =
    Number.isInteger(params.prNumber) && params.prNumber > 0
      ? params.prNumber
      : state.defaultPrNumber;
  let headSha =
    typeof params.headSha === "string" && SHA_REGEX.test(params.headSha.trim())
      ? params.headSha.trim().toLowerCase()
      : state.headSha;
  const issueNumber =
    Number.isInteger(params.issueNumber) && params.issueNumber > 0 ? params.issueNumber : 77;
  const now = new Date().toISOString();
  const baseRepoObj = { full_name: repo };
  const installation = buildInstallationBlock();
  const sender = { login: "alice", type: "User" };
  const results = [];

  switch (scenario) {
    case "pr_open": {
      state.headSha = headSha;
      results.push(
        await signAndSendWebhook(state, "pull_request", {
          action: "opened",
          repository: baseRepoObj,
          installation,
          sender,
          number: prNumber,
          pull_request: {
            number: prNumber,
            state: "open",
            draft: false,
            merged: false,
            mergeable: true,
            mergeable_state: "clean",
            head: { sha: headSha, ref: `feature/pr-${prNumber}` },
            base: { ref: "main" },
            labels: [],
            body: "Playground test PR",
            updated_at: now,
            html_url: `https://github.com/${repo}/pull/${prNumber}`,
          },
        }),
      );
      break;
    }

    case "ci_start": {
      const meta = getCheckRunMeta(state, repo, headSha, "ci/tests", {
        isStart: true,
        isCompleted: false,
      });
      results.push(
        await signAndSendWebhook(state, "check_run", {
          action: "created",
          repository: baseRepoObj,
          installation,
          sender: { login: "github-actions[bot]", type: "Bot" },
          check_run: {
            id: meta.id,
            name: "ci/tests",
            head_sha: headSha,
            status: "in_progress",
            conclusion: null,
            run_attempt: meta.runAttempt,
            started_at: now,
            completed_at: null,
            updated_at: now,
            html_url: `https://github.com/${repo}/runs/${meta.id}`,
            pull_requests: [{ number: prNumber }],
            app: { slug: "github-actions" },
          },
        }),
      );
      break;
    }

    case "ci_pass": {
      const meta = getCheckRunMeta(state, repo, headSha, "ci/tests", {
        isStart: false,
        isCompleted: true,
      });
      results.push(
        await signAndSendWebhook(state, "check_run", {
          action: "completed",
          repository: baseRepoObj,
          installation,
          sender: { login: "github-actions[bot]", type: "Bot" },
          check_run: {
            id: meta.id,
            name: "ci/tests",
            head_sha: headSha,
            status: "completed",
            conclusion: "success",
            run_attempt: meta.runAttempt,
            started_at: now,
            completed_at: now,
            updated_at: now,
            html_url: `https://github.com/${repo}/runs/${meta.id}`,
            pull_requests: [{ number: prNumber }],
            app: { slug: "github-actions" },
          },
        }),
      );
      break;
    }

    case "ci_fail": {
      const meta = getCheckRunMeta(state, repo, headSha, "ci/tests", {
        isStart: false,
        isCompleted: true,
      });
      results.push(
        await signAndSendWebhook(state, "check_run", {
          action: "completed",
          repository: baseRepoObj,
          installation,
          sender: { login: "github-actions[bot]", type: "Bot" },
          check_run: {
            id: meta.id,
            name: "ci/tests",
            head_sha: headSha,
            status: "completed",
            conclusion: "failure",
            run_attempt: meta.runAttempt,
            started_at: now,
            completed_at: now,
            updated_at: now,
            html_url: `https://github.com/${repo}/runs/${meta.id}`,
            pull_requests: [{ number: prNumber }],
            app: { slug: "github-actions" },
          },
        }),
      );
      break;
    }

    case "thread_open": {
      results.push(
        await signAndSendWebhook(state, "pull_request_review_thread", {
          action: "unresolved",
          repository: baseRepoObj,
          installation,
          sender: { login: "bob", type: "User" },
          pull_request: { number: prNumber, head: { sha: headSha } },
          thread: {
            node_id: `PRRT_playground_${prNumber}`,
            is_resolved: false,
            updated_at: now,
          },
        }),
      );
      break;
    }

    case "thread_resolve": {
      results.push(
        await signAndSendWebhook(state, "pull_request_review_thread", {
          action: "resolved",
          repository: baseRepoObj,
          installation,
          sender: { login: "alice", type: "User" },
          pull_request: { number: prNumber, head: { sha: headSha } },
          thread: {
            node_id: `PRRT_playground_${prNumber}`,
            is_resolved: true,
            updated_at: now,
          },
        }),
      );
      break;
    }

    case "bot_comment": {
      results.push(
        await signAndSendWebhook(state, "issue_comment", {
          action: "created",
          repository: baseRepoObj,
          installation,
          sender: { login: "vercel[bot]", type: "Bot" },
          issue: { number: prNumber, pull_request: {} },
          comment: {
            id: 90001,
            user: { login: "vercel[bot]", type: "Bot" },
            created_at: now,
            updated_at: now,
            body: "Preview deployment ready\n<!-- preview-ready -->",
            html_url: `https://github.com/${repo}/pull/${prNumber}#issuecomment-90001`,
          },
        }),
      );
      break;
    }

    case "pr_push": {
      headSha = randomSha();
      state.headSha = headSha;
      results.push(
        await signAndSendWebhook(state, "pull_request", {
          action: "synchronize",
          repository: baseRepoObj,
          installation,
          sender,
          number: prNumber,
          pull_request: {
            number: prNumber,
            state: "open",
            draft: false,
            merged: false,
            mergeable: true,
            mergeable_state: "clean",
            head: { sha: headSha, ref: `feature/pr-${prNumber}` },
            base: { ref: "main" },
            labels: [],
            body: "Playground test PR (updated commit)",
            updated_at: now,
            html_url: `https://github.com/${repo}/pull/${prNumber}`,
          },
        }),
      );
      break;
    }

    case "watch_storm": {
      for (let i = 1; i <= 12; i += 1) {
        const name = `matrix/node-${i}`;
        const meta = getCheckRunMeta(state, repo, headSha, name, {
          isStart: false,
          isCompleted: true,
        });
        const ts = new Date().toISOString();
        results.push(
          await signAndSendWebhook(state, "check_run", {
            action: "completed",
            repository: baseRepoObj,
            installation,
            sender: { login: "github-actions[bot]", type: "Bot" },
            check_run: {
              id: meta.id,
              name,
              head_sha: headSha,
              status: "completed",
              conclusion: "success",
              run_attempt: meta.runAttempt,
              started_at: ts,
              completed_at: ts,
              updated_at: ts,
              pull_requests: [{ number: prNumber }],
              app: { slug: "github-actions" },
            },
          }),
        );
      }
      const createdTs = new Date().toISOString();
      for (let edit = 1; edit <= 6; edit += 1) {
        const editTs = new Date().toISOString();
        results.push(
          await signAndSendWebhook(state, "issue_comment", {
            action: edit === 1 ? "created" : "edited",
            repository: baseRepoObj,
            installation,
            sender: { login: "vercel[bot]", type: "Bot" },
            issue: { number: prNumber, pull_request: {} },
            comment: {
              id: 90002,
              user: { login: "vercel[bot]", type: "Bot" },
              created_at: createdTs,
              updated_at: editTs,
              body: `Deploy status update #${edit}\n<!-- preview-status -->`,
              html_url: `https://github.com/${repo}/pull/${prNumber}#issuecomment-90002`,
            },
          }),
        );
      }
      break;
    }

    case "pr_merge": {
      results.push(
        await signAndSendWebhook(state, "pull_request", {
          action: "closed",
          repository: baseRepoObj,
          installation,
          sender,
          number: prNumber,
          pull_request: {
            number: prNumber,
            state: "closed",
            draft: false,
            merged: true,
            mergeable: true,
            mergeable_state: "clean",
            head: { sha: headSha, ref: `feature/pr-${prNumber}` },
            base: { ref: "main" },
            labels: [],
            body: "Playground test PR (merged)",
            updated_at: now,
            html_url: `https://github.com/${repo}/pull/${prNumber}`,
          },
        }),
      );
      break;
    }

    case "issue_open_label": {
      results.push(
        await signAndSendWebhook(state, "issues", {
          action: "opened",
          repository: baseRepoObj,
          installation,
          sender,
          issue: {
            number: issueNumber,
            state: "open",
            labels: [],
            assignees: [],
            body: "Playground test issue",
            updated_at: now,
            html_url: `https://github.com/${repo}/issues/${issueNumber}`,
          },
        }),
      );
      results.push(
        await signAndSendWebhook(state, "issues", {
          action: "labeled",
          repository: baseRepoObj,
          installation,
          sender,
          label: { name: "triage" },
          issue: {
            number: issueNumber,
            state: "open",
            labels: [{ name: "triage" }],
            assignees: [],
            body: "Playground test issue",
            updated_at: new Date().toISOString(),
            html_url: `https://github.com/${repo}/issues/${issueNumber}`,
          },
        }),
      );
      break;
    }

    case "issue_close": {
      results.push(
        await signAndSendWebhook(state, "issues", {
          action: "closed",
          repository: baseRepoObj,
          installation,
          sender,
          issue: {
            number: issueNumber,
            state: "closed",
            labels: [{ name: "triage" }],
            assignees: [],
            body: "Playground test issue",
            updated_at: now,
            html_url: `https://github.com/${repo}/issues/${issueNumber}`,
          },
        }),
      );
      break;
    }

    case "issue_open_label_close": {
      const first = await executeScenario(state, "issue_open_label", params);
      const second = await executeScenario(state, "issue_close", params);
      return {
        scenario,
        repo,
        prNumber,
        headSha,
        deliveries: [...first.deliveries, ...second.deliveries],
      };
    }

    case "release_publish": {
      results.push(
        await signAndSendWebhook(state, "release", {
          action: "published",
          repository: baseRepoObj,
          installation,
          sender,
          release: {
            id: 77001,
            tag_name: "v1.0.0",
            draft: false,
            prerelease: false,
            published_at: now,
            updated_at: now,
            created_at: now,
            html_url: `https://github.com/${repo}/releases/tag/v1.0.0`,
          },
        }),
      );
      break;
    }

    default: {
      throw makeHttpError(400, `Unknown scenario: ${scenario}`);
    }
  }

  return { scenario, repo, prNumber, headSha, deliveries: results };
}

function getAuthenticatedMockUser(req, state) {
  const auth = req.headers.authorization;
  if (typeof auth !== "string" || !auth.startsWith("Bearer ")) {
    return null;
  }
  const token = auth.slice("Bearer ".length).trim();
  return state.oauthTokens.get(token) || null;
}

function issueMockAccessToken(state, user) {
  const accessToken = `ghu_playground_${crypto.randomBytes(16).toString("hex")}`;
  state.oauthTokens.set(accessToken, user);
  pruneMapCap(state.oauthTokens, MAX_OAUTH_TOKENS);
  return accessToken;
}

function requireJsonContentType(req) {
  if (getMediaType(req.headers["content-type"]) !== "application/json") {
    throw makeHttpError(415, "unsupported_media_type");
  }
}

function createMockServer(state) {
  const server = http.createServer(async (req, res) => {
    const method = (req.method || "GET").toUpperCase();
    try {
      if (!isAllowedHostHeader(req, state.mockPort)) {
        sendJson(res, 403, { error: "forbidden_host" }, {}, method);
        return;
      }

      const parsedUrl = new URL(req.url || "/", `http://127.0.0.1:${state.mockPort}`);
      const pathname = parsedUrl.pathname;

      if (pathname.startsWith("/_sim/") || pathname.startsWith("/login/")) {
        if (!isAllowedSecFetchSite(req)) {
          sendJson(res, 403, { error: "forbidden_fetch_site" }, {}, method);
          return;
        }
      }

      if (
        method === "POST" &&
        (pathname.startsWith("/_sim/") ||
          pathname === "/login/device/approve" ||
          pathname === "/login/device/code" ||
          pathname === "/login/oauth/access_token")
      ) {
        if (!isAllowedOriginHeader(req, state.mockPort)) {
          sendJson(res, 403, { error: "forbidden_origin" }, {}, method);
          return;
        }
      }

      const isReadMethod = method === "GET" || method === "HEAD";

      if (isReadMethod && pathname === "/") {
        const html = buildDashboardHtml({
          mockPort: state.mockPort,
          gatewayPort: state.gatewayPort,
          sitePort: state.sitePort,
          defaultRepo: state.defaultRepo,
          defaultPrNumber: state.defaultPrNumber,
          defaultHeadSha: state.headSha,
        });
        sendResponse(res, 200, "text/html; charset=utf-8", html, true, {}, method);
        return;
      }

      if (isReadMethod && pathname === "/playground.css") {
        sendResponse(res, 200, "text/css; charset=utf-8", PLAYGROUND_CSS, true, {}, method);
        return;
      }

      if (isReadMethod && pathname === "/playground.js") {
        sendResponse(res, 200, "application/javascript; charset=utf-8", PLAYGROUND_JS, true, {}, method);
        return;
      }

      if (isReadMethod && pathname === "/login/device") {
        res.writeHead(302, { ...SECURITY_HEADERS, Location: "/" });
        res.end();
        return;
      }

      if (method === "POST" && pathname === "/login/device/code") {
        await readBoundedBody(req);
        pruneDeviceSessions(state);
        const deviceCode = `dc_${crypto.randomBytes(16).toString("hex")}`;
        const userCode = randomUserCode();
        const expiresIn = 900;
        state.deviceSessions.set(deviceCode, {
          deviceCode,
          userCode,
          status: "pending",
          approvedAs: null,
          accessToken: null,
          pollCount: 0,
          createdAt: new Date().toISOString(),
          expiresAtMs: Date.now() + expiresIn * 1000,
        });
        pruneMapCap(state.deviceSessions, MAX_DEVICE_SESSIONS);
        sendJson(res, 200, {
          device_code: deviceCode,
          user_code: userCode,
          verification_uri: `http://127.0.0.1:${state.mockPort}/login/device`,
          expires_in: expiresIn,
          interval: 1,
        });
        return;
      }

      if (method === "POST" && pathname === "/login/device/approve") {
        requireJsonContentType(req);
        const raw = await readBoundedBody(req);
        const body = parseJsonObjectStrict(raw);
        const targetUserCode = typeof body.userCode === "string" ? body.userCode.trim() : null;
        const targetDeviceCode =
          typeof body.deviceCode === "string" ? body.deviceCode.trim() : null;
        let session = null;
        if (targetDeviceCode) {
          session = state.deviceSessions.get(targetDeviceCode) || null;
        } else if (targetUserCode) {
          for (const candidate of state.deviceSessions.values()) {
            if (candidate.userCode === targetUserCode) {
              session = candidate;
              break;
            }
          }
        }
        if (session === null) {
          sendJson(res, 404, { error: "device_code_not_found" });
          return;
        }
        if (body.action === "deny") {
          session.status = "denied";
          sendJson(res, 200, { ok: true, status: "denied" });
          return;
        }
        const selectedUser = body.user === "bob" ? MOCK_USERS.bob : MOCK_USERS.alice;
        const accessToken = issueMockAccessToken(state, selectedUser);
        session.status = "approved";
        session.approvedAs = selectedUser.login;
        session.accessToken = accessToken;
        sendJson(res, 200, { ok: true, status: "approved", approvedAs: selectedUser.login });
        return;
      }

      if (method === "POST" && pathname === "/login/oauth/access_token") {
        const raw = await readBoundedBody(req);
        const body = parseBodyFlexible(raw, req.headers["content-type"]);
        const deviceCode = typeof body.device_code === "string" ? body.device_code.trim() : "";
        const session = state.deviceSessions.get(deviceCode);
        if (!session) {
          sendJson(res, 200, { error: "expired_token" });
          return;
        }
        if (Date.now() >= session.expiresAtMs) {
          session.status = "expired";
          sendJson(res, 200, { error: "expired_token" });
          return;
        }
        session.pollCount += 1;
        if (session.status === "pending" && state.autoApprove && session.pollCount >= 2) {
          const accessToken = issueMockAccessToken(state, MOCK_USERS.alice);
          session.status = "approved";
          session.approvedAs = MOCK_USERS.alice.login;
          session.accessToken = accessToken;
        }
        if (session.status === "pending") {
          sendJson(res, 200, { error: "authorization_pending" });
          return;
        }
        if (session.status === "denied") {
          sendJson(res, 200, { error: "access_denied" });
          return;
        }
        sendJson(res, 200, {
          access_token: session.accessToken,
          token_type: "bearer",
          scope: "read:user",
        });
        return;
      }

      if (isReadMethod && pathname === "/user") {
        const user = getAuthenticatedMockUser(req, state);
        if (!user) {
          sendJson(res, 401, { message: "Bad credentials" }, {}, method);
          return;
        }
        sendJson(res, 200, { id: user.id, login: user.login }, {}, method);
        return;
      }

      if (isReadMethod && pathname === "/user/installations") {
        const user = getAuthenticatedMockUser(req, state);
        if (!user) {
          sendJson(res, 401, { message: "Bad credentials" }, {}, method);
          return;
        }
        const allInstallations = [
          {
            id: user.installationId,
            account: { login: user.login },
          },
        ];
        const { page, perPage } = parsePaginationParams(parsedUrl.searchParams);
        const start = (page - 1) * perPage;
        const pageItems = allInstallations.slice(start, start + perPage);
        const nextLink = buildNextLinkHeader(
          pathname,
          page,
          perPage,
          allInstallations.length,
          state.mockPort,
        );
        sendJson(
          res,
          200,
          {
            total_count: allInstallations.length,
            installations: pageItems,
          },
          nextLink !== undefined ? { Link: nextLink } : {},
          method,
        );
        return;
      }

      const instReposMatch = /^\/user\/installations\/(\d+)\/repositories$/.exec(pathname);
      if (isReadMethod && instReposMatch !== null) {
        const user = getAuthenticatedMockUser(req, state);
        if (!user) {
          sendJson(res, 401, { message: "Bad credentials" }, {}, method);
          return;
        }
        const instId = Number(instReposMatch[1]);
        if (instId !== user.installationId) {
          sendJson(res, 404, { message: "Not Found" }, {}, method);
          return;
        }
        const allRepositories = Array.from(state.repos).map((fullName, idx) => ({
          id: 2000 + idx,
          full_name: fullName,
        }));
        const { page, perPage } = parsePaginationParams(parsedUrl.searchParams);
        const start = (page - 1) * perPage;
        const pageItems = allRepositories.slice(start, start + perPage);
        const nextLink = buildNextLinkHeader(
          pathname,
          page,
          perPage,
          allRepositories.length,
          state.mockPort,
        );
        sendJson(
          res,
          200,
          {
            total_count: allRepositories.length,
            repositories: pageItems,
          },
          nextLink !== undefined ? { Link: nextLink } : {},
          method,
        );
        return;
      }

      if (isReadMethod && pathname === "/_sim/state") {
        const deviceCodes = Array.from(state.deviceSessions.values()).map((session) => ({
          userCode: session.userCode,
          status: session.status,
          approvedAs: session.approvedAs,
          pollCount: session.pollCount,
          createdAt: session.createdAt,
        }));
        sendJson(
          res,
          200,
          {
            config: {
              autoApprove: state.autoApprove,
              gatewayPort: state.gatewayPort,
              sitePort: state.sitePort,
              mockPort: state.mockPort,
              defaultRepo: state.defaultRepo,
              defaultPrNumber: state.defaultPrNumber,
              headSha: state.headSha,
              repos: Array.from(state.repos),
            },
            deviceCodes: deviceCodes.reverse(),
            deliveries: state.deliveries,
          },
          {},
          method,
        );
        return;
      }

      if (method === "POST" && pathname === "/_sim/config") {
        requireJsonContentType(req);
        const raw = await readBoundedBody(req);
        const body = parseJsonObjectStrict(raw);
        if (typeof body.autoApprove === "boolean") {
          state.autoApprove = body.autoApprove;
        }
        sendJson(res, 200, { autoApprove: state.autoApprove });
        return;
      }

      if (method === "POST" && pathname === "/_sim/register-repo") {
        requireJsonContentType(req);
        const raw = await readBoundedBody(req);
        const body = parseJsonObjectStrict(raw);
        const repo = typeof body.repo === "string" ? body.repo.trim() : "";
        if (!REPO_SLUG_REGEX.test(repo)) {
          sendJson(res, 400, { error: "invalid_repo" });
          return;
        }
        if (!state.repos.has(repo) && state.repos.size >= MAX_REPOS) {
          sendJson(res, 429, { error: "repo_limit_exceeded" });
          return;
        }
        state.repos.add(repo);
        sendJson(res, 200, { ok: true, repos: Array.from(state.repos) });
        return;
      }

      if (method === "POST" && pathname === "/_sim/scenario") {
        requireJsonContentType(req);
        const raw = await readBoundedBody(req);
        const body = parseJsonObjectStrict(raw);
        const scenario = typeof body.scenario === "string" ? body.scenario.trim() : "";
        const result = await executeScenario(state, scenario, body);
        sendJson(res, 200, result);
        return;
      }

      if (method === "POST" && pathname === "/_sim/webhook") {
        requireJsonContentType(req);
        const raw = await readBoundedBody(req);
        const body = parseJsonObjectStrict(raw);
        const event = typeof body.event === "string" ? body.event.trim() : "";
        if (!/^[a-z0-9_]+$/i.test(event) || !isPlainObject(body.payload)) {
          sendJson(res, 400, { error: "invalid_webhook" });
          return;
        }
        const customId =
          typeof body.deliveryId === "string" && body.deliveryId.trim().length > 0
            ? body.deliveryId.trim()
            : undefined;
        const result = await signAndSendWebhook(state, event, body.payload, customId);
        sendJson(res, 200, result);
        return;
      }

      sendJson(res, 404, { error: "not_found" }, {}, method);
    } catch (err) {
      const status =
        typeof err === "object" && err !== null && typeof err.statusCode === "number"
          ? err.statusCode
          : 500;
      const message = err instanceof Error ? err.message : "Internal server error";
      if (status === 413) {
        sendJson(res, 413, { error: message }, { Connection: "close" }, method);
        req.socket.destroy();
        return;
      }
      sendJson(res, status, { error: message }, {}, method);
    }
  });

  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  return server;
}

function spawnWranglerWorker(label, args, env, quiet) {
  const child = spawn("pnpm", args, {
    cwd: REPO_ROOT,
    env,
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
  });

  const handle = {
    child,
    label,
    tailLines: [],
    exited: false,
    exitCode: null,
    exitSignal: null,
    spawnError: null,
  };

  const prefix = `[${label}] `;
  const capture = (chunk, isErr) => {
    const text = chunk.toString("utf8");
    for (const line of text.split(/\r?\n/)) {
      if (line.length === 0) {
        continue;
      }
      handle.tailLines.push(line);
      if (handle.tailLines.length > 40) {
        handle.tailLines.shift();
      }
      if (!quiet) {
        (isErr ? process.stderr : process.stdout).write(`${prefix}${line}\n`);
      }
    }
  };
  child.stdout.on("data", (chunk) => capture(chunk, false));
  child.stderr.on("data", (chunk) => capture(chunk, true));
  child.on("exit", (code, signal) => {
    handle.exited = true;
    handle.exitCode = code;
    handle.exitSignal = signal;
  });
  child.on("error", (err) => {
    handle.spawnError = err;
    if (!quiet) {
      process.stderr.write(`${prefix}spawn error: ${err.message}\n`);
    }
  });

  return handle;
}

function isProcessGroupAlive(pid) {
  try {
    process.kill(-pid, 0);
    return true;
  } catch (err) {
    return !(typeof err === "object" && err !== null && err.code === "ESRCH");
  }
}

async function terminateProcessGroup(child) {
  const pid = child.pid;
  if (pid === undefined) {
    return;
  }
  try {
    process.kill(-pid, "SIGTERM");
  } catch (err) {
    if (typeof err === "object" && err !== null && err.code === "ESRCH") {
      return;
    }
  }
  const termDeadline = Date.now() + 3000;
  while (Date.now() < termDeadline && isProcessGroupAlive(pid)) {
    await new Promise((r) => setTimeout(r, 100));
  }
  if (isProcessGroupAlive(pid)) {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      // already exited
    }
    const killDeadline = Date.now() + 1000;
    while (Date.now() < killDeadline && isProcessGroupAlive(pid)) {
      await new Promise((r) => setTimeout(r, 50));
    }
  }
}

function assertOk(condition, message) {
  if (!condition) {
    throw new Error(`Smoke test assertion failed: ${message}`);
  }
}

function assertDeliveriesAccepted(scenarioData, label) {
  assertOk(
    Array.isArray(scenarioData.deliveries) && scenarioData.deliveries.length > 0,
    `${label}: expected non-empty deliveries`,
  );
  for (const delivery of scenarioData.deliveries) {
    assertOk(
      delivery.gatewayStatus === 202,
      `${label}: expected gatewayStatus 202, got ${delivery.gatewayStatus} (${delivery.responseBody})`,
    );
    assertOk(
      typeof delivery.cursor === "string" && CURSOR_REGEX.test(delivery.cursor),
      `${label}: expected cursor matching seq_<n>, got ${String(delivery.cursor)}`,
    );
  }
}

async function postScenario(state, body, label) {
  const res = await loopbackRequest({
    port: state.mockPort,
    path: "/_sim/scenario",
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  assertOk(res.status === 200, `${label}: HTTP ${res.status} (${res.body})`);
  const data = JSON.parse(res.body);
  assertDeliveriesAccepted(data, label);
  return data;
}

async function queryState(state, machineKey, target, label) {
  const encodedTarget = encodeURIComponent(JSON.stringify(target));
  const res = await loopbackRequest({
    port: state.gatewayPort,
    path: `/v1/state?repo=acme/demo&target=${encodedTarget}`,
    headers: { Authorization: `Bearer ${machineKey}` },
  });
  assertOk(res.status === 200, `${label}: /v1/state HTTP ${res.status} (${res.body})`);
  return JSON.parse(res.body);
}

function assertTerminalVerdict(stateData, expectedVerdict, expectedExitCode, label) {
  const evaluation = stateData.evaluation;
  assertOk(
    isPlainObject(evaluation) && evaluation.status === "terminal",
    `${label}: expected terminal evaluation, got ${JSON.stringify(evaluation)}`,
  );
  assertOk(
    isPlainObject(evaluation.output) && evaluation.output.verdict === expectedVerdict,
    `${label}: expected verdict ${expectedVerdict}, got ${JSON.stringify(evaluation)}`,
  );
  assertOk(
    evaluation.output.exitCode === expectedExitCode,
    `${label}: expected exitCode ${expectedExitCode}, got ${String(evaluation.output.exitCode)}`,
  );
}

async function runSmokeTest(state) {
  const dashRes = await loopbackRequest({ port: state.mockPort, path: "/" });
  assertOk(dashRes.status === 200, `dashboard GET / returned ${dashRes.status}`);
  assertOk(
    typeof dashRes.headers["content-security-policy"] === "string" &&
      dashRes.headers["content-security-policy"].includes("script-src 'self'"),
    "dashboard missing strict CSP header",
  );
  const jsRes = await loopbackRequest({ port: state.mockPort, path: "/playground.js" });
  assertOk(jsRes.status === 200, `GET /playground.js returned ${jsRes.status}`);
  const cssRes = await loopbackRequest({ port: state.mockPort, path: "/playground.css" });
  assertOk(cssRes.status === 200, `GET /playground.css returned ${cssRes.status}`);

  for (const headPath of ["/", "/playground.js"]) {
    const headRes = await loopbackRequest({
      port: state.mockPort,
      path: headPath,
      method: "HEAD",
    });
    assertOk(headRes.status === 200, `HEAD ${headPath} returned ${headRes.status}`);
    assertOk(
      typeof headRes.headers["content-security-policy"] === "string" &&
        headRes.headers["content-security-policy"].includes("script-src 'self'"),
      `HEAD ${headPath} missing strict CSP header`,
    );
    const contentLength = Number(headRes.headers["content-length"]);
    assertOk(
      Number.isInteger(contentLength) && contentLength > 0,
      `HEAD ${headPath} expected positive Content-Length, got ${String(headRes.headers["content-length"])}`,
    );
    assertOk(headRes.body === "", `HEAD ${headPath} expected empty body`);
  }

  const badHostRes = await loopbackRequest({
    port: state.mockPort,
    path: "/_sim/state",
    headers: { Host: "evil.example.com" },
  });
  assertOk(badHostRes.status === 403, `bad Host expected 403, got ${badHostRes.status}`);

  const badAuthRes = await loopbackRequest({
    port: state.mockPort,
    path: "/user",
    headers: { Authorization: "Bearer ghu_invalid" },
  });
  assertOk(badAuthRes.status === 401, `invalid bearer expected 401, got ${badAuthRes.status}`);

  const siteHome = await loopbackRequest({ port: state.sitePort, path: "/" });
  assertOk(siteHome.status === 200, `site GET / returned ${siteHome.status}`);
  const consoleHtml = await loopbackRequest({ port: state.sitePort, path: "/console/" });
  assertOk(consoleHtml.status === 200, `site GET /console/ returned ${consoleHtml.status}`);
  const consoleJs = await loopbackRequest({ port: state.sitePort, path: "/console/console.js" });
  assertOk(consoleJs.status === 200, `site GET /console/console.js returned ${consoleJs.status}`);

  // Auto-approve Device Flow as alice on poll #2
  const deviceCodeRes = await loopbackRequest({
    port: state.mockPort,
    path: "/login/device/code",
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "client_id=playground&scope=read%3Auser",
  });
  assertOk(deviceCodeRes.status === 200, `device/code returned ${deviceCodeRes.status}`);
  const deviceCodeData = JSON.parse(deviceCodeRes.body);
  assertOk(typeof deviceCodeData.device_code === "string", "missing device_code");

  const poll1Res = await loopbackRequest({
    port: state.mockPort,
    path: "/login/oauth/access_token",
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `client_id=playground&device_code=${encodeURIComponent(deviceCodeData.device_code)}`,
  });
  const poll1 = JSON.parse(poll1Res.body);
  assertOk(
    poll1.error === "authorization_pending",
    `poll #1 expected pending, got ${poll1Res.body}`,
  );

  const poll2Res = await loopbackRequest({
    port: state.mockPort,
    path: "/login/oauth/access_token",
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `client_id=playground&device_code=${encodeURIComponent(deviceCodeData.device_code)}`,
  });
  const poll2 = JSON.parse(poll2Res.body);
  assertOk(
    typeof poll2.access_token === "string" && poll2.access_token.startsWith("ghu_"),
    `poll #2 expected ghu_ token, got ${poll2Res.body}`,
  );

  const exchangeRes = await loopbackRequest({
    port: state.gatewayPort,
    path: "/v1/auth/exchange",
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      githubAccessToken: poll2.access_token,
      label: "playground-smoke-alice",
    }),
  });
  assertOk(
    exchangeRes.status === 201,
    `/v1/auth/exchange (alice) returned ${exchangeRes.status}: ${exchangeRes.body}`,
  );
  const machineKey = JSON.parse(exchangeRes.body).token;
  assertOk(
    typeof machineKey === "string" && machineKey.startsWith("wfg_"),
    "exchanged Machine Key missing wfg_ prefix",
  );

  // Manual approval as bob against shared acme/demo installation
  const bobCodeRes = await loopbackRequest({
    port: state.mockPort,
    path: "/login/device/code",
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "client_id=playground&scope=read%3Auser",
  });
  const bobCodeData = JSON.parse(bobCodeRes.body);
  const bobApproveRes = await loopbackRequest({
    port: state.mockPort,
    path: "/login/device/approve",
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      userCode: bobCodeData.user_code,
      action: "approve",
      user: "bob",
    }),
  });
  assertOk(bobApproveRes.status === 200, `bob approve returned ${bobApproveRes.status}`);
  const bobPollRes = await loopbackRequest({
    port: state.mockPort,
    path: "/login/oauth/access_token",
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `client_id=playground&device_code=${encodeURIComponent(bobCodeData.device_code)}`,
  });
  const bobToken = JSON.parse(bobPollRes.body).access_token;
  assertOk(typeof bobToken === "string" && bobToken.startsWith("ghu_"), "missing bob ghu_ token");
  const bobExchangeRes = await loopbackRequest({
    port: state.gatewayPort,
    path: "/v1/auth/exchange",
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      githubAccessToken: bobToken,
      label: "playground-smoke-bob",
    }),
  });
  assertOk(
    bobExchangeRes.status === 201,
    `/v1/auth/exchange (bob) returned ${bobExchangeRes.status}: ${bobExchangeRes.body}`,
  );
  const bobKey = JSON.parse(bobExchangeRes.body).token;
  const bobStateRes = await loopbackRequest({
    port: state.gatewayPort,
    path: "/v1/state?repo=acme/demo",
    headers: { Authorization: `Bearer ${bobKey}` },
  });
  assertOk(bobStateRes.status === 200, `bob /v1/state acme/demo returned ${bobStateRes.status}`);

  const initialSha = state.headSha;
  const prReadyTarget = { kind: "pr_ready", prNumber: 42 };
  const prReadyPinnedTarget = { kind: "pr_ready", prNumber: 42, headSha: initialSha };

  // pr_open + ci_fail -> CI_FAILED (exitCode 1)
  await postScenario(
    state,
    { scenario: "pr_open", repo: "acme/demo", prNumber: 42, headSha: initialSha },
    "pr_open",
  );
  await postScenario(
    state,
    { scenario: "ci_fail", repo: "acme/demo", prNumber: 42, headSha: initialSha },
    "ci_fail",
  );
  assertTerminalVerdict(
    await queryState(state, machineKey, prReadyTarget, "ci_fail state"),
    "CI_FAILED",
    1,
    "ci_fail",
  );

  // ci_start rerun (run_attempt: 2) -> pending, then ci_pass -> READY (exitCode 0)
  await postScenario(
    state,
    { scenario: "ci_start", repo: "acme/demo", prNumber: 42, headSha: initialSha },
    "ci_start_rerun",
  );
  const rerunPending = await queryState(state, machineKey, prReadyTarget, "ci_start_rerun state");
  assertOk(
    isPlainObject(rerunPending.evaluation) && rerunPending.evaluation.status === "pending",
    `ci_start_rerun expected pending, got ${JSON.stringify(rerunPending.evaluation)}`,
  );
  await postScenario(
    state,
    { scenario: "ci_pass", repo: "acme/demo", prNumber: 42, headSha: initialSha },
    "ci_pass",
  );
  assertTerminalVerdict(
    await queryState(state, machineKey, prReadyTarget, "ci_pass state"),
    "READY",
    0,
    "ci_pass",
  );

  // thread_open -> THREADS_OPEN (exitCode 3), thread_resolve -> READY (exitCode 0)
  await postScenario(
    state,
    { scenario: "thread_open", repo: "acme/demo", prNumber: 42, headSha: initialSha },
    "thread_open",
  );
  assertTerminalVerdict(
    await queryState(state, machineKey, prReadyTarget, "thread_open state"),
    "THREADS_OPEN",
    3,
    "thread_open",
  );
  await postScenario(
    state,
    { scenario: "thread_resolve", repo: "acme/demo", prNumber: 42, headSha: initialSha },
    "thread_resolve",
  );
  assertTerminalVerdict(
    await queryState(state, machineKey, prReadyTarget, "thread_resolve state"),
    "READY",
    0,
    "thread_resolve",
  );

  // bot_comment -> COMMENTED (exitCode 0)
  await postScenario(
    state,
    { scenario: "bot_comment", repo: "acme/demo", prNumber: 42, headSha: initialSha },
    "bot_comment",
  );
  assertTerminalVerdict(
    await queryState(
      state,
      machineKey,
      { kind: "pr_comment", prNumber: 42, marker: "preview-ready" },
      "bot_comment state",
    ),
    "COMMENTED",
    0,
    "bot_comment",
  );

  // pr_push -> SUPERSEDED (exitCode 5) on prior headSha
  const pushed = await postScenario(
    state,
    { scenario: "pr_push", repo: "acme/demo", prNumber: 42 },
    "pr_push",
  );
  assertOk(
    typeof pushed.headSha === "string" && pushed.headSha !== initialSha,
    "pr_push did not advance headSha",
  );
  assertTerminalVerdict(
    await queryState(state, machineKey, prReadyPinnedTarget, "pr_push superseded state"),
    "SUPERSEDED",
    5,
    "pr_push",
  );

  // pr_merge -> MERGED (exitCode 0)
  await postScenario(
    state,
    { scenario: "pr_merge", repo: "acme/demo", prNumber: 42, headSha: pushed.headSha },
    "pr_merge",
  );
  assertTerminalVerdict(
    await queryState(state, machineKey, { kind: "pr_closed", prNumber: 42 }, "pr_merge state"),
    "MERGED",
    0,
    "pr_merge",
  );

  // issue_open_label + issue_close -> EVENT_MATCHED (exitCode 0)
  await postScenario(
    state,
    { scenario: "issue_open_label", repo: "acme/demo", issueNumber: 77 },
    "issue_open_label",
  );
  await postScenario(
    state,
    { scenario: "issue_close", repo: "acme/demo", issueNumber: 77 },
    "issue_close",
  );
  assertTerminalVerdict(
    await queryState(
      state,
      machineKey,
      { kind: "issue", issueNumber: 77, mode: "closed" },
      "issue_close state",
    ),
    "EVENT_MATCHED",
    0,
    "issue_close",
  );

  // release_publish -> COMPLETE (exitCode 0)
  await postScenario(
    state,
    { scenario: "release_publish", repo: "acme/demo" },
    "release_publish",
  );
  assertTerminalVerdict(
    await queryState(state, machineKey, { kind: "release" }, "release_publish state"),
    "COMPLETE",
    0,
    "release_publish",
  );
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    printHelp();
    return;
  }

  const reservedPorts = new Set();
  for (const explicit of [args.gatewayPort, args.sitePort, args.mockPort]) {
    if (explicit !== 0) {
      reservedPorts.add(explicit);
    }
  }
  const gatewayPort = await resolvePort(args.gatewayPort, reservedPorts);
  const sitePort = await resolvePort(args.sitePort, reservedPorts);
  const mockPort = await resolvePort(args.mockPort, reservedPorts);
  const gwInspectorPort = await getFreePort(reservedPorts);
  const siteInspectorPort = await getFreePort(reservedPorts);

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "wfg-playground-"));
  const gatewayStateDir = path.join(tempDir, "gateway-state");
  const siteStateDir = path.join(tempDir, "site-state");
  const gatewayEnvFile = path.join(tempDir, "gateway.env");
  fs.mkdirSync(gatewayStateDir, { recursive: true });
  fs.mkdirSync(siteStateDir, { recursive: true });

  const webhookSecret = crypto.randomBytes(24).toString("hex");
  const relaySecret = crypto.randomBytes(24).toString("hex");
  fs.writeFileSync(
    gatewayEnvFile,
    [
      `GITHUB_WEBHOOK_SECRET=${webhookSecret}`,
      `GITHUB_API_BASE_URL=http://127.0.0.1:${mockPort}`,
      "WFG_ALLOW_LOOPBACK_GITHUB=true",
      `RELAY_SIGNING_SECRET=${relaySecret}`,
      "",
    ].join("\n"),
    { mode: 0o600 },
  );

  const state = createPlaygroundState({
    gatewayPort,
    sitePort,
    mockPort,
    webhookSecret,
  });

  const server = createMockServer(state);
  const children = [];
  let cleanupPromise = null;
  let shuttingDown = false;

  const cleanup = async () => {
    if (cleanupPromise !== null) {
      return cleanupPromise;
    }
    cleanupPromise = (async () => {
      await Promise.allSettled(children.map((proc) => terminateProcessGroup(proc.child)));
      if (server.listening) {
        await new Promise((resolve) => {
          if (typeof server.closeAllConnections === "function") {
            server.closeAllConnections();
          }
          server.close(() => resolve());
        });
      }
      try {
        fs.rmSync(tempDir, { recursive: true, force: true });
      } catch {
        // best-effort removal; exit handler retries synchronously
      }
    })();
    return cleanupPromise;
  };

  process.on("exit", () => {
    for (const proc of children) {
      const pid = proc.child.pid;
      if (pid !== undefined && isProcessGroupAlive(pid)) {
        try {
          process.kill(-pid, "SIGKILL");
        } catch {
          // already exited
        }
      }
    }
    try {
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore on exit
    }
  });

  const shutdown = (exitCode) => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    cleanup()
      .catch(() => {})
      .finally(() => {
        process.exit(exitCode);
      });
  };

  process.on("SIGINT", () => shutdown(130));
  process.on("SIGTERM", () => shutdown(143));
  process.on("SIGHUP", () => shutdown(129));
  process.on("uncaughtException", (err) => {
    process.stderr.write(`Uncaught exception: ${err.stack || err.message}\n`);
    shutdown(1);
  });
  process.on("unhandledRejection", (reason) => {
    process.stderr.write(`Unhandled rejection: ${String(reason)}\n`);
    shutdown(1);
  });

  try {
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(mockPort, "127.0.0.1", () => resolve());
    });

    const childEnv = createLoopbackEnv();
    const gwArgs = [
      "--filter",
      "@wfg/gateway",
      "exec",
      "wrangler",
      "dev",
      "--ip",
      "127.0.0.1",
      "--port",
      String(gatewayPort),
      "--inspector-ip",
      "127.0.0.1",
      "--inspector-port",
      String(gwInspectorPort),
      "--persist-to",
      gatewayStateDir,
      "--show-interactive-dev-session=false",
      "--env-file",
      gatewayEnvFile,
    ];
    const siteArgs = [
      "--filter",
      "@wfg/site",
      "exec",
      "wrangler",
      "dev",
      "--ip",
      "127.0.0.1",
      "--port",
      String(sitePort),
      "--inspector-ip",
      "127.0.0.1",
      "--inspector-port",
      String(siteInspectorPort),
      "--persist-to",
      siteStateDir,
      "--show-interactive-dev-session=false",
    ];

    if (shuttingDown) {
      await cleanup();
      return;
    }
    const gwProc = spawnWranglerWorker("gateway", gwArgs, childEnv, args.smokeTest);
    children.push(gwProc);
    if (shuttingDown) {
      await terminateProcessGroup(gwProc.child);
      await cleanup();
      return;
    }
    const siteProc = spawnWranglerWorker("site", siteArgs, childEnv, args.smokeTest);
    children.push(siteProc);
    if (shuttingDown) {
      await terminateProcessGroup(siteProc.child);
      await cleanup();
      return;
    }

    await Promise.all([
      waitForHttpReady(gatewayPort, "/healthz", gwProc),
      waitForHttpReady(sitePort, "/", siteProc),
    ]);

    if (args.smokeTest) {
      await runSmokeTest(state);
      await cleanup();
      assertOk(!fs.existsSync(tempDir), `temp dir was not deleted: ${tempDir}`);
      process.stdout.write(
        "PASS: playground smoke test (dashboard CSP, host/auth guards, bob approval, Device Flow, /v1/auth/exchange, CI_FAILED -> rerun pending -> READY -> THREADS_OPEN -> READY -> COMMENTED -> SUPERSEDED -> MERGED -> Issue EVENT_MATCHED -> Release COMPLETE, clean teardown)\n",
      );
      return;
    }

    process.stdout.write(
      [
        "",
        "wait-for-git local playground is ready:",
        `  Control Dashboard & Mock GitHub: http://localhost:${mockPort}/`,
        `  Static Site & Console:           http://localhost:${sitePort}/console/`,
        `  Gateway Worker:                  http://localhost:${gatewayPort}/healthz`,
        "",
        "Quickstart:",
        `  WFG_GITHUB_OAUTH_BASE_URL=http://127.0.0.1:${mockPort} wfg setup --gateway-url http://127.0.0.1:${gatewayPort}`,
        "  wfg pr 42 ready --repo acme/demo --json",
        "",
        "Press Ctrl+C to stop and remove temporary state.",
        "",
      ].join("\n"),
    );

    await new Promise(() => {});
  } catch (err) {
    await cleanup();
    for (const proc of children) {
      if (proc.tailLines.length > 0 && args.smokeTest) {
        process.stderr.write(`--- ${proc.label} recent output ---\n${proc.tailLines.join("\n")}\n`);
      }
    }
    throw err;
  }
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
