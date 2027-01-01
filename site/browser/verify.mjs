#!/usr/bin/env node
// Headless Chromium accessibility, responsive, and interaction verifier for @wfg/site.

import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import AxeBuilder from "@axe-core/playwright";
import { chromium } from "playwright";
import {
  checkActiveFocusNotObscured,
  checkInputFontSizes,
  checkNoHorizontalOverflow,
  checkNoNestedInteractive,
  checkThemeColorMatchesTopEdge,
  checkTouchTargets,
} from "../../scripts/browser-a11y-checks.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");

const ROUTES = [
  "/",
  "/console/",
  "/docs/",
  "/docs/setup/",
  "/docs/cli/",
  "/docs/continuous-watch/",
  "/docs/self-hosting/",
  "/docs/security/",
  "/docs/glossary/",
  "/404.html",
];

const VIEWPORTS = [
  { name: "phone", width: 390, height: 844 },
  { name: "small-phone", width: 320, height: 568 },
  { name: "desktop", width: 1280, height: 800 },
];

const SCHEMES = ["light", "dark"];

const SCREENSHOT_ROUTES = new Set([
  "/",
  "/console/",
  "/docs/",
  "/docs/cli/",
  "/docs/self-hosting/",
  "/docs/glossary/",
  "/404.html",
]);
const SCREENSHOT_VIEWPORTS = new Set(["phone", "small-phone", "desktop"]);

// WCAG 2.2 AA 2.5.8 inline exception: hyperlinks inside running prose paragraphs,
// non-recovery list items, and table cells. Standalone nav/header/footer/doc-nav/
// recovery links/summaries/buttons/controls must all meet 44x44px.
const INLINE_PROSE_WAIVERS = [
  { selector: "main p a[href]:not(.button)", reason: "WCAG 2.5.8 inline prose link" },
  {
    selector: "main li:not(.recovery-item) a[href]:not(.button)",
    reason: "WCAG 2.5.8 inline list link",
  },
  { selector: "main td a[href]:not(.button)", reason: "WCAG 2.5.8 inline table cell link" },
];

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".md": "text/markdown; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".json": "application/json; charset=utf-8",
};

function parseScreenshotDir(argv) {
  const idx = argv.indexOf("--screenshots");
  if (idx === -1) return null;
  const dir = argv[idx + 1];
  if (!dir) {
    throw new Error("--screenshots requires a directory path");
  }
  return path.resolve(dir);
}

function parseHeadersRules() {
  const headersPath = path.resolve(__dirname, "..", "_headers");
  const headersRaw = fs.readFileSync(headersPath, "utf8");
  const rules = [];
  let current = null;
  for (const rawLine of headersRaw.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const isIndented = /^[ \t]/.test(rawLine);
    if (!isIndented) {
      current = { pattern: trimmed, entries: [] };
      rules.push(current);
      continue;
    }
    if (!current) continue;
    if (trimmed.startsWith("!")) {
      const detachName = trimmed.slice(1).trim().toLowerCase();
      if (detachName) {
        current.entries.push({ kind: "detach", name: detachName });
      }
      continue;
    }
    const colonIdx = trimmed.indexOf(":");
    if (colonIdx === -1) continue;
    const name = trimmed.slice(0, colonIdx).trim();
    const value = trimmed.slice(colonIdx + 1).trim();
    if (name) {
      current.entries.push({ kind: "set", name, value });
    }
  }
  return rules;
}

function matchesHeaderPattern(pattern, pathname) {
  if (pattern === pathname) return true;
  if (!pattern.includes("*")) return false;
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`).test(pathname);
}

function resolveHeadersForPath(rules, pathname) {
  const map = new Map();
  for (const rule of rules) {
    if (!matchesHeaderPattern(rule.pattern, pathname)) continue;
    for (const entry of rule.entries) {
      const lower = entry.name.toLowerCase();
      if (entry.kind === "detach") {
        map.delete(lower);
      } else {
        const existing = map.get(lower);
        if (existing) {
          existing.values.push(entry.value);
        } else {
          map.set(lower, { name: entry.name, values: [entry.value] });
        }
      }
    }
  }
  const out = {};
  for (const { name, values } of map.values()) {
    out[name] = values.length === 1 ? values[0] : values;
  }
  return out;
}

function startStaticServer() {
  const rootPrefix = `${PUBLIC_DIR}${path.sep}`;
  const headerRules = parseHeadersRules();
  const hasGlobalCsp = Object.keys(resolveHeadersForPath(headerRules, "/")).some(
    (k) => k.toLowerCase() === "content-security-policy",
  );
  if (!hasGlobalCsp) {
    throw new Error("Missing Content-Security-Policy in site/_headers");
  }
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    let pathname;
    try {
      pathname = decodeURIComponent(reqUrl.pathname);
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Bad Request");
      return;
    }
    const routeHeaders = resolveHeadersForPath(headerRules, reqUrl.pathname);
    if (pathname.endsWith("/")) {
      pathname += "index.html";
    }
    const candidate = path.resolve(PUBLIC_DIR, `.${pathname}`);
    const safe = candidate === PUBLIC_DIR || candidate.startsWith(rootPrefix);

    const serveFile = (filePath, statusCode) => {
      const ext = path.extname(filePath).toLowerCase();
      const contentType = MIME_TYPES[ext] ?? "application/octet-stream";
      const body = fs.readFileSync(filePath);
      res.writeHead(statusCode, {
        ...routeHeaders,
        "Content-Type": contentType,
      });
      res.end(body);
    };

    if (!safe || !fs.existsSync(candidate) || fs.statSync(candidate).isDirectory()) {
      const notFoundPath = path.join(PUBLIC_DIR, "404.html");
      serveFile(notFoundPath, 404);
      return;
    }

    const status = pathname === "/404.html" ? 404 : 200;
    serveFile(candidate, status);
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("Unexpected server address"));
        return;
      }
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function routeToSlug(route) {
  if (route === "/") return "home";
  return route.replace(/^\/+|\/+$/g, "").replace(/[^a-z0-9]+/gi, "-");
}

async function run() {
  const screenshotDir = parseScreenshotDir(process.argv.slice(2));
  if (screenshotDir) {
    fs.mkdirSync(screenshotDir, { recursive: true });
  }

  const { server, baseUrl } = await startStaticServer();
  const browser = await chromium.launch();
  const failures = [];

  try {
    for (const viewport of VIEWPORTS) {
      for (const scheme of SCHEMES) {
        const context = await browser.newContext({
          viewport: { width: viewport.width, height: viewport.height },
          colorScheme: scheme,
          permissions: ["clipboard-read", "clipboard-write"],
        });

        try {
          for (const route of ROUTES) {
            const label = `${route} @ ${viewport.name} (${viewport.width}x${viewport.height}) [${scheme}]`;
            const page = await context.newPage();
            const runtimeErrors = [];

            page.on("pageerror", (err) => {
              runtimeErrors.push(`pageerror: ${err.message}`);
            });
            page.on("console", (msg) => {
              if (msg.type() !== "error") return;
              const text = msg.text();
              if (route === "/404.html" && /status of 404/i.test(text)) {
                return;
              }
              runtimeErrors.push(`console.error: ${text}`);
            });

            try {
              const response = await page.goto(`${baseUrl}${route}`, { waitUntil: "networkidle" });
              if (response) {
                const respHeaders = response.headers();
                if (route === "/") {
                  if (respHeaders["cross-origin-opener-policy"] !== "same-origin-allow-popups") {
                    failures.push(
                      `${label} unexpected COOP header: ${respHeaders["cross-origin-opener-policy"]}`,
                    );
                  }
                  if (respHeaders["referrer-policy"] !== "strict-origin-when-cross-origin") {
                    failures.push(
                      `${label} unexpected Referrer-Policy header: ${respHeaders["referrer-policy"]}`,
                    );
                  }
                }
                if (route === "/console/") {
                  if (respHeaders["x-robots-tag"] !== "noindex, nofollow") {
                    failures.push(
                      `${label} unexpected X-Robots-Tag header: ${respHeaders["x-robots-tag"]}`,
                    );
                  }
                  if (respHeaders["cache-control"] !== "no-store") {
                    failures.push(
                      `${label} unexpected Cache-Control header: ${respHeaders["cache-control"]}`,
                    );
                  }
                  if (respHeaders["referrer-policy"] !== "no-referrer") {
                    failures.push(
                      `${label} unexpected Referrer-Policy header: ${respHeaders["referrer-policy"]}`,
                    );
                  }
                  if (respHeaders["cross-origin-opener-policy"] !== "same-origin-allow-popups") {
                    failures.push(
                      `${label} unexpected COOP header: ${respHeaders["cross-origin-opener-policy"]}`,
                    );
                  }
                }
              }

              if (runtimeErrors.length > 0) {
                failures.push(`${label} runtime errors: ${runtimeErrors.join(" | ")}`);
              }

              const axe = await new AxeBuilder({ page })
                .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
                .analyze();
              if (axe.violations.length > 0) {
                const summary = axe.violations
                  .map(
                    (v) =>
                      `${v.id} (${v.impact}): ${v.nodes.map((n) => n.target.join(" ")).slice(0, 3).join(", ")}`,
                  )
                  .join("; ");
                failures.push(`${label} axe violations (${axe.violations.length}): ${summary}`);
              }

              const overflow = await checkNoHorizontalOverflow(page);
              if (!overflow.ok) {
                failures.push(
                  `${label} horizontal overflow: scrollWidth=${overflow.scrollWidth} > innerWidth=${overflow.innerWidth}`,
                );
              }

              const smallInputs = await checkInputFontSizes(page, 16);
              if (smallInputs.length > 0) {
                failures.push(`${label} input font-size < 16px: ${JSON.stringify(smallInputs)}`);
              }

              const nested = await checkNoNestedInteractive(page);
              if (nested.length > 0) {
                failures.push(`${label} nested interactive elements: ${JSON.stringify(nested)}`);
              }

              const themeEdge = await checkThemeColorMatchesTopEdge(page, scheme);
              if (!themeEdge.ok) {
                failures.push(
                  `${label} theme-color mismatch: ${JSON.stringify(themeEdge)}`,
                );
              }

              if (viewport.name === "phone" || viewport.name === "small-phone") {
                const touch = await checkTouchTargets(page, {
                  minSize: 43.5,
                  waivers: INLINE_PROSE_WAIVERS,
                });
                if (touch.failures.length > 0) {
                  failures.push(
                    `${label} touch target failures: ${JSON.stringify(touch.failures)}`,
                  );
                }
              }

              if (
                screenshotDir &&
                SCREENSHOT_ROUTES.has(route) &&
                SCREENSHOT_VIEWPORTS.has(viewport.name)
              ) {
                const fileName = `${routeToSlug(route)}-${viewport.name}-${scheme}.png`;
                await page.screenshot({
                  path: path.join(screenshotDir, fileName),
                  fullPage: true,
                });
              }

              await page.keyboard.press("Tab");
              const focusCheck = await checkActiveFocusNotObscured(page);
              if (!focusCheck.ok) {
                failures.push(`${label} focus obscured: ${JSON.stringify(focusCheck)}`);
              }
              await page.evaluate(() => {
                if (document.activeElement instanceof HTMLElement) {
                  document.activeElement.blur();
                }
              });

              if (route === "/") {
                const switcher = page.locator('.install-switcher[data-enhanced="true"]');
                if ((await switcher.count()) !== 1) {
                  failures.push(`${label} missing enhanced .install-switcher`);
                } else {
                  const uvTab = page.locator("#install-tab-uv");
                  const npmTab = page.locator("#install-tab-npm");
                  const uvPanel = page.locator("#install-panel-uv");
                  const npmPanel = page.locator("#install-panel-npm");
                  const installCopyBtn = page.locator("[data-install-copy]");

                  await npmTab.click();
                  const npmSelected = await npmTab.getAttribute("aria-selected");
                  const npmHidden = await npmPanel.evaluate((el) => el.hidden);
                  const uvHidden = await uvPanel.evaluate((el) => el.hidden);
                  if (npmSelected !== "true" || npmHidden || !uvHidden) {
                    failures.push(
                      `${label} npm tab switch failed: selected=${npmSelected}, npmHidden=${npmHidden}, uvHidden=${uvHidden}`,
                    );
                  }

                  await npmTab.press("ArrowLeft");
                  const uvSelected = await uvTab.getAttribute("aria-selected");
                  const uvHiddenAfter = await uvPanel.evaluate((el) => el.hidden);
                  const npmHiddenAfter = await npmPanel.evaluate((el) => el.hidden);
                  if (uvSelected !== "true" || uvHiddenAfter || !npmHiddenAfter) {
                    failures.push(
                      `${label} ArrowLeft tab switch failed: uvSelected=${uvSelected}, uvHidden=${uvHiddenAfter}, npmHidden=${npmHiddenAfter}`,
                    );
                  }

                  const beforeBox = await installCopyBtn.boundingBox();
                  await installCopyBtn.click();
                  await page.waitForFunction(
                    () => {
                      const btn = document.querySelector("[data-install-copy]");
                      return btn !== null && btn.textContent?.trim() === "Copied";
                    },
                    { timeout: 3000 },
                  );
                  const afterBox = await installCopyBtn.boundingBox();
                  if (!beforeBox || !afterBox || Math.abs(afterBox.width - beforeBox.width) > 1) {
                    failures.push(
                      `${label} install copy button width shifted: before=${beforeBox?.width}, after=${afterBox?.width}`,
                    );
                  }
                }

                const stepper = page.locator('.timeline-stepper[data-enhanced="true"]');
                if ((await stepper.count()) !== 1) {
                  failures.push(`${label} missing enhanced .timeline-stepper`);
                } else {
                  const verifyTimelineStage = async (expectedStep) => {
                    for (let s = 1; s <= 4; s += 1) {
                      const tabSelected = await page
                        .locator(`#timeline-tab-${s}`)
                        .getAttribute("aria-selected");
                      const panelHidden = await page
                        .locator(`#timeline-panel-${s}`)
                        .evaluate((el) => el.hidden);
                      if (s === expectedStep) {
                        if (tabSelected !== "true" || panelHidden) {
                          failures.push(
                            `${label} timeline step ${expectedStep} active check failed: tab${s}=${tabSelected}, panelHidden=${panelHidden}`,
                          );
                        }
                      } else if (tabSelected === "true" || !panelHidden) {
                        failures.push(
                          `${label} timeline step ${expectedStep} inactive check failed: tab${s}=${tabSelected}, panelHidden=${panelHidden}`,
                        );
                      }
                    }

                    const stageOverflow = await checkNoHorizontalOverflow(page);
                    if (!stageOverflow.ok) {
                      failures.push(
                        `${label} timeline step ${expectedStep} overflow: scrollWidth=${stageOverflow.scrollWidth} > innerWidth=${stageOverflow.innerWidth}`,
                      );
                    }

                    const stageAxe = await new AxeBuilder({ page })
                      .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
                      .analyze();
                    if (stageAxe.violations.length > 0) {
                      const summary = stageAxe.violations
                        .map(
                          (v) =>
                            `${v.id} (${v.impact}): ${v.nodes.map((n) => n.target.join(" ")).slice(0, 3).join(", ")}`,
                        )
                        .join("; ");
                      failures.push(
                        `${label} timeline step ${expectedStep} axe violations: ${summary}`,
                      );
                    }
                  };

                  await verifyTimelineStage(1);
                  await page.locator("#timeline-tab-2").click();
                  await verifyTimelineStage(2);
                  await page.locator("#timeline-tab-2").press("ArrowRight");
                  await verifyTimelineStage(3);
                  await page.locator("[data-timeline-next]").click();
                  await verifyTimelineStage(4);
                }
              }

              if (
                route === "/docs/cli/" &&
                (viewport.name === "phone" || viewport.name === "desktop")
              ) {
                const copyBtn = page.locator(".code-frame .copy-btn").first();
                if ((await copyBtn.count()) !== 1) {
                  failures.push(`${label} missing .code-frame .copy-btn`);
                } else {
                  const beforeBox = await copyBtn.boundingBox();
                  await copyBtn.click();
                  await page.waitForFunction(
                    () => {
                      const btn = document.querySelector(".code-frame .copy-btn");
                      return btn !== null && btn.textContent?.trim() === "Copied";
                    },
                    { timeout: 3000 },
                  );
                  const afterBox = await copyBtn.boundingBox();
                  if (!beforeBox || !afterBox || Math.abs(afterBox.width - beforeBox.width) > 1) {
                    failures.push(
                      `${label} code-frame copy button width shifted: before=${beforeBox?.width}, after=${afterBox?.width}`,
                    );
                  }
                }
              }

              if (
                route === "/console/" &&
                (viewport.name === "phone" || viewport.name === "desktop")
              ) {
                const coldErrors = await page.locator(".validation-error").count();
                if (coldErrors !== 0) {
                  failures.push(
                    `${label} expected 0 .validation-error on cold load, got ${coldErrors}`,
                  );
                }

                // 1. Unified 3-mode onboarding & invalid-submit focus recovery
                const gatewayInput = page.locator("#console-gateway-url");
                const manifestStatus = page.locator("#manifest-validation-status");
                const manifestSubmit = page.locator("#manifest-submit-button");
                const manifestCopy = page.locator("#manifest-copy-button");

                await page.locator('label[for="setup-mode-sovereign"]').click();
                const modeStateSov = await page.locator("#mode-section").getAttribute("data-state");
                if (modeStateSov !== "sovereign") {
                  failures.push(`${label} expected mode=sovereign, got ${modeStateSov}`);
                }
                const pristineSovErrors = await page.locator(".validation-error").count();
                if (pristineSovErrors !== 0) {
                  failures.push(
                    `${label} expected 0 .validation-error after switching to sovereign pristine, got ${pristineSovErrors}`,
                  );
                }

                await manifestSubmit.click();
                const focusedOnInvalid = await page.evaluate(() => document.activeElement?.id ?? "");
                const hasInvalidErr = await manifestStatus.evaluate((el) =>
                  el.classList.contains("validation-error"),
                );
                if (focusedOnInvalid !== "console-gateway-url" || !hasInvalidErr) {
                  failures.push(
                    `${label} invalid manifest submit failed: activeId=${focusedOnInvalid}, hasErr=${hasInvalidErr}`,
                  );
                }

                await gatewayInput.fill("http://127.0.0.1:18787");
                const copyDisabledOnBad = await manifestCopy.isDisabled();
                if (!copyDisabledOnBad) {
                  failures.push(`${label} expected manifest copy disabled for loopback http origin`);
                }

                await gatewayInput.fill("https://api.example.com");
                const hasOkClass = await manifestStatus.evaluate((el) =>
                  el.classList.contains("validation-ok"),
                );
                const copyEnabledOnOk = await manifestCopy.isEnabled();
                const setupCmdText = await page.locator("#setup-command-output").textContent();
                if (
                  !hasOkClass ||
                  !copyEnabledOnOk ||
                  !setupCmdText?.includes("--own-app --gateway-url https://api.example.com")
                ) {
                  failures.push(
                    `${label} valid shared origin check failed: ok=${hasOkClass}, copyEnabled=${copyEnabledOnOk}`,
                  );
                }

                await page.locator('label[for="setup-mode-hosted"]').click();
                await gatewayInput.fill("");

                // 2. Mocked Gateway API routes for live sign-in, Machine Keys, and Official App Relay
                const mockKeys = [
                  {
                    id: "key_session_1",
                    prefix: "wfg_sess01",
                    ownerUserId: 4242,
                    ownerLogin: "octo-dev",
                    allowedInstallations: [9001],
                    allowedRepos: ["octo-org/demo-repo"],
                    label: "Web Console",
                    createdAt: "2026-12-30T15:00:00.000Z",
                    lastUsedAt: "2026-12-30T16:00:00.000Z",
                    revoked: false,
                    revokedAt: null,
                  },
                  {
                    id: "key_old_revoked",
                    prefix: "wfg_old999",
                    ownerUserId: 4242,
                    ownerLogin: "octo-dev",
                    allowedInstallations: [9001],
                    allowedRepos: ["octo-org/demo-repo"],
                    label: "retired-runner",
                    createdAt: "2026-12-20T10:00:00.000Z",
                    lastUsedAt: "2026-12-25T11:30:00.000Z",
                    revoked: true,
                    revokedAt: "2026-12-28T09:00:00.000Z",
                  },
                ];
                let deleteCount = 0;
                let lastMintBody = null;
                let lastRelayBodies = [];

                await page.route("https://api.waitforgit.dev/**", async (routeReq) => {
                  const req = routeReq.request();
                  const reqUrl = new URL(req.url());
                  const method = req.method();
                  const authHeader = req.headers()["authorization"] ?? "";
                  const corsHeaders = {
                    "Access-Control-Allow-Origin": baseUrl,
                    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
                    "Access-Control-Allow-Headers": "Authorization, Content-Type",
                    "Content-Type": "application/json",
                  };

                  if (method === "OPTIONS") {
                    await routeReq.fulfill({ status: 204, headers: corsHeaders });
                    return;
                  }

                  if (!authHeader.startsWith("Bearer wfg_")) {
                    await routeReq.fulfill({
                      status: 401,
                      headers: corsHeaders,
                      body: JSON.stringify({ error: "invalid_token" }),
                    });
                    return;
                  }

                  if (reqUrl.pathname === "/v1/keys" && method === "GET") {
                    await routeReq.fulfill({
                      status: 200,
                      headers: corsHeaders,
                      body: JSON.stringify({ keys: mockKeys }),
                    });
                    return;
                  }

                  if (reqUrl.pathname === "/v1/keys" && method === "POST") {
                    const body = JSON.parse(req.postData() ?? "{}");
                    lastMintBody = body;
                    const created = {
                      id: "key_minted_2",
                      prefix: "wfg_mint02",
                      ownerUserId: 4242,
                      ownerLogin: "octo-dev",
                      allowedInstallations: body.installationIds ?? [9001],
                      allowedRepos: body.repos ?? ["octo-org/demo-repo"],
                      label: body.label ?? "ci-runner",
                      createdAt: "2026-12-30T16:15:00.000Z",
                      lastUsedAt: null,
                      revoked: false,
                      revokedAt: null,
                    };
                    mockKeys.unshift(created);
                    await routeReq.fulfill({
                      status: 201,
                      headers: corsHeaders,
                      body: JSON.stringify({
                        token: "wfg_mint02_SecretOneTimeTokenValue987654",
                        key: created,
                      }),
                    });
                    return;
                  }

                  if (reqUrl.pathname === "/v1/keys" && method === "DELETE") {
                    deleteCount += 1;
                    const body = JSON.parse(req.postData() ?? "{}");
                    const idx = mockKeys.findIndex((k) => k.id === body.id);
                    if (idx === -1) {
                      await routeReq.fulfill({
                        status: 404,
                        headers: corsHeaders,
                        body: JSON.stringify({ error: "key_not_found" }),
                      });
                      return;
                    }
                    mockKeys[idx] = {
                      ...mockKeys[idx],
                      revoked: true,
                      revokedAt: "2026-12-30T16:20:00.000Z",
                    };
                    await routeReq.fulfill({
                      status: 200,
                      headers: corsHeaders,
                      body: JSON.stringify({ revoked: true, key: mockKeys[idx] }),
                    });
                    return;
                  }

                  if (reqUrl.pathname === "/v1/relay/verify" && method === "POST") {
                    const body = JSON.parse(req.postData() ?? "{}");
                    lastRelayBodies.push(body);
                    if (body.action === "challenge") {
                      await routeReq.fulfill({
                        status: 201,
                        headers: corsHeaders,
                        body: JSON.stringify({
                          challengeToken: "wfg-challenge-demoTokenValue1234567890",
                          challengeUrl: "https://relay.example.com/.well-known/wfg-challenge",
                          host: "relay.example.com",
                          expiresAtMs: Date.parse("2026-12-30T16:40:00.000Z"),
                        }),
                      });
                      return;
                    }
                    await routeReq.fulfill({
                      status: 200,
                      headers: corsHeaders,
                      body: JSON.stringify({
                        verified: true,
                        host: "relay.example.com",
                        checkedUrl: "https://relay.example.com/.well-known/wfg-challenge",
                      }),
                    });
                    return;
                  }

                  await routeReq.fulfill({
                    status: 404,
                    headers: corsHeaders,
                    body: JSON.stringify({ error: "not_found" }),
                  });
                });

                // Stub popup open with a valid MessageEventSource to test strict origin + source pinning & close disarm
                await page.evaluate(() => {
                  const makeFakePopup = () => {
                    const ch = new MessageChannel();
                    const port = ch.port1;
                    port.closed = false;
                    port.close = () => {
                      port.closed = true;
                    };
                    return port;
                  };
                  window.__wfgMakeTestPopup = makeFakePopup;
                  window.open = () => {
                    const popup = makeFakePopup();
                    window.__wfgTestPopup = popup;
                    return popup;
                  };
                });

                await page.locator("#oauth-signin-button").click();
                const awaitingState = await page.locator("#auth-section").getAttribute("data-state");
                if (awaitingState !== "awaitingPopup") {
                  failures.push(`${label} expected awaitingPopup, got ${awaitingState}`);
                }

                // Untrusted origin message with matching source MUST be rejected
                await page.evaluate(() => {
                  window.dispatchEvent(
                    new MessageEvent("message", {
                      origin: "https://evil.example",
                      source: window.__wfgTestPopup,
                      data: {
                        type: "wfg:oauth-complete",
                        machineKey: "wfg_evil_123456789012",
                        keyId: "evil",
                        keyPrefix: "wfg_evil",
                        ownerLogin: "evil",
                        installations: [1],
                        repos: ["evil/repo"],
                      },
                    }),
                  );
                });
                const stillAwaitingOrigin = await page
                  .locator("#auth-section")
                  .getAttribute("data-state");
                if (stillAwaitingOrigin !== "awaitingPopup") {
                  failures.push(`${label} untrusted postMessage origin was accepted!`);
                }

                // Valid origin with wrong source (null and another MessagePort) MUST be rejected
                await page.evaluate(() => {
                  const otherPort = new MessageChannel().port1;
                  for (const badSource of [null, otherPort]) {
                    window.dispatchEvent(
                      new MessageEvent("message", {
                        origin: "https://api.waitforgit.dev",
                        source: badSource,
                        data: {
                          type: "wfg:oauth-complete",
                          machineKey: "wfg_sess01_InMemoryOnlyTokenValue123456",
                          keyId: "key_session_1",
                          keyPrefix: "wfg_sess01",
                          ownerLogin: "octo-dev",
                          installations: [9001],
                          repos: ["octo-org/demo-repo"],
                        },
                      }),
                    );
                  }
                });
                const stillAwaitingSource = await page
                  .locator("#auth-section")
                  .getAttribute("data-state");
                if (stillAwaitingSource !== "awaitingPopup") {
                  failures.push(`${label} postMessage with wrong source was accepted!`);
                }

                // Manual popup close MUST disarm awaitingPopup -> signedOut via 500 ms timer
                await page.evaluate(() => {
                  window.__wfgTestPopup.closed = true;
                });
                await page.waitForSelector('#auth-section[data-state="signedOut"]', {
                  timeout: 2500,
                });

                // Re-open fresh popup and dispatch valid origin + matching source
                await page.locator("#oauth-signin-button").click();
                await page.waitForSelector('#auth-section[data-state="awaitingPopup"]', {
                  timeout: 2000,
                });
                await page.evaluate(() => {
                  window.dispatchEvent(
                    new MessageEvent("message", {
                      origin: "https://api.waitforgit.dev",
                      source: window.__wfgTestPopup,
                      data: {
                        type: "wfg:oauth-complete",
                        machineKey: "wfg_sess01_InMemoryOnlyTokenValue123456",
                        keyId: "key_session_1",
                        keyPrefix: "wfg_sess01",
                        ownerLogin: "octo-dev",
                        installations: [9001],
                        repos: ["octo-org/demo-repo"],
                      },
                    }),
                  );
                });

                await page.waitForSelector('.key-row[data-key-id="key_session_1"]', {
                  timeout: 3000,
                });
                const connectedState = await page.locator("#auth-section").getAttribute("data-state");
                const storageCounts = await page.evaluate(() => ({
                  ls: window.localStorage.length,
                  ss: window.sessionStorage.length,
                }));
                if (connectedState !== "connected" || storageCounts.ls !== 0 || storageCounts.ss !== 0) {
                  failures.push(
                    `${label} connected/storage invariant failed: state=${connectedState}, storage=${JSON.stringify(storageCounts)}`,
                  );
                }

                // 3. Mint narrowed Machine Key (invalid submit focus + valid mint + copy width)
                await page.locator("#mint-key-submit").click();
                const mintInvalidFocus = await page.evaluate(() => document.activeElement?.id ?? "");
                if (mintInvalidFocus !== "mint-key-label") {
                  failures.push(
                    `${label} invalid mint submit did not focus #mint-key-label (got ${mintInvalidFocus})`,
                  );
                }

                await page.locator("#mint-key-label").fill("ci-runner");
                await page.locator("#mint-key-repos").fill("octo-org/demo-repo");
                await page.locator("#mint-key-submit").click();
                await page.waitForSelector('#key-mint-panel[data-state="revealed"]', {
                  timeout: 3000,
                });
                await page.waitForSelector('.key-row[data-key-id="key_minted_2"]', {
                  timeout: 3000,
                });

                if (
                  !lastMintBody ||
                  lastMintBody.label !== "ci-runner" ||
                  !Array.isArray(lastMintBody.repos) ||
                  lastMintBody.repos[0] !== "octo-org/demo-repo" ||
                  Object.prototype.hasOwnProperty.call(lastMintBody, "installationIds")
                ) {
                  failures.push(
                    `${label} unexpected POST /v1/keys payload: ${JSON.stringify(lastMintBody)}`,
                  );
                }

                const mintCopyBtn = page.locator("#mint-reveal-copy");
                const mintBeforeBox = await mintCopyBtn.boundingBox();
                await mintCopyBtn.click();
                await page.waitForFunction(
                  () => document.querySelector("#mint-reveal-copy")?.textContent?.trim() === "Copied",
                  { timeout: 3000 },
                );
                const mintAfterBox = await mintCopyBtn.boundingBox();
                if (
                  !mintBeforeBox ||
                  !mintAfterBox ||
                  Math.abs(mintAfterBox.width - mintBeforeBox.width) > 1
                ) {
                  failures.push(
                    `${label} mint copy button width shifted: before=${mintBeforeBox?.width}, after=${mintAfterBox?.width}`,
                  );
                }

                // Connected + Minted state a11y, overflow, touch targets & screenshot
                const connectedOverflow = await checkNoHorizontalOverflow(page);
                if (!connectedOverflow.ok) {
                  failures.push(
                    `${label} connected overflow: scrollWidth=${connectedOverflow.scrollWidth} > innerWidth=${connectedOverflow.innerWidth}`,
                  );
                }
                const connectedAxe = await new AxeBuilder({ page })
                  .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
                  .analyze();
                if (connectedAxe.violations.length > 0) {
                  const summary = connectedAxe.violations
                    .map(
                      (v) =>
                        `${v.id} (${v.impact}): ${v.nodes.map((n) => n.target.join(" ")).slice(0, 3).join(", ")}`,
                    )
                    .join("; ");
                  failures.push(`${label} connected axe violations: ${summary}`);
                }
                if (viewport.name === "phone") {
                  const connTouch = await checkTouchTargets(page, {
                    minSize: 43.5,
                    waivers: INLINE_PROSE_WAIVERS,
                  });
                  if (connTouch.failures.length > 0) {
                    failures.push(
                      `${label} connected touch target failures: ${JSON.stringify(connTouch.failures)}`,
                    );
                  }
                }
                if (screenshotDir) {
                  await page.screenshot({
                    path: path.join(
                      screenshotDir,
                      `console-connected-${viewport.name}-${scheme}.png`,
                    ),
                    fullPage: true,
                  });
                }

                await page.locator("#mint-reveal-dismiss").click();
                const clearedToken = await page.locator("#mint-reveal-token").textContent();
                if ((clearedToken ?? "").length !== 0) {
                  failures.push(`${label} minted token not cleared on dismiss`);
                }

                // 4. 5-second inline Undo cancellation + actual commit revocation
                const siblingRow = page.locator('.key-row[data-key-id="key_session_1"]');
                const siblingTopBefore = (await siblingRow.boundingBox())?.top ?? 0;

                await page.locator('[data-revoke-key="key_minted_2"]').click();
                await page.waitForSelector('[data-undo-revoke="key_minted_2"]', {
                  timeout: 2000,
                });
                const pendingRowState = await page
                  .locator('.key-row[data-key-id="key_minted_2"]')
                  .getAttribute("data-state");
                if (pendingRowState !== "pendingUndo") {
                  failures.push(`${label} expected pendingUndo row state, got ${pendingRowState}`);
                }

                // Focus Undo and confirm a 1-second countdown tick updates in place without losing focus
                await page.locator('[data-undo-revoke="key_minted_2"]').focus();
                await page.waitForFunction(
                  () =>
                    document
                      .querySelector('.key-row[data-key-id="key_minted_2"] [data-undo-countdown]')
                      ?.textContent?.includes("Revoking in 4s") ?? false,
                  { timeout: 2500 },
                );
                const undoStillFocused = await page.evaluate(
                  () => document.activeElement?.getAttribute("data-undo-revoke") === "key_minted_2",
                );
                if (!undoStillFocused) {
                  failures.push(`${label} Undo button lost keyboard focus during 1s countdown tick`);
                }

                await page.locator('[data-undo-revoke="key_minted_2"]').click();
                await page.waitForSelector('[data-revoke-key="key_minted_2"]', {
                  timeout: 2000,
                });
                if (deleteCount !== 0) {
                  failures.push(`${label} Undo did not cancel DELETE /v1/keys (deleteCount=${deleteCount})`);
                }

                // Commit revocation (run full 5s timer on desktop+light & phone+dark to keep suite fast while covering both layouts)
                if (
                  (viewport.name === "desktop" && scheme === "light") ||
                  (viewport.name === "phone" && scheme === "dark")
                ) {
                  await page.locator('[data-revoke-key="key_minted_2"]').click();
                  await page.waitForSelector(
                    '.key-row[data-key-id="key_minted_2"][data-key-revoked="true"]',
                    { timeout: 8000 },
                  );
                  if (deleteCount !== 1) {
                    failures.push(
                      `${label} expected 1 DELETE /v1/keys after 5s countdown, got ${deleteCount}`,
                    );
                  }
                } else {
                  const siblingTopAfterUndo = (await siblingRow.boundingBox())?.top ?? 0;
                  if (Math.abs(siblingTopAfterUndo - siblingTopBefore) > 2) {
                    failures.push(
                      `${label} sibling key row shifted vertically: before=${siblingTopBefore}, after=${siblingTopAfterUndo}`,
                    );
                  }
                }

                // 5. Official App Relay 2-phase Challenge -> Verify
                await page.locator('label[for="setup-mode-relay"]').click();
                await gatewayInput.fill("https://relay.example.com");
                await page.locator("#relay-challenge-button").click();
                await page.waitForSelector('#relay-verify[data-state="challengeReady"]', {
                  timeout: 3000,
                });

                const challengeUrlText = await page.locator("#relay-challenge-url").textContent();
                if (challengeUrlText !== "https://relay.example.com/.well-known/wfg-challenge") {
                  failures.push(`${label} unexpected challenge URL: ${challengeUrlText}`);
                }

                const relayOverflow = await checkNoHorizontalOverflow(page);
                if (!relayOverflow.ok) {
                  failures.push(
                    `${label} relay challenge overflow: scrollWidth=${relayOverflow.scrollWidth} > innerWidth=${relayOverflow.innerWidth}`,
                  );
                }
                const relayAxe = await new AxeBuilder({ page })
                  .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
                  .analyze();
                if (relayAxe.violations.length > 0) {
                  const summary = relayAxe.violations
                    .map(
                      (v) =>
                        `${v.id} (${v.impact}): ${v.nodes.map((n) => n.target.join(" ")).slice(0, 3).join(", ")}`,
                    )
                    .join("; ");
                  failures.push(`${label} relay challenge axe violations: ${summary}`);
                }
                if (screenshotDir) {
                  await page.screenshot({
                    path: path.join(screenshotDir, `console-relay-${viewport.name}-${scheme}.png`),
                    fullPage: true,
                  });
                }

                await page.locator("#relay-verify-button").click();
                await page.waitForSelector('#relay-verify[data-state="verified"]', {
                  timeout: 3000,
                });
                if (
                  lastRelayBodies.length < 2 ||
                  lastRelayBodies[0]?.action !== "challenge" ||
                  lastRelayBodies[1]?.action !== "verify"
                ) {
                  failures.push(
                    `${label} unexpected relay verify calls: ${JSON.stringify(lastRelayBodies)}`,
                  );
                }

                // 6. Disconnect clears in-memory session & manual key password input meets 16px floor
                await page.locator("#auth-disconnect-button").click();
                const signedOutAgain = await page.locator("#auth-section").getAttribute("data-state");
                if (signedOutAgain !== "signedOut") {
                  failures.push(`${label} Disconnect failed: state=${signedOutAgain}`);
                }

                await page.locator("#manual-key-disclosure summary").click();
                const manualSmallInputs = await checkInputFontSizes(page, 16);
                if (manualSmallInputs.length > 0) {
                  failures.push(
                    `${label} manual key input font-size < 16px: ${JSON.stringify(manualSmallInputs)}`,
                  );
                }
                await page.locator("#manual-key-input").fill("wfg_sess01_ManualTestKey123456");
                await page.locator("#manual-key-submit").click();
                await page.waitForSelector('#auth-section[data-state="connected"]', {
                  timeout: 3000,
                });
              }
            } finally {
              await page.close();
            }
          }
        } finally {
          await context.close();
        }
      }
    }
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }

  if (failures.length > 0) {
    console.error(`site browser verification failed with ${failures.length} issue(s):`);
    for (const item of failures) {
      console.error(`- ${item}`);
    }
    process.exit(1);
  }

  console.log(
    `site browser verification passed: ${ROUTES.length} routes x ${VIEWPORTS.length} viewports x ${SCHEMES.length} schemes`,
  );
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
