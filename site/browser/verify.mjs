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

function readGlobalCspHeader() {
  const headersRaw = fs.readFileSync(path.join(PUBLIC_DIR, "_headers"), "utf8");
  const match = /^\s*Content-Security-Policy:\s*(.+)$/m.exec(headersRaw);
  if (!match?.[1]) {
    throw new Error("Missing Content-Security-Policy in site/public/_headers");
  }
  return match[1].trim();
}

function startStaticServer() {
  const rootPrefix = `${PUBLIC_DIR}${path.sep}`;
  const cspHeader = readGlobalCspHeader();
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
        "Content-Type": contentType,
        "Content-Security-Policy": cspHeader,
        "X-Content-Type-Options": "nosniff",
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
              await page.goto(`${baseUrl}${route}`, { waitUntil: "networkidle" });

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

                const gatewayInput = page.locator("#manifest-gateway-url");
                const submitButton = page.locator("#manifest-submit-button");
                const statusEl = page.locator("#manifest-validation-status");

                await gatewayInput.fill("http://127.0.0.1:18787");
                const hasBadClass = await statusEl.evaluate((el) =>
                  el.classList.contains("validation-error"),
                );
                const disabledOnBad = await submitButton.isDisabled();
                if (!hasBadClass || !disabledOnBad) {
                  failures.push(
                    `${label} bad origin check failed: validation-error=${hasBadClass}, disabled=${disabledOnBad}`,
                  );
                }

                await gatewayInput.fill("https://api.example.com");
                const hasOkClass = await statusEl.evaluate((el) =>
                  el.classList.contains("validation-ok"),
                );
                const enabledOnOk = await submitButton.isEnabled();
                if (!hasOkClass || !enabledOnOk) {
                  failures.push(
                    `${label} valid origin check failed: validation-ok=${hasOkClass}, enabled=${enabledOnOk}`,
                  );
                }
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
