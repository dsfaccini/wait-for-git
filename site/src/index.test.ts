import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { describe, expect, it } from "vitest";
import {
  DOC_PAGES,
  REQUIRED_PUBLIC_FILES,
  SCRO_RECOMMENDATION,
  SCRO_URL,
  SITE_DOMAIN,
  extractElementIds,
  extractFragmentReferences,
  extractHtmlHeadings,
  extractHttpsUrls,
  extractInternalAssetPaths,
  extractInternalMarkdownLinks,
  extractLlmsMarkdownPaths,
  extractMarkdownAlternateHref,
  extractMarkdownFragmentReferences,
  extractMarkdownH2Headings,
  extractMarkdownHeadingSlugs,
  extractSitemapUrls,
  hasDollarPricing,
  listPublicFiles,
  resolvePublicPath,
} from "./index.js";

const CURRENT_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(CURRENT_DIR, "..", "..");
const PUBLIC_DIR = join(CURRENT_DIR, "..", "public");
const PROTOCOL_INDEX_PATH = join(REPO_ROOT, "protocol", "src", "core.ts");
const GATEWAY_MANIFEST_PATH = join(REPO_ROOT, "gateway", "src", "auth", "manifest.ts");

function parseObjectEntries(block: string): Record<string, string> {
  const entries: Record<string, string> = {};
  for (const match of block.matchAll(/\b([a-z_]+)\s*:\s*"([^"]+)"/g)) {
    const key = match[1];
    const value = match[2];
    if (key !== undefined && value !== undefined) {
      Object.defineProperty(entries, key, {
        value,
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
  }
  return entries;
}

function parseQuotedList(block: string): readonly string[] {
  const items: string[] = [];
  for (const match of block.matchAll(/"([a-z0-9_]+)"/g)) {
    const value = match[1];
    if (value !== undefined) {
      items.push(value);
    }
  }
  return items;
}

function parseManifestSpec(source: string): {
  readonly permissions: Record<string, string>;
  readonly events: readonly string[];
  readonly defaultAppName: string;
  readonly defaultDescription: string;
  readonly redirectPath: string;
} {
  const permsMatch = /const SOVEREIGN_APP_PERMISSIONS[\s\S]*?=\s*(?:Object\.freeze\()?\{([\s\S]*?)\}(?:\))?;/.exec(
    source,
  );
  const eventsMatch = /const SOVEREIGN_APP_EVENTS[\s\S]*?=\s*(?:Object\.freeze\()?\[([\s\S]*?)\](?:\))?;/.exec(
    source,
  );
  const nameMatch = /input\.appName\s*\?\?\s*"([^"]+)"/.exec(source);
  const descMatch = /input\.description\s*\?\?\s*"([^"]+)"/.exec(source);
  const redirectMatch = /input\.redirectPath\s*\?\?\s*"([^"]+)"/.exec(source);
  return {
    permissions: parseObjectEntries(permsMatch?.[1] ?? ""),
    events: parseQuotedList(eventsMatch?.[1] ?? ""),
    defaultAppName: nameMatch?.[1] ?? "",
    defaultDescription: descMatch?.[1] ?? "",
    redirectPath: redirectMatch?.[1] ?? "",
  };
}

function decodeHtmlEntitiesAndStripControl(raw: string): string {
  const decoded = raw
    .replace(/&#x([0-9a-f]+);?/gi, (_, hex: string) => {
      const code = Number.parseInt(hex, 16);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff
        ? String.fromCodePoint(code)
        : "";
    })
    .replace(/&#(\d+);?/g, (_, dec: string) => {
      const code = Number.parseInt(dec, 10);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff
        ? String.fromCodePoint(code)
        : "";
    })
    .replace(/&colon;/gi, ":")
    .replace(/&tab;/gi, "\t")
    .replace(/&newline;/gi, "\n")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&apos;/gi, "'");
  return decoded.replace(/[\u0000-\u0020\u007f]+/g, "");
}

interface StubClassList {
  add(...tokens: string[]): void;
  remove(...tokens: string[]): void;
  contains(token: string): boolean;
}

interface StubElement {
  id: string;
  value: string;
  checked: boolean;
  disabled: boolean;
  hidden: boolean;
  placeholder: string;
  action: string;
  textContent: string;
  focused: boolean;
  parentNode: StubElement | null;
  attributes: Map<string, string>;
  classList: StubClassList;
  setAttribute(name: string, value: string): void;
  getAttribute(name: string): string | null;
  removeAttribute(name: string): void;
  focus(): void;
  addEventListener(type: string, listener: (event: { preventDefault(): void }) => void): void;
  dispatchEvent(type: string): { readonly defaultPrevented: boolean };
}

function createStubElement(id: string, initialValue = "", checked = false): StubElement {
  const classes = new Set<string>();
  const listeners = new Map<string, ((event: { preventDefault(): void }) => void)[]>();
  const attributes = new Map<string, string>();
  const el: StubElement = {
    id,
    value: initialValue,
    checked,
    disabled: false,
    hidden: false,
    placeholder: "",
    action: "",
    textContent: "",
    focused: false,
    parentNode: null,
    attributes,
    classList: {
      add(...tokens: string[]): void {
        for (const token of tokens) {
          classes.add(token);
        }
      },
      remove(...tokens: string[]): void {
        for (const token of tokens) {
          classes.delete(token);
        }
      },
      contains(token: string): boolean {
        return classes.has(token);
      },
    },
    setAttribute(name: string, value: string): void {
      attributes.set(name, value);
    },
    getAttribute(name: string): string | null {
      return attributes.get(name) ?? null;
    },
    removeAttribute(name: string): void {
      attributes.delete(name);
    },
    focus(): void {
      el.focused = true;
    },
    addEventListener(type: string, listener: (event: { preventDefault(): void }) => void): void {
      const existing = listeners.get(type) ?? [];
      existing.push(listener);
      listeners.set(type, existing);
    },
    dispatchEvent(type: string): { readonly defaultPrevented: boolean } {
      let defaultPrevented = false;
      const event = {
        preventDefault(): void {
          defaultPrevented = true;
        },
      };
      for (const listener of listeners.get(type) ?? []) {
        listener(event);
      }
      return { defaultPrevented };
    },
  };
  return el;
}

interface UiFlowValidationResult {
  readonly ok: boolean;
  readonly field?: string;
  readonly error?: string;
  readonly origin?: string;
  readonly payload?: Record<string, unknown>;
  readonly scope?: Record<string, unknown>;
}

interface UiFlowState {
  readonly state: string;
  readonly secondsLeft?: number;
  readonly invalidField?: string | null;
  readonly errorMessage?: string | null;
  readonly errorCode?: string | null;
  readonly challengeToken?: string | null;
  readonly host?: string | null;
  readonly checkedUrl?: string | null;
  readonly manifest?: Record<string, unknown> | null;
  readonly action?: string;
  readonly apiOrigin?: string | null;
}

interface UiFlowsApi {
  readonly REVOKE_UNDO_SECONDS: number;
  readonly GITHUB_PERSONAL_APPS_NEW: string;
  initialModeState(initialMode?: string): UiFlowState;
  nextMode(current: UiFlowState, event: Record<string, unknown>): UiFlowState | null;
  resolveModeContext(modeState: UiFlowState): Record<string, unknown>;
  initialAuthSessionState(): UiFlowState;
  nextAuthSession(current: UiFlowState, event: Record<string, unknown>): UiFlowState | null;
  initialKeyMintState(): UiFlowState;
  nextKeyMint(current: UiFlowState, event: Record<string, unknown>): UiFlowState | null;
  initialKeyRevokeState(): UiFlowState;
  nextKeyRevoke(current: UiFlowState, event: Record<string, unknown>): UiFlowState | null;
  initialRelayVerifyState(): UiFlowState;
  nextRelayVerify(current: UiFlowState, event: Record<string, unknown>): UiFlowState | null;
  initialManifestState(): UiFlowState;
  nextManifest(current: UiFlowState, event: Record<string, unknown>): UiFlowState | null;
  validateMintKeyInput(input: Record<string, string>): UiFlowValidationResult;
  validateRelayScopeInput(input: Record<string, string>): UiFlowValidationResult;
  isValidOAuthCompleteMessage(
    eventOrigin: string,
    expectedOrigin: string,
    data: unknown,
  ): Record<string, unknown> | null;
}

function loadUiFlowsVm(uiFlowsJs: string): UiFlowsApi {
  const windowObj: { WfgUiFlows?: UiFlowsApi } = {};
  const globalObj: Record<string, unknown> = {};
  const context = {
    URL,
    Object,
    Array,
    JSON,
    Number,
    Boolean,
    String,
    RegExp,
    Set,
    encodeURIComponent,
    window: windowObj,
    globalThis: globalObj,
  };
  vm.runInNewContext(uiFlowsJs, context, { filename: "ui-flows.js" });
  const flows = windowObj.WfgUiFlows;
  if (flows === undefined) {
    throw new Error("ui-flows.js did not export window.WfgUiFlows");
  }
  return flows;
}

function runConsoleJsHarness(uiFlowsJs: string, consoleJs: string): {
  readonly elements: ReadonlyMap<string, StubElement>;
  readonly radios: readonly StubElement[];
  readonly windowObj: Record<string, unknown>;
  readonly dispatchWindowEvent: (type: string, event?: Record<string, unknown>) => void;
  readonly advanceIntervals: () => void;
  readonly activeIntervalCount: () => number;
} {
  const elements = new Map<string, StubElement>();
  const register = (id: string, value = "", checked = false): StubElement => {
    const el = createStubElement(id, value, checked);
    elements.set(id, el);
    return el;
  };

  const hostedRadio = register("setup-mode-hosted", "hosted", true);
  const relayRadio = register("setup-mode-relay", "relay", false);
  const sovereignRadio = register("setup-mode-sovereign", "sovereign", false);
  const radios = [hostedRadio, relayRadio, sovereignRadio];

  register("mode-section");
  register("console-gateway-url", "");
  register("console-gateway-label", "");
  register("mode-validation-status");
  register("setup-api-key-stdin", "", false);
  register("setup-command-output");
  register("setup-copy-button");

  register("auth-section");
  register("auth-signed-out");
  register("auth-awaiting-popup");
  register("auth-connected");
  register("oauth-signin-button");
  register("oauth-cancel-button");
  register("manual-key-form");
  register("manual-key-input", "");
  register("manual-key-submit");
  register("manual-key-status");

  register("relay-verify");
  register("relay-target-summary");
  register("relay-verify-form");
  register("relay-scope-repo", "");
  register("relay-scope-installation", "");
  register("relay-challenge-button");
  register("relay-challenge-panel");
  register("relay-challenge-url");
  register("relay-challenge-token");
  register("relay-verify-button");
  register("relay-verified-panel");
  register("relay-verify-status");
  register("relay-verify-error-details");

  register("sovereign-manifest");
  register("manifest-origin-summary");
  register("manifest-jump-gateway");
  const form = register("sovereign-manifest-form");
  form.action = "https://github.com/settings/apps/new";
  register("manifest-app-name", "wait-for-git Sovereign");
  register("manifest-org-slug", "");
  register("manifest-hidden-input", "");
  register("manifest-json-output");
  register("manifest-validation-status");
  register("manifest-copy-button");
  register("manifest-submit-button");

  const docListeners = new Map<string, (() => void)[]>();
  const winListeners = new Map<string, ((event: Record<string, unknown>) => void)[]>();
  const intervals = new Map<number, () => void>();
  let nextIntervalId = 1;
  const winObj: Record<string, unknown> = {
    location: { hash: "", origin: "https://waitforgit.dev" },
    setTimeout: () => 0,
    clearTimeout: () => undefined,
    setInterval: (cb: () => void) => {
      const id = nextIntervalId;
      nextIntervalId += 1;
      intervals.set(id, cb);
      return id;
    },
    clearInterval: (id: number) => {
      intervals.delete(id);
    },
    addEventListener: (type: string, listener: (event: Record<string, unknown>) => void) => {
      const list = winListeners.get(type) ?? [];
      list.push(listener);
      winListeners.set(type, list);
    },
  };
  const context = {
    URL,
    Object,
    Array,
    JSON,
    Number,
    Boolean,
    String,
    RegExp,
    Set,
    Map,
    Date,
    Promise,
    encodeURIComponent,
    navigator: {},
    window: winObj,
    globalThis: {},
    document: {
      getElementById(id: string): StubElement | null {
        return elements.get(id) ?? null;
      },
      querySelectorAll(selector: string): readonly StubElement[] {
        if (selector === 'input[name="setup-mode"]') {
          return radios;
        }
        return [];
      },
      addEventListener(type: string, listener: () => void): void {
        const list = docListeners.get(type) ?? [];
        list.push(listener);
        docListeners.set(type, list);
      },
    },
  };

  vm.runInNewContext(uiFlowsJs, context, { filename: "ui-flows.js" });
  vm.runInNewContext(consoleJs, context, { filename: "console.js" });
  for (const listener of docListeners.get("DOMContentLoaded") ?? []) {
    listener();
  }
  return {
    elements,
    radios,
    windowObj: winObj,
    dispatchWindowEvent(type: string, event: Record<string, unknown> = {}): void {
      for (const listener of winListeners.get(type) ?? []) {
        listener(event);
      }
    },
    advanceIntervals(): void {
      for (const cb of Array.from(intervals.values())) {
        cb();
      }
    },
    activeIntervalCount(): number {
      return intervals.size;
    },
  };
}

function readPublic(relativePath: string): string {
  return readFileSync(join(PUBLIC_DIR, relativePath), "utf8");
}

function parseProtocolExitCodes(source: string): readonly { readonly name: string; readonly code: string }[] {
  const blockMatch = /export const EXIT_CODE[\s\S]*?=\s*\{([\s\S]*?)\};/.exec(source);
  const block = blockMatch?.[1] ?? "";
  const entries: { readonly name: string; readonly code: string }[] = [];
  for (const match of block.matchAll(/\b([A-Z_]+):\s*(\d+)\s*,/g)) {
    const name = match[1];
    const code = match[2];
    if (name !== undefined && code !== undefined) {
      entries.push({ name, code });
    }
  }
  return entries;
}

function parseProtocolVerdicts(source: string): readonly string[] {
  const blockMatch = /export const VerdictSchema = z\.enum\(\[([\s\S]*?)\]\);/.exec(source);
  const block = blockMatch?.[1] ?? "";
  const verdicts: string[] = [];
  for (const match of block.matchAll(/"([A-Z_]+)"/g)) {
    const verdict = match[1];
    if (verdict !== undefined) {
      verdicts.push(verdict);
    }
  }
  return verdicts;
}

describe("@wfg/site verification", () => {
  it("binds primary domain waitforgit.dev", () => {
    expect(SITE_DOMAIN).toBe("waitforgit.dev");
  });

  it("includes every required HTML page, stylesheet, markdown mirror, llms.txt, robots.txt, and sitemap.xml", () => {
    for (const file of REQUIRED_PUBLIC_FILES) {
      expect(existsSync(join(PUBLIC_DIR, file)), `missing ${file}`).toBe(true);
    }
  });

  it("resolves every internal href, src, and fragment id across all HTML files and markdown mirrors", () => {
    const files = listPublicFiles(PUBLIC_DIR);
    const htmlFiles = files.filter((file) => file.endsWith(".html"));
    expect(htmlFiles.length).toBeGreaterThanOrEqual(8);

    for (const file of htmlFiles) {
      const html = readPublic(file);
      const links = extractInternalAssetPaths(html);
      expect(links.length, `${file} should link local assets`).toBeGreaterThan(0);
      for (const link of links) {
        const resolved = resolvePublicPath(PUBLIC_DIR, link, file);
        expect(resolved, `broken internal link ${link} in ${file}`).not.toBeNull();
        const hashIndex = link.indexOf("#");
        if (hashIndex !== -1 && resolved !== null && resolved.endsWith(".html")) {
          const fragment = link.slice(hashIndex + 1);
          if (fragment.length > 0) {
            const targetIds = extractElementIds(readFileSync(resolved, "utf8"));
            expect(
              targetIds.has(fragment),
              `missing target fragment #${fragment} for ${link} in ${file}`,
            ).toBe(true);
          }
        }
      }
      const ids = extractElementIds(html);
      for (const fragment of extractFragmentReferences(html)) {
        expect(ids.has(fragment), `missing fragment #${fragment} in ${file}`).toBe(true);
      }
    }

    const mdFiles = files.filter((file) => file.endsWith(".md"));
    for (const file of mdFiles) {
      const md = readPublic(file);
      const localSlugs = extractMarkdownHeadingSlugs(md);
      for (const fragment of extractMarkdownFragmentReferences(md)) {
        expect(localSlugs.has(fragment), `missing markdown fragment #${fragment} in ${file}`).toBe(
          true,
        );
      }
      for (const link of extractInternalMarkdownLinks(md)) {
        const resolved = resolvePublicPath(PUBLIC_DIR, link, file);
        expect(resolved, `broken markdown link ${link} in ${file}`).not.toBeNull();
        const hashIndex = link.indexOf("#");
        if (hashIndex !== -1 && resolved !== null) {
          const fragment = link.slice(hashIndex + 1);
          if (fragment.length > 0 && resolved.endsWith(".html")) {
            const targetIds = extractElementIds(readFileSync(resolved, "utf8"));
            expect(
              targetIds.has(fragment),
              `missing target fragment #${fragment} for ${link} in ${file}`,
            ).toBe(true);
          } else if (fragment.length > 0 && resolved.endsWith(".md")) {
            const targetSlugs = extractMarkdownHeadingSlugs(readFileSync(resolved, "utf8"));
            expect(
              targetSlugs.has(fragment),
              `missing target markdown fragment #${fragment} for ${link} in ${file}`,
            ).toBe(true);
          }
        }
      }
    }
  });

  it("enforces required metadata, single h1, and monotonic heading hierarchy across all HTML files", () => {
    const htmlFiles = listPublicFiles(PUBLIC_DIR).filter((file) => file.endsWith(".html"));
    for (const file of htmlFiles) {
      const html = readPublic(file);
      expect(/<title>[^<]+<\/title>/i.test(html), `missing title in ${file}`).toBe(true);
      expect(
        /<meta\b[^>]*name="description"[^>]*content="[^"]+"/i.test(html),
        `missing meta description in ${file}`,
      ).toBe(true);
      if (file === "404.html") {
        expect(
          /<link\b[^>]*rel="canonical"/i.test(html),
          "404.html must omit rel=canonical",
        ).toBe(false);
        expect(html).toContain('<meta name="robots" content="noindex" />');
      } else {
        expect(
          /<link\b[^>]*rel="canonical"[^>]*href="https:\/\/waitforgit\.dev\/[^"]*"/i.test(html),
          `missing canonical link in ${file}`,
        ).toBe(true);
      }

      expect(
        /<meta\b[^>]*property="og:title"[^>]*content="[^"]+"/i.test(html),
        `missing og:title in ${file}`,
      ).toBe(true);
      expect(
        /<meta\b[^>]*property="og:image"[^>]*content="https:\/\/waitforgit\.dev\/og-image\.png"/i.test(html),
        `missing og:image in ${file}`,
      ).toBe(true);
      expect(
        /<link\b[^>]*rel="describedby"[^>]*href="https:\/\/waitforgit\.dev\/llms\.txt"/i.test(html),
        `missing describedby link in ${file}`,
      ).toBe(true);
      expect(
        /<link\b[^>]*rel="icon"[^>]*href="\/favicon\.svg"/i.test(html),
        `missing favicon link in ${file}`,
      ).toBe(true);
      expect(
        /<link\b[^>]*rel="apple-touch-icon"[^>]*href="\/apple-touch-icon\.png"/i.test(html),
        `missing apple-touch-icon link in ${file}`,
      ).toBe(true);

      const headings = extractHtmlHeadings(html);
      const h1Count = headings.filter((heading) => heading.level === 1).length;
      expect(h1Count, `${file} must have exactly one h1`).toBe(1);
      for (let index = 1; index < headings.length; index += 1) {
        const previous = headings[index - 1]?.level ?? 1;
        const current = headings[index]?.level ?? 1;
        expect(
          current <= previous + 1,
          `skipped heading level h${previous} -> h${current} in ${file}`,
        ).toBe(true);
      }
    }

    const consoleHtml = readPublic("console/index.html");
    expect(consoleHtml).toContain('<meta name="robots" content="noindex, nofollow" />');
    expect(consoleHtml).not.toMatch(/\bstyle\s*=/i);
  });

  it("maintains full parity between doc HTML alternate links, h2 headings, markdown mirrors, and llms.txt", () => {
    const llmsTxt = readPublic("llms.txt");
    const llmsUrls = extractHttpsUrls(llmsTxt);
    expect(llmsUrls.length).toBeGreaterThan(0);
    for (const url of llmsUrls) {
      expect(new URL(url).hostname, `unexpected host in llms.txt: ${url}`).toBe(SITE_DOMAIN);
    }

    const listedMirrors = extractLlmsMarkdownPaths(llmsTxt);
    const expectedMirrors = DOC_PAGES.map((page) => page.alternateHref).sort();
    for (const mirror of listedMirrors) {
      expect(
        resolvePublicPath(PUBLIC_DIR, mirror),
        `llms.txt mirror missing on disk: ${mirror}`,
      ).not.toBeNull();
    }
    expect(listedMirrors).toEqual(expectedMirrors);

    for (const page of DOC_PAGES) {
      const html = readPublic(page.htmlFile);
      const md = readPublic(page.mdFile);
      expect(extractMarkdownAlternateHref(html), `missing alternate link in ${page.htmlFile}`).toBe(
        page.alternateHref,
      );
      expect(
        html.includes(`href="${page.alternateHref}"`),
        `missing visible markdown link in ${page.htmlFile}`,
      ).toBe(true);

      const htmlH2s = extractHtmlHeadings(html)
        .filter((heading) => heading.level === 2)
        .map((heading) => heading.text);
      const mdH2s = extractMarkdownH2Headings(md);
      expect(htmlH2s, `h2 parity mismatch between ${page.htmlFile} and ${page.mdFile}`).toEqual(
        mdH2s,
      );
    }
  });

  it("cross-checks protocol EXIT_CODE and VerdictSchema values against landing and CLI docs", () => {
    const protocolSource = readFileSync(PROTOCOL_INDEX_PATH, "utf8");
    const exitCodes = parseProtocolExitCodes(protocolSource);
    const verdicts = parseProtocolVerdicts(protocolSource);
    expect(exitCodes.length).toBe(7);
    expect(verdicts.length).toBe(21);

    for (const targetFile of ["index.html", "docs/cli/index.html", "docs/cli.md"]) {
      const content = readPublic(targetFile);
      for (const entry of exitCodes) {
        expect(content, `${targetFile} missing exit code name ${entry.name}`).toContain(entry.name);
        expect(content, `${targetFile} missing exit code ${entry.code}`).toContain(entry.code);
      }
      for (const verdict of verdicts) {
        expect(content, `${targetFile} missing verdict ${verdict}`).toContain(verdict);
      }
    }
  });

  it("contains zero dollar pricing figures across site/public", () => {
    expect(hasDollarPricing("$10")).toBe(true);
    expect(hasDollarPricing("10$")).toBe(true);
    expect(hasDollarPricing("&#36;10")).toBe(true);
    expect(hasDollarPricing("&dollar;10")).toBe(true);
    expect(hasDollarPricing("10 USD")).toBe(true);
    expect(hasDollarPricing("EUR 25")).toBe(true);
    expect(hasDollarPricing("19.99 GBP")).toBe(true);
    expect(hasDollarPricing("$XDG_RUNTIME_DIR/wfg.sock")).toBe(false);

    const files = listPublicFiles(PUBLIC_DIR).filter((file) =>
      /\.(html|css|js|md|txt|xml)$/.test(file),
    );
    expect(files.length).toBeGreaterThan(0);
    for (const file of files) {
      const content = readPublic(file);
      expect(hasDollarPricing(content), `unexpected pricing figure in ${file}`).toBe(false);
    }
  });

  it("includes the scro.dev recommendation across console, setup, and security pages", () => {
    const mdScroSentence = SCRO_RECOMMENDATION.replace("scro", `[scro](${SCRO_URL})`);
    for (const htmlFile of [
      "console/index.html",
      "docs/setup/index.html",
      "docs/security/index.html",
    ]) {
      const content = readPublic(htmlFile).replace(/\s+/g, " ");
      expect(content, `${htmlFile} missing scro URL`).toContain(SCRO_URL);
      expect(content, `${htmlFile} missing scro recommendation prefix`).toContain(
        "We recommend storing WFG_API_KEY in",
      );
      expect(content, `${htmlFile} missing scro recommendation suffix`).toContain(
        "so coding agents can wait on GitHub events without holding raw credentials.",
      );
    }
    for (const mdFile of ["docs/setup.md", "docs/security.md"]) {
      const content = readPublic(mdFile);
      expect(content, `${mdFile} missing scro URL`).toContain(SCRO_URL);
      expect(content, `${mdFile} missing scro recommendation`).toContain(mdScroSentence);
    }
  });

  it("uses canonical Glossary terms accurately across landing and docs", () => {
    const landing = readPublic("index.html");
    const docsOverview = readPublic("docs.md");
    const cliMd = readPublic("docs/cli.md");
    const watchMd = readPublic("docs/continuous-watch.md");
    const selfHostMd = readPublic("docs/self-hosting.md");

    for (const term of [
      "RepoHub",
      "Digest Window",
      "One-Shot Wait",
      "Continuous Watch",
      "Startup Gap",
      "Quiet Hours",
      "Local Multiplexer",
      "Official App Relay",
      "Sovereign App",
    ]) {
      expect(landing, `landing missing term ${term}`).toContain(term);
    }

    expect(docsOverview).toContain("Gateway");
    expect(docsOverview).toContain("RepoHub");
    expect(docsOverview).toContain("Machine Key");
    expect(docsOverview).toContain("Sequence Cursor");
    expect(cliMd).toContain("Startup Gap");
    expect(cliMd).toContain("Sequence Cursor");
    expect(cliMd).toContain("Local Multiplexer");
    expect(watchMd).toContain("Digest Window");
    expect(watchMd).toContain("Settle Window");
    expect(watchMd).toContain("Quiet Hours");
    expect(watchMd).toContain("Morning Digest");
    expect(selfHostMd).toContain("Official App Relay");
    expect(selfHostMd).toContain("Sovereign App");
  });

  it("validates robots.txt and sitemap.xml URLs", () => {
    const robots = readPublic("robots.txt");
    expect(robots).toContain("User-agent: *");
    expect(robots).toContain("Allow: /");
    expect(robots).toContain("/llms.txt");
    expect(robots).toContain("Sitemap: https://waitforgit.dev/sitemap.xml");

    const sitemapXml = readPublic("sitemap.xml");
    const urls = extractSitemapUrls(sitemapXml);
    expect(urls.length).toBe(8);
    for (const url of urls) {
      const parsed = new URL(url);
      expect(parsed.hostname).toBe(SITE_DOMAIN);
      expect(
        resolvePublicPath(PUBLIC_DIR, parsed.pathname),
        `sitemap URL missing on disk: ${url}`,
      ).not.toBeNull();
    }
  });

  it("includes strict security headers outside site/public, markdown canonical Link rules, and 404 page", () => {
    expect(existsSync(join(PUBLIC_DIR, "_headers"))).toBe(false);
    const siteHeadersPath = join(CURRENT_DIR, "..", "_headers");
    expect(existsSync(siteHeadersPath)).toBe(true);
    const headers = readFileSync(siteHeadersPath, "utf8");
    expect(headers).toContain("X-Content-Type-Options: nosniff");
    expect(headers).toContain("X-Frame-Options: DENY");
    expect(headers).toContain("Cross-Origin-Opener-Policy: same-origin-allow-popups");
    expect(headers).toContain("Content-Security-Policy:");
    expect(headers).toContain("connect-src 'self' https:;");
    expect(headers.match(/Content-Security-Policy:/gi)).toHaveLength(1);
    expect(headers).toContain(
      "/console/*\n  X-Robots-Tag: noindex, nofollow\n  Cache-Control: no-store\n  ! Referrer-Policy\n  Referrer-Policy: no-referrer",
    );
    for (const page of DOC_PAGES) {
      const canonicalPath = page.htmlFile.replace(/index\.html$/, "");
      const expectedBlock = `/${page.mdFile}\n  Link: <https://${SITE_DOMAIN}/${canonicalPath}>; rel="canonical"`;
      expect(headers, `missing canonical Link rule for ${page.mdFile}`).toContain(expectedBlock);
    }
    const notFound = readPublic("404.html");
    expect(notFound).toContain('<meta name="robots" content="noindex" />');
    expect(notFound).not.toContain('rel="canonical"');
  });

  it("enforces strict CSP hygiene across all HTML files in site/public", () => {
    const htmlFiles = listPublicFiles(PUBLIC_DIR).filter((file) => file.endsWith(".html"));
    expect(htmlFiles.length).toBeGreaterThanOrEqual(8);
    for (const file of htmlFiles) {
      const html = readPublic(file);
      expect(/<style\b/i.test(html), `inline <style> tag in ${file}`).toBe(false);

      const scriptOpenMatches = Array.from(html.matchAll(/<script\b/gi));
      const scriptFullMatches = Array.from(
        html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi),
      );
      expect(
        scriptFullMatches.length,
        `unclosed or malformed <script> tag in ${file}`,
      ).toBe(scriptOpenMatches.length);
      for (const match of scriptFullMatches) {
        const attrs = match[1] ?? "";
        const body = match[2] ?? "";
        const isJsonLd = /^type\s*=\s*(?:"application\/ld\+json"|'application\/ld\+json')$/i.test(
          attrs.trim(),
        );
        if (isJsonLd) {
          expect(/<\/script|<!--/i.test(body), `unsafe script-data token in JSON-LD of ${file}`).toBe(
            false,
          );
          expect(/javascript:/i.test(body), `javascript: in JSON-LD of ${file}`).toBe(false);
          const parsed: unknown = JSON.parse(body);
          expect(typeof parsed === "object" && parsed !== null && !Array.isArray(parsed), `JSON-LD must be an object in ${file}`).toBe(true);
          if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
            const record: Record<string, unknown> = Object.fromEntries(Object.entries(parsed));
            expect(record["@context"], `JSON-LD @context in ${file}`).toBe("https://schema.org");
          }
        } else {
          const srcMatch = /\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(attrs);
          const src = srcMatch?.[1] ?? srcMatch?.[2] ?? "";
          expect(/^\/(?!\/)/.test(src), `script must use same-origin path src in ${file}: ${src}`).toBe(
            true,
          );
          expect(body.trim().length, `inline script body in ${file}`).toBe(0);
        }
      }

      for (const tagMatch of html.matchAll(/<[a-z][a-z0-9-]*\b([^>]*)>/gi)) {
        const attrs = tagMatch[1] ?? "";
        expect(/\bon[a-z]+\s*=/i.test(attrs), `inline event handler in ${file}: ${attrs}`).toBe(
          false,
        );
        expect(/\bstyle\s*=/i.test(attrs), `inline style attribute in ${file}: ${attrs}`).toBe(
          false,
        );
        for (const urlMatch of attrs.matchAll(
          /\b(?:href|src|action|formaction)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi,
        )) {
          const rawVal = urlMatch[1] ?? urlMatch[2] ?? "";
          const normalized = decodeHtmlEntitiesAndStripControl(rawVal);
          expect(/^javascript:/i.test(normalized), `javascript: URL in ${file}: ${rawVal}`).toBe(
            false,
          );
        }
      }
    }
  });

  it("executes ui-flows.js and console.js in vm with unified gateway origin and exact manifest parity", () => {
    const consoleHtml = readPublic("console/index.html");
    expect(consoleHtml).toContain('<script src="/console/ui-flows.js" defer></script>');
    expect(consoleHtml).toContain('<script src="/console/console.js" defer></script>');
    expect(consoleHtml).toContain('id="setup-builder"');
    expect(consoleHtml).toContain('id="sovereign-manifest"');
    expect(consoleHtml).toContain('id="console-gateway-url"');
    expect(consoleHtml).not.toContain('id="manifest-gateway-url"');
    expect(consoleHtml).toContain("<noscript>");
    expect(consoleHtml).toContain("Create Sovereign App on GitHub");
    expect(consoleHtml).toContain('value="wait-for-git Sovereign"');
    expect(consoleHtml).toMatch(
      /<form\b[^>]*id="sovereign-manifest-form"[^>]*action="https:\/\/github\.com\/settings\/apps\/new"/i,
    );

    const uiFlowsJs = readPublic("console/ui-flows.js");
    const consoleJs = readPublic("console/console.js");
    const gatewayManifestSource = readFileSync(GATEWAY_MANIFEST_PATH, "utf8");
    const gatewaySpec = parseManifestSpec(gatewayManifestSource);
    expect(Object.keys(gatewaySpec.permissions).length).toBe(9);
    expect(gatewaySpec.events.length).toBe(14);
    expect(gatewaySpec.defaultAppName).toBe("wait-for-git Sovereign");
    expect(gatewaySpec.defaultDescription).toBe("Read-only webhook delivery for wait-for-git (wfg)");
    expect(gatewaySpec.redirectPath).toBe("/v1/auth/github/callback");

    const { elements, radios } = runConsoleJsHarness(uiFlowsJs, consoleJs);
    const getEl = (id: string): StubElement => {
      const el = elements.get(id);
      if (el === undefined) {
        throw new Error(`Missing stub element #${id}`);
      }
      return el;
    };

    const form = getEl("sovereign-manifest-form");
    const sharedOrigin = getEl("console-gateway-url");
    const orgInput = getEl("manifest-org-slug");
    const hiddenInput = getEl("manifest-hidden-input");
    const jsonOutput = getEl("manifest-json-output");
    const copyBtn = getEl("manifest-copy-button");
    const submitBtn = getEl("manifest-submit-button");
    const modeStatus = getEl("mode-validation-status");
    const manifestStatus = getEl("manifest-validation-status");
    const setupOutput = getEl("setup-command-output");
    const setupCopyBtn = getEl("setup-copy-button");
    const hostedRadio = radios[0];
    const relayRadio = radios[1];
    const sovereignRadio = radios[2];
    if (hostedRadio === undefined || relayRadio === undefined || sovereignRadio === undefined) {
      throw new Error("Missing setup mode radios");
    }

    // Pristine cold load: zero red validation errors; submit clickable to guide focus.
    expect(modeStatus.classList.contains("validation-error")).toBe(false);
    expect(manifestStatus.classList.contains("validation-error")).toBe(false);
    expect(copyBtn.disabled).toBe(true);
    expect(submitBtn.disabled).toBe(false);

    // Switch to sovereign mode and submit empty: prevents default and focuses shared gateway input.
    hostedRadio.checked = false;
    relayRadio.checked = false;
    sovereignRadio.checked = true;
    sovereignRadio.dispatchEvent("change");
    sharedOrigin.focused = false;
    expect(form.dispatchEvent("submit").defaultPrevented).toBe(true);
    expect(manifestStatus.classList.contains("validation-error")).toBe(true);
    expect(sharedOrigin.getAttribute("aria-invalid")).toBe("true");
    expect(sharedOrigin.focused).toBe(true);

    // Entering one valid shared HTTPS origin drives both CLI commands and Sovereign manifest.
    sharedOrigin.value = "https://api.example.com";
    sharedOrigin.dispatchEvent("input");

    expect(copyBtn.disabled).toBe(false);
    expect(manifestStatus.classList.contains("validation-ok")).toBe(true);
    expect(sharedOrigin.getAttribute("aria-invalid")).toBeNull();
    expect(form.action).toBe("https://github.com/settings/apps/new");
    expect(setupOutput.textContent).toContain("--own-app --gateway-url https://api.example.com");

    const expectedManifest = {
      name: gatewaySpec.defaultAppName,
      url: "https://api.example.com",
      description: gatewaySpec.defaultDescription,
      public: false,
      redirect_url: `https://api.example.com${gatewaySpec.redirectPath}`,
      hook_attributes: {
        url: "https://api.example.com/webhooks/github",
        active: true,
      },
      default_permissions: gatewaySpec.permissions,
      default_events: gatewaySpec.events,
    };

    const hiddenParsed: unknown = JSON.parse(hiddenInput.value);
    const outputParsed: unknown = JSON.parse(jsonOutput.textContent);
    expect(hiddenParsed).toEqual(expectedManifest);
    expect(outputParsed).toEqual(expectedManifest);
    expect(hiddenInput.value).not.toContain('"contents"');

    expect(consoleHtml).toContain("9 read-only");
    expect(consoleHtml).toContain("14 webhook events");
    const previewMatch = /<code id="manifest-json-output">([\s\S]*?)<\/code>/.exec(consoleHtml);
    expect(previewMatch?.[1]).toBeDefined();
    const previewParsed: unknown = JSON.parse(previewMatch?.[1] ?? "{}");
    const isPlainRecord = (value: unknown): value is Record<string, unknown> =>
      typeof value === "object" && value !== null && !Array.isArray(value);
    if (!isPlainRecord(previewParsed)) {
      throw new Error("manifest-json-output must parse to an object");
    }
    expect(previewParsed.default_permissions).toEqual(gatewaySpec.permissions);
    expect(previewParsed.default_events).toEqual(gatewaySpec.events);
    if (!isPlainRecord(previewParsed.default_permissions)) {
      throw new Error("manifest-json-output default_permissions must be an object");
    }
    expect(Object.keys(previewParsed.default_permissions)).toHaveLength(9);
    expect(Array.isArray(previewParsed.default_events)).toBe(true);
    expect(previewParsed.default_events).toHaveLength(14);
    expect(previewParsed.default_events).not.toContain("release");

    orgInput.value = "acme-org";
    orgInput.dispatchEvent("input");
    expect(form.action).toBe("https://github.com/organizations/acme-org/settings/apps/new");

    for (const badOrigin of ["http://127.0.0.1:18787", "https://@api.example.com?#"]) {
      sharedOrigin.value = badOrigin;
      sharedOrigin.dispatchEvent("input");
      sharedOrigin.focused = false;
      expect(copyBtn.disabled, `expected copy disabled for ${badOrigin}`).toBe(true);
      expect(manifestStatus.classList.contains("validation-error"), `expected validation-error for ${badOrigin}`).toBe(true);
      expect(form.action).toBe("https://github.com/settings/apps/new");
      expect(form.dispatchEvent("submit").defaultPrevented).toBe(true);
      expect(sharedOrigin.focused).toBe(true);
      expect(setupCopyBtn.disabled).toBe(true);
      expect(setupOutput.textContent).not.toContain("--print-manifest");
    }

    sovereignRadio.checked = false;
    relayRadio.checked = true;
    relayRadio.dispatchEvent("change");
    sharedOrigin.value = "http://127.0.0.1:18787";
    sharedOrigin.dispatchEvent("input");
    expect(setupCopyBtn.disabled).toBe(false);
    expect(sharedOrigin.getAttribute("aria-invalid")).toBeNull();
    expect(setupOutput.textContent).not.toContain("/v1/relay/verify");

    expect(readPublic("docs/self-hosting.md")).toContain("/console/#sovereign-manifest");
    expect(readPublic("docs/self-hosting/index.html")).toContain("/console/#sovereign-manifest");
  });

  it("enforces event.source check, 500ms popup-close disarm, pagehide secret clearing, and relay node clearing in console.js", () => {
    const uiFlowsJs = readPublic("console/ui-flows.js");
    const consoleJs = readPublic("console/console.js");
    const harness = runConsoleJsHarness(uiFlowsJs, consoleJs);
    const getEl = (id: string): StubElement => {
      const el = harness.elements.get(id);
      if (el === undefined) {
        throw new Error(`Missing stub element #${id}`);
      }
      return el;
    };

    const popup = {
      closed: false,
      close(): void {
        popup.closed = true;
      },
    };
    const otherWindow = { closed: false };
    harness.windowObj.open = () => popup;

    const authSection = getEl("auth-section");
    const signInBtn = getEl("oauth-signin-button");
    signInBtn.dispatchEvent("click");
    expect(authSection.getAttribute("data-state")).toBe("awaitingPopup");
    expect(harness.activeIntervalCount()).toBe(1);

    // Same valid origin but wrong event.source must be rejected.
    harness.dispatchWindowEvent("message", {
      origin: "https://api.waitforgit.dev",
      source: otherWindow,
      data: {
        type: "wfg:oauth-complete",
        machineKey: "wfg_sess01_ValidFormatTokenValue123456",
        keyId: "key_1",
        keyPrefix: "wfg_sess01",
        ownerLogin: "octocat",
        installations: [9001],
        repos: ["org/repo"],
      },
    });
    expect(authSection.getAttribute("data-state")).toBe("awaitingPopup");
    expect(harness.activeIntervalCount()).toBe(1);

    // Manual popup close transitions awaitingPopup -> signedOut on 500 ms poll tick.
    popup.closed = true;
    harness.advanceIntervals();
    expect(authSection.getAttribute("data-state")).toBe("signedOut");
    expect(harness.activeIntervalCount()).toBe(0);

    // Re-open popup and confirm pagehide clears secrets, timer, and relay DOM nodes.
    popup.closed = false;
    const challengeUrlEl = getEl("relay-challenge-url");
    const challengeTokenEl = getEl("relay-challenge-token");
    challengeUrlEl.textContent = "https://relay.example.com/.well-known/wfg-challenge";
    challengeTokenEl.textContent = "wfg-challenge-secret";

    signInBtn.dispatchEvent("click");
    expect(authSection.getAttribute("data-state")).toBe("awaitingPopup");
    expect(harness.activeIntervalCount()).toBe(1);

    harness.dispatchWindowEvent("pagehide");
    expect(authSection.getAttribute("data-state")).toBe("signedOut");
    expect(harness.activeIntervalCount()).toBe(0);
    expect(challengeUrlEl.textContent).toBe("");
    expect(challengeTokenEl.textContent).toBe("");

    // renderRelay clears challenge nodes when !showChallenge.
    challengeUrlEl.textContent = "https://stale.example.com/.well-known/wfg-challenge";
    challengeTokenEl.textContent = "stale-token";
    const relayRadio = harness.radios[1];
    if (relayRadio !== undefined) {
      relayRadio.checked = true;
      relayRadio.dispatchEvent("change");
    }
    expect(challengeUrlEl.textContent).toBe("");
    expect(challengeTokenEl.textContent).toBe("");
  });

  it("verifies all six ui-flows.js state machines, illegal transition rejections, and strict postMessage origin checks", () => {
    const flows = loadUiFlowsVm(readPublic("console/ui-flows.js"));

    // 1. modeFlow
    const m0 = flows.initialModeState("hosted");
    expect(m0.state).toBe("hosted");
    const m1 = flows.nextMode(m0, { type: "SELECT_MODE", mode: "relay" });
    expect(m1?.state).toBe("relay");
    expect(flows.nextMode(m0, { type: "SELECT_MODE", mode: "unknown" })).toBeNull();
    expect(flows.nextMode(m0, { type: "BOGUS_EVENT" })).toBeNull();
    const m2 = flows.nextMode(m1 ?? m0, { type: "INPUT_GATEWAY", value: "https://api.self.example" });
    const relayCtx = flows.resolveModeContext(m2 ?? m0);
    expect(relayCtx.liveApiOrigin).toBe("https://api.waitforgit.dev");
    expect(relayCtx.relayTargetUrl).toBe("https://api.self.example");

    // 2. authSessionFlow
    const a0 = flows.initialAuthSessionState();
    expect(a0.state).toBe("signedOut");
    expect(flows.nextAuthSession(a0, { type: "OAUTH_COMPLETE" })).toBeNull();
    expect(flows.nextAuthSession(a0, { type: "DISCONNECT" })).toBeNull();
    const a1 = flows.nextAuthSession(a0, { type: "START_OAUTH", apiOrigin: "https://api.waitforgit.dev" });
    expect(a1?.state).toBe("awaitingPopup");
    const a2 = flows.nextAuthSession(a1 ?? a0, {
      type: "OAUTH_COMPLETE",
      ownerLogin: "octocat",
      keyPrefix: "wfg_abc123",
    });
    expect(a2?.state).toBe("connected");
    expect(flows.nextAuthSession(a2 ?? a0, { type: "CANCEL_OAUTH" })).toBeNull();
    const a3 = flows.nextAuthSession(a2 ?? a0, { type: "DISCONNECT" });
    expect(a3?.state).toBe("signedOut");
    const aErr1 = flows.nextAuthSession(a0, {
      type: "AUTH_FAILED",
      message: "First failure",
      code: "first",
    });
    expect(aErr1?.state).toBe("error");
    const aErr2 = flows.nextAuthSession(aErr1 ?? a0, {
      type: "AUTH_FAILED",
      message: "Popup blocked",
      code: "popup_blocked",
    });
    expect(aErr2?.state).toBe("error");
    expect(aErr2?.errorCode).toBe("popup_blocked");

    // 3. keyMintFlow + validator
    expect(flows.validateMintKeyInput({ label: "", reposText: "", installationsText: "" }).ok).toBe(false);
    expect(
      flows.validateMintKeyInput({ label: "ci", reposText: "owner/..", installationsText: "" }).field,
    ).toBe("repos");
    expect(
      flows.validateMintKeyInput({ label: "ci", reposText: "not-a-repo", installationsText: "" }).field,
    ).toBe("repos");
    expect(
      flows.validateMintKeyInput({ label: "ci", reposText: "", installationsText: "0" }).field,
    ).toBe("installations");
    const validMint = flows.validateMintKeyInput({
      label: "ci-runner",
      reposText: "Org/Repo, org/repo",
      installationsText: "",
    });
    expect(validMint.ok).toBe(true);
    expect(validMint.payload).toEqual({ label: "ci-runner", repos: ["org/repo"] });

    const km0 = flows.initialKeyMintState();
    expect(flows.nextKeyMint(km0, { type: "MINT_SUCCEEDED" })).toBeNull();
    const km1 = flows.nextKeyMint(km0, { type: "VALIDATION_FAILED", field: "label", message: "Required" });
    expect(km1?.state).toBe("invalid");
    const km2 = flows.nextKeyMint(km1 ?? km0, { type: "SUBMIT" });
    expect(km2?.state).toBe("submitting");
    const km3 = flows.nextKeyMint(km2 ?? km0, { type: "MINT_SUCCEEDED", prefix: "wfg_new1", label: "ci" });
    expect(km3?.state).toBe("revealed");
    const km4 = flows.nextKeyMint(km3 ?? km0, { type: "DISMISS_REVEAL" });
    expect(km4?.state).toBe("idle");

    // 4. keyRevokeFlow (5-second countdown, Undo cancellation, full commit)
    const kr0 = flows.initialKeyRevokeState();
    expect(flows.nextKeyRevoke(kr0, { type: "TICK" })).toBeNull();
    const krUndoStart = flows.nextKeyRevoke(kr0, { type: "REQUEST_REVOKE" });
    expect(krUndoStart?.state).toBe("pendingUndo");
    expect(krUndoStart?.secondsLeft).toBe(flows.REVOKE_UNDO_SECONDS);
    expect(flows.nextKeyRevoke(krUndoStart ?? kr0, { type: "UNDO" })?.state).toBe("idle");

    let kr = flows.nextKeyRevoke(kr0, { type: "REQUEST_REVOKE" }) ?? kr0;
    for (let step = 4; step >= 1; step -= 1) {
      const ticked = flows.nextKeyRevoke(kr, { type: "TICK" });
      expect(ticked?.state).toBe("pendingUndo");
      expect(ticked?.secondsLeft).toBe(step);
      kr = ticked ?? kr;
    }
    const krCommit = flows.nextKeyRevoke(kr, { type: "TICK" });
    expect(krCommit?.state).toBe("revoking");
    expect(flows.nextKeyRevoke(krCommit ?? kr, { type: "UNDO" })).toBeNull();
    const krDone = flows.nextKeyRevoke(krCommit ?? kr, { type: "REVOKE_SUCCEEDED" });
    expect(krDone?.state).toBe("revoked");

    // 5. relayVerifyFlow (2-phase challenge/verify + Phase 2 retry)
    expect(flows.validateRelayScopeInput({ repo: "bad", installationId: "" }).field).toBe("repo");
    expect(flows.validateRelayScopeInput({ repo: "", installationId: "-5" }).field).toBe("installationId");
    const rv0 = flows.initialRelayVerifyState();
    expect(flows.nextRelayVerify(rv0, { type: "START_VERIFY" })).toBeNull();
    const rv1 = flows.nextRelayVerify(rv0, {
      type: "REQUEST_CHALLENGE",
      targetUrl: "https://api.self.example",
    });
    expect(rv1?.state).toBe("requestingChallenge");
    expect(flows.nextRelayVerify(rv1 ?? rv0, { type: "RESET" })?.state).toBe("idle");
    const rv2 = flows.nextRelayVerify(rv1 ?? rv0, {
      type: "CHALLENGE_ISSUED",
      challengeToken: "tok_123",
      challengeUrl: "https://api.self.example/.well-known/wfg-challenge",
      host: "api.self.example",
      expiresAtMs: 1700000000000,
    });
    expect(rv2?.state).toBe("challengeReady");
    const rv3 = flows.nextRelayVerify(rv2 ?? rv0, { type: "START_VERIFY" });
    expect(rv3?.state).toBe("verifying");
    expect(flows.nextRelayVerify(rv3 ?? rv0, { type: "RESET" })?.state).toBe("idle");
    const rvFail = flows.nextRelayVerify(rv3 ?? rv0, {
      type: "FAILED",
      message: "Token mismatch",
      code: "token_mismatch",
    });
    expect(rvFail?.state).toBe("error");
    expect(rvFail?.challengeToken).toBe("tok_123");
    const rvRetry = flows.nextRelayVerify(rvFail ?? rv0, { type: "START_VERIFY" });
    expect(rvRetry?.state).toBe("verifying");
    const rvOk = flows.nextRelayVerify(rvRetry ?? rv0, {
      type: "VERIFIED",
      host: "api.self.example",
      checkedUrl: "https://api.self.example/.well-known/wfg-challenge",
    });
    expect(rvOk?.state).toBe("verified");

    // 6. manifestFlow (pristine -> invalid -> ready)
    const mf0 = flows.initialManifestState();
    expect(mf0.state).toBe("pristine");
    const mfInvalid = flows.nextManifest(mf0, {
      type: "SUBMIT_INVALID",
      gatewayUrl: "",
      appName: "wait-for-git Sovereign",
      orgSlug: "",
    });
    expect(mfInvalid?.state).toBe("invalid");
    expect(mfInvalid?.invalidField).toBe("gatewayUrl");
    const mfReady = flows.nextManifest(mfInvalid ?? mf0, {
      type: "VALIDATE",
      gatewayUrl: "https://api.self.example",
      appName: "wait-for-git Sovereign",
      orgSlug: "acme",
    });
    expect(mfReady?.state).toBe("ready");
    expect(mfReady?.action).toBe("https://github.com/organizations/acme/settings/apps/new");
    expect(mfReady?.manifest).not.toBeNull();

    // Strict postMessage origin pinning
    const samplePayload = {
      type: "wfg:oauth-complete",
      machineKey: "wfg_valid_token_123456",
      keyId: "key_1",
      keyPrefix: "wfg_valid",
      ownerLogin: "octocat",
      installations: [9001, -1, "bad"],
      repos: ["acme/demo", ""],
    };
    expect(
      flows.isValidOAuthCompleteMessage(
        "https://evil.example",
        "https://api.waitforgit.dev",
        samplePayload,
      ),
    ).toBeNull();
    expect(
      flows.isValidOAuthCompleteMessage(
        "https://api.waitforgit.dev",
        "https://api.waitforgit.dev",
        { ...samplePayload, type: "other:type" },
      ),
    ).toBeNull();
    expect(
      flows.isValidOAuthCompleteMessage(
        "https://api.waitforgit.dev",
        "https://api.waitforgit.dev",
        { ...samplePayload, machineKey: "ghp_invalid" },
      ),
    ).toBeNull();
    expect(
      flows.isValidOAuthCompleteMessage(
        "https://api.waitforgit.dev",
        "https://api.waitforgit.dev",
        samplePayload,
      ),
    ).toEqual({
      machineKey: "wfg_valid_token_123456",
      keyId: "key_1",
      keyPrefix: "wfg_valid",
      ownerLogin: "octocat",
      installations: [9001],
      repos: ["acme/demo"],
    });
  });

  it("resolves every https://waitforgit.dev URL and fragment across CLI docs, docs.rs, SKILL.md, README.md, and site/public", () => {
    const cliDocsDir = join(REPO_ROOT, "cli", "docs");
    const cliDocsFiles = readdirSync(cliDocsDir)
      .filter((name) => name.endsWith(".md"))
      .map((name) => join(cliDocsDir, name));
    const sitePublicDocFiles = listPublicFiles(PUBLIC_DIR)
      .filter((file) => file.endsWith(".html") || file.endsWith(".md"))
      .map((file) => join(PUBLIC_DIR, file));
    const sources = [
      ...cliDocsFiles,
      ...sitePublicDocFiles,
      join(REPO_ROOT, "cli", "crates", "wfg-cli", "src", "docs.rs"),
      join(REPO_ROOT, "cli", "crates", "wfg-cli", "src", "main.rs"),
      join(REPO_ROOT, "skills", "wfg", "SKILL.md"),
      join(REPO_ROOT, "README.md"),
      join(REPO_ROOT, "infra", "README.md"),
    ];

    let checkedCount = 0;
    for (const filePath of sources) {
      const content = readFileSync(filePath, "utf8");
      const urls = extractHttpsUrls(content).filter((url) =>
        url.startsWith(`https://${SITE_DOMAIN}`),
      );
      for (const rawUrl of urls) {
        const parsed = new URL(rawUrl);
        if (parsed.hostname !== SITE_DOMAIN) {
          continue;
        }
        checkedCount += 1;
        const resolved = resolvePublicPath(PUBLIC_DIR, parsed.pathname);
        expect(resolved, `broken URL ${rawUrl} referenced in ${filePath}`).not.toBeNull();
        if (parsed.hash.length > 1 && resolved !== null) {
          const fragment = parsed.hash.slice(1);
          const html = readFileSync(resolved, "utf8");
          const ids = extractElementIds(html);
          expect(
            ids.has(fragment),
            `missing fragment #${fragment} for ${rawUrl} referenced in ${filePath}`,
          ).toBe(true);
        }
      }
    }
    expect(checkedCount).toBeGreaterThanOrEqual(14);
  });

  it("keeps docs/glossary HTML and Markdown in exact H2 and fragment parity with root GLOSSARY.md", () => {
    const rootGlossary = readFileSync(join(REPO_ROOT, "GLOSSARY.md"), "utf8");
    const rootTerms = extractMarkdownH2Headings(rootGlossary);
    expect(rootTerms.length).toBe(13);

    const glossaryMd = readPublic("docs/glossary.md");
    const glossaryHtml = readPublic("docs/glossary/index.html");

    const mdTerms = extractMarkdownH2Headings(glossaryMd);
    const htmlTerms = extractHtmlHeadings(glossaryHtml)
      .filter((heading) => heading.level === 2)
      .map((heading) => heading.text);

    expect(mdTerms).toEqual(rootTerms);
    expect(htmlTerms).toEqual(rootTerms);

    const htmlIds = extractElementIds(glossaryHtml);
    for (const term of rootTerms) {
      const slug = term.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
      const id = `term-${slug}`;
      expect(htmlIds.has(id), `docs/glossary/index.html missing #${id} for "${term}"`).toBe(true);
    }
  });
});
