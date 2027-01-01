#!/usr/bin/env node
// Static UI, token-parity, and CSP markup guard for wait-for-git (`@wfg/site` and Gateway `signal-page`).
// Zero external dependencies; exits non-zero with exact file:line diagnostics.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const failures = [];
const fail = (file, line, rule, detail) => {
  failures.push(`${path.relative(repoRoot, file)}:${line} [${rule}] ${detail}`);
};

const read = (rel) => {
  const full = path.join(repoRoot, rel);
  return { full, text: fs.readFileSync(full, "utf8") };
};

// 1. Validate docs/design/tokens.json exists and parses cleanly.
const tokensFile = read("docs/design/tokens.json");
const tokens = JSON.parse(tokensFile.text);
for (const group of ["light", "dark", "z"]) {
  if (!tokens[group] || typeof tokens[group] !== "object") {
    fail(tokensFile.full, 1, "tokens-schema", `missing "${group}" object in docs/design/tokens.json`);
  }
}

/**
 * Strip CSS block comments while preserving line numbers.
 */
function stripCssComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
}

/**
 * Extract `--var: value;` declarations from a CSS block body.
 */
function parseVars(block) {
  const map = new Map();
  const re = /(--[a-z0-9-]+)\s*:\s*([^;]+);/gi;
  let m;
  while ((m = re.exec(block)) !== null) {
    map.set(m[1], m[2].trim());
  }
  return map;
}

const TOKEN_VAR_MAP = {
  light: {
    bg: "--bg",
    surface: "--surface",
    surfaceSunken: "--surface-sunken",
    text: "--text",
    muted: "--muted",
    cardEdge: "--card-edge",
    controlBorder: "--control-border",
    accent: "--accent",
    accentHover: "--accent-hover",
    onAccent: "--on-accent",
    accentSubtle: "--accent-subtle",
    okSolid: "--ok-solid",
    okFg: "--ok-fg",
    okBorder: "--ok-border",
    okSurface: "--ok-surface",
    warnFg: "--warn-fg",
    warnBorder: "--warn-border",
    warnSurface: "--warn-surface",
    dangerSolid: "--danger-solid",
    dangerFg: "--danger-fg",
    dangerBorder: "--danger-border",
    dangerSurface: "--danger-surface",
    scrim: "--scrim",
  },
  dark: {
    bg: "--bg",
    surface: "--surface",
    surfaceSunken: "--surface-sunken",
    text: "--text",
    muted: "--muted",
    cardEdge: "--card-edge",
    controlBorder: "--control-border",
    accent: "--accent",
    accentHover: "--accent-hover",
    onAccent: "--on-accent",
    accentSubtle: "--accent-subtle",
    okSolid: "--ok-solid",
    okFg: "--ok-fg",
    okBorder: "--ok-border",
    okSurface: "--ok-surface",
    warnFg: "--warn-fg",
    warnBorder: "--warn-border",
    warnSurface: "--warn-surface",
    dangerSolid: "--danger-solid",
    dangerFg: "--danger-fg",
    dangerBorder: "--danger-border",
    dangerSurface: "--danger-surface",
    scrim: "--scrim",
  },
  z: {
    sticky: "--z-sticky",
    popover: "--z-popover",
    topEdge: "--z-top-edge",
    view: "--z-view",
    skip: "--z-skip",
  },
};

const SIGNAL_PAGE_TOKEN_MAP = {
  light: {
    bg: "--bg",
    surface: "--surface",
    surfaceSunken: "--surface-sunken",
    text: "--text",
    muted: "--muted",
    cardEdge: "--border",
    controlBorder: "--control-border",
    accent: "--accent",
    accentHover: "--accent-hover",
    onAccent: "--on-accent",
    okSolid: "--ok",
    warnFg: "--warn",
    dangerSolid: "--danger",
  },
  dark: {
    bg: "--bg",
    surface: "--surface",
    surfaceSunken: "--surface-sunken",
    text: "--text",
    muted: "--muted",
    cardEdge: "--border",
    controlBorder: "--control-border",
    accent: "--accent",
    accentHover: "--accent-hover",
    onAccent: "--on-accent",
    okSolid: "--ok",
    warnFg: "--warn",
    dangerSolid: "--danger",
  },
};

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function makeThemeColorRe(scheme, colorValue) {
  const escaped = escapeRegExp(colorValue);
  return new RegExp(
    `<meta\\b[^>]*name="theme-color"[^>]*media="\\(prefers-color-scheme:\\s*${scheme}\\)"[^>]*content="${escaped}"|<meta\\b[^>]*name="theme-color"[^>]*content="${escaped}"[^>]*media="\\(prefers-color-scheme:\\s*${scheme}\\)"`,
    "i",
  );
}

function hasMetaAttributePair(text, nameValue, contentPattern) {
  const re = new RegExp(
    `<meta\\b[^>]*name="${escapeRegExp(nameValue)}"[^>]*content="[^"]*${contentPattern}[^"]*"|<meta\\b[^>]*content="[^"]*${contentPattern}[^"]*"[^>]*name="${escapeRegExp(nameValue)}"`,
    "i",
  );
  return re.test(text);
}

function checkCssText(full, text, lineOffset, tokenMap) {
  const clean = stripCssComments(text);
  const lines = clean.split("\n");

  const lightRoots = [];
  const darkRoots = [];
  const rootRanges = [];
  let depth = 0;
  let inDarkMedia = false;
  let darkMediaDepth = -1;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/@media[^{]*prefers-color-scheme\s*:\s*dark/i.test(line)) {
      inDarkMedia = true;
      darkMediaDepth = depth;
    }
    if (/^\s*:root\s*\{/.test(line)) {
      if (depth === 0) lightRoots.push(i);
      else if (inDarkMedia && depth === darkMediaDepth + 1) darkRoots.push(i);
    }
    for (const ch of line) {
      if (ch === "{") depth++;
      else if (ch === "}") {
        depth--;
        if (inDarkMedia && depth <= darkMediaDepth) {
          inDarkMedia = false;
          darkMediaDepth = -1;
        }
      }
    }
  }

  if (lightRoots.length !== 1) {
    fail(
      full,
      lineOffset + (lightRoots[1] ?? 0) + 1,
      "single-theme-root",
      `expected exactly 1 top-level light :root block, found ${lightRoots.length}`,
    );
  }
  if (darkRoots.length !== 1) {
    fail(
      full,
      lineOffset + (darkRoots[1] ?? 0) + 1,
      "single-theme-root",
      `expected exactly 1 prefers-color-scheme: dark :root block, found ${darkRoots.length}`,
    );
  }

  const readBlockFrom = (startLine) => {
    let body = "";
    let bDepth = 0;
    let endLine = startLine;
    for (let i = startLine; i < lines.length; i++) {
      body += `${lines[i]}\n`;
      for (const ch of lines[i]) {
        if (ch === "{") bDepth++;
        else if (ch === "}") bDepth--;
      }
      endLine = i;
      if (bDepth === 0) break;
    }
    rootRanges.push([startLine, endLine]);
    return body;
  };

  if (lightRoots.length === 1) {
    const lightVars = parseVars(readBlockFrom(lightRoots[0]));
    const mappedLightVars = new Set(Object.values(tokenMap.light));
    for (const [tokenKey, cssVar] of Object.entries(tokenMap.light)) {
      const want = String(tokens.light[tokenKey]);
      const got = lightVars.get(cssVar);
      if (got !== want) {
        fail(
          full,
          lineOffset + lightRoots[0] + 1,
          "token-parity",
          `light ${cssVar} is ${got ?? "(missing)"}, want ${want} from docs/design/tokens.json`,
        );
      }
    }
    for (const [cssVar, val] of lightVars.entries()) {
      if (
        !mappedLightVars.has(cssVar) &&
        (/#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})\b/i.test(val) ||
          /\b(?:rgba?|hsla?|oklch|oklab)\s*\(/i.test(val))
      ) {
        fail(
          full,
          lineOffset + lightRoots[0] + 1,
          "unmapped-root-color",
          `light ${cssVar} defines color \`${val}\` not mapped in docs/design/tokens.json`,
        );
      }
    }
    if (tokenMap.z) {
      for (const [tokenKey, cssVar] of Object.entries(tokenMap.z)) {
        const want = String(tokens.z[tokenKey]);
        const got = lightVars.get(cssVar);
        if (got !== want) {
          fail(
            full,
            lineOffset + lightRoots[0] + 1,
            "token-parity",
            `z-index ${cssVar} is ${got ?? "(missing)"}, want ${want} from docs/design/tokens.json`,
          );
        }
      }
    }
  }

  if (darkRoots.length === 1) {
    const darkVars = parseVars(readBlockFrom(darkRoots[0]));
    const mappedDarkVars = new Set(Object.values(tokenMap.dark));
    for (const [tokenKey, cssVar] of Object.entries(tokenMap.dark)) {
      const want = String(tokens.dark[tokenKey]);
      const got = darkVars.get(cssVar);
      if (got !== want) {
        fail(
          full,
          lineOffset + darkRoots[0] + 1,
          "token-parity",
          `dark ${cssVar} is ${got ?? "(missing)"}, want ${want} from docs/design/tokens.json`,
        );
      }
    }
    for (const [cssVar, val] of darkVars.entries()) {
      if (
        !mappedDarkVars.has(cssVar) &&
        (/#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})\b/i.test(val) ||
          /\b(?:rgba?|hsla?|oklch|oklab)\s*\(/i.test(val))
      ) {
        fail(
          full,
          lineOffset + darkRoots[0] + 1,
          "unmapped-root-color",
          `dark ${cssVar} defines color \`${val}\` not mapped in docs/design/tokens.json`,
        );
      }
    }
  }

  const inRootRange = (idx) => rootRanges.some(([start, end]) => idx >= start && idx <= end);

  const blockKinds = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    if (/\btransition\s*:\s*all\b/i.test(line)) {
      fail(
        full,
        lineOffset + i + 1,
        "no-transition-all",
        "list animated CSS properties explicitly instead of `transition: all`",
      );
    }

    if (/\b100vh\b/i.test(line)) {
      fail(full, lineOffset + i + 1, "no-100vh", "use `100dvh` instead of `100vh`");
    }

    if (/\bbackdrop-filter\s*:[^;]*\bblur\s*\(/i.test(line)) {
      fail(
        full,
        lineOffset + i + 1,
        "no-backdrop-blur",
        "avoid `backdrop-filter: blur(...)`; use opaque surface or `--scrim`",
      );
    }

    const oneSided = line.match(/\bborder-(top|left|right|bottom)\s*:\s*([2-9]|\d{2,})px\s+solid\s+([^;]+)/i);
    if (oneSided) {
      const val = oneSided[3].trim();
      const allowed =
        /^transparent\b/i.test(val) ||
        /^currentColor\b/i.test(val) ||
        /^var\(--(?:border|card-edge)\)$/i.test(val);
      if (!allowed) {
        fail(
          full,
          lineOffset + i + 1,
          "no-colored-card-edge",
          `banned one-sided thick colored accent border (\`${oneSided[0].trim()}\`); use a uniform 1px border, subtle tint, or inline badge`,
        );
      }
    }

    const inRuleBody = blockKinds.length > 0 && blockKinds[blockKinds.length - 1] === "rule";
    if (!inRootRange(i) && !/^\s*@/.test(line)) {
      let decl = null;
      if (line.includes("{")) {
        const afterBrace = line.slice(line.lastIndexOf("{") + 1).trim();
        if (afterBrace.length > 0) {
          const colonIdx = afterBrace.indexOf(":");
          decl = colonIdx >= 0 ? afterBrace.slice(colonIdx + 1) : afterBrace;
        }
      } else if (inRuleBody) {
        const trimmed = line.trim();
        if (trimmed.length > 0 && trimmed !== "}") {
          const colonIdx = line.indexOf(":");
          decl = colonIdx >= 0 ? line.slice(colonIdx + 1) : line;
        }
      }
      if (decl !== null) {
        const rawHex = decl.match(/#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})\b/i);
        const rawFn = decl.match(/\b(?:rgba?|hsla?|oklch|oklab)\s*\(/i);
        if (rawHex || rawFn) {
          fail(
            full,
            lineOffset + i + 1,
            "no-raw-color-outside-root",
            `raw color literal \`${(rawHex ?? rawFn)[0]}\` outside :root; define and reference a CSS custom property`,
          );
        }
      }
    }

    if (line.includes("{") || line.includes("}")) {
      for (let c = 0; c < line.length; c++) {
        const ch = line[c];
        if (ch === "{") {
          const before = line.slice(0, c).trim();
          const kind = before.startsWith("@") && !/^@font-face\b/i.test(before) ? "at" : "rule";
          blockKinds.push(kind);
        } else if (ch === "}") {
          blockKinds.pop();
        }
      }
    }
  }
}

function checkStylesheet(rel) {
  const { full, text } = read(rel);
  checkCssText(full, text, 0, TOKEN_VAR_MAP);
}

function checkGatewaySignalPage(rel) {
  const { full, text } = read(rel);
  const stylesMatch = /const\s+SIGNAL_STYLES\s*=\s*`([\s\S]*?)`;/.exec(text);
  if (!stylesMatch) {
    fail(full, 1, "signal-page-styles", "missing `const SIGNAL_STYLES = \\`...\\`;` block");
  } else {
    const startIdx = (stylesMatch.index ?? 0) + stylesMatch[0].indexOf("`") + 1;
    const lineOffset = lineNumberAt(text, startIdx) - 1;
    checkCssText(full, stylesMatch[1], lineOffset, SIGNAL_PAGE_TOKEN_MAP);
  }

  const renderFnMatch = /export\s+function\s+renderSignalPage\b[\s\S]*$/.exec(text);
  if (!renderFnMatch) {
    fail(full, 1, "signal-page-html", "missing `export function renderSignalPage`");
    return;
  }
  const renderFnText = renderFnMatch[0];
  const renderFnLineOffset = lineNumberAt(text, renderFnMatch.index ?? 0) - 1;

  for (const tagMatch of renderFnText.matchAll(/<([a-z][a-z0-9-]*)\b([^>]*)>/gi)) {
    const tagName = (tagMatch[1] ?? "").toLowerCase();
    const attrs = tagMatch[2] ?? "";
    const ln = renderFnLineOffset + lineNumberAt(renderFnText, tagMatch.index ?? 0);
    if (/\sstyle\s*=/i.test(attrs)) {
      fail(full, ln, "no-inline-style", "inline style attributes are blocked by CSP; use CSS classes");
    }
    if (/\son[a-z]+\s*=/i.test(attrs)) {
      fail(full, ln, "no-inline-handler", "inline event handlers are blocked by CSP");
    }
    if ((tagName === "style" || tagName === "script") && !/\bnonce="\$\{nonce\}"/.test(attrs)) {
      fail(
        full,
        ln,
        "signal-page-nonce",
        `<${tagName}> in renderSignalPage must carry nonce="\${nonce}"`,
      );
    }
  }

  const htmlMatch = /const\s+html\s*=\s*`(<!doctype html>[\s\S]*?<\/html>)`;/i.exec(text);
  if (!htmlMatch) {
    fail(full, 1, "signal-page-html", "missing HTML shell template in renderSignalPage");
    return;
  }
  const htmlText = htmlMatch[1];
  const htmlStartIdx = (htmlMatch.index ?? 0) + htmlMatch[0].indexOf("`") + 1;
  const htmlLineOffset = lineNumberAt(text, htmlStartIdx) - 1;

  if (!hasMetaAttributePair(htmlText, "viewport", "viewport-fit=cover")) {
    fail(full, htmlLineOffset + 1, "browser-craft-meta", 'missing `viewport-fit=cover` in renderSignalPage');
  }
  if (/user-scalable\s*=\s*no|maximum-scale\s*=\s*1(\.0)?\b/i.test(htmlText)) {
    fail(full, htmlLineOffset + 1, "no-zoom-lock", "never disable pinch-zoom in renderSignalPage viewport meta");
  }
  if (!hasMetaAttributePair(htmlText, "color-scheme", "light dark")) {
    fail(
      full,
      htmlLineOffset + 1,
      "browser-craft-meta",
      'missing `<meta name="color-scheme" content="light dark">` in renderSignalPage',
    );
  }

  if (!makeThemeColorRe("light", tokens.light.bg).test(htmlText)) {
    fail(
      full,
      htmlLineOffset + 1,
      "theme-color-parity",
      `renderSignalPage missing light theme-color meta matching ${tokens.light.bg}`,
    );
  }
  if (!makeThemeColorRe("dark", tokens.dark.bg).test(htmlText)) {
    fail(
      full,
      htmlLineOffset + 1,
      "theme-color-parity",
      `renderSignalPage missing dark theme-color meta matching ${tokens.dark.bg}`,
    );
  }
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function checkHtml(rel) {
  const { full, text } = read(rel);
  const lines = text.split("\n");

  for (const tagMatch of text.matchAll(/<[a-z][a-z0-9-]*\b([^>]*)>/gi)) {
    const attrs = tagMatch[1] ?? "";
    const ln = lineNumberAt(text, tagMatch.index ?? 0);
    if (/\sstyle\s*=/i.test(attrs)) {
      fail(full, ln, "no-inline-style", "inline style attributes are blocked by CSP; use CSS classes");
    }
    if (/\son[a-z]+\s*=/i.test(attrs)) {
      fail(full, ln, "no-inline-handler", "inline event handlers are blocked by CSP");
    }
  }

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/user-scalable\s*=\s*no|maximum-scale\s*=\s*1(\.0)?\b/i.test(line)) {
      fail(full, i + 1, "no-zoom-lock", "never disable pinch-zoom in viewport meta");
    }
    if (/<style\b/i.test(line)) {
      fail(full, i + 1, "no-inline-style", "inline <style> tags are blocked by CSP");
    }
  }

  const scriptOpenMatches = Array.from(text.matchAll(/<script\b/gi));
  const scriptFullMatches = Array.from(text.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi));
  if (scriptOpenMatches.length !== scriptFullMatches.length) {
    fail(full, 1, "no-inline-script", "unclosed or malformed <script> tag");
  }

  for (const match of scriptFullMatches) {
    const attrs = match[1] ?? "";
    const body = match[2] ?? "";
    const ln = lineNumberAt(text, match.index ?? 0);
    const isJsonLd = /^type\s*=\s*(?:"application\/ld\+json"|'application\/ld\+json')$/i.test(
      attrs.trim(),
    );
    if (isJsonLd) {
      if (/<\/script|<!--/i.test(body)) {
        fail(full, ln, "json-ld-safe", "JSON-LD body must not contain </script or <!-- sequences");
      }
      try {
        const parsed = JSON.parse(body);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          fail(full, ln, "json-ld-valid", "JSON-LD must parse to a JSON object");
        }
      } catch (err) {
        fail(full, ln, "json-ld-valid", `invalid JSON-LD block: ${err.message}`);
      }
    } else {
      const srcMatch = /\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(attrs);
      const src = srcMatch?.[1] ?? srcMatch?.[2] ?? "";
      if (!/^\/(?!\/)/.test(src)) {
        fail(full, ln, "no-inline-script", `script must reference a same-origin path src (got "${src}")`);
      }
      if (body.trim().length > 0) {
        fail(full, ln, "no-inline-script", "inline executable script body is blocked by CSP");
      }
    }
  }

  if (!hasMetaAttributePair(text, "viewport", "viewport-fit=cover")) {
    fail(full, 1, "browser-craft-meta", 'missing `viewport-fit=cover` in <meta name="viewport">');
  }
  if (!hasMetaAttributePair(text, "color-scheme", "light dark")) {
    fail(full, 1, "browser-craft-meta", 'missing `<meta name="color-scheme" content="light dark">`');
  }

  if (!makeThemeColorRe("light", tokens.light.bg).test(text)) {
    fail(full, 1, "theme-color-parity", `missing light theme-color meta matching ${tokens.light.bg}`);
  }
  if (!makeThemeColorRe("dark", tokens.dark.bg).test(text)) {
    fail(full, 1, "theme-color-parity", `missing dark theme-color meta matching ${tokens.dark.bg}`);
  }
  if (!/class="[^"]*\btop-edge\b[^"]*"/.test(text)) {
    fail(full, 1, "landmarks", "missing `.top-edge` status-bar strip");
  }
  if (!/<a\b[^>]*class="[^"]*\bskip-link\b[^"]*"[^>]*href="#main"/.test(text)) {
    fail(full, 1, "landmarks", 'missing `<a class="skip-link" href="#main">`');
  }
  if (!/<main\b[^>]*id="main"/.test(text)) {
    fail(full, 1, "landmarks", 'missing `<main id="main">` landmark');
  }
}

function walkHtml(relDir) {
  const root = path.join(repoRoot, relDir);
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const rel = path.join(relDir, entry.name);
    if (entry.isDirectory()) walkHtml(rel);
    else if (entry.name.endsWith(".html")) checkHtml(rel);
  }
}

function stripHclComments(src) {
  let out = "";
  let inString = false;
  let inLineComment = false;
  let inBlockComment = false;
  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i];
    const next = src[i + 1] ?? "";
    if (inLineComment) {
      if (ch === "\n") {
        inLineComment = false;
        out += "\n";
      } else {
        out += " ";
      }
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        out += "  ";
        i += 1;
      } else {
        out += ch === "\n" ? "\n" : " ";
      }
      continue;
    }
    if (inString) {
      out += ch;
      if (ch === "\\" && next !== "") {
        out += next;
        i += 1;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === "#") {
      inLineComment = true;
      out += " ";
      continue;
    }
    if (ch === "/" && next === "/") {
      inLineComment = true;
      out += "  ";
      i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      out += "  ";
      i += 1;
      continue;
    }
    out += ch;
  }
  return out;
}

function hasGlobalWildcardCsp(headersText) {
  let inGlobalRule = false;
  for (const rawLine of headersText.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const isIndented = /^[ \t]/.test(rawLine);
    if (!isIndented) {
      inGlobalRule = trimmed === "/*";
      continue;
    }
    if (inGlobalRule && /^Content-Security-Policy:\s+\S+/i.test(trimmed)) {
      return true;
    }
  }
  return false;
}

function countCspHeaders(headersText) {
  let count = 0;
  for (const rawLine of headersText.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (/^[ \t]/.test(rawLine) && /^Content-Security-Policy:\s+\S+/i.test(trimmed)) {
      count += 1;
    }
  }
  return count;
}

function checkSiteInfraHeaders(relInfraPath, relHeadersPath) {
  const fullInfra = path.join(repoRoot, relInfraPath);
  const fullHeaders = path.join(repoRoot, relHeadersPath);
  const forbiddenPublicHeaders = path.join(repoRoot, "site/public/_headers");
  if (fs.existsSync(forbiddenPublicHeaders)) {
    fail(
      forbiddenPublicHeaders,
      1,
      "site-headers-location",
      "site/public/_headers must be moved to site/_headers so it is not served as a static asset",
    );
  }
  if (!fs.existsSync(fullHeaders)) {
    fail(fullHeaders, 1, "site-headers-file", "missing site static-assets _headers file");
    return;
  }
  const headersText = fs.readFileSync(fullHeaders, "utf8");
  if (!hasGlobalWildcardCsp(headersText)) {
    fail(
      fullHeaders,
      1,
      "site-headers-csp",
      "site _headers must define Content-Security-Policy under the global /* rule",
    );
  }
  if (countCspHeaders(headersText) !== 1) {
    fail(
      fullHeaders,
      1,
      "site-headers-single-csp",
      `site _headers must define exactly one Content-Security-Policy rule under /* (found ${countCspHeaders(headersText)})`,
    );
  }
  const rawInfraText = fs.readFileSync(fullInfra, "utf8");
  const infraText = stripHclComments(rawInfraText);
  const siteBlockMatch =
    /^[ \t]*resource\s+"cloudflare_workers_script"\s+"site"\s*\{([\s\S]*?)\n[ \t]*\}/m.exec(
      infraText,
    );
  if (!siteBlockMatch) {
    fail(fullInfra, 1, "site-infra-resource", 'missing resource "cloudflare_workers_script" "site"');
    return;
  }
  const siteBody = siteBlockMatch[1] ?? "";
  if (
    !/^[ \t]*headers\s*=\s*file\(\s*(?:var\.site_headers_file|"\$\{var\.site_assets_directory\}\/_headers")\s*\)[ \t]*$/m.test(
      siteBody,
    )
  ) {
    const ln = lineNumberAt(rawInfraText, siteBlockMatch.index ?? 0);
    fail(
      fullInfra,
      ln,
      "site-infra-headers",
      'cloudflare_workers_script.site assets.config must wire `headers = file(var.site_headers_file)` (or `file("${var.site_assets_directory}/_headers")`) so OpenTofu attaches custom response headers',
    );
  }
}

checkStylesheet("site/public/styles.css");
checkGatewaySignalPage("gateway/src/html/signal-page.ts");
checkSiteInfraHeaders("infra/main.tf", "site/_headers");
walkHtml("site/public");

if (failures.length > 0) {
  console.error(`check-ui-static failed with ${failures.length} issue(s):\n${failures.join("\n")}`);
  process.exit(1);
}
