#!/usr/bin/env node
// Static UI, token-parity, and CSP markup guard for wait-for-git (`@wfg/site`).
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

function checkStylesheet(rel) {
  const { full, text } = read(rel);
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
      (lightRoots[1] ?? 0) + 1,
      "single-theme-root",
      `expected exactly 1 top-level light :root block, found ${lightRoots.length}`,
    );
  }
  if (darkRoots.length !== 1) {
    fail(
      full,
      (darkRoots[1] ?? 0) + 1,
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
    for (const [tokenKey, cssVar] of Object.entries(TOKEN_VAR_MAP.light)) {
      const want = String(tokens.light[tokenKey]);
      const got = lightVars.get(cssVar);
      if (got !== want) {
        fail(
          full,
          lightRoots[0] + 1,
          "token-parity",
          `light ${cssVar} is ${got ?? "(missing)"}, want ${want} from docs/design/tokens.json`,
        );
      }
    }
    for (const [tokenKey, cssVar] of Object.entries(TOKEN_VAR_MAP.z)) {
      const want = String(tokens.z[tokenKey]);
      const got = lightVars.get(cssVar);
      if (got !== want) {
        fail(
          full,
          lightRoots[0] + 1,
          "token-parity",
          `z-index ${cssVar} is ${got ?? "(missing)"}, want ${want} from docs/design/tokens.json`,
        );
      }
    }
  }

  if (darkRoots.length === 1) {
    const darkVars = parseVars(readBlockFrom(darkRoots[0]));
    for (const [tokenKey, cssVar] of Object.entries(TOKEN_VAR_MAP.dark)) {
      const want = String(tokens.dark[tokenKey]);
      const got = darkVars.get(cssVar);
      if (got !== want) {
        fail(
          full,
          darkRoots[0] + 1,
          "token-parity",
          `dark ${cssVar} is ${got ?? "(missing)"}, want ${want} from docs/design/tokens.json`,
        );
      }
    }
  }

  const inRootRange = (idx) => rootRanges.some(([start, end]) => idx >= start && idx <= end);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    if (/\btransition\s*:\s*all\b/i.test(line)) {
      fail(full, i + 1, "no-transition-all", "list animated CSS properties explicitly instead of `transition: all`");
    }

    if (/\b100vh\b/i.test(line)) {
      fail(full, i + 1, "no-100vh", "use `100dvh` instead of `100vh`");
    }

    if (/\bbackdrop-filter\s*:[^;]*\bblur\s*\(/i.test(line)) {
      fail(full, i + 1, "no-backdrop-blur", "avoid `backdrop-filter: blur(...)`; use opaque surface or `--scrim`");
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
          i + 1,
          "no-colored-card-edge",
          `banned one-sided thick colored accent border (\`${oneSided[0].trim()}\`); use a uniform 1px border, subtle tint, or inline badge`,
        );
      }
    }

    if (!inRootRange(i)) {
      const colonIdx = line.indexOf(":");
      if (colonIdx >= 0 && !/^\s*@/.test(line)) {
        const decl = line.slice(colonIdx + 1);
        const rawHex = decl.match(/#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})\b/i);
        const rawFn = decl.match(/\b(?:rgba?|hsla?|oklch|oklab)\s*\(/i);
        if (rawHex || rawFn) {
          fail(
            full,
            i + 1,
            "no-raw-color-outside-root",
            `raw color literal \`${(rawHex ?? rawFn)[0]}\` outside :root; define and reference a CSS custom property`,
          );
        }
      }
    }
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

  if (!/<meta\b[^>]*name="viewport"[^>]*viewport-fit=cover/i.test(text)) {
    fail(full, 1, "browser-craft-meta", 'missing `viewport-fit=cover` in <meta name="viewport">');
  }
  if (!/<meta\b[^>]*name="color-scheme"[^>]*content="light dark"/i.test(text)) {
    fail(full, 1, "browser-craft-meta", 'missing `<meta name="color-scheme" content="light dark">`');
  }

  const lightThemeRe = new RegExp(
    `<meta\\b[^>]*name="theme-color"[^>]*media="\\(prefers-color-scheme:\\s*light\\)"[^>]*content="${tokens.light.bg}"|<meta\\b[^>]*name="theme-color"[^>]*content="${tokens.light.bg}"[^>]*media="\\(prefers-color-scheme:\\s*light\\)"`,
    "i",
  );
  const darkThemeRe = new RegExp(
    `<meta\\b[^>]*name="theme-color"[^>]*media="\\(prefers-color-scheme:\\s*dark\\)"[^>]*content="${tokens.dark.bg}"|<meta\\b[^>]*name="theme-color"[^>]*content="${tokens.dark.bg}"[^>]*media="\\(prefers-color-scheme:\\s*dark\\)"`,
    "i",
  );
  if (!lightThemeRe.test(text)) {
    fail(full, 1, "theme-color-parity", `missing light theme-color meta matching ${tokens.light.bg}`);
  }
  if (!darkThemeRe.test(text)) {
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

checkStylesheet("site/public/styles.css");
walkHtml("site/public");

if (failures.length > 0) {
  console.error(`check-ui-static failed with ${failures.length} issue(s):\n${failures.join("\n")}`);
  process.exit(1);
}
