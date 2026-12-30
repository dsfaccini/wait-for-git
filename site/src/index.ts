import { existsSync, readdirSync, statSync } from "node:fs";
import { dirname, join, normalize, relative, sep } from "node:path";

export const SITE_DOMAIN: "waitforgit.dev" = "waitforgit.dev";
export const SCRO_URL = "https://scro.dev";
export const SCRO_RECOMMENDATION =
  "We recommend storing WFG_API_KEY in scro so coding agents can wait on GitHub events without holding raw credentials.";

export interface DocPageEntry {
  readonly htmlFile: string;
  readonly mdFile: string;
  readonly alternateHref: string;
}

export const DOC_PAGES: readonly DocPageEntry[] = [
  { htmlFile: "docs/index.html", mdFile: "docs.md", alternateHref: "/docs.md" },
  { htmlFile: "docs/setup/index.html", mdFile: "docs/setup.md", alternateHref: "/docs/setup.md" },
  { htmlFile: "docs/cli/index.html", mdFile: "docs/cli.md", alternateHref: "/docs/cli.md" },
  {
    htmlFile: "docs/continuous-watch/index.html",
    mdFile: "docs/continuous-watch.md",
    alternateHref: "/docs/continuous-watch.md",
  },
  {
    htmlFile: "docs/self-hosting/index.html",
    mdFile: "docs/self-hosting.md",
    alternateHref: "/docs/self-hosting.md",
  },
  {
    htmlFile: "docs/security/index.html",
    mdFile: "docs/security.md",
    alternateHref: "/docs/security.md",
  },
  {
    htmlFile: "docs/glossary/index.html",
    mdFile: "docs/glossary.md",
    alternateHref: "/docs/glossary.md",
  },
];

export const REQUIRED_PUBLIC_FILES: readonly string[] = [
  "index.html",
  "404.html",
  "_headers",
  "styles.css",
  "site.js",
  "favicon.svg",
  "apple-touch-icon.png",
  "og-image.png",
  "console/index.html",
  "console/ui-flows.js",
  "console/console.js",
  "llms.txt",
  "robots.txt",
  "sitemap.xml",
  ...DOC_PAGES.flatMap((page) => [page.htmlFile, page.mdFile]),
];

const ATTR_URL_REGEX = /\b(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
const ID_ATTR_REGEX = /\bid\s*=\s*(?:"([^"]+)"|'([^']+)')/gi;
const ALT_MARKDOWN_REGEX =
  /<link\b[^>]*rel="alternate"[^>]*type="text\/markdown"[^>]*href="([^"]+)"/i;
const ALT_MARKDOWN_REVERSED_REGEX =
  /<link\b[^>]*type="text\/markdown"[^>]*rel="alternate"[^>]*href="([^"]+)"/i;
const LLMS_MD_REGEX = /(?:https:\/\/waitforgit\.dev)?(\/docs(?:\/[a-z0-9-]+)*\.md)\b/g;
const ANY_HTTPS_URL_REGEX = /https:\/\/[^\s)>\]"'`,\\<]+/g;
const MARKDOWN_LINK_REGEX = /\[[^\]]+\]\(([^)\s]+)(?:\s+(?:"[^"]*"|'[^']*'))?\)/g;
const SITEMAP_LOC_REGEX = /<loc>([^<]+)<\/loc>/gi;
const HEADING_TAG_REGEX = /<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/gi;
const MD_HEADING_REGEX = /^#{1,6}\s+(.+)$/gm;
const MD_H2_REGEX = /^##\s+(.+)$/gm;
const DOLLAR_OR_CURRENCY_PRICE_REGEX =
  /\$\s*\d|\d\s*\$|&#36;|&dollar;|\b\d+(?:[.,]\d+)?\s*(?:USD|EUR|GBP)\b|\b(?:USD|EUR|GBP)\s*\d+(?:[.,]\d+)?\b/i;

export function listPublicFiles(publicDir: string, currentDir = publicDir): readonly string[] {
  const results: string[] = [];
  for (const entry of readdirSync(currentDir, { withFileTypes: true })) {
    const fullPath = join(currentDir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listPublicFiles(publicDir, fullPath));
    } else if (entry.isFile()) {
      results.push(relative(publicDir, fullPath).split(sep).join("/"));
    }
  }
  return results.sort();
}

export function resolvePublicPath(
  publicDir: string,
  targetPath: string,
  fromRelativeFile = "index.html",
): string | null {
  if (targetPath.startsWith("//")) {
    return null;
  }
  const cleanPath = targetPath.split("#")[0]?.split("?")[0] ?? "";
  if (cleanPath.length === 0) {
    return null;
  }
  const normalizedRoot = normalize(publicDir);
  const candidate = cleanPath.startsWith("/")
    ? normalize(join(normalizedRoot, cleanPath.replace(/^\/+/, "")))
    : normalize(join(normalizedRoot, dirname(fromRelativeFile), cleanPath));

  if (candidate !== normalizedRoot && !candidate.startsWith(`${normalizedRoot}${sep}`)) {
    return null;
  }
  if (cleanPath.endsWith("/")) {
    const indexCandidate = join(candidate, "index.html");
    return existsSync(indexCandidate) ? indexCandidate : null;
  }
  if (!existsSync(candidate)) {
    return null;
  }
  if (statSync(candidate).isDirectory()) {
    const indexCandidate = join(candidate, "index.html");
    return existsSync(indexCandidate) ? indexCandidate : null;
  }
  return candidate;
}

function isExternalOrSpecialScheme(target: string): boolean {
  return (
    target.startsWith("http://") ||
    target.startsWith("https://") ||
    target.startsWith("mailto:") ||
    target.startsWith("data:") ||
    target.startsWith("javascript:") ||
    target.startsWith("tel:")
  );
}

export function extractInternalAssetPaths(html: string): readonly string[] {
  const paths: string[] = [];
  for (const match of html.matchAll(ATTR_URL_REGEX)) {
    const value = match[1] ?? match[2];
    if (
      value !== undefined &&
      value.length > 0 &&
      !value.startsWith("#") &&
      !isExternalOrSpecialScheme(value)
    ) {
      paths.push(value);
    }
  }
  return paths;
}

export function extractFragmentReferences(html: string): readonly string[] {
  const fragments: string[] = [];
  for (const match of html.matchAll(ATTR_URL_REGEX)) {
    const value = match[1] ?? match[2];
    if (value !== undefined && value.startsWith("#") && value.length > 1) {
      fragments.push(value.slice(1));
    }
  }
  return fragments;
}

export function extractElementIds(html: string): ReadonlySet<string> {
  const ids = new Set<string>();
  for (const match of html.matchAll(ID_ATTR_REGEX)) {
    const id = match[1] ?? match[2];
    if (id !== undefined) {
      ids.add(id);
    }
  }
  return ids;
}

export function extractInternalMarkdownLinks(markdown: string): readonly string[] {
  const links: string[] = [];
  for (const match of markdown.matchAll(MARKDOWN_LINK_REGEX)) {
    const target = match[1];
    if (
      target !== undefined &&
      target.length > 0 &&
      !target.startsWith("#") &&
      !isExternalOrSpecialScheme(target)
    ) {
      links.push(target);
    }
  }
  return links;
}

export function extractMarkdownAlternateHref(html: string): string | null {
  const direct = ALT_MARKDOWN_REGEX.exec(html);
  if (direct?.[1] !== undefined) {
    return direct[1];
  }
  const reversed = ALT_MARKDOWN_REVERSED_REGEX.exec(html);
  return reversed?.[1] ?? null;
}

export function extractLlmsMarkdownPaths(llmsTxt: string): readonly string[] {
  const paths = new Set<string>();
  for (const match of llmsTxt.matchAll(LLMS_MD_REGEX)) {
    const value = match[1];
    if (value !== undefined) {
      paths.add(value);
    }
  }
  return Array.from(paths).sort();
}

export function extractHttpsUrls(text: string): readonly string[] {
  const urls: string[] = [];
  for (const match of text.matchAll(ANY_HTTPS_URL_REGEX)) {
    urls.push(match[0].replace(/[.,;:]+$/, ""));
  }
  return urls;
}

export function extractSitemapUrls(xml: string): readonly string[] {
  const urls: string[] = [];
  for (const match of xml.matchAll(SITEMAP_LOC_REGEX)) {
    const value = match[1]?.trim();
    if (value !== undefined && value.length > 0) {
      urls.push(value);
    }
  }
  return urls;
}

function normalizeHeadingText(raw: string): string {
  return raw
    .replace(/<[^>]+>/g, "")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/\s+/g, " ")
    .trim();
}

export function extractHtmlHeadings(
  html: string,
): readonly { readonly level: number; readonly text: string }[] {
  const headings: { readonly level: number; readonly text: string }[] = [];
  for (const match of html.matchAll(HEADING_TAG_REGEX)) {
    const level = Number(match[1]);
    const text = normalizeHeadingText(match[2] ?? "");
    headings.push({ level, text });
  }
  return headings;
}

export function extractMarkdownH2Headings(markdown: string): readonly string[] {
  const headings: string[] = [];
  for (const match of markdown.matchAll(MD_H2_REGEX)) {
    headings.push(normalizeHeadingText(match[1] ?? ""));
  }
  return headings;
}

export function slugifyHeading(raw: string): string {
  return normalizeHeadingText(raw)
    .toLowerCase()
    .replace(/[^\w\s-]/g, "")
    .trim()
    .replace(/\s+/g, "-");
}

export function extractMarkdownHeadingSlugs(markdown: string): ReadonlySet<string> {
  const slugs = new Set<string>();
  const counts = new Map<string, number>();
  for (const match of markdown.matchAll(MD_HEADING_REGEX)) {
    const base = slugifyHeading(match[1] ?? "");
    if (base.length === 0) {
      continue;
    }
    const seen = counts.get(base) ?? 0;
    counts.set(base, seen + 1);
    slugs.add(seen === 0 ? base : `${base}-${String(seen)}`);
  }
  return slugs;
}

export function extractMarkdownFragmentReferences(markdown: string): readonly string[] {
  const fragments: string[] = [];
  for (const match of markdown.matchAll(MARKDOWN_LINK_REGEX)) {
    const target = match[1];
    if (target !== undefined && target.startsWith("#") && target.length > 1) {
      fragments.push(target.slice(1));
    }
  }
  return fragments;
}

export function hasDollarPricing(content: string): boolean {
  return DOLLAR_OR_CURRENCY_PRICE_REGEX.test(content);
}
