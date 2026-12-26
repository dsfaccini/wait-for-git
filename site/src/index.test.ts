import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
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
  extractMarkdownH2Headings,
  extractSitemapUrls,
  hasDollarPricing,
  listPublicFiles,
  resolvePublicPath,
} from "./index.js";

const CURRENT_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(CURRENT_DIR, "..", "..");
const PUBLIC_DIR = join(CURRENT_DIR, "..", "public");
const PROTOCOL_INDEX_PATH = join(REPO_ROOT, "protocol", "src", "core.ts");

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
        expect(
          resolvePublicPath(PUBLIC_DIR, link, file),
          `broken internal link ${link} in ${file}`,
        ).not.toBeNull();
      }
      const ids = extractElementIds(html);
      for (const fragment of extractFragmentReferences(html)) {
        expect(ids.has(fragment), `missing fragment #${fragment} in ${file}`).toBe(true);
      }
    }

    const mdFiles = files.filter((file) => file.endsWith(".md"));
    for (const file of mdFiles) {
      const md = readPublic(file);
      for (const link of extractInternalMarkdownLinks(md)) {
        expect(
          resolvePublicPath(PUBLIC_DIR, link, file),
          `broken markdown link ${link} in ${file}`,
        ).not.toBeNull();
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
      expect(
        /<link\b[^>]*rel="canonical"[^>]*href="https:\/\/waitforgit\.dev\/[^"]*"/i.test(html),
        `missing canonical link in ${file}`,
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
    expect(consoleHtml).toContain('<meta name="robots" content="noindex" />');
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
      /\.(html|css|md|txt|xml)$/.test(file),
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
    expect(urls.length).toBe(7);
    for (const url of urls) {
      const parsed = new URL(url);
      expect(parsed.hostname).toBe(SITE_DOMAIN);
      expect(
        resolvePublicPath(PUBLIC_DIR, parsed.pathname),
        `sitemap URL missing on disk: ${url}`,
      ).not.toBeNull();
    }
  });

  it("includes strict security headers and 404 page", () => {
    const headers = readPublic("_headers");
    expect(headers).toContain("X-Content-Type-Options: nosniff");
    expect(headers).toContain("X-Frame-Options: DENY");
    expect(headers).toContain("Content-Security-Policy:");
    const notFound = readPublic("404.html");
    expect(notFound).toContain('<meta name="robots" content="noindex" />');
  });

  it("resolves every https://waitforgit.dev URL and fragment across CLI docs, docs.rs, SKILL.md, and README.md", () => {
    const cliDocsDir = join(REPO_ROOT, "cli", "docs");
    const cliDocsFiles = readdirSync(cliDocsDir)
      .filter((name) => name.endsWith(".md"))
      .map((name) => join(cliDocsDir, name));
    const sources = [
      ...cliDocsFiles,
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
});
