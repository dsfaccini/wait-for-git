/// <reference types="node" />

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { z } from "zod";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");

function stripJsoncComments(input: string): string {
  let output = "";
  let inString = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    const next = input[i + 1];
    if (inString) {
      output += ch ?? "";
      if (ch === "\\" && next !== undefined) {
        output += next;
        i += 1;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      output += ch;
    } else if (ch === "/" && next === "/") {
      i += 2;
      while (i < input.length && input[i] !== "\n") {
        i += 1;
      }
      if (i < input.length) {
        output += "\n";
      }
    } else if (ch === "/" && next === "*") {
      i += 2;
      while (i + 1 < input.length && !(input[i] === "*" && input[i + 1] === "/")) {
        i += 1;
      }
      i += 1;
    } else if (ch !== undefined) {
      output += ch;
    }
  }
  return output;
}

function stripHclComments(input: string): string {
  let output = "";
  let inString = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    const next = input[i + 1];
    if (inString) {
      output += ch ?? "";
      if (ch === "\\" && next !== undefined) {
        output += next;
        i += 1;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      output += ch;
    } else if (ch === "#") {
      i += 1;
      while (i < input.length && input[i] !== "\n") {
        i += 1;
      }
      if (i < input.length) {
        output += "\n";
      }
    } else if (ch === "/" && next === "/") {
      i += 2;
      while (i < input.length && input[i] !== "\n") {
        i += 1;
      }
      if (i < input.length) {
        output += "\n";
      }
    } else if (ch === "/" && next === "*") {
      i += 2;
      while (i + 1 < input.length && !(input[i] === "*" && input[i + 1] === "/")) {
        i += 1;
      }
      i += 1;
    } else if (ch !== undefined) {
      output += ch;
    }
  }
  return output;
}

const GatewayWranglerSchema = z.object({
  name: z.string().min(1),
  main: z.string().min(1),
  workers_dev: z.boolean(),
  preview_urls: z.boolean(),
  limits: z.object({
    cpu_ms: z.number().int().positive(),
  }),
  durable_objects: z.object({
    bindings: z.array(
      z.object({
        name: z.string().min(1),
        class_name: z.string().min(1),
      }),
    ),
  }),
  migrations: z.array(
    z.object({
      tag: z.string().min(1),
      new_sqlite_classes: z.array(z.string()).optional(),
    }),
  ),
});

const SiteWranglerSchema = z.object({
  name: z.string().min(1),
  main: z.string().optional(),
  workers_dev: z.boolean(),
  preview_urls: z.boolean(),
  assets: z.object({
    directory: z.string().min(1),
    not_found_handling: z.string().min(1),
    html_handling: z.string().min(1),
  }),
});

function parseJsonc(filePath: string): unknown {
  const raw = readFileSync(filePath, "utf8");
  return JSON.parse(stripJsoncComments(raw));
}

function findMatchingBrace(source: string, openIndex: number): number {
  let depth = 0;
  let inString = false;
  for (let i = openIndex; i < source.length; i += 1) {
    const ch = source[i];
    if (inString) {
      if (ch === "\\") {
        i += 1;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
    } else if (ch === "{") {
      depth += 1;
    } else if (ch === "}") {
      depth -= 1;
      if (depth === 0) {
        return i;
      }
    }
  }
  throw new Error(`Unmatched brace starting at index ${openIndex}`);
}

function extractResourcesByType(source: string, resourceType: string): Map<string, string> {
  const resources = new Map<string, string>();
  const pattern = new RegExp(`resource\\s+"${resourceType}"\\s+"([a-zA-Z0-9_-]+)"\\s*\\{`, "g");
  for (const match of source.matchAll(pattern)) {
    const name = match[1];
    if (name === undefined || match.index === undefined) {
      continue;
    }
    const openIndex = match.index + match[0].length - 1;
    const closeIndex = findMatchingBrace(source, openIndex);
    resources.set(name, source.slice(openIndex + 1, closeIndex));
  }
  return resources;
}

describe("Wrangler and OpenTofu Worker invariants", () => {
  it("keeps workers_dev and preview_urls disabled with SQLite RepoHubDO and ControlPlaneDO in gateway/wrangler.jsonc", () => {
    const parsed = GatewayWranglerSchema.parse(
      parseJsonc(resolve(REPO_ROOT, "gateway/wrangler.jsonc")),
    );
    expect(parsed.workers_dev).toBe(false);
    expect(parsed.preview_urls).toBe(false);
    expect(parsed.limits.cpu_ms).toBe(50);
    expect(parsed.durable_objects.bindings).toContainEqual({
      name: "REPO_HUB",
      class_name: "RepoHubDO",
    });
    expect(parsed.durable_objects.bindings).toContainEqual({
      name: "CONTROL_PLANE",
      class_name: "ControlPlaneDO",
    });
    expect(
      parsed.migrations.some((migration) => migration.new_sqlite_classes?.includes("RepoHubDO")),
    ).toBe(true);
    expect(
      parsed.migrations.some((migration) =>
        migration.new_sqlite_classes?.includes("ControlPlaneDO"),
      ),
    ).toBe(true);
  });

  it("keeps site/wrangler.jsonc pure static assets with workers_dev and preview_urls disabled", () => {
    const parsed = SiteWranglerSchema.parse(
      parseJsonc(resolve(REPO_ROOT, "site/wrangler.jsonc")),
    );
    expect(parsed.workers_dev).toBe(false);
    expect(parsed.preview_urls).toBe(false);
    expect(parsed.main).toBeUndefined();
    expect(parsed.assets.directory.length).toBeGreaterThan(0);
    expect(parsed.assets.not_found_handling).toBe("404-page");
    expect(parsed.assets.html_handling).toBe("auto-trailing-slash");
  });

  it("disables default subdomains and previews and enforces v5 invariants in infra/main.tf", () => {
    const mainTf = stripHclComments(readFileSync(resolve(REPO_ROOT, "infra/main.tf"), "utf8"));
    const scripts = extractResourcesByType(mainTf, "cloudflare_workers_script");
    const subdomains = extractResourcesByType(mainTf, "cloudflare_workers_script_subdomain");
    const customDomains = extractResourcesByType(mainTf, "cloudflare_workers_custom_domain");

    expect(scripts.size).toBeGreaterThanOrEqual(3);
    expect(subdomains.size).toBe(scripts.size);
    expect(customDomains.size).toBe(scripts.size);

    for (const [label, scriptBody] of scripts.entries()) {
      const subdomainBody = subdomains.get(label);
      expect(subdomainBody).toBeDefined();
      expect(subdomainBody).toMatch(
        new RegExp(`\\bscript_name\\s*=\\s*cloudflare_workers_script\\.${label}\\.script_name\\b`),
      );
      expect(subdomainBody).toMatch(/\benabled\s*=\s*false\b/);
      expect(subdomainBody).toMatch(/\bpreviews_enabled\s*=\s*false\b/);

      const domainBody = customDomains.get(label);
      expect(domainBody).toBeDefined();
      expect(domainBody).toMatch(
        new RegExp(`\\bservice\\s*=\\s*cloudflare_workers_script\\.${label}\\.script_name\\b`),
      );
      expect(domainBody).toMatch(/\benabled\s*=\s*true\b/);
      expect(domainBody).toMatch(/\bpreviews_enabled\s*=\s*false\b/);
      expect(domainBody).not.toMatch(/\benvironment\s*=/);

      if (/\bcontent_file\s*=/.test(scriptBody)) {
        expect(scriptBody).toMatch(/\bcontent_sha256\s*=/);
      }
    }

    const siteBody = scripts.get("site");
    expect(siteBody).toBeDefined();
    expect(siteBody).not.toMatch(/\bmain_module\s*=/);
    expect(siteBody).not.toMatch(/\bcontent\s*=/);
    expect(siteBody).not.toMatch(/\bcontent_file\s*=/);
    expect(siteBody).toMatch(/\bassets\s*=/);
    expect(siteBody).toMatch(/\bnot_found_handling\s*=\s*"404-page"/);
    expect(siteBody).toMatch(/\bhtml_handling\s*=\s*"auto-trailing-slash"/);

    const gatewayBody = scripts.get("gateway");
    expect(gatewayBody).toBeDefined();
    expect(gatewayBody).toMatch(/\bcontent_file\s*=/);
    expect(gatewayBody).toMatch(/\bcontent_sha256\s*=/);
    expect(gatewayBody).toMatch(/\blimits\s*=\s*\{\s*cpu_ms\s*=\s*50\s*\}/);
    expect(gatewayBody).toMatch(/\bname\s*=\s*"REPO_HUB"/);
    expect(gatewayBody).toMatch(/\bclass_name\s*=\s*"RepoHubDO"/);
    expect(gatewayBody).toMatch(/\bname\s*=\s*"CONTROL_PLANE"/);
    expect(gatewayBody).toMatch(/\bclass_name\s*=\s*"ControlPlaneDO"/);
    expect(gatewayBody).toMatch(
      /new_sqlite_classes\s*=\s*\[\s*"RepoHubDO"\s*,\s*"ControlPlaneDO"\s*\]/,
    );

    const adminBody = scripts.get("admin");
    expect(adminBody).toBeDefined();
    expect(adminBody).toMatch(/\bcontent_file\s*=/);
    expect(adminBody).toMatch(/\bcontent_sha256\s*=/);
    expect(adminBody).toMatch(/\blimits\s*=\s*\{\s*cpu_ms\s*=\s*50\s*\}/);
    expect(adminBody).toContain('name = "ACCESS_AUD"');
    expect(adminBody).toContain('name = "ACCESS_TEAM_DOMAIN"');
    expect(adminBody).toMatch(/\bname\s*=\s*"CONTROL_PLANE"/);
    expect(adminBody).toMatch(/\bclass_name\s*=\s*"ControlPlaneDO"/);
    expect(adminBody).toMatch(
      /\bscript_name\s*=\s*cloudflare_workers_script\.gateway\.script_name\b/,
    );
  });

  it("enforces zone TLS hardening settings in infra/tls.tf", () => {
    const tlsTf = stripHclComments(readFileSync(resolve(REPO_ROOT, "infra/tls.tf"), "utf8"));
    const settings = extractResourcesByType(tlsTf, "cloudflare_zone_setting");
    const expected: Record<string, string> = {
      ssl: "strict",
      always_use_https: "on",
      min_tls_version: "1.2",
      tls_1_3: "on",
    };

    expect(settings.size).toBe(Object.keys(expected).length + 1);
    for (const [settingId, expectedValue] of Object.entries(expected)) {
      const body = settings.get(settingId);
      expect(body, `missing cloudflare_zone_setting.${settingId}`).toBeDefined();
      expect(body).toMatch(/\bzone_id\s*=\s*var\.cloudflare_zone_id\b/);
      expect(body).toMatch(new RegExp(`\\bsetting_id\\s*=\\s*"${settingId}"`));
      expect(body).toMatch(new RegExp(`\\bvalue\\s*=\\s*"${expectedValue}"`));
    }

    const hstsBody = settings.get("security_header");
    expect(hstsBody, "missing cloudflare_zone_setting.security_header").toBeDefined();
    expect(hstsBody).toMatch(/\bzone_id\s*=\s*var\.cloudflare_zone_id\b/);
    expect(hstsBody).toMatch(/\bsetting_id\s*=\s*"security_header"/);
    expect(hstsBody).toMatch(/\bstrict_transport_security\s*=/);
    expect(hstsBody).toMatch(/\benabled\s*=\s*true\b/);
    expect(hstsBody).toMatch(/\bmax_age\s*=\s*31536000\b/);
    expect(hstsBody).toMatch(/\binclude_subdomains\s*=\s*true\b/);
    expect(hstsBody).toMatch(/\bpreload\s*=\s*false\b/);
    expect(hstsBody).toMatch(/\bnosniff\s*=\s*true\b/);
  });

  it("inlines the admin allow policy on cloudflare_zero_trust_access_application in infra/access.tf", () => {
    const accessTf = stripHclComments(readFileSync(resolve(REPO_ROOT, "infra/access.tf"), "utf8"));
    const standalonePolicies = extractResourcesByType(
      accessTf,
      "cloudflare_zero_trust_access_policy",
    );
    const applications = extractResourcesByType(
      accessTf,
      "cloudflare_zero_trust_access_application",
    );

    expect(standalonePolicies.size).toBe(0);
    const adminApp = applications.get("admin");
    expect(adminApp).toBeDefined();
    if (adminApp === undefined) {
      return;
    }

    expect(adminApp).toMatch(/\btype\s*=\s*"self_hosted"/);
    expect(adminApp).toMatch(/\benable_binding_cookie\s*=\s*true\b/);
    expect(adminApp).toMatch(/\bhttp_only_cookie_attribute\s*=\s*true\b/);
    expect(adminApp).toMatch(/\bsame_site_cookie_attribute\s*=\s*"lax"/);

    const policiesMatch = /\bpolicies\s*=\s*\[/.exec(adminApp);
    expect(policiesMatch).not.toBeNull();
    if (policiesMatch !== null && policiesMatch.index !== undefined) {
      const openBracket = policiesMatch.index + policiesMatch[0].length - 1;
      let depth = 0;
      let inString = false;
      let closeBracket = -1;
      for (let i = openBracket; i < adminApp.length; i += 1) {
        const ch = adminApp[i];
        if (inString) {
          if (ch === "\\") {
            i += 1;
          } else if (ch === '"') {
            inString = false;
          }
          continue;
        }
        if (ch === '"') {
          inString = true;
        } else if (ch === "[") {
          depth += 1;
        } else if (ch === "]") {
          depth -= 1;
          if (depth === 0) {
            closeBracket = i;
            break;
          }
        }
      }
      expect(closeBracket).toBeGreaterThan(openBracket);
      const policiesBlock = adminApp.slice(openBracket + 1, closeBracket);
      expect(policiesBlock).toMatch(/\bdecision\s*=\s*"allow"/);
      expect(policiesBlock).toMatch(/\bprecedence\s*=\s*1\b/);
      expect(policiesBlock).toContain("var.admin_allowed_emails");
      expect(policiesBlock).toContain("var.admin_allowed_email_domains");
    }

    const preconditionMatch = /\bprecondition\s*\{/.exec(adminApp);
    expect(preconditionMatch).not.toBeNull();
    if (preconditionMatch !== null && preconditionMatch.index !== undefined) {
      const openBrace = preconditionMatch.index + preconditionMatch[0].length - 1;
      const closeBrace = findMatchingBrace(adminApp, openBrace);
      const preconditionBlock = adminApp.slice(openBrace + 1, closeBrace);
      expect(preconditionBlock).toMatch(
        /\bcondition\s*=\s*length\(var\.admin_allowed_emails\)\s*\+\s*length\(var\.admin_allowed_email_domains\)\s*>\s*0/,
      );
    }
  });
});
