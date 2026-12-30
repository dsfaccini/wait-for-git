/// <reference types="node" />

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { GATEWAY_ROUTES, type GatewayRoute } from "../routes.js";
import {
  buildGatewayRateLimitRule,
  buildGatewayWafRules,
  CLOUDFLARE_FREE_LIMITS,
  validateWafRuleset,
  type WafCustomRule,
  type WafRateLimitRule,
} from "./waf-expressions.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const WAF_TF_PATH = resolve(REPO_ROOT, "infra/waf.tf");
const VARIABLES_TF_PATH = resolve(REPO_ROOT, "infra/variables.tf");

function stripHclComments(source: string): string {
  let output = "";
  let inString = false;
  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i];
    const next = source[i + 1];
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
      while (i < source.length && source[i] !== "\n") {
        i += 1;
      }
      if (i < source.length) {
        output += "\n";
      }
    } else if (ch === "/" && next === "/") {
      i += 2;
      while (i < source.length && source[i] !== "\n") {
        i += 1;
      }
      if (i < source.length) {
        output += "\n";
      }
    } else if (ch === "/" && next === "*") {
      i += 2;
      while (i + 1 < source.length && !(source[i] === "*" && source[i + 1] === "/")) {
        i += 1;
      }
      i += 1;
    } else if (ch !== undefined) {
      output += ch;
    }
  }
  return output;
}

function unescapeHclString(raw: string): string {
  let result = "";
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === "\\" && i + 1 < raw.length) {
      const next = raw[i + 1];
      if (next === '"') {
        result += '"';
      } else if (next === "\\") {
        result += "\\";
      } else if (next === "n") {
        result += "\n";
      } else if (next === "r") {
        result += "\r";
      } else if (next === "t") {
        result += "\t";
      } else {
        result += `\\${next}`;
      }
      i += 1;
    } else if (ch !== undefined) {
      result += ch;
    }
  }
  return result;
}

function findMatchingDelimiter(
  source: string,
  openIndex: number,
  openChar: string,
  closeChar: string,
): number {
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
    } else if (ch === openChar) {
      depth += 1;
    } else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) {
        return i;
      }
    }
  }
  throw new Error(`Unmatched ${openChar} starting at index ${openIndex}`);
}

function extractHclBlockBody(
  source: string,
  keyword: string,
  firstLabel: string,
  secondLabel?: string,
): string {
  const marker =
    secondLabel !== undefined
      ? new RegExp(`${keyword}\\s+"${firstLabel}"\\s+"${secondLabel}"\\s*\\{`)
      : new RegExp(`${keyword}\\s+"${firstLabel}"\\s*\\{`);
  const match = marker.exec(source);
  if (match === null) {
    const fullName = secondLabel !== undefined ? `${firstLabel}.${secondLabel}` : firstLabel;
    throw new Error(`Missing HCL ${keyword} "${fullName}"`);
  }
  const openIndex = match.index + match[0].length - 1;
  const closeIndex = findMatchingDelimiter(source, openIndex, "{", "}");
  return source.slice(openIndex + 1, closeIndex);
}

function extractObjectEntriesFromList(listBody: string): readonly string[] {
  const entries: string[] = [];
  let inString = false;
  for (let i = 0; i < listBody.length; i += 1) {
    const ch = listBody[i];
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
      const closeIndex = findMatchingDelimiter(listBody, i, "{", "}");
      entries.push(listBody.slice(i + 1, closeIndex));
      i = closeIndex;
    }
  }
  return entries;
}

function readHclStringAttribute(block: string, attribute: string): string {
  const pattern = new RegExp(`(?:^|\\n)\\s*${attribute}\\s*=\\s*"((?:\\\\.|[^"\\\\])*)"`);
  const match = pattern.exec(block);
  if (match === null || match[1] === undefined) {
    throw new Error(`Missing string attribute "${attribute}"`);
  }
  return unescapeHclString(match[1]);
}

function readHclBooleanAttribute(block: string, attribute: string): boolean {
  const pattern = new RegExp(`(?:^|\\n)\\s*${attribute}\\s*=\\s*(true|false)(?=\\s|$)`);
  const match = pattern.exec(block);
  if (match === null || match[1] === undefined) {
    throw new Error(`Missing boolean attribute "${attribute}"`);
  }
  return match[1] === "true";
}

function readHclNumberAttribute(block: string, attribute: string): number {
  const pattern = new RegExp(`(?:^|\\n)\\s*${attribute}\\s*=\\s*(\\d+)(?=\\s|$)`);
  const match = pattern.exec(block);
  if (match === null || match[1] === undefined) {
    throw new Error(`Missing numeric attribute "${attribute}"`);
  }
  return Number(match[1]);
}

function readHclStringListAttribute(block: string, attribute: string): readonly string[] {
  const pattern = new RegExp(`(?:^|\\n)\\s*${attribute}\\s*=\\s*\\[([^\\]]*)\\]`);
  const match = pattern.exec(block);
  if (match === null || match[1] === undefined) {
    throw new Error(`Missing string list attribute "${attribute}"`);
  }
  const values: string[] = [];
  const itemPattern = /"((?:\\.|[^"\\])*)"/g;
  for (const itemMatch of match[1].matchAll(itemPattern)) {
    if (itemMatch[1] !== undefined) {
      values.push(unescapeHclString(itemMatch[1]));
    }
  }
  return values;
}

function readVariableDefaults(variablesTf: string): {
  readonly domain: string;
  readonly apiSubdomain: string;
  readonly adminSubdomain: string;
  readonly trustedZones: readonly string[];
} {
  const domain = readHclStringAttribute(extractHclBlockBody(variablesTf, "variable", "domain"), "default");
  const apiSubdomain = readHclStringAttribute(
    extractHclBlockBody(variablesTf, "variable", "api_subdomain"),
    "default",
  );
  const adminSubdomain = readHclStringAttribute(
    extractHclBlockBody(variablesTf, "variable", "admin_subdomain"),
    "default",
  );
  const trustedZones = readHclStringListAttribute(
    extractHclBlockBody(variablesTf, "variable", "trusted_worker_upstream_zones"),
    "default",
  );
  return { domain, apiSubdomain, adminSubdomain, trustedZones };
}

function resolveDefaultWafLocals(
  wafTf: string,
  variablesTf: string,
  expression: string,
): string {
  const defaults = readVariableDefaults(variablesTf);
  expect(defaults).toEqual({
    domain: "waitforgit.dev",
    apiSubdomain: "api",
    adminSubdomain: "admin",
    trustedZones: [],
  });
  expect(wafTf).toMatch(
    /\bapi_host\s*=\s*lower\("\$\{var\.api_subdomain\}\.\$\{var\.domain\}"\)/,
  );
  expect(wafTf).toMatch(
    /\badmin_host\s*=\s*lower\("\$\{var\.admin_subdomain\}\.\$\{var\.domain\}"\)/,
  );
  expect(wafTf).toMatch(
    /\ballowed_upstream_zones_expr\s*=\s*join\(" ", \[for z in distinct\(concat\(\["", lower\(var\.domain\)\], \[for tz in var\.trusted_worker_upstream_zones : lower\(tz\)\]\)\) : format\("\\"%s\\"", z\)\]\)/,
  );
  const apiHost = `${defaults.apiSubdomain}.${defaults.domain}`.toLowerCase();
  const adminHost = `${defaults.adminSubdomain}.${defaults.domain}`.toLowerCase();
  const allowedZones = ["", defaults.domain.toLowerCase(), ...defaults.trustedZones]
    .map((zone) => `"${zone}"`)
    .join(" ");
  return expression
    .replaceAll("${local.api_host}", apiHost)
    .replaceAll("${local.admin_host}", adminHost)
    .replaceAll("${local.allowed_upstream_zones_expr}", allowedZones);
}

function parseRulesList(resourceBody: string): readonly string[] {
  const marker = /rules\s*=\s*\[/;
  const match = marker.exec(resourceBody);
  if (match === null) {
    throw new Error("Missing rules = [...] attribute");
  }
  const openIndex = match.index + match[0].length - 1;
  const closeIndex = findMatchingDelimiter(resourceBody, openIndex, "[", "]");
  return extractObjectEntriesFromList(resourceBody.slice(openIndex + 1, closeIndex));
}

function parseWafTf(
  wafTf: string,
  variablesTf: string,
): {
  readonly customRules: readonly WafCustomRule[];
  readonly rateLimitRules: readonly WafRateLimitRule[];
} {
  const customBody = extractHclBlockBody(
    wafTf,
    "resource",
    "cloudflare_ruleset",
    "gateway_waf_custom",
  );
  expect(readHclStringAttribute(customBody, "kind")).toBe("zone");
  expect(readHclStringAttribute(customBody, "phase")).toBe("http_request_firewall_custom");

  const customRules = parseRulesList(customBody).map((ruleBlock): WafCustomRule => ({
    ref: readHclStringAttribute(ruleBlock, "ref"),
    action: readHclStringAttribute(ruleBlock, "action"),
    enabled: readHclBooleanAttribute(ruleBlock, "enabled"),
    expression: resolveDefaultWafLocals(
      wafTf,
      variablesTf,
      readHclStringAttribute(ruleBlock, "expression"),
    ),
  }));

  const rateLimitBody = extractHclBlockBody(
    wafTf,
    "resource",
    "cloudflare_ruleset",
    "gateway_waf_ratelimit",
  );
  expect(readHclStringAttribute(rateLimitBody, "kind")).toBe("zone");
  expect(readHclStringAttribute(rateLimitBody, "phase")).toBe("http_ratelimit");

  const rateLimitRules = parseRulesList(rateLimitBody).map((ruleBlock): WafRateLimitRule => {
    const rlMarker = /ratelimit\s*=\s*\{/;
    const rlMatch = rlMarker.exec(ruleBlock);
    if (rlMatch === null) {
      throw new Error("Missing ratelimit = { ... } block in rate-limit rule");
    }
    const openIndex = rlMatch.index + rlMatch[0].length - 1;
    const closeIndex = findMatchingDelimiter(ruleBlock, openIndex, "{", "}");
    const rlBlock = ruleBlock.slice(openIndex + 1, closeIndex);
    expect(rlBlock).toMatch(/(?:^|\n)\s*requests_per_period\s*=\s*\S+/);
    return {
      ref: readHclStringAttribute(ruleBlock, "ref"),
      action: readHclStringAttribute(ruleBlock, "action"),
      enabled: readHclBooleanAttribute(ruleBlock, "enabled"),
      expression: resolveDefaultWafLocals(
        wafTf,
        variablesTf,
        readHclStringAttribute(ruleBlock, "expression"),
      ),
      characteristics: readHclStringListAttribute(rlBlock, "characteristics"),
      period: readHclNumberAttribute(rlBlock, "period"),
      mitigationTimeout: readHclNumberAttribute(rlBlock, "mitigation_timeout"),
    };
  });

  return { customRules, rateLimitRules };
}

describe("infra/waf.tf route parity and Free-plan compliance", () => {
  const wafTf = stripHclComments(readFileSync(WAF_TF_PATH, "utf8"));
  const variablesTf = stripHclComments(readFileSync(VARIABLES_TF_PATH, "utf8"));
  const parsed = parseWafTf(wafTf, variablesTf);

  it("matches generated custom WAF rules exactly with enabled = true", () => {
    const expected = buildGatewayWafRules(GATEWAY_ROUTES);
    expect(parsed.customRules).toHaveLength(5);
    expect(parsed.customRules).toEqual(expected);
    for (const rule of parsed.customRules) {
      expect(rule.enabled).toBe(true);
      expect(rule.expression).toContain("lower(http.host)");
    }
    const edgePrecheck = parsed.customRules.find((entry) => entry.ref === "wfg_api_edge_precheck");
    expect(edgePrecheck?.action).toBe("block");
    expect(edgePrecheck?.expression).toContain("len(http.request.uri.query) gt 4096");
    expect(edgePrecheck?.expression).toContain("bearer wfg_");
    expect(edgePrecheck?.expression).toContain('http.request.method ne "OPTIONS"');
    expect(edgePrecheck?.expression).toContain(
      'http.request.method eq "OPTIONS" and not has_key(http.request.headers, "origin")',
    );
    expect(edgePrecheck?.expression).toContain("websocket");
    expect(edgePrecheck?.expression).not.toContain("http.request.body.size");
    const allowlist = parsed.customRules.find(
      (entry) => entry.ref === "wfg_api_closed_route_allowlist",
    );
    expect(allowlist?.expression).toContain("/v1/auth/github/start");
    const foreignWorkerRefs = [
      "wfg_block_foreign_workers",
      "wfg_challenge_foreign_workers_webhooks",
    ];
    for (const ref of foreignWorkerRefs) {
      const rule = parsed.customRules.find((entry) => entry.ref === ref);
      expect(rule?.expression).toContain("lower(cf.worker.upstream_zone)");
    }
  });

  it("defaults burst rate limit to 20 requests per 10 seconds", () => {
    const rateLimitVar = extractHclBlockBody(variablesTf, "variable", "rate_limit_requests_per_10s");
    expect(readHclNumberAttribute(rateLimitVar, "default")).toBe(20);
  });

  it("matches generated rate-limit rule exactly with enabled = true", () => {
    const expected = buildGatewayRateLimitRule(GATEWAY_ROUTES);
    expect(parsed.rateLimitRules).toEqual([expected]);
    expect(parsed.rateLimitRules[0]?.enabled).toBe(true);
    expect(parsed.rateLimitRules[0]?.expression).toContain("lower(http.host)");
    expect(parsed.rateLimitRules[0]?.expression).toContain("/v1/auth/github/start");
    expect(parsed.rateLimitRules[0]?.expression).toContain("/v1/auth/github/callback");
    expect(parsed.rateLimitRules[0]?.expression).toContain("/healthz");
    expect(parsed.rateLimitRules[0]?.expression).not.toContain("/webhooks/github");
  });

  it("satisfies Cloudflare Free-plan WAF constraints", () => {
    const validation = validateWafRuleset(parsed.customRules, parsed.rateLimitRules);
    expect(validation).toEqual({ valid: true, errors: [] });
  });

  it("leaves the static docs host open to crawlers and third-party Workers", () => {
    const allExpressions = [
      ...parsed.customRules.map((rule) => rule.expression),
      ...parsed.rateLimitRules.map((rule) => rule.expression),
    ];
    for (const expression of allExpressions) {
      expect(expression).not.toContain('lower(http.host) eq "waitforgit.dev"');
      expect(expression).not.toContain('http.host eq "waitforgit.dev"');
      expect(expression).not.toContain("cf.client.bot");
      expect(expression).not.toContain("llms.txt");
    }
  });

  it("detects drift when a hypothetical route is added to GATEWAY_ROUTES", () => {
    const extendedRoutes: readonly GatewayRoute[] = [
      ...GATEWAY_ROUTES,
      { path: "/v1/hypothetical", methods: ["POST"], allowForeignWorkers: false },
    ];
    const driftedCustomRules = buildGatewayWafRules(extendedRoutes);
    const driftedRateLimitRule = buildGatewayRateLimitRule(extendedRoutes);

    const parsedAllowlist = parsed.customRules.find(
      (rule) => rule.ref === "wfg_api_closed_route_allowlist",
    );
    const driftedAllowlist = driftedCustomRules.find(
      (rule) => rule.ref === "wfg_api_closed_route_allowlist",
    );
    expect(parsedAllowlist?.expression).not.toBe(driftedAllowlist?.expression);
    expect(parsed.rateLimitRules[0]?.expression).not.toBe(driftedRateLimitRule.expression);
  });

  it("handles empty routes and zero foreign-Worker routes cleanly in buildGatewayWafRules", () => {
    expect(() => buildGatewayWafRules([])).toThrow();
    const internalOnlyRoutes: readonly GatewayRoute[] = [
      { path: "/healthz", methods: ["GET"], allowForeignWorkers: false },
    ];
    const internalOnlyRules = buildGatewayWafRules(internalOnlyRoutes);
    expect(
      internalOnlyRules.some((rule) => rule.ref === "wfg_challenge_foreign_workers_webhooks"),
    ).toBe(false);
    const internalPrecheck = internalOnlyRules.find(
      (rule) => rule.ref === "wfg_api_edge_precheck",
    );
    expect(internalPrecheck?.expression).toContain("len(http.request.uri.query) gt 4096");
    expect(internalPrecheck?.expression).not.toContain("bearer wfg_");
    expect(internalPrecheck?.expression).not.toContain("x-hub-signature-256");
    expect(validateWafRuleset(internalOnlyRules, [])).toEqual({ valid: true, errors: [] });
  });

  it("rejects Free-plan and cross-zone Worker IP violations in validateWafRuleset", () => {
    const baseCustom = buildGatewayWafRules(GATEWAY_ROUTES);
    const baseRate = buildGatewayRateLimitRule(GATEWAY_ROUTES);

    const tooManyCustom = [...baseCustom, ...baseCustom.slice(0, 2)];
    expect(validateWafRuleset(tooManyCustom, [baseRate]).valid).toBe(false);

    const tooManyRate = [baseRate, baseRate];
    expect(validateWafRuleset(baseCustom, tooManyRate).valid).toBe(false);

    const disabledRule: WafCustomRule = {
      ref: "bad_disabled",
      action: "block",
      enabled: false,
      expression: 'lower(http.host) eq "api.waitforgit.dev"',
    };
    expect(validateWafRuleset([disabledRule], [baseRate]).valid).toBe(false);

    const regexRule: WafCustomRule = {
      ref: "bad_regex",
      action: "block",
      enabled: true,
      expression: 'http.request.uri.path matches "^/v1/"',
    };
    expect(validateWafRuleset([regexRule], [baseRate]).valid).toBe(false);

    const enterpriseBodySizeRule: WafCustomRule = {
      ref: "bad_body_size",
      action: "block",
      enabled: true,
      expression: "http.request.body.size gt 1024",
    };
    expect(validateWafRuleset([enterpriseBodySizeRule], [baseRate]).valid).toBe(false);

    const enterpriseLogRule: WafCustomRule = {
      ref: "bad_log",
      action: "log",
      enabled: true,
      expression: 'lower(http.host) eq "api.waitforgit.dev"',
    };
    expect(validateWafRuleset([enterpriseLogRule], [baseRate]).valid).toBe(false);

    const sharedIpSkipRule: WafCustomRule = {
      ref: "bad_shared_ip",
      action: "skip",
      enabled: true,
      expression: "ip.src in {104.16.0.0/13}",
    };
    expect(validateWafRuleset([sharedIpSkipRule], [baseRate]).valid).toBe(false);

    const blockedSharedWorkerIpRule: WafCustomRule = {
      ref: "bad_shared_worker_ip",
      action: "block",
      enabled: true,
      expression: `ip.src eq ${CLOUDFLARE_FREE_LIMITS.sharedCrossZoneWorkerIpv6}`,
    };
    expect(validateWafRuleset([blockedSharedWorkerIpRule], [baseRate]).valid).toBe(false);

    const skippedSharedWorkerIpRule: WafCustomRule = {
      ref: "bad_shared_worker_ip_skip",
      action: "skip",
      enabled: true,
      expression: `ip.src eq ${CLOUDFLARE_FREE_LIMITS.sharedCrossZoneWorkerIpv6}`,
    };
    expect(validateWafRuleset([skippedSharedWorkerIpRule], [baseRate]).valid).toBe(false);

    const allowedSharedWorkerIpRule: WafCustomRule = {
      ref: "bad_shared_worker_ip_allow",
      action: "allow",
      enabled: true,
      expression: `ip.src eq ${CLOUDFLARE_FREE_LIMITS.sharedCrossZoneWorkerIpv6}`,
    };
    expect(validateWafRuleset([allowedSharedWorkerIpRule], [baseRate]).valid).toBe(false);

    const blockedSharedWorkerCidrRule: WafCustomRule = {
      ref: "bad_shared_worker_cidr_block",
      action: "block",
      enabled: true,
      expression: `ip.src in {${CLOUDFLARE_FREE_LIMITS.sharedCrossZoneWorkerCidr}}`,
    };
    expect(validateWafRuleset([blockedSharedWorkerCidrRule], [baseRate]).valid).toBe(false);

    const challengedSharedWorkerCidrRule: WafCustomRule = {
      ref: "bad_shared_worker_cidr_challenge",
      action: "managed_challenge",
      enabled: true,
      expression: `ip.src in {${CLOUDFLARE_FREE_LIMITS.sharedCrossZoneWorkerCidr}}`,
    };
    expect(validateWafRuleset([challengedSharedWorkerCidrRule], [baseRate]).valid).toBe(false);

    const oversizedRule: WafCustomRule = {
      ref: "bad_length",
      action: "block",
      enabled: true,
      expression: "x".repeat(CLOUDFLARE_FREE_LIMITS.maxExpressionLength + 1),
    };
    expect(validateWafRuleset([oversizedRule], [baseRate]).valid).toBe(false);

    const extraCharacteristicRateLimit: WafRateLimitRule = {
      ...baseRate,
      characteristics: ["cf.colo.id", "ip.src", 'http.request.headers["x-api-key"]'],
    };
    expect(validateWafRuleset(baseCustom, [extraCharacteristicRateLimit]).valid).toBe(false);

    const badRateLimit: WafRateLimitRule = {
      ref: "bad_rate",
      action: "managed_challenge",
      enabled: false,
      expression: 'lower(http.host) eq "api.waitforgit.dev"',
      characteristics: ["ip.src"],
      period: 60,
      mitigationTimeout: 600,
    };
    const badRateResult = validateWafRuleset(baseCustom, [badRateLimit]);
    expect(badRateResult.valid).toBe(false);
    expect(badRateResult.errors.length).toBeGreaterThanOrEqual(5);
  });
});
