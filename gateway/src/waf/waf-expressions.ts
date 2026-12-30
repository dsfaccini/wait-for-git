import type { GatewayRoute } from "../routes.js";

export interface CloudflareFreeLimits {
  readonly maxCustomRules: number;
  readonly maxRateLimitRules: number;
  readonly maxExpressionLength: number;
  readonly rateLimitPeriodSeconds: number;
  readonly rateLimitMitigationTimeoutSeconds: number;
  readonly rateLimitAction: string;
  readonly requiredRateLimitCharacteristics: readonly string[];
  readonly sharedCrossZoneWorkerIpv6: string;
  readonly sharedCrossZoneWorkerCidr: string;
  readonly sharedCloudflareCidrs: readonly string[];
}

export const CLOUDFLARE_FREE_LIMITS: CloudflareFreeLimits = {
  maxCustomRules: 5,
  maxRateLimitRules: 1,
  maxExpressionLength: 4096,
  rateLimitPeriodSeconds: 10,
  rateLimitMitigationTimeoutSeconds: 10,
  rateLimitAction: "block",
  requiredRateLimitCharacteristics: ["cf.colo.id", "ip.src"],
  sharedCrossZoneWorkerIpv6: "2a06:98c0:3600::103",
  sharedCrossZoneWorkerCidr: "2a06:98c0::/29",
  sharedCloudflareCidrs: [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
  ],
};

export interface WafCustomRule {
  readonly ref: string;
  readonly action: string;
  readonly enabled: boolean;
  readonly expression: string;
}

export interface WafRateLimitRule {
  readonly ref: string;
  readonly action: string;
  readonly enabled: boolean;
  readonly expression: string;
  readonly characteristics: readonly string[];
  readonly period: number;
  readonly mitigationTimeout: number;
}

export interface WafRuleOptions {
  readonly domain?: string;
  readonly apiSubdomain?: string;
  readonly adminSubdomain?: string;
  readonly trustedWorkerUpstreamZones?: readonly string[];
  readonly rateLimitedPaths?: readonly string[];
}

export interface WafValidationResult {
  readonly valid: boolean;
  readonly errors: readonly string[];
}

const PROBE_SUBSTRINGS: readonly string[] = [
  "..",
  "//",
  "%2e",
  "%2f",
  "%5c",
  "%00",
  "\\\\",
];

const BLOCK_OR_CHALLENGE_ACTIONS: ReadonlySet<string> = new Set([
  "block",
  "managed_challenge",
  "challenge",
  "js_challenge",
  "interactive_challenge",
]);

function formatPathMatch(paths: readonly string[]): string {
  const [singlePath] = paths;
  if (paths.length === 1 && singlePath !== undefined) {
    return `http.request.uri.path eq "${singlePath}"`;
  }
  const pathSet = paths.map((path) => `"${path}"`).join(" ");
  return `http.request.uri.path in {${pathSet}}`;
}

function buildEdgePrecheckExpression(
  routes: readonly GatewayRoute[],
  apiHost: string,
): string {
  const clauses: string[] = [
    "len(http.request.uri.query) gt 4096",
    '(http.request.method eq "GET" and has_key(http.request.headers, "content-length") and http.request.headers["content-length"][0] ne "0")',
  ];

  const webhookHeaderPaths = routes
    .filter((route) => route.requiresWebhookHeaders === true)
    .map((route) => route.path);
  if (webhookHeaderPaths.length > 0) {
    clauses.push(
      `(${formatPathMatch(webhookHeaderPaths)} and (not has_key(http.request.headers, "x-hub-signature-256") or not starts_with(lower(http.request.headers["x-hub-signature-256"][0]), "sha256=") or not has_key(http.request.headers, "x-github-event") or not has_key(http.request.headers, "x-github-delivery") or not has_key(http.request.headers, "content-type") or not starts_with(lower(http.request.headers["content-type"][0]), "application/json")))`,
    );
  }

  const machineKeyPaths = routes
    .filter((route) => route.requiresMachineKey === true)
    .map((route) => route.path);
  if (machineKeyPaths.length > 0) {
    clauses.push(
      `(${formatPathMatch(machineKeyPaths)} and http.request.method ne "OPTIONS" and (not has_key(http.request.headers, "authorization") or not starts_with(lower(http.request.headers["authorization"][0]), "bearer wfg_")))`,
    );
  }

  const corsPaths = routes
    .filter((route) => route.allowCors === true)
    .map((route) => route.path);
  if (corsPaths.length > 0) {
    clauses.push(
      `(${formatPathMatch(corsPaths)} and http.request.method eq "OPTIONS" and not has_key(http.request.headers, "origin"))`,
    );
  }

  const websocketPaths = routes
    .filter((route) => route.requiresWebSocketUpgrade === true)
    .map((route) => route.path);
  if (websocketPaths.length > 0) {
    clauses.push(
      `(${formatPathMatch(websocketPaths)} and (not has_key(http.request.headers, "upgrade") or lower(http.request.headers["upgrade"][0]) ne "websocket"))`,
    );
  }

  const jsonPostPaths = routes
    .filter((route) => route.requiresJsonPostBody === true)
    .map((route) => route.path);
  if (jsonPostPaths.length > 0) {
    clauses.push(
      `(${formatPathMatch(jsonPostPaths)} and http.request.method eq "POST" and (not has_key(http.request.headers, "content-type") or not starts_with(lower(http.request.headers["content-type"][0]), "application/json")))`,
    );
  }

  return `(lower(http.host) eq "${apiHost}" and (${clauses.join(" or ")}))`;
}

function formatRoutePredicate(route: GatewayRoute): string {
  const pathExpr = `http.request.uri.path eq "${route.path}" and raw.http.request.uri.path eq "${route.path}"`;
  const [singleMethod] = route.methods;
  if (route.methods.length === 1 && singleMethod !== undefined) {
    return `(${pathExpr} and http.request.method eq "${singleMethod}")`;
  }
  const methodSet = route.methods.map((method) => `"${method}"`).join(" ");
  return `(${pathExpr} and http.request.method in {${methodSet}})`;
}

function buildAllowedUpstreamZonesExpr(
  domain: string,
  extraZones: readonly string[],
): string {
  const seen = new Set<string>();
  const ordered: string[] = [];
  for (const zone of ["", domain, ...extraZones.map((entry) => entry.toLowerCase())]) {
    if (!seen.has(zone)) {
      seen.add(zone);
      ordered.push(`"${zone}"`);
    }
  }
  return ordered.join(" ");
}

function resolveHosts(options?: WafRuleOptions): {
  readonly domain: string;
  readonly apiHost: string;
  readonly adminHost: string;
  readonly allowedZonesExpr: string;
} {
  const domain = (options?.domain ?? "waitforgit.dev").toLowerCase();
  const apiSubdomain = (options?.apiSubdomain ?? "api").toLowerCase();
  const adminSubdomain = (options?.adminSubdomain ?? "admin").toLowerCase();
  const trustedZones = (options?.trustedWorkerUpstreamZones ?? []).map((entry) =>
    entry.toLowerCase(),
  );
  return {
    domain,
    apiHost: `${apiSubdomain}.${domain}`,
    adminHost: `${adminSubdomain}.${domain}`,
    allowedZonesExpr: buildAllowedUpstreamZonesExpr(domain, trustedZones),
  };
}

export function buildGatewayWafRules(
  routes: readonly GatewayRoute[],
  options?: WafRuleOptions,
): readonly WafCustomRule[] {
  if (routes.length === 0) {
    throw new Error("Cannot build Gateway WAF rules from an empty route list");
  }
  const { apiHost, adminHost, allowedZonesExpr } = resolveHosts(options);

  const rawProbeChecks = [...PROBE_SUBSTRINGS, "%"].map(
    (token) => `lower(raw.http.request.uri.path) contains "${token}"`,
  );
  const normalizedProbeChecks = PROBE_SUBSTRINGS.map(
    (token) => `lower(http.request.uri.path) contains "${token}"`,
  );
  const pathProbeExpression = `(lower(http.host) eq "${apiHost}" and (${[...rawProbeChecks, ...normalizedProbeChecks].join(" or ")}))`;

  const routeAllowlistBody = routes.map(formatRoutePredicate).join(" or ");
  const closedRouteExpression = `(lower(http.host) eq "${apiHost}" and not (${routeAllowlistBody}))`;

  const foreignWorkerRoutes = routes.filter((route) => route.allowForeignWorkers);
  const foreignWorkerRouteBody = foreignWorkerRoutes.map(formatRoutePredicate).join(" or ");

  const apiForeignBlockClause =
    foreignWorkerRoutes.length > 0
      ? `(lower(http.host) eq "${apiHost}" and not (${foreignWorkerRouteBody}))`
      : `lower(http.host) eq "${apiHost}"`;
  const blockForeignWorkersExpression = `(not (lower(cf.worker.upstream_zone) in {${allowedZonesExpr}}) and (${apiForeignBlockClause} or lower(http.host) eq "${adminHost}"))`;

  const rules: WafCustomRule[] = [
    {
      ref: "wfg_api_block_path_probes",
      action: "block",
      enabled: true,
      expression: pathProbeExpression,
    },
    {
      ref: "wfg_api_closed_route_allowlist",
      action: "block",
      enabled: true,
      expression: closedRouteExpression,
    },
    {
      ref: "wfg_api_edge_precheck",
      action: "block",
      enabled: true,
      expression: buildEdgePrecheckExpression(routes, apiHost),
    },
    {
      ref: "wfg_block_foreign_workers",
      action: "block",
      enabled: true,
      expression: blockForeignWorkersExpression,
    },
  ];

  if (foreignWorkerRoutes.length > 0) {
    rules.push({
      ref: "wfg_challenge_foreign_workers_webhooks",
      action: "managed_challenge",
      enabled: true,
      expression: `(lower(http.host) eq "${apiHost}" and not (lower(cf.worker.upstream_zone) in {${allowedZonesExpr}}) and (${foreignWorkerRouteBody}))`,
    });
  }

  return rules;
}

export function buildGatewayRateLimitRule(
  routes: readonly GatewayRoute[],
  options?: WafRuleOptions,
): WafRateLimitRule {
  const { apiHost } = resolveHosts(options);
  const paths =
    options?.rateLimitedPaths ??
    routes
      .filter((route) => route.path !== "/webhooks/github")
      .map((route) => route.path);
  const pathSet = paths.map((path) => `"${path}"`).join(" ");

  return {
    ref: "wfg_api_burst_ratelimit",
    action: CLOUDFLARE_FREE_LIMITS.rateLimitAction,
    enabled: true,
    expression: `(lower(http.host) eq "${apiHost}" and http.request.uri.path in {${pathSet}})`,
    characteristics: [...CLOUDFLARE_FREE_LIMITS.requiredRateLimitCharacteristics],
    period: CLOUDFLARE_FREE_LIMITS.rateLimitPeriodSeconds,
    mitigationTimeout: CLOUDFLARE_FREE_LIMITS.rateLimitMitigationTimeoutSeconds,
  };
}

const MATCHES_OPERATOR_REGEX = /\bmatches\b/i;

function checkCommonExpressionConstraints(
  ruleRef: string,
  action: string,
  expression: string,
  errors: string[],
): void {
  if (expression.length > CLOUDFLARE_FREE_LIMITS.maxExpressionLength) {
    errors.push(
      `${ruleRef}: expression length ${expression.length} exceeds limit ${CLOUDFLARE_FREE_LIMITS.maxExpressionLength}`,
    );
  }
  if (MATCHES_OPERATOR_REGEX.test(expression)) {
    errors.push(`${ruleRef}: expression contains forbidden regex operator "matches"`);
  }
  const lowerExpression = expression.toLowerCase();
  if (lowerExpression.includes("http.request.body.size")) {
    errors.push(`${ruleRef}: expression contains Enterprise-only field "http.request.body.size"`);
  }
  if (lowerExpression.includes(CLOUDFLARE_FREE_LIMITS.sharedCrossZoneWorkerIpv6)) {
    errors.push(
      `${ruleRef}: action "${action}" must not reference shared cross-zone Worker IP ${CLOUDFLARE_FREE_LIMITS.sharedCrossZoneWorkerIpv6}`,
    );
  }
  if (
    BLOCK_OR_CHALLENGE_ACTIONS.has(action) &&
    lowerExpression.includes(CLOUDFLARE_FREE_LIMITS.sharedCrossZoneWorkerCidr)
  ) {
    errors.push(
      `${ruleRef}: action "${action}" must not block or challenge shared cross-zone Worker CIDR ${CLOUDFLARE_FREE_LIMITS.sharedCrossZoneWorkerCidr}`,
    );
  }
  if (action === "skip" || action === "allow") {
    for (const cidr of CLOUDFLARE_FREE_LIMITS.sharedCloudflareCidrs) {
      if (lowerExpression.includes(cidr)) {
        errors.push(`${ruleRef}: action "${action}" must not trust shared Cloudflare CIDR ${cidr}`);
      }
    }
  }
}

export function validateWafRuleset(
  customRules: readonly WafCustomRule[],
  rateLimitRules: readonly WafRateLimitRule[],
): WafValidationResult {
  const errors: string[] = [];

  if (customRules.length > CLOUDFLARE_FREE_LIMITS.maxCustomRules) {
    errors.push(
      `custom rules count ${customRules.length} exceeds Free-plan limit ${CLOUDFLARE_FREE_LIMITS.maxCustomRules}`,
    );
  }
  if (rateLimitRules.length > CLOUDFLARE_FREE_LIMITS.maxRateLimitRules) {
    errors.push(
      `rate-limit rules count ${rateLimitRules.length} exceeds Free-plan limit ${CLOUDFLARE_FREE_LIMITS.maxRateLimitRules}`,
    );
  }

  for (const rule of customRules) {
    if (!rule.enabled) {
      errors.push(`${rule.ref}: rule must have enabled = true`);
    }
    if (rule.action === "log") {
      errors.push(`${rule.ref}: action "log" requires Enterprise plan`);
    }
    checkCommonExpressionConstraints(rule.ref, rule.action, rule.expression, errors);
  }

  const expectedCharacteristics = new Set(CLOUDFLARE_FREE_LIMITS.requiredRateLimitCharacteristics);
  for (const rule of rateLimitRules) {
    if (!rule.enabled) {
      errors.push(`${rule.ref}: rule must have enabled = true`);
    }
    if (rule.action !== CLOUDFLARE_FREE_LIMITS.rateLimitAction) {
      errors.push(
        `${rule.ref}: rate-limit action "${rule.action}" must be "${CLOUDFLARE_FREE_LIMITS.rateLimitAction}" on Free plan`,
      );
    }
    if (rule.period !== CLOUDFLARE_FREE_LIMITS.rateLimitPeriodSeconds) {
      errors.push(
        `${rule.ref}: rate-limit period ${rule.period} must be ${CLOUDFLARE_FREE_LIMITS.rateLimitPeriodSeconds}s on Free plan`,
      );
    }
    if (rule.mitigationTimeout !== CLOUDFLARE_FREE_LIMITS.rateLimitMitigationTimeoutSeconds) {
      errors.push(
        `${rule.ref}: rate-limit mitigation_timeout ${rule.mitigationTimeout} must be ${CLOUDFLARE_FREE_LIMITS.rateLimitMitigationTimeoutSeconds}s on Free plan`,
      );
    }
    const actualCharacteristics = new Set(rule.characteristics);
    const hasExactCharacteristics =
      actualCharacteristics.size === expectedCharacteristics.size &&
      rule.characteristics.every((item) => expectedCharacteristics.has(item));
    if (!hasExactCharacteristics) {
      errors.push(
        `${rule.ref}: rate-limit characteristics must equal ${JSON.stringify(CLOUDFLARE_FREE_LIMITS.requiredRateLimitCharacteristics)}`,
      );
    }
    checkCommonExpressionConstraints(rule.ref, rule.action, rule.expression, errors);
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}
