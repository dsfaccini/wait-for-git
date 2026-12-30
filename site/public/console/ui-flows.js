(() => {
  "use strict";

  const DEFAULT_HOSTED_ORIGIN = "https://api.waitforgit.dev";
  const DEFAULT_APP_NAME = "wait-for-git Sovereign";
  const MANIFEST_DESCRIPTION = "Read-only webhook delivery for wait-for-git (wfg)";
  const GITHUB_PERSONAL_APPS_NEW = "https://github.com/settings/apps/new";
  const REVOKE_UNDO_SECONDS = 5;

  const SOVEREIGN_APP_PERMISSIONS = Object.freeze({
    actions: "read",
    checks: "read",
    deployments: "read",
    issues: "read",
    merge_queues: "read",
    metadata: "read",
    pull_requests: "read",
    repository_advisories: "read",
    statuses: "read",
  });

  const SOVEREIGN_APP_EVENTS = Object.freeze([
    "check_run",
    "check_suite",
    "status",
    "pull_request",
    "pull_request_review",
    "pull_request_review_comment",
    "pull_request_review_thread",
    "issues",
    "issue_comment",
    "workflow_run",
    "deployment_status",
    "deployment_protection_rule",
    "merge_group",
    "repository_advisory",
  ]);

  const STRICT_IPV4_OCTET_REGEX = /^(?:0|[1-9]\d{0,2})$/;
  const RFC1123_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  const HAS_LETTER_REGEX = /[a-z]/;
  const APP_NAME_REGEX = /^[A-Za-z0-9 -]{3,34}$/;
  const ORG_SLUG_REGEX = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
  const REPO_SLUG_REGEX = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/;
  const MACHINE_KEY_REGEX = /^wfg_[A-Za-z0-9_-]{8,256}$/;

  function freezeTransitions(pairs) {
    return Object.freeze(pairs.map((entry) => Object.freeze(entry)));
  }

  function hasTransition(table, fromState, eventType, toState) {
    for (let i = 0; i < table.length; i += 1) {
      const row = table[i];
      if (row[0] === fromState && row[1] === eventType && row[2] === toState) {
        return true;
      }
    }
    return false;
  }

  function parseStrictDecimalIpv4(labels) {
    if (labels.length !== 4) {
      return null;
    }
    const values = [];
    for (const label of labels) {
      if (!STRICT_IPV4_OCTET_REGEX.test(label)) {
        return null;
      }
      const octet = Number(label);
      if (!Number.isInteger(octet) || octet < 0 || octet > 255) {
        return null;
      }
      values.push(octet);
    }
    return values;
  }

  function isNonGlobalIpv4(octets) {
    const a = octets[0];
    const b = octets[1];
    const c = octets[2];
    if (a === 0 || a === 10 || a === 127) {
      return true;
    }
    if (a === 100 && b >= 64 && b <= 127) {
      return true;
    }
    if (a === 169 && b === 254) {
      return true;
    }
    if (a === 172 && b >= 16 && b <= 31) {
      return true;
    }
    if (a === 192 && b === 0 && (c === 0 || c === 2)) {
      return true;
    }
    if (a === 192 && b === 168) {
      return true;
    }
    if (a === 198 && (b === 18 || b === 19)) {
      return true;
    }
    if (a === 198 && b === 51 && c === 100) {
      return true;
    }
    if (a === 203 && b === 0 && c === 113) {
      return true;
    }
    if (a >= 224) {
      return true;
    }
    return false;
  }

  function isForbiddenHost(rawHostname) {
    const host = rawHostname.trim().toLowerCase();
    if (host.length === 0 || host.length > 253) {
      return true;
    }
    if (host.includes(":")) {
      return true;
    }
    if (host.startsWith(".") || host.endsWith(".") || host.includes("..")) {
      return true;
    }
    if (
      host === "localhost" ||
      host === "metadata" ||
      host.endsWith(".localhost") ||
      host.endsWith(".local") ||
      host.endsWith(".internal") ||
      host.endsWith(".home.arpa")
    ) {
      return true;
    }

    const labels = host.split(".");
    const ipv4 = parseStrictDecimalIpv4(labels);
    if (ipv4 !== null) {
      return isNonGlobalIpv4(ipv4);
    }

    if (labels.length < 2) {
      return true;
    }
    for (const label of labels) {
      if (!RFC1123_LABEL_REGEX.test(label)) {
        return true;
      }
    }
    const tld = labels[labels.length - 1] || "";
    if (!HAS_LETTER_REGEX.test(tld)) {
      return true;
    }
    return false;
  }

  function validateStrictHttpsOrigin(rawOrigin) {
    if (typeof rawOrigin !== "string" || rawOrigin.length === 0 || rawOrigin.trim().length === 0) {
      return { ok: false, error: "Enter a bare HTTPS Gateway origin (e.g., https://api.example.com)." };
    }
    if (/[\u0000-\u001f\u007f\s\\]/.test(rawOrigin)) {
      return {
        ok: false,
        error: "Gateway origin must not contain whitespace, control characters, or backslashes.",
      };
    }
    if (rawOrigin.includes("@") || rawOrigin.includes("?") || rawOrigin.includes("#")) {
      return {
        ok: false,
        error: "Gateway origin must not embed credentials, query parameters, or fragments.",
      };
    }
    let parsed;
    try {
      parsed = new URL(rawOrigin);
    } catch {
      return { ok: false, error: "Gateway origin must be a valid URL." };
    }
    if (parsed.protocol !== "https:") {
      return { ok: false, error: "Gateway origin must use https://." };
    }
    if (parsed.port.length > 0) {
      return { ok: false, error: "Gateway origin must not specify a custom port." };
    }
    if (parsed.username.length > 0 || parsed.password.length > 0) {
      return { ok: false, error: "Gateway origin must not embed credentials." };
    }
    if (parsed.search.length > 0 || parsed.hash.length > 0) {
      return { ok: false, error: "Gateway origin must not include query parameters or fragments." };
    }
    if (parsed.pathname !== "/") {
      return { ok: false, error: "Gateway origin must not include a path segment." };
    }
    if (isForbiddenHost(parsed.hostname)) {
      return {
        ok: false,
        error: "Gateway hostname is forbidden (must be a public RFC 1123 domain or global IPv4; no localhost, .local, .internal, .home.arpa, metadata, IPv6, or private IPv4).",
      };
    }
    return { ok: true, origin: parsed.origin };
  }

  function validateSetupGatewayOrigin(rawOrigin) {
    if (typeof rawOrigin !== "string" || rawOrigin.length === 0 || rawOrigin.trim().length === 0) {
      return { ok: false, error: "Enter a Gateway origin." };
    }
    if (/[\u0000-\u001f\u007f\s\\]/.test(rawOrigin)) {
      return {
        ok: false,
        error: "Gateway origin must not contain whitespace, control characters, or backslashes.",
      };
    }
    if (rawOrigin.includes("@") || rawOrigin.includes("?") || rawOrigin.includes("#")) {
      return {
        ok: false,
        error: "Gateway origin must not embed credentials, query parameters, or fragments.",
      };
    }
    let parsed;
    try {
      parsed = new URL(rawOrigin);
    } catch {
      return { ok: false, error: "Gateway origin must be a valid URL." };
    }
    if (parsed.username.length > 0 || parsed.password.length > 0) {
      return { ok: false, error: "Gateway origin must not embed credentials." };
    }
    if (parsed.search.length > 0 || parsed.hash.length > 0) {
      return { ok: false, error: "Gateway origin must not include query parameters or fragments." };
    }
    if (parsed.pathname !== "/") {
      return { ok: false, error: "Gateway origin must not include a path segment." };
    }
    if (parsed.protocol === "http:") {
      const host = parsed.hostname.toLowerCase();
      if (host !== "127.0.0.1" && host !== "localhost") {
        return {
          ok: false,
          error: "Plain http:// is only allowed for local testing on 127.0.0.1:<port> or localhost:<port>.",
        };
      }
      if (parsed.port.length === 0) {
        const hadDefaultPort = /^http:\/\/(?:127\.0\.0\.1|localhost):80\/?$/i.test(rawOrigin);
        return {
          ok: false,
          error: hadDefaultPort
            ? "Default port :80 is omitted by URL parsing; specify a non-default loopback port (e.g., http://127.0.0.1:18787)."
            : "Local http:// origin must include an explicit non-default port (e.g., http://127.0.0.1:18787).",
        };
      }
      const portNum = Number(parsed.port);
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        return { ok: false, error: "Local port must be between 1 and 65535." };
      }
      return { ok: true, origin: parsed.origin, isLoopback: true };
    }
    if (parsed.protocol !== "https:") {
      return {
        ok: false,
        error: "Gateway origin must use https:// (or http://127.0.0.1:<port> / http://localhost:<port> for local testing).",
      };
    }
    if (parsed.port.length > 0) {
      const portNum = Number(parsed.port);
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        return { ok: false, error: "HTTPS port must be between 1 and 65535." };
      }
    }
    if (isForbiddenHost(parsed.hostname)) {
      return {
        ok: false,
        error: "Gateway hostname is forbidden for HTTPS origins (must be a public domain without localhost, private IP, metadata, or IPv6).",
      };
    }
    return { ok: true, origin: parsed.origin, isLoopback: false };
  }

  function validateMachineKeyInput(rawKey) {
    const trimmed = typeof rawKey === "string" ? rawKey.trim() : "";
    if (trimmed.length === 0) {
      return { ok: false, error: "Paste a wfg_ Machine Key to connect." };
    }
    if (!MACHINE_KEY_REGEX.test(trimmed)) {
      return {
        ok: false,
        error: "Machine Key must start with wfg_ and contain only letters, numbers, underscores, or hyphens.",
      };
    }
    return { ok: true, key: trimmed };
  }

  function isValidRepoSlug(raw) {
    if (!REPO_SLUG_REGEX.test(raw)) {
      return false;
    }
    const slashIdx = raw.indexOf("/");
    const repoName = slashIdx === -1 ? "" : raw.slice(slashIdx + 1);
    return repoName !== "." && repoName !== "..";
  }

  function validateMintKeyInput(input) {
    const label = typeof input.label === "string" ? input.label.trim() : "";
    if (label.length === 0 || label.length > 100) {
      return {
        ok: false,
        field: "label",
        error: "Enter a Machine Key label (1 to 100 characters).",
      };
    }

    const reposRaw = typeof input.reposText === "string" ? input.reposText.trim() : "";
    let repos;
    if (reposRaw.length > 0) {
      const parts = reposRaw
        .split(/[\s,]+/)
        .map((part) => part.trim())
        .filter((part) => part.length > 0);
      if (parts.length > 200) {
        return {
          ok: false,
          field: "repos",
          error: "Specify at most 200 repositories.",
        };
      }
      const unique = [];
      const seen = new Set();
      for (const part of parts) {
        if (!isValidRepoSlug(part)) {
          return {
            ok: false,
            field: "repos",
            error: `Invalid repository "${part}". Use owner/repo format.`,
          };
        }
        const normalized = part.toLowerCase();
        if (!seen.has(normalized)) {
          seen.add(normalized);
          unique.push(normalized);
        }
      }
      if (unique.length > 0) {
        repos = unique;
      }
    }

    const installsRaw =
      typeof input.installationsText === "string" ? input.installationsText.trim() : "";
    let installationIds;
    if (installsRaw.length > 0) {
      const parts = installsRaw
        .split(/[\s,]+/)
        .map((part) => part.trim())
        .filter((part) => part.length > 0);
      if (parts.length > 100) {
        return {
          ok: false,
          field: "installations",
          error: "Specify at most 100 installation IDs.",
        };
      }
      const unique = [];
      const seen = new Set();
      for (const part of parts) {
        if (!/^[1-9]\d{0,14}$/.test(part)) {
          return {
            ok: false,
            field: "installations",
            error: `Invalid installation ID "${part}". Enter positive whole numbers.`,
          };
        }
        const num = Number(part);
        if (!Number.isSafeInteger(num) || num <= 0) {
          return {
            ok: false,
            field: "installations",
            error: `Invalid installation ID "${part}". Enter positive whole numbers.`,
          };
        }
        if (!seen.has(num)) {
          seen.add(num);
          unique.push(num);
        }
      }
      if (unique.length > 0) {
        installationIds = unique;
      }
    }

    const payload = { label };
    if (repos !== undefined) {
      payload.repos = repos;
    }
    if (installationIds !== undefined) {
      payload.installationIds = installationIds;
    }
    return { ok: true, payload };
  }

  function validateRelayScopeInput(input) {
    const repoRaw = typeof input.repo === "string" ? input.repo.trim() : "";
    const installRaw = typeof input.installationId === "string" ? input.installationId.trim() : "";
    const out = {};

    if (repoRaw.length > 0) {
      if (!isValidRepoSlug(repoRaw)) {
        return {
          ok: false,
          field: "repo",
          error: `Invalid repository "${repoRaw}". Use owner/repo format.`,
        };
      }
      out.repo = repoRaw.toLowerCase();
    }

    if (installRaw.length > 0) {
      if (!/^[1-9]\d{0,14}$/.test(installRaw)) {
        return {
          ok: false,
          field: "installationId",
          error: "Installation ID must be a positive whole number.",
        };
      }
      const parsed = Number(installRaw);
      if (!Number.isSafeInteger(parsed) || parsed <= 0) {
        return {
          ok: false,
          field: "installationId",
          error: "Installation ID must be a positive whole number.",
        };
      }
      out.installationId = parsed;
    }

    return { ok: true, scope: out };
  }

  function validateManifestInputs(input) {
    const originCheck = validateStrictHttpsOrigin(input.gatewayUrl);
    if (!originCheck.ok) {
      return { ok: false, field: "gatewayUrl", error: originCheck.error };
    }

    const appName = typeof input.appName === "string" ? input.appName.trim() : "";
    if (!APP_NAME_REGEX.test(appName)) {
      return {
        ok: false,
        field: "appName",
        error: "App display name must be 3 to 34 characters using letters, numbers, spaces, or hyphens.",
      };
    }

    const orgSlug = typeof input.orgSlug === "string" ? input.orgSlug.trim() : "";
    if (orgSlug.length > 0 && !ORG_SLUG_REGEX.test(orgSlug)) {
      return {
        ok: false,
        field: "orgSlug",
        error: "Organization slug must be 1 to 39 alphanumeric characters or internal hyphens (cannot start or end with a hyphen).",
      };
    }

    const origin = originCheck.origin;
    const manifest = {
      name: appName,
      url: origin,
      description: MANIFEST_DESCRIPTION,
      public: false,
      redirect_url: `${origin}/v1/auth/github/callback`,
      hook_attributes: {
        url: `${origin}/webhooks/github`,
        active: true,
      },
      default_permissions: { ...SOVEREIGN_APP_PERMISSIONS },
      default_events: [...SOVEREIGN_APP_EVENTS],
    };

    const action =
      orgSlug.length > 0
        ? `https://github.com/organizations/${encodeURIComponent(orgSlug)}/settings/apps/new`
        : GITHUB_PERSONAL_APPS_NEW;

    return { ok: true, manifest, action, orgSlug, origin };
  }

  // 1. modeFlow
  const VALID_MODES = Object.freeze(["hosted", "relay", "sovereign"]);
  const MODE_TRANSITIONS = freezeTransitions([
    ["hosted", "SELECT_MODE", "hosted"],
    ["hosted", "SELECT_MODE", "relay"],
    ["hosted", "SELECT_MODE", "sovereign"],
    ["relay", "SELECT_MODE", "hosted"],
    ["relay", "SELECT_MODE", "relay"],
    ["relay", "SELECT_MODE", "sovereign"],
    ["sovereign", "SELECT_MODE", "hosted"],
    ["sovereign", "SELECT_MODE", "relay"],
    ["sovereign", "SELECT_MODE", "sovereign"],
    ["hosted", "INPUT_GATEWAY", "hosted"],
    ["relay", "INPUT_GATEWAY", "relay"],
    ["sovereign", "INPUT_GATEWAY", "sovereign"],
    ["hosted", "TOGGLE_STDIN", "hosted"],
    ["relay", "TOGGLE_STDIN", "relay"],
    ["sovereign", "TOGGLE_STDIN", "sovereign"],
    ["hosted", "SUBMIT_VALIDATE", "hosted"],
    ["relay", "SUBMIT_VALIDATE", "relay"],
    ["sovereign", "SUBMIT_VALIDATE", "sovereign"],
  ]);

  function initialModeState(initialMode) {
    const state = VALID_MODES.includes(initialMode) ? initialMode : "hosted";
    return Object.freeze({
      state,
      gatewayUrl: "",
      apiKeyStdin: false,
      dirty: false,
    });
  }

  function nextMode(current, event) {
    if (!current || !event || typeof event.type !== "string") {
      return null;
    }
    if (event.type === "SELECT_MODE") {
      if (!VALID_MODES.includes(event.mode)) {
        return null;
      }
      if (!hasTransition(MODE_TRANSITIONS, current.state, "SELECT_MODE", event.mode)) {
        return null;
      }
      const nextDirty = current.gatewayUrl.trim().length > 0 ? current.dirty : false;
      return Object.freeze({
        state: event.mode,
        gatewayUrl: current.gatewayUrl,
        apiKeyStdin: current.apiKeyStdin,
        dirty: nextDirty,
      });
    }
    if (event.type === "INPUT_GATEWAY") {
      if (!hasTransition(MODE_TRANSITIONS, current.state, "INPUT_GATEWAY", current.state)) {
        return null;
      }
      return Object.freeze({
        state: current.state,
        gatewayUrl: typeof event.value === "string" ? event.value : "",
        apiKeyStdin: current.apiKeyStdin,
        dirty: true,
      });
    }
    if (event.type === "TOGGLE_STDIN") {
      if (!hasTransition(MODE_TRANSITIONS, current.state, "TOGGLE_STDIN", current.state)) {
        return null;
      }
      return Object.freeze({
        state: current.state,
        gatewayUrl: current.gatewayUrl,
        apiKeyStdin: Boolean(event.checked),
        dirty: current.dirty,
      });
    }
    if (event.type === "SUBMIT_VALIDATE") {
      if (!hasTransition(MODE_TRANSITIONS, current.state, "SUBMIT_VALIDATE", current.state)) {
        return null;
      }
      return Object.freeze({
        state: current.state,
        gatewayUrl: current.gatewayUrl,
        apiKeyStdin: current.apiKeyStdin,
        dirty: true,
      });
    }
    return null;
  }

  function resolveModeContext(modeState) {
    const mode = modeState.state;
    const rawUrl = modeState.gatewayUrl;
    const trimmed = rawUrl.trim();

    if (mode === "hosted") {
      if (trimmed.length === 0) {
        return {
          mode,
          cliValid: true,
          cliOrigin: DEFAULT_HOSTED_ORIGIN,
          liveApiOrigin: DEFAULT_HOSTED_ORIGIN,
          relayTargetUrl: null,
          isLoopback: false,
          statusTone: "ok",
          statusMessage: `Using hosted Gateway ${DEFAULT_HOSTED_ORIGIN}.`,
        };
      }
      const check = validateSetupGatewayOrigin(rawUrl);
      if (!check.ok) {
        return {
          mode,
          cliValid: false,
          cliOrigin: null,
          liveApiOrigin: null,
          relayTargetUrl: null,
          isLoopback: false,
          statusTone: modeState.dirty ? "error" : "neutral",
          statusMessage: check.error,
        };
      }
      const strictHttps = validateStrictHttpsOrigin(rawUrl);
      const liveApiOrigin = strictHttps.ok ? strictHttps.origin : null;
      return {
        mode,
        cliValid: true,
        cliOrigin: check.origin,
        liveApiOrigin,
        relayTargetUrl: null,
        isLoopback: Boolean(check.isLoopback),
        statusTone: "ok",
        statusMessage: check.isLoopback
          ? `CLI-only local test origin (browser sign-in requires bare https://): ${check.origin}`
          : liveApiOrigin === null
            ? `CLI-only HTTPS override with custom port (browser sign-in requires bare https://): ${check.origin}`
            : `Valid HTTPS Gateway override: ${check.origin}`,
      };
    }

    if (mode === "sovereign") {
      if (trimmed.length === 0) {
        return {
          mode,
          cliValid: false,
          cliOrigin: null,
          liveApiOrigin: null,
          relayTargetUrl: null,
          isLoopback: false,
          statusTone: modeState.dirty ? "error" : "neutral",
          statusMessage: "Enter a bare HTTPS Gateway origin (e.g., https://api.example.com).",
        };
      }
      const check = validateStrictHttpsOrigin(rawUrl);
      if (!check.ok) {
        return {
          mode,
          cliValid: false,
          cliOrigin: null,
          liveApiOrigin: null,
          relayTargetUrl: null,
          isLoopback: false,
          statusTone: modeState.dirty ? "error" : "neutral",
          statusMessage: check.error,
        };
      }
      return {
        mode,
        cliValid: true,
        cliOrigin: check.origin,
        liveApiOrigin: check.origin,
        relayTargetUrl: null,
        isLoopback: false,
        statusTone: "ok",
        statusMessage: `Valid bare HTTPS Gateway origin: ${check.origin}`,
      };
    }

    // relay mode: Official App Relay runs on api.waitforgit.dev and forwards to targetUrl.
    if (trimmed.length === 0) {
      return {
        mode: "relay",
        cliValid: false,
        cliOrigin: null,
        liveApiOrigin: DEFAULT_HOSTED_ORIGIN,
        relayTargetUrl: null,
        isLoopback: false,
        statusTone: modeState.dirty ? "error" : "neutral",
        statusMessage:
          "Enter your self-hosted Gateway origin (e.g., https://api.example.com or http://127.0.0.1:18787).",
      };
    }
    const check = validateSetupGatewayOrigin(rawUrl);
    if (!check.ok) {
      return {
        mode: "relay",
        cliValid: false,
        cliOrigin: null,
        liveApiOrigin: DEFAULT_HOSTED_ORIGIN,
        relayTargetUrl: null,
        isLoopback: false,
        statusTone: modeState.dirty ? "error" : "neutral",
        statusMessage: check.error,
      };
    }
    const strictTarget = validateStrictHttpsOrigin(rawUrl);
    return {
      mode: "relay",
      cliValid: true,
      cliOrigin: check.origin,
      liveApiOrigin: DEFAULT_HOSTED_ORIGIN,
      relayTargetUrl: strictTarget.ok ? strictTarget.origin : null,
      isLoopback: Boolean(check.isLoopback),
      statusTone: "ok",
      statusMessage: check.isLoopback
        ? `Valid local test origin: ${check.origin}`
        : `Valid HTTPS relay target: ${check.origin}`,
    };
  }

  // 2. authSessionFlow
  const AUTH_SESSION_TRANSITIONS = freezeTransitions([
    ["signedOut", "START_OAUTH", "awaitingPopup"],
    ["signedOut", "SUBMIT_MANUAL_KEY", "verifyingManualKey"],
    ["signedOut", "AUTH_FAILED", "error"],
    ["awaitingPopup", "OAUTH_COMPLETE", "connected"],
    ["awaitingPopup", "CANCEL_OAUTH", "signedOut"],
    ["awaitingPopup", "AUTH_FAILED", "error"],
    ["verifyingManualKey", "MANUAL_KEY_VERIFIED", "connected"],
    ["verifyingManualKey", "AUTH_FAILED", "error"],
    ["connected", "UPDATE_METADATA", "connected"],
    ["connected", "DISCONNECT", "signedOut"],
    ["connected", "SESSION_REVOKED", "signedOut"],
    ["error", "START_OAUTH", "awaitingPopup"],
    ["error", "SUBMIT_MANUAL_KEY", "verifyingManualKey"],
    ["error", "AUTH_FAILED", "error"],
    ["error", "RESET", "signedOut"],
  ]);

  function initialAuthSessionState() {
    return Object.freeze({
      state: "signedOut",
      apiOrigin: null,
      ownerLogin: null,
      keyId: null,
      keyPrefix: null,
      installations: Object.freeze([]),
      repos: Object.freeze([]),
      authMethod: null,
      notice: null,
      errorMessage: null,
      errorCode: null,
    });
  }

  function nextAuthSession(current, event) {
    if (!current || !event || typeof event.type !== "string") {
      return null;
    }
    switch (event.type) {
      case "START_OAUTH": {
        if (!hasTransition(AUTH_SESSION_TRANSITIONS, current.state, "START_OAUTH", "awaitingPopup")) {
          return null;
        }
        return Object.freeze({
          ...initialAuthSessionState(),
          state: "awaitingPopup",
          apiOrigin: typeof event.apiOrigin === "string" ? event.apiOrigin : DEFAULT_HOSTED_ORIGIN,
        });
      }
      case "SUBMIT_MANUAL_KEY": {
        if (
          !hasTransition(
            AUTH_SESSION_TRANSITIONS,
            current.state,
            "SUBMIT_MANUAL_KEY",
            "verifyingManualKey",
          )
        ) {
          return null;
        }
        return Object.freeze({
          ...initialAuthSessionState(),
          state: "verifyingManualKey",
          apiOrigin: typeof event.apiOrigin === "string" ? event.apiOrigin : DEFAULT_HOSTED_ORIGIN,
        });
      }
      case "OAUTH_COMPLETE": {
        if (!hasTransition(AUTH_SESSION_TRANSITIONS, current.state, "OAUTH_COMPLETE", "connected")) {
          return null;
        }
        return Object.freeze({
          state: "connected",
          apiOrigin: current.apiOrigin || event.apiOrigin || DEFAULT_HOSTED_ORIGIN,
          ownerLogin: typeof event.ownerLogin === "string" ? event.ownerLogin : null,
          keyId: typeof event.keyId === "string" ? event.keyId : null,
          keyPrefix: typeof event.keyPrefix === "string" ? event.keyPrefix : null,
          installations: Object.freeze(
            Array.isArray(event.installations) ? event.installations.slice() : [],
          ),
          repos: Object.freeze(Array.isArray(event.repos) ? event.repos.slice() : []),
          authMethod: "oauth",
          notice: null,
          errorMessage: null,
          errorCode: null,
        });
      }
      case "MANUAL_KEY_VERIFIED": {
        if (
          !hasTransition(
            AUTH_SESSION_TRANSITIONS,
            current.state,
            "MANUAL_KEY_VERIFIED",
            "connected",
          )
        ) {
          return null;
        }
        return Object.freeze({
          state: "connected",
          apiOrigin: current.apiOrigin || event.apiOrigin || DEFAULT_HOSTED_ORIGIN,
          ownerLogin: typeof event.ownerLogin === "string" ? event.ownerLogin : null,
          keyId: typeof event.keyId === "string" ? event.keyId : null,
          keyPrefix: typeof event.keyPrefix === "string" ? event.keyPrefix : null,
          installations: Object.freeze(
            Array.isArray(event.installations) ? event.installations.slice() : [],
          ),
          repos: Object.freeze(Array.isArray(event.repos) ? event.repos.slice() : []),
          authMethod: "manual",
          notice: null,
          errorMessage: null,
          errorCode: null,
        });
      }
      case "UPDATE_METADATA": {
        if (!hasTransition(AUTH_SESSION_TRANSITIONS, current.state, "UPDATE_METADATA", "connected")) {
          return null;
        }
        return Object.freeze({
          ...current,
          ownerLogin:
            typeof event.ownerLogin === "string" ? event.ownerLogin : current.ownerLogin,
          keyId:
            current.keyId === null && typeof event.keyId === "string"
              ? event.keyId
              : current.keyId,
          installations: Array.isArray(event.installations)
            ? Object.freeze(event.installations.slice())
            : current.installations,
          repos: Array.isArray(event.repos) ? Object.freeze(event.repos.slice()) : current.repos,
        });
      }
      case "CANCEL_OAUTH": {
        if (!hasTransition(AUTH_SESSION_TRANSITIONS, current.state, "CANCEL_OAUTH", "signedOut")) {
          return null;
        }
        return Object.freeze({
          ...initialAuthSessionState(),
          notice: "Sign-in canceled.",
        });
      }
      case "DISCONNECT": {
        if (!hasTransition(AUTH_SESSION_TRANSITIONS, current.state, "DISCONNECT", "signedOut")) {
          return null;
        }
        return Object.freeze({
          ...initialAuthSessionState(),
          notice: "Disconnected. In-memory Machine Key cleared.",
        });
      }
      case "SESSION_REVOKED": {
        if (!hasTransition(AUTH_SESSION_TRANSITIONS, current.state, "SESSION_REVOKED", "signedOut")) {
          return null;
        }
        return Object.freeze({
          ...initialAuthSessionState(),
          notice:
            typeof event.notice === "string"
              ? event.notice
              : "Active session key was revoked. Sign in again to continue.",
        });
      }
      case "AUTH_FAILED": {
        if (!hasTransition(AUTH_SESSION_TRANSITIONS, current.state, "AUTH_FAILED", "error")) {
          return null;
        }
        return Object.freeze({
          ...initialAuthSessionState(),
          state: "error",
          apiOrigin: current.apiOrigin,
          errorMessage:
            typeof event.message === "string" && event.message.length > 0
              ? event.message
              : "Authentication failed.",
          errorCode: typeof event.code === "string" ? event.code : null,
        });
      }
      case "RESET": {
        if (!hasTransition(AUTH_SESSION_TRANSITIONS, current.state, "RESET", "signedOut")) {
          return null;
        }
        return initialAuthSessionState();
      }
      default:
        return null;
    }
  }

  // 3. keyMintFlow
  const KEY_MINT_TRANSITIONS = freezeTransitions([
    ["idle", "EDIT", "idle"],
    ["idle", "VALIDATION_FAILED", "invalid"],
    ["idle", "SUBMIT", "submitting"],
    ["idle", "RESET", "idle"],
    ["invalid", "EDIT", "idle"],
    ["invalid", "VALIDATION_FAILED", "invalid"],
    ["invalid", "SUBMIT", "submitting"],
    ["invalid", "RESET", "idle"],
    ["submitting", "MINT_SUCCEEDED", "revealed"],
    ["submitting", "MINT_FAILED", "error"],
    ["submitting", "RESET", "idle"],
    ["revealed", "DISMISS_REVEAL", "idle"],
    ["revealed", "EDIT", "idle"],
    ["revealed", "RESET", "idle"],
    ["error", "EDIT", "idle"],
    ["error", "VALIDATION_FAILED", "invalid"],
    ["error", "SUBMIT", "submitting"],
    ["error", "RESET", "idle"],
  ]);

  function initialKeyMintState() {
    return Object.freeze({
      state: "idle",
      errorMessage: null,
      errorCode: null,
      invalidField: null,
      mintedPrefix: null,
      mintedLabel: null,
    });
  }

  function nextKeyMint(current, event) {
    if (!current || !event || typeof event.type !== "string") {
      return null;
    }
    switch (event.type) {
      case "EDIT": {
        if (!hasTransition(KEY_MINT_TRANSITIONS, current.state, "EDIT", "idle")) {
          return null;
        }
        return initialKeyMintState();
      }
      case "VALIDATION_FAILED": {
        if (!hasTransition(KEY_MINT_TRANSITIONS, current.state, "VALIDATION_FAILED", "invalid")) {
          return null;
        }
        return Object.freeze({
          state: "invalid",
          errorMessage:
            typeof event.message === "string" ? event.message : "Check the highlighted field.",
          errorCode: null,
          invalidField: typeof event.field === "string" ? event.field : null,
          mintedPrefix: null,
          mintedLabel: null,
        });
      }
      case "SUBMIT": {
        if (!hasTransition(KEY_MINT_TRANSITIONS, current.state, "SUBMIT", "submitting")) {
          return null;
        }
        return Object.freeze({
          state: "submitting",
          errorMessage: null,
          errorCode: null,
          invalidField: null,
          mintedPrefix: null,
          mintedLabel: null,
        });
      }
      case "MINT_SUCCEEDED": {
        if (!hasTransition(KEY_MINT_TRANSITIONS, current.state, "MINT_SUCCEEDED", "revealed")) {
          return null;
        }
        return Object.freeze({
          state: "revealed",
          errorMessage: null,
          errorCode: null,
          invalidField: null,
          mintedPrefix: typeof event.prefix === "string" ? event.prefix : null,
          mintedLabel: typeof event.label === "string" ? event.label : null,
        });
      }
      case "MINT_FAILED": {
        if (!hasTransition(KEY_MINT_TRANSITIONS, current.state, "MINT_FAILED", "error")) {
          return null;
        }
        return Object.freeze({
          state: "error",
          errorMessage:
            typeof event.message === "string" ? event.message : "Could not mint Machine Key.",
          errorCode: typeof event.code === "string" ? event.code : null,
          invalidField: null,
          mintedPrefix: null,
          mintedLabel: null,
        });
      }
      case "DISMISS_REVEAL": {
        if (!hasTransition(KEY_MINT_TRANSITIONS, current.state, "DISMISS_REVEAL", "idle")) {
          return null;
        }
        return initialKeyMintState();
      }
      case "RESET": {
        if (!hasTransition(KEY_MINT_TRANSITIONS, current.state, "RESET", "idle")) {
          return null;
        }
        return initialKeyMintState();
      }
      default:
        return null;
    }
  }

  // 4. keyRevokeFlow (per key row)
  const KEY_REVOKE_TRANSITIONS = freezeTransitions([
    ["idle", "REQUEST_REVOKE", "pendingUndo"],
    ["pendingUndo", "TICK", "pendingUndo"],
    ["pendingUndo", "TICK", "revoking"],
    ["pendingUndo", "UNDO", "idle"],
    ["pendingUndo", "COMMIT_NOW", "revoking"],
    ["pendingUndo", "RESET", "idle"],
    ["revoking", "REVOKE_SUCCEEDED", "revoked"],
    ["revoking", "REVOKE_FAILED", "error"],
    ["revoking", "RESET", "idle"],
    ["revoked", "RESET", "idle"],
    ["error", "REQUEST_REVOKE", "pendingUndo"],
    ["error", "DISMISS", "idle"],
    ["error", "RESET", "idle"],
  ]);

  function initialKeyRevokeState() {
    return Object.freeze({
      state: "idle",
      secondsLeft: 0,
      errorMessage: null,
      errorCode: null,
    });
  }

  function nextKeyRevoke(current, event) {
    if (!current || !event || typeof event.type !== "string") {
      return null;
    }
    switch (event.type) {
      case "REQUEST_REVOKE": {
        if (!hasTransition(KEY_REVOKE_TRANSITIONS, current.state, "REQUEST_REVOKE", "pendingUndo")) {
          return null;
        }
        const seconds =
          typeof event.seconds === "number" && Number.isInteger(event.seconds) && event.seconds > 0
            ? event.seconds
            : REVOKE_UNDO_SECONDS;
        return Object.freeze({
          state: "pendingUndo",
          secondsLeft: seconds,
          errorMessage: null,
          errorCode: null,
        });
      }
      case "TICK": {
        if (current.state !== "pendingUndo") {
          return null;
        }
        const remaining = current.secondsLeft - 1;
        if (remaining <= 0) {
          if (!hasTransition(KEY_REVOKE_TRANSITIONS, current.state, "TICK", "revoking")) {
            return null;
          }
          return Object.freeze({
            state: "revoking",
            secondsLeft: 0,
            errorMessage: null,
            errorCode: null,
          });
        }
        if (!hasTransition(KEY_REVOKE_TRANSITIONS, current.state, "TICK", "pendingUndo")) {
          return null;
        }
        return Object.freeze({
          state: "pendingUndo",
          secondsLeft: remaining,
          errorMessage: null,
          errorCode: null,
        });
      }
      case "UNDO": {
        if (!hasTransition(KEY_REVOKE_TRANSITIONS, current.state, "UNDO", "idle")) {
          return null;
        }
        return initialKeyRevokeState();
      }
      case "COMMIT_NOW": {
        if (!hasTransition(KEY_REVOKE_TRANSITIONS, current.state, "COMMIT_NOW", "revoking")) {
          return null;
        }
        return Object.freeze({
          state: "revoking",
          secondsLeft: 0,
          errorMessage: null,
          errorCode: null,
        });
      }
      case "REVOKE_SUCCEEDED": {
        if (!hasTransition(KEY_REVOKE_TRANSITIONS, current.state, "REVOKE_SUCCEEDED", "revoked")) {
          return null;
        }
        return Object.freeze({
          state: "revoked",
          secondsLeft: 0,
          errorMessage: null,
          errorCode: null,
        });
      }
      case "REVOKE_FAILED": {
        if (!hasTransition(KEY_REVOKE_TRANSITIONS, current.state, "REVOKE_FAILED", "error")) {
          return null;
        }
        return Object.freeze({
          state: "error",
          secondsLeft: 0,
          errorMessage:
            typeof event.message === "string" ? event.message : "Could not revoke Machine Key.",
          errorCode: typeof event.code === "string" ? event.code : null,
        });
      }
      case "DISMISS": {
        if (!hasTransition(KEY_REVOKE_TRANSITIONS, current.state, "DISMISS", "idle")) {
          return null;
        }
        return initialKeyRevokeState();
      }
      case "RESET": {
        if (current.state === "idle") {
          return initialKeyRevokeState();
        }
        if (!hasTransition(KEY_REVOKE_TRANSITIONS, current.state, "RESET", "idle")) {
          return null;
        }
        return initialKeyRevokeState();
      }
      default:
        return null;
    }
  }

  // 5. relayVerifyFlow
  const RELAY_VERIFY_TRANSITIONS = freezeTransitions([
    ["idle", "REQUEST_CHALLENGE", "requestingChallenge"],
    ["requestingChallenge", "CHALLENGE_ISSUED", "challengeReady"],
    ["requestingChallenge", "FAILED", "error"],
    ["requestingChallenge", "RESET", "idle"],
    ["challengeReady", "REQUEST_CHALLENGE", "requestingChallenge"],
    ["challengeReady", "START_VERIFY", "verifying"],
    ["challengeReady", "RESET", "idle"],
    ["verifying", "VERIFIED", "verified"],
    ["verifying", "FAILED", "error"],
    ["verifying", "RESET", "idle"],
    ["verified", "REQUEST_CHALLENGE", "requestingChallenge"],
    ["verified", "RESET", "idle"],
    ["error", "REQUEST_CHALLENGE", "requestingChallenge"],
    ["error", "START_VERIFY", "verifying"],
    ["error", "RESET", "idle"],
  ]);

  function initialRelayVerifyState() {
    return Object.freeze({
      state: "idle",
      targetUrl: null,
      challengeToken: null,
      challengeUrl: null,
      host: null,
      expiresAtMs: null,
      checkedUrl: null,
      errorMessage: null,
      errorCode: null,
      errorDetail: null,
    });
  }

  function nextRelayVerify(current, event) {
    if (!current || !event || typeof event.type !== "string") {
      return null;
    }
    switch (event.type) {
      case "REQUEST_CHALLENGE": {
        if (
          !hasTransition(
            RELAY_VERIFY_TRANSITIONS,
            current.state,
            "REQUEST_CHALLENGE",
            "requestingChallenge",
          )
        ) {
          return null;
        }
        return Object.freeze({
          ...initialRelayVerifyState(),
          state: "requestingChallenge",
          targetUrl: typeof event.targetUrl === "string" ? event.targetUrl : current.targetUrl,
        });
      }
      case "CHALLENGE_ISSUED": {
        if (
          !hasTransition(
            RELAY_VERIFY_TRANSITIONS,
            current.state,
            "CHALLENGE_ISSUED",
            "challengeReady",
          )
        ) {
          return null;
        }
        return Object.freeze({
          state: "challengeReady",
          targetUrl: current.targetUrl,
          challengeToken: typeof event.challengeToken === "string" ? event.challengeToken : null,
          challengeUrl: typeof event.challengeUrl === "string" ? event.challengeUrl : null,
          host: typeof event.host === "string" ? event.host : null,
          expiresAtMs: typeof event.expiresAtMs === "number" ? event.expiresAtMs : null,
          checkedUrl: null,
          errorMessage: null,
          errorCode: null,
          errorDetail: null,
        });
      }
      case "START_VERIFY": {
        if (
          !hasTransition(RELAY_VERIFY_TRANSITIONS, current.state, "START_VERIFY", "verifying")
        ) {
          return null;
        }
        if (current.state === "error" && !current.challengeToken) {
          return null;
        }
        return Object.freeze({
          ...current,
          state: "verifying",
          errorMessage: null,
          errorCode: null,
          errorDetail: null,
        });
      }
      case "VERIFIED": {
        if (!hasTransition(RELAY_VERIFY_TRANSITIONS, current.state, "VERIFIED", "verified")) {
          return null;
        }
        return Object.freeze({
          state: "verified",
          targetUrl: current.targetUrl,
          challengeToken: null,
          challengeUrl: current.challengeUrl,
          host: typeof event.host === "string" ? event.host : current.host,
          expiresAtMs: null,
          checkedUrl: typeof event.checkedUrl === "string" ? event.checkedUrl : current.challengeUrl,
          errorMessage: null,
          errorCode: null,
          errorDetail: null,
        });
      }
      case "FAILED": {
        if (!hasTransition(RELAY_VERIFY_TRANSITIONS, current.state, "FAILED", "error")) {
          return null;
        }
        return Object.freeze({
          ...current,
          state: "error",
          errorMessage:
            typeof event.message === "string" ? event.message : "Relay verification failed.",
          errorCode: typeof event.code === "string" ? event.code : null,
          errorDetail: typeof event.detail === "string" ? event.detail : null,
        });
      }
      case "RESET": {
        if (current.state === "idle") {
          return initialRelayVerifyState();
        }
        if (!hasTransition(RELAY_VERIFY_TRANSITIONS, current.state, "RESET", "idle")) {
          return null;
        }
        return initialRelayVerifyState();
      }
      default:
        return null;
    }
  }

  // 6. manifestFlow
  const MANIFEST_TRANSITIONS = freezeTransitions([
    ["pristine", "VALIDATE", "pristine"],
    ["pristine", "VALIDATE", "invalid"],
    ["pristine", "VALIDATE", "ready"],
    ["pristine", "SUBMIT_INVALID", "invalid"],
    ["invalid", "VALIDATE", "invalid"],
    ["invalid", "VALIDATE", "ready"],
    ["invalid", "SUBMIT_INVALID", "invalid"],
    ["ready", "VALIDATE", "invalid"],
    ["ready", "VALIDATE", "ready"],
    ["ready", "SUBMIT_INVALID", "invalid"],
    ["ready", "SUBMIT_VALID", "ready"],
  ]);

  function initialManifestState() {
    return Object.freeze({
      state: "pristine",
      dirty: false,
      errorMessage: "Enter a bare HTTPS Gateway origin (e.g., https://api.example.com).",
      invalidField: "gatewayUrl",
      action: GITHUB_PERSONAL_APPS_NEW,
      orgSlug: "",
      manifest: null,
    });
  }

  function nextManifest(current, event) {
    if (!current || !event || typeof event.type !== "string") {
      return null;
    }
    if (event.type === "VALIDATE" || event.type === "SUBMIT_INVALID") {
      const result = validateManifestInputs({
        gatewayUrl: event.gatewayUrl,
        appName: event.appName,
        orgSlug: event.orgSlug,
      });
      const dirty = event.type === "SUBMIT_INVALID" ? true : Boolean(event.dirty || current.dirty);
      if (result.ok) {
        if (!hasTransition(MANIFEST_TRANSITIONS, current.state, "VALIDATE", "ready")) {
          return null;
        }
        return Object.freeze({
          state: "ready",
          dirty,
          errorMessage: null,
          invalidField: null,
          action: result.action,
          orgSlug: result.orgSlug,
          manifest: result.manifest,
        });
      }
      const targetState = dirty ? "invalid" : "pristine";
      const transitionEvent = event.type === "SUBMIT_INVALID" ? "SUBMIT_INVALID" : "VALIDATE";
      if (!hasTransition(MANIFEST_TRANSITIONS, current.state, transitionEvent, targetState)) {
        return null;
      }
      return Object.freeze({
        state: targetState,
        dirty,
        errorMessage: result.error,
        invalidField: result.field,
        action: GITHUB_PERSONAL_APPS_NEW,
        orgSlug: "",
        manifest: null,
      });
    }
    if (event.type === "SUBMIT_VALID") {
      if (!hasTransition(MANIFEST_TRANSITIONS, current.state, "SUBMIT_VALID", "ready")) {
        return null;
      }
      return current;
    }
    return null;
  }

  function isValidOAuthCompleteMessage(eventOrigin, expectedOrigin, data) {
    if (
      typeof eventOrigin !== "string" ||
      typeof expectedOrigin !== "string" ||
      eventOrigin.length === 0 ||
      eventOrigin !== expectedOrigin
    ) {
      return null;
    }
    if (!data || typeof data !== "object" || data.type !== "wfg:oauth-complete") {
      return null;
    }
    const keyCheck = validateMachineKeyInput(data.machineKey);
    if (!keyCheck.ok) {
      return null;
    }
    const installations = Array.isArray(data.installations)
      ? data.installations.filter((id) => typeof id === "number" && Number.isSafeInteger(id) && id > 0)
      : [];
    const repos = Array.isArray(data.repos)
      ? data.repos.filter((repo) => typeof repo === "string" && repo.trim().length > 0)
      : [];
    return {
      machineKey: keyCheck.key,
      keyId: typeof data.keyId === "string" ? data.keyId : null,
      keyPrefix: typeof data.keyPrefix === "string" ? data.keyPrefix : keyCheck.key.slice(0, 10),
      ownerLogin: typeof data.ownerLogin === "string" ? data.ownerLogin : null,
      installations,
      repos,
    };
  }

  const api = Object.freeze({
    DEFAULT_HOSTED_ORIGIN,
    DEFAULT_APP_NAME,
    MANIFEST_DESCRIPTION,
    GITHUB_PERSONAL_APPS_NEW,
    REVOKE_UNDO_SECONDS,
    SOVEREIGN_APP_PERMISSIONS,
    SOVEREIGN_APP_EVENTS,
    MODE_TRANSITIONS,
    AUTH_SESSION_TRANSITIONS,
    KEY_MINT_TRANSITIONS,
    KEY_REVOKE_TRANSITIONS,
    RELAY_VERIFY_TRANSITIONS,
    MANIFEST_TRANSITIONS,
    validateStrictHttpsOrigin,
    validateSetupGatewayOrigin,
    validateMachineKeyInput,
    validateMintKeyInput,
    validateRelayScopeInput,
    validateManifestInputs,
    initialModeState,
    nextMode,
    resolveModeContext,
    initialAuthSessionState,
    nextAuthSession,
    initialKeyMintState,
    nextKeyMint,
    initialKeyRevokeState,
    nextKeyRevoke,
    initialRelayVerifyState,
    nextRelayVerify,
    initialManifestState,
    nextManifest,
    isValidOAuthCompleteMessage,
  });

  if (typeof globalThis !== "undefined") {
    globalThis.WfgUiFlows = api;
  }
  if (typeof window !== "undefined") {
    window.WfgUiFlows = api;
  }
})();
