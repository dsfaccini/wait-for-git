(() => {
  "use strict";

  const DEFAULT_HOSTED_ORIGIN = "https://api.waitforgit.dev";
  const DEFAULT_APP_NAME = "wait-for-git Sovereign";
  const MANIFEST_DESCRIPTION = "Read-only webhook delivery for wait-for-git (wfg)";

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
  const GITHUB_PERSONAL_APPS_NEW = "https://github.com/settings/apps/new";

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
    if (rawOrigin.length === 0 || rawOrigin.trim().length === 0) {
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
    if (rawOrigin.length === 0 || rawOrigin.trim().length === 0) {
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

  function setStatusMessage(element, text, kind) {
    if (!element) {
      return;
    }
    element.textContent = text;
    element.classList.remove("validation-error", "validation-ok");
    if (kind === "error") {
      element.classList.add("validation-error");
    } else if (kind === "ok") {
      element.classList.add("validation-ok");
    }
  }

  function attachCopyButton(button, sourceElement, statusElement, defaultLabel) {
    if (!button || !sourceElement) {
      return;
    }
    let resetTimer = null;
    button.addEventListener("click", () => {
      const text = sourceElement.textContent || "";
      if (text.length === 0 || button.disabled) {
        return;
      }
      if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
        setStatusMessage(statusElement, "Clipboard API unavailable — select and copy manually.", "error");
        return;
      }
      navigator.clipboard.writeText(text).then(
        () => {
          if (resetTimer !== null && typeof window.clearTimeout === "function") {
            window.clearTimeout(resetTimer);
            resetTimer = null;
          }
          button.textContent = "Copied";
          setStatusMessage(statusElement, "Copied to clipboard.", "ok");
          resetTimer = window.setTimeout(() => {
            resetTimer = null;
            button.textContent = defaultLabel;
          }, 1800);
        },
        () => {
          setStatusMessage(statusElement, "Copy failed — select and copy manually.", "error");
        },
      );
    });
  }

  function initSetupBuilder() {
    const modeInputs = Array.from(document.querySelectorAll('input[name="setup-mode"]'));
    const gatewayInput = document.getElementById("setup-gateway-url");
    const stdinCheckbox = document.getElementById("setup-api-key-stdin");
    const statusEl = document.getElementById("setup-validation-status");
    const outputEl = document.getElementById("setup-command-output");
    const copyBtn = document.getElementById("setup-copy-button");
    const copyStatusEl = document.getElementById("setup-copy-status");

    if (modeInputs.length === 0 || !gatewayInput || !stdinCheckbox || !outputEl) {
      return;
    }

    function getSelectedMode() {
      const checked = modeInputs.find((input) => input.checked);
      return checked ? checked.value : "hosted";
    }

    function render() {
      const mode = getSelectedMode();
      const useStdin = Boolean(stdinCheckbox.checked);
      const rawUrl = gatewayInput.value;

      let validOrigin = DEFAULT_HOSTED_ORIGIN;
      let valid = true;
      let isLoopback = false;

      if (mode === "hosted") {
        gatewayInput.placeholder = DEFAULT_HOSTED_ORIGIN;
        if (rawUrl.trim().length === 0) {
          validOrigin = DEFAULT_HOSTED_ORIGIN;
          setStatusMessage(statusEl, "Using hosted Gateway https://api.waitforgit.dev.", "ok");
        } else {
          const check = validateSetupGatewayOrigin(rawUrl);
          if (!check.ok) {
            valid = false;
            setStatusMessage(statusEl, check.error, "error");
          } else {
            validOrigin = check.origin;
            isLoopback = Boolean(check.isLoopback);
            setStatusMessage(
              statusEl,
              isLoopback
                ? `Valid local test origin: ${validOrigin}`
                : `Valid HTTPS Gateway override: ${validOrigin}`,
              "ok",
            );
          }
        }
      } else if (mode === "sovereign") {
        gatewayInput.placeholder = "https://api.example.com";
        if (rawUrl.trim().length === 0) {
          valid = false;
          setStatusMessage(
            statusEl,
            "Enter a bare HTTPS Gateway origin (e.g., https://api.example.com).",
            "error",
          );
        } else {
          const check = validateStrictHttpsOrigin(rawUrl);
          if (!check.ok) {
            valid = false;
            setStatusMessage(statusEl, check.error, "error");
          } else {
            validOrigin = check.origin;
            setStatusMessage(
              statusEl,
              `Valid bare HTTPS Gateway origin: ${validOrigin}`,
              "ok",
            );
          }
        }
      } else {
        gatewayInput.placeholder = "https://api.example.com";
        if (rawUrl.trim().length === 0) {
          valid = false;
          setStatusMessage(
            statusEl,
            "Enter your self-hosted Gateway origin (e.g., https://api.example.com or http://127.0.0.1:18787).",
            "error",
          );
        } else {
          const check = validateSetupGatewayOrigin(rawUrl);
          if (!check.ok) {
            valid = false;
            setStatusMessage(statusEl, check.error, "error");
          } else {
            validOrigin = check.origin;
            isLoopback = Boolean(check.isLoopback);
            setStatusMessage(
              statusEl,
              isLoopback
                ? `Valid local test origin: ${validOrigin}`
                : `Valid HTTPS Gateway origin: ${validOrigin}`,
              "ok",
            );
          }
        }
      }

      if (!valid) {
        outputEl.textContent = "# Fix the Gateway origin above to generate valid setup commands.";
        if (copyBtn) {
          copyBtn.disabled = true;
        }
        return;
      }

      const lines = ["uv tool install wfg"];
      const flags = [];
      if (mode === "relay") {
        flags.push("--self-hosted", "--gateway-url", validOrigin);
      } else if (mode === "sovereign") {
        lines.push(
          `wfg setup --self-hosted --own-app --gateway-url ${validOrigin} --print-manifest`,
        );
        flags.push("--self-hosted", "--own-app", "--gateway-url", validOrigin);
      } else if (validOrigin !== DEFAULT_HOSTED_ORIGIN) {
        flags.push("--gateway-url", validOrigin);
      }

      if (useStdin) {
        const stdinCmd = ["wfg", "setup", "--non-interactive", "--api-key-stdin", ...flags].join(" ");
        lines.push(`printf '%s\\n' "$WFG_API_KEY" | ${stdinCmd}`);
      } else {
        lines.push(["wfg", "setup", ...flags].join(" "));
      }

      if (mode === "relay" && !isLoopback) {
        lines.push("");
        lines.push("# Verify Gateway domain ownership for Official App Relay:");
        lines.push(`# POST ${validOrigin}/v1/relay/verify`);
      }

      lines.push("");
      lines.push("# Wait on a pull request via scro:");
      lines.push("scro run -- wfg pr 42 ready --repo owner/name");

      outputEl.textContent = lines.join("\n");
      if (copyBtn) {
        copyBtn.disabled = false;
      }
    }

    for (const input of modeInputs) {
      input.addEventListener("change", render);
    }
    gatewayInput.addEventListener("input", render);
    stdinCheckbox.addEventListener("change", render);
    attachCopyButton(copyBtn, outputEl, copyStatusEl, "Copy Commands");
    render();
  }

  function initManifestGenerator() {
    const form = document.getElementById("sovereign-manifest-form");
    const originInput = document.getElementById("manifest-gateway-url");
    const appNameInput = document.getElementById("manifest-app-name");
    const orgInput = document.getElementById("manifest-org-slug");
    const hiddenInput = document.getElementById("manifest-hidden-input");
    const outputEl = document.getElementById("manifest-json-output");
    const statusEl = document.getElementById("manifest-validation-status");
    const copyBtn = document.getElementById("manifest-copy-button");
    const copyStatusEl = document.getElementById("manifest-copy-status");
    const submitBtn = document.getElementById("manifest-submit-button");

    if (
      !form ||
      !originInput ||
      !appNameInput ||
      !orgInput ||
      !hiddenInput ||
      !outputEl ||
      !submitBtn
    ) {
      return;
    }

    let isValid = false;

    function buildValidatedManifest() {
      const originCheck = validateStrictHttpsOrigin(originInput.value);
      if (!originCheck.ok) {
        return { ok: false, error: originCheck.error, field: originInput };
      }

      const appName = appNameInput.value.trim();
      if (!APP_NAME_REGEX.test(appName)) {
        return {
          ok: false,
          error: "App display name must be 3 to 34 characters using letters, numbers, spaces, or hyphens.",
          field: appNameInput,
        };
      }

      const orgSlug = orgInput.value.trim();
      if (orgSlug.length > 0 && !ORG_SLUG_REGEX.test(orgSlug)) {
        return {
          ok: false,
          error: "Organization slug must be 1 to 39 alphanumeric characters or internal hyphens (cannot start or end with a hyphen).",
          field: orgInput,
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

      return { ok: true, manifest, action, orgSlug };
    }

    function render(showErrors) {
      const result = buildValidatedManifest();
      if (!result.ok) {
        isValid = false;
        form.action = GITHUB_PERSONAL_APPS_NEW;
        hiddenInput.value = "";
        submitBtn.disabled = true;
        if (copyBtn) {
          copyBtn.disabled = true;
        }
        outputEl.textContent = JSON.stringify(
          {
            name: appNameInput.value.trim() || DEFAULT_APP_NAME,
            url: "https://api.example.com",
            description: MANIFEST_DESCRIPTION,
            public: false,
            redirect_url: "https://api.example.com/v1/auth/github/callback",
            hook_attributes: {
              url: "https://api.example.com/webhooks/github",
              active: true,
            },
            default_permissions: { ...SOVEREIGN_APP_PERMISSIONS },
            default_events: [...SOVEREIGN_APP_EVENTS],
          },
          null,
          2,
        );
        setStatusMessage(statusEl, result.error, showErrors ? "error" : "neutral");
        return result.field;
      }

      isValid = true;
      const compactJson = JSON.stringify(result.manifest);
      const prettyJson = JSON.stringify(result.manifest, null, 2);
      form.action = result.action;
      hiddenInput.value = compactJson;
      outputEl.textContent = prettyJson;
      submitBtn.disabled = false;
      if (copyBtn) {
        copyBtn.disabled = false;
      }
      const targetDesc =
        result.orgSlug.length > 0
          ? `organization "${result.orgSlug}"`
          : "your personal GitHub account";
      setStatusMessage(
        statusEl,
        `Valid manifest ready for ${targetDesc} (9 read-only permissions, 14 events, zero contents access).`,
        "ok",
      );
      return null;
    }

    function handleInput() {
      render(true);
    }

    originInput.addEventListener("input", handleInput);
    appNameInput.addEventListener("input", handleInput);
    orgInput.addEventListener("input", handleInput);
    form.addEventListener("submit", (event) => {
      const invalidField = render(true);
      if (!isValid) {
        event.preventDefault();
        if (invalidField && typeof invalidField.focus === "function") {
          invalidField.focus();
        }
      }
    });
    attachCopyButton(copyBtn, outputEl, copyStatusEl, "Copy Manifest JSON");
    render(false);
  }

  document.addEventListener("DOMContentLoaded", () => {
    initSetupBuilder();
    initManifestGenerator();
  });
})();
