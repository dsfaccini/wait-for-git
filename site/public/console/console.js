(() => {
  "use strict";

  const COPY_RESET_MS = 1800;

  function getFlows() {
    if (typeof window !== "undefined" && window.WfgUiFlows) {
      return window.WfgUiFlows;
    }
    if (typeof globalThis !== "undefined" && globalThis.WfgUiFlows) {
      return globalThis.WfgUiFlows;
    }
    return null;
  }

  function setFlowState(el, state) {
    if (el && typeof el.setAttribute === "function") {
      el.setAttribute("data-state", state);
    }
  }

  function setAttr(el, name, value) {
    if (!el || typeof el.setAttribute !== "function") {
      return;
    }
    if (value === null || value === undefined || value === false) {
      if (typeof el.removeAttribute === "function") {
        el.removeAttribute(name);
      }
      return;
    }
    el.setAttribute(name, value === true ? "true" : String(value));
  }

  function setHidden(el, isHidden) {
    if (el) {
      el.hidden = Boolean(isHidden);
    }
  }

  function focusEl(el) {
    if (el && typeof el.focus === "function") {
      el.focus();
    }
  }

  function fill(el, ...children) {
    if (!el) {
      return el;
    }
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
    for (const child of children) {
      if (child === null || child === undefined || child === false) {
        continue;
      }
      if (typeof child === "string" || typeof child === "number") {
        el.appendChild(document.createTextNode(String(child)));
      } else {
        el.appendChild(child);
      }
    }
    return el;
  }

  function createEl(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [key, value] of Object.entries(attrs)) {
        if (value === null || value === undefined || value === false) {
          continue;
        }
        if (key === "className") {
          node.className = String(value);
        } else if (key === "type") {
          node.type = String(value);
        } else if (key === "disabled") {
          node.disabled = Boolean(value);
        } else {
          node.setAttribute(key, value === true ? "true" : String(value));
        }
      }
    }
    for (const child of children) {
      if (child === null || child === undefined || child === false) {
        continue;
      }
      if (typeof child === "string" || typeof child === "number") {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
    return node;
  }

  function setStatusMessage(el, text, kind) {
    if (!el) {
      return;
    }
    el.textContent = text;
    el.classList.remove("validation-error", "validation-ok");
    if (kind === "error") {
      el.classList.add("validation-error");
    } else if (kind === "ok") {
      el.classList.add("validation-ok");
    }
  }

  function clearTimeoutSafe(timerId) {
    if (timerId !== null && typeof window.clearTimeout === "function") {
      window.clearTimeout(timerId);
    }
  }

  function clearIntervalSafe(intervalId) {
    if (intervalId !== null && typeof window.clearInterval === "function") {
      window.clearInterval(intervalId);
    }
  }

  function fallbackCopyText(text) {
    if (typeof document.createElement !== "function" || !document.body) {
      return false;
    }
    const previousFocus =
      typeof HTMLElement !== "undefined" && document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;
    const area = document.createElement("textarea");
    area.value = text;
    area.className = "sr-only";
    area.setAttribute("readonly", "");
    document.body.appendChild(area);
    let ok = false;
    try {
      area.select();
      ok = typeof document.execCommand === "function" ? document.execCommand("copy") : false;
    } catch {
      ok = false;
    } finally {
      if (typeof area.remove === "function") {
        area.remove();
      }
      focusEl(previousFocus);
    }
    return ok;
  }

  function copyText(text) {
    if (
      typeof navigator !== "undefined" &&
      navigator.clipboard &&
      typeof navigator.clipboard.writeText === "function"
    ) {
      return navigator.clipboard.writeText(text).then(
        () => true,
        () => fallbackCopyText(text),
      );
    }
    return Promise.resolve(fallbackCopyText(text));
  }

  function formatTimestamp(iso) {
    if (typeof iso !== "string" || iso.length === 0) {
      return "never";
    }
    const parsed = new Date(iso);
    if (Number.isNaN(parsed.getTime())) {
      return iso;
    }
    return parsed.toISOString().replace("T", " ").slice(0, 16) + " UTC";
  }

  function formatExpiry(ms) {
    if (typeof ms !== "number" || !Number.isFinite(ms)) {
      return "";
    }
    const parsed = new Date(ms);
    if (Number.isNaN(parsed.getTime())) {
      return "";
    }
    return `Expires ${parsed.toISOString().replace("T", " ").slice(0, 19)} UTC.`;
  }

  function parseJsonSafe(response) {
    return response.text().then((raw) => {
      if (!raw || raw.trim().length === 0) {
        return null;
      }
      try {
        return JSON.parse(raw);
      } catch {
        return null;
      }
    });
  }

  function extractErrorInfo(data, status, fallbackMessage) {
    if (data && typeof data === "object") {
      const code =
        typeof data.error === "string"
          ? data.error
          : typeof data.reason === "string"
            ? data.reason
            : null;
      const detail = typeof data.detail === "string" ? data.detail : null;
      if (code === "invalid_token" || code === "missing_token" || code === "key_revoked") {
        return {
          message: "Machine Key was rejected or revoked.",
          code,
          detail,
        };
      }
      if (code === "key_limit_exceeded") {
        return {
          message: "Active Machine Key limit reached. Revoke an unused key and try again.",
          code,
          detail,
        };
      }
      if (code === "installation_scope_denied" || code === "repo_scope_denied") {
        return {
          message: "Requested scope exceeds your current session permissions.",
          code,
          detail,
        };
      }
      if (code === "empty_scope") {
        return {
          message: "At least one repository or installation ID is required.",
          code,
          detail,
        };
      }
      if (code === "key_mutation_rate_exceeded" || code === "relay_verify_rate_exceeded") {
        return {
          message: "Rate limit reached. Wait briefly and retry.",
          code,
          detail,
        };
      }
      if (code === "challenge_not_found") {
        return {
          message: "Challenge token expired or was not found. Request a new challenge.",
          code,
          detail,
        };
      }
      if (code !== null) {
        return {
          message: detail || `${fallbackMessage} (${code}).`,
          code,
          detail,
        };
      }
      if (detail !== null) {
        return { message: detail, code: null, detail };
      }
    }
    return {
      message: `${fallbackMessage} (HTTP ${status}).`,
      code: `http_${status}`,
      detail: null,
    };
  }

  function isPlainObject(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
  }

  function initConsole() {
    const flows = getFlows();
    if (!flows) {
      return;
    }

    const announcerEl = document.getElementById("console-announcer");
    let announceTimer = null;

    function announce(message) {
      if (!announcerEl) {
        return;
      }
      announcerEl.textContent = "";
      clearTimeoutSafe(announceTimer);
      if (typeof window.setTimeout === "function") {
        announceTimer = window.setTimeout(() => {
          announceTimer = null;
          announcerEl.textContent = message;
        }, 10);
      }
    }

    function wireCopyButton(button, getText, defaultLabel) {
      if (!button) {
        return;
      }
      let resetTimer = null;
      const defaultAriaLabel =
        typeof button.getAttribute === "function" ? button.getAttribute("aria-label") : null;
      button.addEventListener("click", () => {
        if (button.disabled) {
          return;
        }
        const text = getText();
        if (!text || text.length === 0) {
          return;
        }
        copyText(text).then((ok) => {
          clearTimeoutSafe(resetTimer);
          if (ok) {
            button.textContent = "Copied";
            setAttr(button, "data-copied", "true");
            if (defaultAriaLabel !== null) {
              setAttr(button, "aria-label", "Copied to clipboard");
            }
            announce("Copied to clipboard.");
          } else {
            button.textContent = "Failed";
            setAttr(button, "data-copied", false);
            if (defaultAriaLabel !== null) {
              setAttr(button, "aria-label", "Failed to copy");
            }
            announce("Copy failed — select and copy manually.");
          }
          if (typeof window.setTimeout === "function") {
            resetTimer = window.setTimeout(() => {
              resetTimer = null;
              button.textContent = defaultLabel;
              setAttr(button, "data-copied", false);
              if (defaultAriaLabel !== null) {
                setAttr(button, "aria-label", defaultAriaLabel);
              }
            }, COPY_RESET_MS);
          }
        });
      });
    }

    // DOM references
    const modeSection = document.getElementById("mode-section");
    const modeInputs = Array.from(document.querySelectorAll('input[name="setup-mode"]'));
    const gatewayInput = document.getElementById("console-gateway-url");
    const gatewayLabel = document.getElementById("console-gateway-label");
    const modeStatusEl = document.getElementById("mode-validation-status");

    const authSection = document.getElementById("auth-section");
    const authSignedOutEl = document.getElementById("auth-signed-out");
    const authAwaitingEl = document.getElementById("auth-awaiting-popup");
    const authPopupStatusEl = document.getElementById("auth-popup-status");
    const authConnectedEl = document.getElementById("auth-connected");
    const oauthSignInBtn = document.getElementById("oauth-signin-button");
    const oauthCancelBtn = document.getElementById("oauth-cancel-button");
    const manualKeyDisclosure = document.getElementById("manual-key-disclosure");
    const manualKeyForm = document.getElementById("manual-key-form");
    const manualKeyInput = document.getElementById("manual-key-input");
    const manualKeySubmitBtn = document.getElementById("manual-key-submit");
    const manualKeyStatusEl = document.getElementById("manual-key-status");
    const sessionOwnerEl = document.getElementById("session-owner");
    const sessionKeyPrefixEl = document.getElementById("session-key-prefix");
    const sessionApiOriginEl = document.getElementById("session-api-origin");
    const keysRefreshBtn = document.getElementById("keys-refresh-button");
    const authDisconnectBtn = document.getElementById("auth-disconnect-button");
    const authFeedbackEl = document.getElementById("auth-feedback");
    const authFeedbackMsgEl = document.getElementById("auth-feedback-message");
    const authErrorDetailsEl = document.getElementById("auth-error-details");
    const authErrorCodeEl = document.getElementById("auth-error-code");
    const authFeedbackDismissBtn = document.getElementById("auth-feedback-dismiss");

    const keysSignedOutEmptyEl = document.getElementById("keys-signed-out-empty");
    const keysLivePanelEl = document.getElementById("keys-live-panel");
    const keysListStatusEl = document.getElementById("keys-list-status");
    const keysListEl = document.getElementById("keys-list");

    const keyMintPanelEl = document.getElementById("key-mint-panel");
    const mintKeyForm = document.getElementById("mint-key-form");
    const mintLabelInput = document.getElementById("mint-key-label");
    const mintReposInput = document.getElementById("mint-key-repos");
    const mintInstallsInput = document.getElementById("mint-key-installations");
    const mintSubmitBtn = document.getElementById("mint-key-submit");
    const mintStatusEl = document.getElementById("mint-key-status");
    const mintErrorDetailsEl = document.getElementById("mint-key-error-details");
    const mintErrorCodeEl = document.getElementById("mint-key-error-code");
    const mintRevealEl = document.getElementById("mint-key-reveal");
    const mintRevealTokenEl = document.getElementById("mint-reveal-token");
    const mintRevealCopyBtn = document.getElementById("mint-reveal-copy");
    const mintRevealDismissBtn = document.getElementById("mint-reveal-dismiss");

    const relaySection = document.getElementById("relay-verify");
    const relayTargetSummaryEl = document.getElementById("relay-target-summary");
    const relayForm = document.getElementById("relay-verify-form");
    const relayScopeRepoInput = document.getElementById("relay-scope-repo");
    const relayScopeInstallInput = document.getElementById("relay-scope-installation");
    const relayChallengeBtn = document.getElementById("relay-challenge-button");
    const relayChallengePanelEl = document.getElementById("relay-challenge-panel");
    const relayChallengeUrlEl = document.getElementById("relay-challenge-url");
    const relayChallengeTokenEl = document.getElementById("relay-challenge-token");
    const relayChallengeCopyBtn = document.getElementById("relay-challenge-copy");
    const relayChallengeExpiryEl = document.getElementById("relay-challenge-expiry");
    const relayVerifyBtn = document.getElementById("relay-verify-button");
    const relayResetBtn = document.getElementById("relay-reset-button");
    const relayVerifiedPanelEl = document.getElementById("relay-verified-panel");
    const relayVerifiedSummaryEl = document.getElementById("relay-verified-summary");
    const relayAgainBtn = document.getElementById("relay-again-button");
    const relayStatusEl = document.getElementById("relay-verify-status");
    const relayErrorDetailsEl = document.getElementById("relay-verify-error-details");
    const relayErrorCodeEl = document.getElementById("relay-verify-error-code");

    const manifestSection = document.getElementById("sovereign-manifest");
    const manifestOriginSummaryEl = document.getElementById("manifest-origin-summary");
    const manifestJumpGatewayBtn = document.getElementById("manifest-jump-gateway");
    const manifestForm = document.getElementById("sovereign-manifest-form");
    const manifestAppNameInput = document.getElementById("manifest-app-name");
    const manifestOrgInput = document.getElementById("manifest-org-slug");
    const manifestHiddenInput = document.getElementById("manifest-hidden-input");
    const manifestOutputEl = document.getElementById("manifest-json-output");
    const manifestStatusEl = document.getElementById("manifest-validation-status");
    const manifestCopyBtn = document.getElementById("manifest-copy-button");

    const stdinCheckbox = document.getElementById("setup-api-key-stdin");
    const setupOutputEl = document.getElementById("setup-command-output");
    const setupCopyBtn = document.getElementById("setup-copy-button");

    // In-memory secret storage ONLY — never persisted anywhere.
    let inMemoryMachineKey = null;
    let oauthPopup = null;
    let oauthPopupPollTimer = null;
    let keysData = [];
    let isFetchingKeys = false;
    let authRequestSeq = 0;
    let sessionSeq = 0;
    let keysFetchSeq = 0;
    let mintRequestSeq = 0;
    let relayRequestSeq = 0;
    const revokeTimers = new Map();
    const keyRevokeMap = new Map();

    const initialHash =
      typeof window.location === "object" && window.location && typeof window.location.hash === "string"
        ? window.location.hash
        : "";
    const checkedRadio = modeInputs.find((input) => input.checked);
    const startMode =
      initialHash === "#sovereign-manifest"
        ? "sovereign"
        : checkedRadio && checkedRadio.value
          ? checkedRadio.value
          : "hosted";

    let modeState = flows.initialModeState(startMode);
    let authState = flows.initialAuthSessionState();
    let keyMintState = flows.initialKeyMintState();
    let relayState = flows.initialRelayVerifyState();
    let manifestState = flows.initialManifestState();

    function applyMode(event) {
      const next = flows.nextMode(modeState, event);
      if (next !== null) {
        modeState = next;
      }
      const ctx = flows.resolveModeContext(modeState);
      if (relayState.targetUrl !== null && relayState.targetUrl !== ctx.relayTargetUrl) {
        relayRequestSeq += 1;
        const resetRelay = flows.nextRelayVerify(relayState, { type: "RESET" });
        if (resetRelay !== null) {
          relayState = resetRelay;
        }
      }
      renderMode();
      revalidateManifest("VALIDATE", false);
      renderRelay();
    }

    function applyAuth(event) {
      const next = flows.nextAuthSession(authState, event);
      if (next !== null) {
        authState = next;
      }
      renderAuth();
      renderKeys();
      renderRelay();
    }

    function applyKeyMint(event) {
      const next = flows.nextKeyMint(keyMintState, event);
      if (next !== null) {
        keyMintState = next;
      }
      renderKeyMint();
    }

    function getRevokeState(keyId) {
      return keyRevokeMap.get(keyId) || flows.initialKeyRevokeState();
    }

    function clearRevokeTimer(keyId) {
      const timerId = revokeTimers.get(keyId);
      if (timerId !== undefined) {
        clearIntervalSafe(timerId);
        revokeTimers.delete(keyId);
      }
    }

    function clearAllRevokeTimers() {
      for (const timerId of revokeTimers.values()) {
        clearIntervalSafe(timerId);
      }
      revokeTimers.clear();
    }

    function applyKeyRevoke(keyId, event, skipFullRender) {
      const current = getRevokeState(keyId);
      const next = flows.nextKeyRevoke(current, event);
      if (next !== null) {
        keyRevokeMap.set(keyId, next);
      }
      const resolved = keyRevokeMap.get(keyId);
      if (skipFullRender && resolved && resolved.state === current.state && resolved.state === "pendingUndo") {
        if (keysListEl && typeof keysListEl.querySelector === "function") {
          const rows = keysListEl.querySelectorAll("[data-key-id]");
          for (const row of rows) {
            if (row.getAttribute("data-key-id") === keyId) {
              const countdown = row.querySelector("[data-undo-countdown]");
              if (countdown) {
                countdown.textContent = `Revoking in ${resolved.secondsLeft}s — active wfg waiters disconnect (1008 key_revoked).`;
              }
              break;
            }
          }
        }
        return resolved;
      }
      renderKeys();
      return resolved;
    }

    function applyRelay(event) {
      const next = flows.nextRelayVerify(relayState, event);
      if (next !== null) {
        relayState = next;
      }
      renderRelay();
    }

    function clearOAuthPopupPollTimer() {
      if (oauthPopupPollTimer !== null) {
        clearIntervalSafe(oauthPopupPollTimer);
        oauthPopupPollTimer = null;
      }
    }

    function clearSessionSecrets(noticeEvent) {
      authRequestSeq += 1;
      sessionSeq += 1;
      keysFetchSeq += 1;
      mintRequestSeq += 1;
      relayRequestSeq += 1;
      inMemoryMachineKey = null;
      clearOAuthPopupPollTimer();
      if (oauthPopup && typeof oauthPopup.close === "function") {
        try {
          oauthPopup.close();
        } catch {
          // Popup may already be closed or cross-origin restricted.
        }
      }
      oauthPopup = null;
      clearAllRevokeTimers();
      keyRevokeMap.clear();
      keysData = [];
      isFetchingKeys = false;
      if (manualKeyInput) {
        manualKeyInput.value = "";
      }
      if (mintRevealTokenEl) {
        mintRevealTokenEl.textContent = "";
      }
      if (relayChallengeTokenEl) {
        relayChallengeTokenEl.textContent = "";
      }
      if (relayChallengeUrlEl) {
        relayChallengeUrlEl.textContent = "";
      }
      applyKeyMint({ type: "RESET" });
      applyRelay({ type: "RESET" });
      if (noticeEvent !== undefined) {
        applyAuth(noticeEvent);
      } else if (authState.state === "connected") {
        applyAuth({ type: "DISCONNECT" });
      } else if (authState.state === "awaitingPopup") {
        applyAuth({ type: "CANCEL_OAUTH" });
      } else {
        authState = flows.initialAuthSessionState();
        renderAuth();
        renderKeys();
        renderRelay();
      }
    }

    function renderMode() {
      setFlowState(modeSection, modeState.state);
      for (const input of modeInputs) {
        const selected = input.value === modeState.state;
        input.checked = selected;
        if (input.parentNode && input.parentNode.classList) {
          if (selected) {
            input.parentNode.classList.add("is-selected");
          } else {
            input.parentNode.classList.remove("is-selected");
          }
        }
      }

      if (gatewayInput) {
        gatewayInput.placeholder =
          modeState.state === "hosted" ? flows.DEFAULT_HOSTED_ORIGIN : "https://api.example.com";
      }
      if (gatewayLabel) {
        gatewayLabel.textContent =
          modeState.state === "sovereign"
            ? "Self-hosted Gateway HTTPS origin"
            : modeState.state === "relay"
              ? "Self-hosted Gateway origin (relay target)"
              : "Gateway origin (optional HTTPS override)";
      }

      const ctx = flows.resolveModeContext(modeState);
      const isDefaultHosted = modeState.state === "hosted" && modeState.gatewayUrl.trim().length === 0;
      if (ctx.statusTone === "error") {
        setStatusMessage(modeStatusEl, ctx.statusMessage, "error");
        setAttr(gatewayInput, "aria-invalid", "true");
      } else if (ctx.statusTone === "ok") {
        setStatusMessage(
          modeStatusEl,
          ctx.statusMessage,
          modeState.dirty && !isDefaultHosted ? "ok" : "neutral",
        );
        setAttr(gatewayInput, "aria-invalid", false);
      } else {
        setStatusMessage(modeStatusEl, ctx.statusMessage, "neutral");
        setAttr(gatewayInput, "aria-invalid", false);
      }

      setHidden(relaySection, modeState.state !== "relay");
      setHidden(manifestSection, modeState.state !== "sovereign");

      if (manifestOriginSummaryEl) {
        if (ctx.mode === "sovereign" && ctx.cliValid && ctx.cliOrigin) {
          manifestOriginSummaryEl.textContent = `Using shared Gateway origin: ${ctx.cliOrigin}`;
        } else {
          manifestOriginSummaryEl.textContent =
            "Set a bare HTTPS Gateway origin in Deployment Mode & Gateway above.";
        }
      }

      if (!setupOutputEl) {
        return;
      }
      if (!ctx.cliValid || !ctx.cliOrigin) {
        setupOutputEl.textContent = "# Fix the Gateway origin above to generate valid setup commands.";
        if (setupCopyBtn) {
          setupCopyBtn.disabled = true;
        }
        return;
      }

      const lines = ["uv tool install wfg"];
      const flags = [];
      if (ctx.mode === "relay") {
        flags.push("--self-hosted", "--gateway-url", ctx.cliOrigin);
      } else if (ctx.mode === "sovereign") {
        lines.push(
          `wfg setup --self-hosted --own-app --gateway-url ${ctx.cliOrigin} --print-manifest`,
        );
        flags.push("--self-hosted", "--own-app", "--gateway-url", ctx.cliOrigin);
      } else if (ctx.cliOrigin !== flows.DEFAULT_HOSTED_ORIGIN) {
        flags.push("--gateway-url", ctx.cliOrigin);
      }

      if (modeState.apiKeyStdin) {
        const stdinCmd = ["wfg", "setup", "--non-interactive", "--api-key-stdin", ...flags].join(" ");
        lines.push(`printf '%s\\n' "$WFG_API_KEY" | ${stdinCmd}`);
      } else {
        lines.push(["wfg", "setup", ...flags].join(" "));
      }

      if (ctx.mode === "relay" && !ctx.isLoopback) {
        lines.push("");
        lines.push("# Verify Gateway domain ownership for Official App Relay:");
        lines.push(`# POST ${flows.DEFAULT_HOSTED_ORIGIN}/v1/relay/verify`);
      }

      lines.push("");
      lines.push("# Wait on a pull request via scro:");
      lines.push("scro run -- wfg pr 42 ready --repo owner/name");

      setupOutputEl.textContent = lines.join("\n");
      if (setupCopyBtn) {
        setupCopyBtn.disabled = false;
      }
    }

    function renderAuth() {
      setFlowState(authSection, authState.state);
      const isSignedOutLike =
        authState.state === "signedOut" ||
        authState.state === "verifyingManualKey" ||
        authState.state === "error";
      setHidden(authSignedOutEl, !isSignedOutLike);
      setHidden(authAwaitingEl, authState.state !== "awaitingPopup");
      setHidden(authConnectedEl, authState.state !== "connected");

      if (manualKeySubmitBtn) {
        const busy = authState.state === "verifyingManualKey";
        manualKeySubmitBtn.disabled = busy;
        setAttr(manualKeySubmitBtn, "aria-busy", busy ? "true" : false);
        manualKeySubmitBtn.textContent = busy ? "Verifying…" : "Connect Key";
      }
      if (oauthSignInBtn) {
        oauthSignInBtn.disabled = authState.state === "verifyingManualKey";
      }

      if (authState.state === "awaitingPopup" && authPopupStatusEl) {
        authPopupStatusEl.textContent = `Waiting for GitHub sign-in popup from ${authState.apiOrigin || flows.DEFAULT_HOSTED_ORIGIN}…`;
      }

      if (authState.state === "connected") {
        if (sessionOwnerEl) {
          sessionOwnerEl.textContent = authState.ownerLogin ? `@${authState.ownerLogin}` : "Connected key";
        }
        if (sessionKeyPrefixEl) {
          sessionKeyPrefixEl.textContent = authState.keyPrefix || "wfg_…";
        }
        if (sessionApiOriginEl) {
          sessionApiOriginEl.textContent = authState.apiOrigin || flows.DEFAULT_HOSTED_ORIGIN;
        }
      }

      if (keysRefreshBtn) {
        keysRefreshBtn.disabled = isFetchingKeys;
        setAttr(keysRefreshBtn, "aria-busy", isFetchingKeys ? "true" : false);
      }

      if (authFeedbackEl && authFeedbackMsgEl) {
        authFeedbackEl.classList.remove("callout-danger", "callout-ok");
        if (authState.state === "error" && authState.errorMessage) {
          setHidden(authFeedbackEl, false);
          authFeedbackEl.classList.add("callout-danger");
          authFeedbackMsgEl.textContent = authState.errorMessage;
          setHidden(authErrorDetailsEl, !authState.errorCode);
          if (authErrorCodeEl) {
            authErrorCodeEl.textContent = authState.errorCode || "";
          }
          setHidden(authFeedbackDismissBtn, false);
        } else if (authState.notice) {
          setHidden(authFeedbackEl, false);
          authFeedbackMsgEl.textContent = authState.notice;
          setHidden(authErrorDetailsEl, true);
          if (authErrorCodeEl) {
            authErrorCodeEl.textContent = "";
          }
          setHidden(authFeedbackDismissBtn, true);
        } else {
          setHidden(authFeedbackEl, true);
          authFeedbackMsgEl.textContent = "";
          setHidden(authErrorDetailsEl, true);
          setHidden(authFeedbackDismissBtn, true);
        }
      }
    }

    function buildKeyScopeParts(record) {
      const parts = [];
      if (Array.isArray(record.allowedRepos) && record.allowedRepos.length > 0) {
        parts.push(`Repos: ${record.allowedRepos.join(", ")}`);
      }
      if (Array.isArray(record.allowedInstallations) && record.allowedInstallations.length > 0) {
        parts.push(`Installations: ${record.allowedInstallations.join(", ")}`);
      }
      return parts.length > 0 ? parts : ["Subscribe-only"];
    }

    function renderKeys() {
      const connected = authState.state === "connected";
      setHidden(keysSignedOutEmptyEl, connected);
      setHidden(keysLivePanelEl, !connected);
      if (!connected || !keysListEl) {
        if (keysListEl) {
          fill(keysListEl);
        }
        return;
      }

      if (keysData.length === 0) {
        fill(
          keysListEl,
          createEl(
            "p",
            { className: "keys-empty" },
            isFetchingKeys
              ? "Loading Machine Keys…"
              : "No Machine Keys are visible under this session scope.",
          ),
        );
        return;
      }

      const rows = keysData.map((record) => {
        const keyId = typeof record.id === "string" ? record.id : "";
        const revokeState = getRevokeState(keyId);
        const hasRevokedAt = typeof record.revokedAt === "string" && record.revokedAt.length > 0;
        const isRevoked = Boolean(record.revoked || hasRevokedAt || revokeState.state === "revoked");
        const prefix = typeof record.prefix === "string" ? record.prefix : "wfg_…";
        const label = typeof record.label === "string" ? record.label : "unnamed";
        const isCurrent = authState.keyId !== null && keyId === authState.keyId;

        const statusBadge = isRevoked
          ? createEl("span", { className: "status-pill status-pill-warn" }, "Revoked")
          : createEl("span", { className: "status-pill" }, isCurrent ? "Active (this session)" : "Active");

        const scopeSpans = buildKeyScopeParts(record).map((part) => createEl("span", null, part));
        const mainCol = createEl(
          "div",
          { className: "key-row-main" },
          createEl(
            "div",
            { className: "key-row-head" },
            createEl("code", { className: "key-row-prefix" }, prefix),
            createEl("span", { className: "key-row-label" }, label),
            statusBadge,
          ),
          createEl(
            "div",
            { className: "key-row-meta" },
            ...scopeSpans,
            createEl("span", null, `Created ${formatTimestamp(record.createdAt)}`),
            createEl("span", null, `Last used ${formatTimestamp(record.lastUsedAt)}`),
          ),
        );

        let actionNode = null;
        if (isRevoked) {
          actionNode = createEl(
            "span",
            { className: "key-row-meta" },
            hasRevokedAt ? `Revoked ${formatTimestamp(record.revokedAt)}` : "Revoked",
          );
        } else if (revokeState.state === "pendingUndo") {
          const undoBtn = createEl(
            "button",
            {
              type: "button",
              className: "button",
              "data-undo-revoke": keyId,
            },
            "Undo",
          );
          undoBtn.addEventListener("click", () => {
            clearRevokeTimer(keyId);
            applyKeyRevoke(keyId, { type: "UNDO" });
            announce(`Canceled revocation for ${label}.`);
          });
          actionNode = createEl(
            "div",
            { className: "key-row-undo" },
            createEl(
              "span",
              { "data-undo-countdown": "true" },
              `Revoking in ${revokeState.secondsLeft}s — active wfg waiters disconnect (1008 key_revoked).`,
            ),
            undoBtn,
          );
        } else if (revokeState.state === "revoking") {
          actionNode = createEl(
            "span",
            { className: "key-row-undo", role: "status", "aria-busy": "true" },
            "Revoking…",
          );
        } else if (revokeState.state === "error") {
          const retryBtn = createEl(
            "button",
            { type: "button", className: "button" },
            "Retry",
          );
          retryBtn.addEventListener("click", () => startRevokeCountdown(keyId, label));
          const dismissBtn = createEl(
            "button",
            { type: "button", className: "button" },
            "Dismiss",
          );
          dismissBtn.addEventListener("click", () => {
            applyKeyRevoke(keyId, { type: "DISMISS" });
          });
          actionNode = createEl(
            "div",
            { className: "key-row-error", role: "status" },
            createEl("span", null, revokeState.errorMessage || "Revocation failed."),
            retryBtn,
            dismissBtn,
          );
        } else {
          const revokeBtn = createEl(
            "button",
            {
              type: "button",
              className: "button",
              "data-revoke-key": keyId,
            },
            "Revoke",
          );
          revokeBtn.addEventListener("click", () => startRevokeCountdown(keyId, label));
          actionNode = revokeBtn;
        }

        const row = createEl(
          "div",
          {
            className: "key-row",
            "data-key-id": keyId,
            "data-flow": "key-revoke",
            "data-state": revokeState.state,
            "data-revoke-state": revokeState.state,
            "data-key-revoked": isRevoked ? "true" : "false",
          },
          mainCol,
          createEl("div", { className: "key-row-actions" }, actionNode),
        );
        return row;
      });

      fill(keysListEl, ...rows);
    }

    function commitRevokeKey(keyId) {
      if (authState.state !== "connected" || !inMemoryMachineKey || !authState.apiOrigin) {
        return;
      }
      const apiOrigin = authState.apiOrigin;
      const bearer = inMemoryMachineKey;
      const reqSessionSeq = sessionSeq;
      fetch(`${apiOrigin}/v1/keys`, {
        method: "DELETE",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${bearer}`,
        },
        body: JSON.stringify({ id: keyId }),
      })
        .then((response) =>
          parseJsonSafe(response).then((data) => ({ response, data })),
        )
        .then(({ response, data }) => {
          if (
            reqSessionSeq !== sessionSeq ||
            authState.state !== "connected" ||
            authState.apiOrigin !== apiOrigin ||
            inMemoryMachineKey !== bearer
          ) {
            return;
          }
          if (response.status === 401) {
            clearSessionSecrets({ type: "SESSION_REVOKED" });
            return;
          }
          if (!response.ok) {
            const info = extractErrorInfo(data, response.status, "Could not revoke Machine Key");
            applyKeyRevoke(keyId, {
              type: "REVOKE_FAILED",
              message: info.message,
              code: info.code,
            });
            return;
          }
          applyKeyRevoke(keyId, { type: "REVOKE_SUCCEEDED" });
          const revokedRecord = isPlainObject(data) && isPlainObject(data.key) ? data.key : null;
          if (revokedRecord) {
            keysData = keysData.map((entry) => (entry.id === keyId ? revokedRecord : entry));
          } else {
            keysData = keysData.map((entry) =>
              entry.id === keyId ? { ...entry, revoked: true } : entry,
            );
          }
          if (authState.keyId !== null && keyId === authState.keyId) {
            clearSessionSecrets({
              type: "SESSION_REVOKED",
              notice: "Active session key was revoked. Sign in again to continue.",
            });
            return;
          }
          renderKeys();
          announce("Machine Key revoked.");
          fetchKeysInPlace();
        })
        .catch(() => {
          if (
            reqSessionSeq !== sessionSeq ||
            authState.state !== "connected" ||
            authState.apiOrigin !== apiOrigin ||
            inMemoryMachineKey !== bearer
          ) {
            return;
          }
          applyKeyRevoke(keyId, {
            type: "REVOKE_FAILED",
            message: "Network error while revoking Machine Key.",
            code: "network_error",
          });
        });
    }

    function startRevokeCountdown(keyId, label) {
      if (!keyId) {
        return;
      }
      clearRevokeTimer(keyId);
      const next = applyKeyRevoke(keyId, {
        type: "REQUEST_REVOKE",
        seconds: flows.REVOKE_UNDO_SECONDS,
      });
      if (!next || next.state !== "pendingUndo") {
        return;
      }
      announce(
        `Revoking ${label} in ${next.secondsLeft} seconds. Press Undo to cancel.`,
      );
      if (typeof window.setInterval === "function") {
        const timerId = window.setInterval(() => {
          const updated = applyKeyRevoke(keyId, { type: "TICK" }, true);
          if (!updated || updated.state === "revoking") {
            clearRevokeTimer(keyId);
            commitRevokeKey(keyId);
          } else if (updated.state !== "pendingUndo") {
            clearRevokeTimer(keyId);
          }
        }, 1000);
        revokeTimers.set(keyId, timerId);
      }
    }

    function fetchKeysInPlace() {
      if (authState.state !== "connected" || !inMemoryMachineKey || !authState.apiOrigin) {
        return;
      }
      const apiOrigin = authState.apiOrigin;
      const bearer = inMemoryMachineKey;
      const reqSeq = ++keysFetchSeq;
      isFetchingKeys = true;
      renderAuth();
      setStatusMessage(keysListStatusEl, "Refreshing Machine Keys…", "neutral");

      fetch(`${apiOrigin}/v1/keys`, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${bearer}`,
        },
      })
        .then((response) => parseJsonSafe(response).then((data) => ({ response, data })))
        .then(({ response, data }) => {
          if (reqSeq !== keysFetchSeq || authState.state !== "connected" || inMemoryMachineKey !== bearer) {
            return;
          }
          isFetchingKeys = false;
          if (response.status === 401) {
            clearSessionSecrets({ type: "SESSION_REVOKED" });
            return;
          }
          if (!response.ok) {
            const info = extractErrorInfo(data, response.status, "Could not load Machine Keys");
            setStatusMessage(keysListStatusEl, info.message, "error");
            renderAuth();
            return;
          }
          const list =
            isPlainObject(data) && Array.isArray(data.keys)
              ? data.keys.filter(isPlainObject)
              : [];
          keysData = list;
          setStatusMessage(
            keysListStatusEl,
            `Loaded ${list.length} Machine Key${list.length === 1 ? "" : "s"}.`,
            "neutral",
          );
          let updatedMeta = false;
          if (list.length > 0 && (!authState.ownerLogin || !authState.keyId)) {
            const activeMatches = list.filter(
              (entry) =>
                typeof entry.prefix === "string" &&
                typeof authState.keyPrefix === "string" &&
                entry.prefix === authState.keyPrefix &&
                !entry.revoked,
            );
            const uniqueMatch = activeMatches.length === 1 ? activeMatches[0] : null;
            const sample = uniqueMatch || list[0];
            if (sample && typeof sample.ownerLogin === "string") {
              updatedMeta = true;
              applyAuth({
                type: "UPDATE_METADATA",
                ownerLogin: sample.ownerLogin,
                keyId: uniqueMatch && typeof uniqueMatch.id === "string" ? uniqueMatch.id : null,
                installations: sample.allowedInstallations,
                repos: sample.allowedRepos,
              });
            }
          }
          if (!updatedMeta) {
            renderAuth();
            renderKeys();
          }
        })
        .catch(() => {
          if (reqSeq !== keysFetchSeq || authState.state !== "connected" || inMemoryMachineKey !== bearer) {
            return;
          }
          isFetchingKeys = false;
          setStatusMessage(keysListStatusEl, "Network error while loading Machine Keys.", "error");
          renderAuth();
        });
    }

    function renderKeyMint() {
      setFlowState(keyMintPanelEl, keyMintState.state);
      const isSubmitting = keyMintState.state === "submitting";
      if (mintSubmitBtn) {
        mintSubmitBtn.disabled = isSubmitting;
        setAttr(mintSubmitBtn, "aria-busy", isSubmitting ? "true" : false);
        mintSubmitBtn.textContent = isSubmitting ? "Minting…" : "Mint Machine Key";
      }

      setAttr(mintLabelInput, "aria-invalid", keyMintState.invalidField === "label" ? "true" : false);
      setAttr(mintReposInput, "aria-invalid", keyMintState.invalidField === "repos" ? "true" : false);
      setAttr(
        mintInstallsInput,
        "aria-invalid",
        keyMintState.invalidField === "installations" ? "true" : false,
      );

      if (keyMintState.state === "invalid" || keyMintState.state === "error") {
        setStatusMessage(mintStatusEl, keyMintState.errorMessage || "Check the form fields.", "error");
        setHidden(mintErrorDetailsEl, !keyMintState.errorCode);
        if (mintErrorCodeEl) {
          mintErrorCodeEl.textContent = keyMintState.errorCode || "";
        }
      } else if (keyMintState.state === "revealed") {
        setStatusMessage(
          mintStatusEl,
          `Minted "${keyMintState.mintedLabel || "key"}" (${keyMintState.mintedPrefix || "wfg_…"}). Save it now — it is shown once.`,
          "ok",
        );
        setHidden(mintErrorDetailsEl, true);
      } else {
        setStatusMessage(mintStatusEl, "", "neutral");
        setHidden(mintErrorDetailsEl, true);
      }

      setHidden(mintRevealEl, keyMintState.state !== "revealed");
      if (keyMintState.state !== "revealed" && mintRevealTokenEl) {
        mintRevealTokenEl.textContent = "";
      }
    }

    function renderRelay() {
      setFlowState(relaySection, relayState.state);
      const ctx = flows.resolveModeContext(modeState);
      if (relayTargetSummaryEl) {
        if (ctx.mode === "relay" && ctx.relayTargetUrl) {
          if (typeof document.createElement === "function") {
            fill(
              relayTargetSummaryEl,
              createEl("span", null, "Target Gateway: ", createEl("code", null, ctx.relayTargetUrl)),
              createEl(
                "span",
                null,
                "Verification API: ",
                createEl("code", null, `${flows.DEFAULT_HOSTED_ORIGIN}/v1/relay/verify`),
              ),
            );
          } else {
            relayTargetSummaryEl.textContent = `Target Gateway: ${ctx.relayTargetUrl} | Verification API: ${flows.DEFAULT_HOSTED_ORIGIN}/v1/relay/verify`;
          }
        } else if (ctx.mode === "relay" && ctx.isLoopback) {
          relayTargetSummaryEl.textContent =
            "Domain verification requires a public bare HTTPS Gateway origin (loopback origins are CLI-preview only).";
        } else {
          relayTargetSummaryEl.textContent =
            "Enter a bare HTTPS Gateway origin in Deployment Mode & Gateway above to request a domain verification challenge.";
        }
      }

      const isReqChallenge = relayState.state === "requestingChallenge";
      const isVerifying = relayState.state === "verifying";
      const showChallenge =
        (relayState.state === "challengeReady" ||
          relayState.state === "verifying" ||
          (relayState.state === "error" && Boolean(relayState.challengeToken)));

      if (relayChallengeBtn) {
        relayChallengeBtn.disabled = isReqChallenge || isVerifying;
        setAttr(relayChallengeBtn, "aria-busy", isReqChallenge ? "true" : false);
        if (relayChallengeBtn.classList) {
          if (showChallenge) {
            relayChallengeBtn.classList.remove("button-primary");
          } else {
            relayChallengeBtn.classList.add("button-primary");
          }
        }
        relayChallengeBtn.textContent = isReqChallenge
          ? "Requesting Challenge…"
          : showChallenge
            ? "1. Request New Challenge Token"
            : "1. Request Challenge Token";
      }

      setHidden(relayChallengePanelEl, !showChallenge);
      if (showChallenge) {
        if (relayChallengeUrlEl) {
          relayChallengeUrlEl.textContent = relayState.challengeUrl || "";
        }
        if (relayChallengeTokenEl) {
          relayChallengeTokenEl.textContent = relayState.challengeToken || "";
        }
        if (relayChallengeExpiryEl) {
          relayChallengeExpiryEl.textContent = formatExpiry(relayState.expiresAtMs);
        }
      } else {
        if (relayChallengeUrlEl) {
          relayChallengeUrlEl.textContent = "";
        }
        if (relayChallengeTokenEl) {
          relayChallengeTokenEl.textContent = "";
        }
      }

      if (relayVerifyBtn) {
        relayVerifyBtn.disabled = isVerifying || isReqChallenge;
        setAttr(relayVerifyBtn, "aria-busy", isVerifying ? "true" : false);
        relayVerifyBtn.textContent = isVerifying
          ? "Verifying…"
          : relayState.state === "error" && relayState.challengeToken
            ? "Retry Verification"
            : "2. Verify Domain Ownership";
      }

      const isVerified = relayState.state === "verified";
      setHidden(relayVerifiedPanelEl, !isVerified);
      if (isVerified && relayVerifiedSummaryEl) {
        relayVerifiedSummaryEl.textContent = `Domain ownership verified for ${relayState.host || relayState.targetUrl || "target host"} (${relayState.checkedUrl || relayState.challengeUrl || ""}).`;
      }

      if (relayState.state === "error") {
        setStatusMessage(
          relayStatusEl,
          relayState.errorMessage || "Relay verification failed.",
          "error",
        );
        const detailText = [relayState.errorCode, relayState.errorDetail]
          .filter((item) => typeof item === "string" && item.length > 0)
          .join(": ");
        setHidden(relayErrorDetailsEl, detailText.length === 0);
        if (relayErrorCodeEl) {
          relayErrorCodeEl.textContent = detailText;
        }
      } else if (isVerified) {
        setStatusMessage(relayStatusEl, "Official App Relay forwarding verified.", "ok");
        setHidden(relayErrorDetailsEl, true);
      } else if (relayState.state === "challengeReady") {
        setStatusMessage(
          relayStatusEl,
          "Challenge issued. Publish the token on your Gateway, then click Verify Domain Ownership.",
          "neutral",
        );
        setHidden(relayErrorDetailsEl, true);
      } else {
        setStatusMessage(relayStatusEl, "", "neutral");
        setHidden(relayErrorDetailsEl, true);
      }
    }

    function renderManifest() {
      setFlowState(manifestSection, manifestState.state);
      if (!manifestForm || !manifestHiddenInput || !manifestOutputEl) {
        return;
      }

      if (manifestState.state === "ready" && manifestState.manifest) {
        manifestForm.action = manifestState.action;
        manifestHiddenInput.value = JSON.stringify(manifestState.manifest);
        manifestOutputEl.textContent = JSON.stringify(manifestState.manifest, null, 2);
        if (manifestCopyBtn) {
          manifestCopyBtn.disabled = false;
        }
        setAttr(gatewayInput, "aria-invalid", false);
        setAttr(manifestAppNameInput, "aria-invalid", false);
        setAttr(manifestOrgInput, "aria-invalid", false);
        const targetDesc =
          manifestState.orgSlug.length > 0
            ? `organization "${manifestState.orgSlug}"`
            : "your personal GitHub account";
        setStatusMessage(
          manifestStatusEl,
          `Valid manifest ready for ${targetDesc} (9 read-only permissions, 14 webhook events, zero contents access).`,
          "ok",
        );
        return;
      }

      manifestForm.action = flows.GITHUB_PERSONAL_APPS_NEW;
      manifestHiddenInput.value = "";
      if (manifestCopyBtn) {
        manifestCopyBtn.disabled = true;
      }
      const previewName =
        manifestAppNameInput && manifestAppNameInput.value.trim().length > 0
          ? manifestAppNameInput.value.trim()
          : flows.DEFAULT_APP_NAME;
      manifestOutputEl.textContent = JSON.stringify(
        {
          name: previewName,
          url: "https://api.example.com",
          description: flows.MANIFEST_DESCRIPTION,
          public: false,
          redirect_url: "https://api.example.com/v1/auth/github/callback",
          hook_attributes: {
            url: "https://api.example.com/webhooks/github",
            active: true,
          },
          default_permissions: { ...flows.SOVEREIGN_APP_PERMISSIONS },
          default_events: [...flows.SOVEREIGN_APP_EVENTS],
        },
        null,
        2,
      );

      if (manifestState.state === "invalid") {
        setStatusMessage(
          manifestStatusEl,
          manifestState.errorMessage || "Fix the highlighted field.",
          "error",
        );
        if (modeState.state === "sovereign") {
          setAttr(
            gatewayInput,
            "aria-invalid",
            manifestState.invalidField === "gatewayUrl" ? "true" : false,
          );
        }
        setAttr(
          manifestAppNameInput,
          "aria-invalid",
          manifestState.invalidField === "appName" ? "true" : false,
        );
        setAttr(
          manifestOrgInput,
          "aria-invalid",
          manifestState.invalidField === "orgSlug" ? "true" : false,
        );
      } else {
        setStatusMessage(
          manifestStatusEl,
          manifestState.errorMessage || "Enter a bare HTTPS Gateway origin (e.g., https://api.example.com).",
          "neutral",
        );
        setAttr(manifestAppNameInput, "aria-invalid", false);
        setAttr(manifestOrgInput, "aria-invalid", false);
      }
    }

    function revalidateManifest(eventType, markDirty) {
      const next = flows.nextManifest(manifestState, {
        type: eventType,
        dirty: markDirty,
        gatewayUrl: gatewayInput ? gatewayInput.value : "",
        appName: manifestAppNameInput ? manifestAppNameInput.value : flows.DEFAULT_APP_NAME,
        orgSlug: manifestOrgInput ? manifestOrgInput.value : "",
      });
      if (next !== null) {
        manifestState = next;
      }
      renderManifest();
      return manifestState;
    }

    function focusInvalidManifestField() {
      if (manifestState.invalidField === "appName") {
        focusEl(manifestAppNameInput);
      } else if (manifestState.invalidField === "orgSlug") {
        focusEl(manifestOrgInput);
      } else {
        focusEl(gatewayInput);
      }
    }

    // Event bindings: mode & shared gateway
    for (const input of modeInputs) {
      input.addEventListener("change", () => {
        if (input.checked) {
          applyMode({ type: "SELECT_MODE", mode: input.value });
        }
      });
    }

    if (gatewayInput) {
      gatewayInput.addEventListener("input", () => {
        applyMode({ type: "INPUT_GATEWAY", value: gatewayInput.value });
        revalidateManifest("VALIDATE", modeState.state === "sovereign");
      });
    }

    if (stdinCheckbox) {
      stdinCheckbox.addEventListener("change", () => {
        applyMode({ type: "TOGGLE_STDIN", checked: Boolean(stdinCheckbox.checked) });
      });
    }

    if (typeof window.addEventListener === "function") {
      window.addEventListener("hashchange", () => {
        if (window.location && window.location.hash === "#sovereign-manifest") {
          applyMode({ type: "SELECT_MODE", mode: "sovereign" });
        }
      });
    }

    if (manifestJumpGatewayBtn) {
      manifestJumpGatewayBtn.addEventListener("click", () => {
        focusEl(gatewayInput);
      });
    }

    // Event bindings: OAuth popup & strict postMessage origin verification
    if (oauthSignInBtn) {
      oauthSignInBtn.addEventListener("click", () => {
        const ctx = flows.resolveModeContext(modeState);
        if (!ctx.liveApiOrigin) {
          applyMode({ type: "SUBMIT_VALIDATE" });
          applyAuth({
            type: "AUTH_FAILED",
            message: "Enter a valid bare HTTPS Gateway origin above before signing in.",
            code: "invalid_gateway_origin",
          });
          focusEl(gatewayInput);
          return;
        }
        const returnOrigin =
          typeof window.location === "object" && window.location && typeof window.location.origin === "string"
            ? window.location.origin
            : "https://waitforgit.dev";
        const startUrl = `${ctx.liveApiOrigin}/v1/auth/github/start?mode=popup&return_origin=${encodeURIComponent(returnOrigin)}`;
        if (typeof window.open !== "function") {
          applyAuth({
            type: "AUTH_FAILED",
            message: "Popup windows are unavailable in this browser context. Connect an existing wfg_ Machine Key instead.",
            code: "popup_unavailable",
          });
          return;
        }
        const popup = window.open(startUrl, "wfg-github-oauth", "popup=yes,width=620,height=720");
        if (!popup) {
          applyAuth({
            type: "AUTH_FAILED",
            message: "Sign-in popup was blocked by your browser. Allow popups for this site and retry.",
            code: "popup_blocked",
          });
          return;
        }
        clearOAuthPopupPollTimer();
        oauthPopup = popup;
        applyAuth({ type: "START_OAUTH", apiOrigin: ctx.liveApiOrigin });
        if (typeof window.setInterval === "function") {
          oauthPopupPollTimer = window.setInterval(() => {
            if (authState.state !== "awaitingPopup" || !oauthPopup) {
              clearOAuthPopupPollTimer();
              return;
            }
            let isClosed = false;
            try {
              isClosed = Boolean(oauthPopup.closed);
            } catch {
              isClosed = false;
            }
            if (isClosed) {
              clearOAuthPopupPollTimer();
              oauthPopup = null;
              applyAuth({ type: "CANCEL_OAUTH" });
            }
          }, 500);
        }
      });
    }

    if (oauthCancelBtn) {
      oauthCancelBtn.addEventListener("click", () => {
        clearOAuthPopupPollTimer();
        if (oauthPopup && typeof oauthPopup.close === "function") {
          try {
            oauthPopup.close();
          } catch {
            // Popup may already be closed.
          }
        }
        oauthPopup = null;
        applyAuth({ type: "CANCEL_OAUTH" });
      });
    }

    if (typeof window.addEventListener === "function") {
      window.addEventListener("pagehide", () => {
        clearSessionSecrets();
      });

      window.addEventListener("message", (event) => {
        if (authState.state !== "awaitingPopup" || !authState.apiOrigin) {
          return;
        }
        if (!oauthPopup || event.source !== oauthPopup) {
          return;
        }
        const valid = flows.isValidOAuthCompleteMessage(
          event.origin,
          authState.apiOrigin,
          event.data,
        );
        if (!valid) {
          return;
        }
        clearOAuthPopupPollTimer();
        authRequestSeq += 1;
        sessionSeq += 1;
        inMemoryMachineKey = valid.machineKey;
        if (manualKeyInput) {
          manualKeyInput.value = "";
        }
        if (manualKeyDisclosure) {
          manualKeyDisclosure.open = false;
        }
        if (oauthPopup && typeof oauthPopup.close === "function") {
          try {
            oauthPopup.close();
          } catch {
            // Popup may already be closed.
          }
        }
        oauthPopup = null;
        applyAuth({
          type: "OAUTH_COMPLETE",
          apiOrigin: authState.apiOrigin,
          ownerLogin: valid.ownerLogin,
          keyId: valid.keyId,
          keyPrefix: valid.keyPrefix,
          installations: valid.installations,
          repos: valid.repos,
        });
        announce("Signed in to wait-for-git.");
        fetchKeysInPlace();
      });
    }

    // Event bindings: manual Machine Key connect
    if (manualKeyInput) {
      manualKeyInput.addEventListener("input", () => {
        setAttr(manualKeyInput, "aria-invalid", false);
        setStatusMessage(manualKeyStatusEl, "", "neutral");
      });
    }

    if (manualKeyForm) {
      manualKeyForm.addEventListener("submit", (event) => {
        event.preventDefault();
        const ctx = flows.resolveModeContext(modeState);
        if (!ctx.liveApiOrigin) {
          applyMode({ type: "SUBMIT_VALIDATE" });
          setStatusMessage(
            manualKeyStatusEl,
            "Enter a valid bare HTTPS Gateway origin above first.",
            "error",
          );
          focusEl(gatewayInput);
          return;
        }
        const keyCheck = flows.validateMachineKeyInput(manualKeyInput ? manualKeyInput.value : "");
        if (!keyCheck.ok) {
          setAttr(manualKeyInput, "aria-invalid", "true");
          setStatusMessage(manualKeyStatusEl, keyCheck.error, "error");
          focusEl(manualKeyInput);
          return;
        }
        const apiOrigin = ctx.liveApiOrigin;
        const candidateKey = keyCheck.key;
        const nextVerify = flows.nextAuthSession(authState, {
          type: "SUBMIT_MANUAL_KEY",
          apiOrigin,
        });
        if (!nextVerify) {
          return;
        }
        const reqSeq = ++authRequestSeq;
        setAttr(manualKeyInput, "aria-invalid", false);
        setStatusMessage(manualKeyStatusEl, "Verifying Machine Key…", "neutral");
        authState = nextVerify;
        renderAuth();

        fetch(`${apiOrigin}/v1/keys`, {
          method: "GET",
          headers: {
            Authorization: `Bearer ${candidateKey}`,
          },
        })
          .then((response) => parseJsonSafe(response).then((data) => ({ response, data })))
          .then(({ response, data }) => {
            if (reqSeq !== authRequestSeq || authState.state !== "verifyingManualKey") {
              return;
            }
            if (!response.ok) {
              const info = extractErrorInfo(
                data,
                response.status,
                "Could not verify Machine Key",
              );
              setAttr(manualKeyInput, "aria-invalid", "true");
              setStatusMessage(manualKeyStatusEl, info.message, "error");
              applyAuth({
                type: "AUTH_FAILED",
                message: info.message,
                code: info.code,
              });
              focusEl(manualKeyInput);
              return;
            }
            const list =
              isPlainObject(data) && Array.isArray(data.keys)
                ? data.keys.filter(isPlainObject)
                : [];
            const prefix = candidateKey.slice(0, 10);
            const activeMatches = list.filter(
              (entry) =>
                typeof entry.prefix === "string" &&
                candidateKey.startsWith(entry.prefix) &&
                !entry.revoked,
            );
            const matched = activeMatches.length === 1 ? activeMatches[0] : null;
            const first = matched || list[0] || null;
            sessionSeq += 1;
            keysFetchSeq += 1;
            inMemoryMachineKey = candidateKey;
            keysData = list;
            if (manualKeyInput) {
              manualKeyInput.value = "";
            }
            if (manualKeyDisclosure) {
              manualKeyDisclosure.open = false;
            }
            setStatusMessage(manualKeyStatusEl, "", "neutral");
            applyAuth({
              type: "MANUAL_KEY_VERIFIED",
              apiOrigin,
              ownerLogin: first && typeof first.ownerLogin === "string" ? first.ownerLogin : null,
              keyId: matched && typeof matched.id === "string" ? matched.id : null,
              keyPrefix: matched && typeof matched.prefix === "string" ? matched.prefix : prefix,
              installations:
                first && Array.isArray(first.allowedInstallations)
                  ? first.allowedInstallations
                  : [],
              repos: first && Array.isArray(first.allowedRepos) ? first.allowedRepos : [],
            });
            setStatusMessage(
              keysListStatusEl,
              `Loaded ${list.length} Machine Key${list.length === 1 ? "" : "s"}.`,
              "neutral",
            );
            announce("Machine Key verified.");
          })
          .catch(() => {
            if (reqSeq !== authRequestSeq || authState.state !== "verifyingManualKey") {
              return;
            }
            setAttr(manualKeyInput, "aria-invalid", "true");
            setStatusMessage(
              manualKeyStatusEl,
              "Network error while verifying Machine Key.",
              "error",
            );
            applyAuth({
              type: "AUTH_FAILED",
              message: "Network error while verifying Machine Key.",
              code: "network_error",
            });
            focusEl(manualKeyInput);
          });
      });
    }

    if (keysRefreshBtn) {
      keysRefreshBtn.addEventListener("click", () => {
        fetchKeysInPlace();
      });
    }

    if (authDisconnectBtn) {
      authDisconnectBtn.addEventListener("click", () => {
        clearSessionSecrets({ type: "DISCONNECT" });
        announce("Disconnected. In-memory Machine Key cleared.");
      });
    }

    if (authFeedbackDismissBtn) {
      authFeedbackDismissBtn.addEventListener("click", () => {
        applyAuth({ type: "RESET" });
      });
    }

    // Event bindings: Mint narrowed Machine Key
    for (const field of [mintLabelInput, mintReposInput, mintInstallsInput]) {
      if (field) {
        field.addEventListener("input", () => {
          if (keyMintState.state === "revealed") {
            if (mintRevealTokenEl) {
              mintRevealTokenEl.textContent = "";
            }
            applyKeyMint({ type: "EDIT" });
          } else if (keyMintState.state === "invalid" || keyMintState.state === "error") {
            applyKeyMint({ type: "EDIT" });
          }
        });
      }
    }

    if (mintKeyForm) {
      mintKeyForm.addEventListener("submit", (event) => {
        event.preventDefault();
        if (authState.state !== "connected" || !inMemoryMachineKey || !authState.apiOrigin) {
          setStatusMessage(mintStatusEl, "Sign in before minting a Machine Key.", "error");
          focusEl(oauthSignInBtn);
          return;
        }
        if (keyMintState.state === "submitting") {
          return;
        }
        if (keyMintState.state === "revealed") {
          if (mintRevealTokenEl) {
            mintRevealTokenEl.textContent = "";
          }
          applyKeyMint({ type: "EDIT" });
        }
        const check = flows.validateMintKeyInput({
          label: mintLabelInput ? mintLabelInput.value : "",
          reposText: mintReposInput ? mintReposInput.value : "",
          installationsText: mintInstallsInput ? mintInstallsInput.value : "",
        });
        if (!check.ok) {
          applyKeyMint({
            type: "VALIDATION_FAILED",
            field: check.field,
            message: check.error,
          });
          if (check.field === "repos") {
            focusEl(mintReposInput);
          } else if (check.field === "installations") {
            focusEl(mintInstallsInput);
          } else {
            focusEl(mintLabelInput);
          }
          return;
        }

        const nextSubmit = flows.nextKeyMint(keyMintState, { type: "SUBMIT" });
        if (!nextSubmit) {
          return;
        }
        const apiOrigin = authState.apiOrigin;
        const bearer = inMemoryMachineKey;
        const reqSeq = ++mintRequestSeq;
        keyMintState = nextSubmit;
        renderKeyMint();
        fetch(`${apiOrigin}/v1/keys`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${bearer}`,
          },
          body: JSON.stringify(check.payload),
        })
          .then((response) => parseJsonSafe(response).then((data) => ({ response, data })))
          .then(({ response, data }) => {
            if (reqSeq !== mintRequestSeq || authState.state !== "connected" || inMemoryMachineKey !== bearer) {
              return;
            }
            if (response.status === 401) {
              clearSessionSecrets({ type: "SESSION_REVOKED" });
              return;
            }
            if (!response.ok || !isPlainObject(data) || typeof data.token !== "string") {
              const info = extractErrorInfo(data, response.status, "Could not mint Machine Key");
              applyKeyMint({
                type: "MINT_FAILED",
                message: info.message,
                code: info.code,
              });
              return;
            }
            const mintedRecord = isPlainObject(data.key) ? data.key : null;
            if (mintRevealTokenEl) {
              mintRevealTokenEl.textContent = data.token;
            }
            if (mintLabelInput) {
              mintLabelInput.value = "";
            }
            if (mintReposInput) {
              mintReposInput.value = "";
            }
            if (mintInstallsInput) {
              mintInstallsInput.value = "";
            }
            applyKeyMint({
              type: "MINT_SUCCEEDED",
              prefix: mintedRecord && typeof mintedRecord.prefix === "string" ? mintedRecord.prefix : data.token.slice(0, 10),
              label: mintedRecord && typeof mintedRecord.label === "string" ? mintedRecord.label : check.payload.label,
            });
            announce("New Machine Key minted. Copy it now before dismissing.");
            fetchKeysInPlace();
          })
          .catch(() => {
            if (reqSeq !== mintRequestSeq || authState.state !== "connected" || inMemoryMachineKey !== bearer) {
              return;
            }
            applyKeyMint({
              type: "MINT_FAILED",
              message: "Network error while minting Machine Key.",
              code: "network_error",
            });
          });
      });
    }

    if (mintRevealDismissBtn) {
      mintRevealDismissBtn.addEventListener("click", () => {
        if (mintRevealTokenEl) {
          mintRevealTokenEl.textContent = "";
        }
        applyKeyMint({ type: "DISMISS_REVEAL" });
        focusEl(mintLabelInput);
      });
    }

    // Event bindings: Official App Relay 2-phase verification
    for (const field of [relayScopeRepoInput, relayScopeInstallInput]) {
      if (field) {
        field.addEventListener("input", () => {
          setAttr(field, "aria-invalid", false);
        });
      }
    }

    if (relayForm) {
      relayForm.addEventListener("submit", (event) => {
        event.preventDefault();
        const ctx = flows.resolveModeContext(modeState);
        if (!ctx.relayTargetUrl) {
          applyMode({ type: "SUBMIT_VALIDATE" });
          setStatusMessage(
            relayStatusEl,
            "Enter a public bare HTTPS Gateway origin above before requesting a challenge.",
            "error",
          );
          focusEl(gatewayInput);
          return;
        }
        if (authState.state !== "connected" || !inMemoryMachineKey || !authState.apiOrigin) {
          setStatusMessage(
            relayStatusEl,
            "Sign in with GitHub or connect a wfg_ Machine Key above before verifying a domain.",
            "error",
          );
          focusEl(oauthSignInBtn);
          return;
        }
        if (authState.apiOrigin !== flows.DEFAULT_HOSTED_ORIGIN) {
          setStatusMessage(
            relayStatusEl,
            `Official App Relay verification requires a session on ${flows.DEFAULT_HOSTED_ORIGIN}. Disconnect and sign in under Official App Relay mode.`,
            "error",
          );
          focusEl(authDisconnectBtn);
          return;
        }

        const targetUrl = ctx.relayTargetUrl;
        const nextReq = flows.nextRelayVerify(relayState, {
          type: "REQUEST_CHALLENGE",
          targetUrl,
        });
        if (!nextReq) {
          return;
        }
        const apiOrigin = flows.DEFAULT_HOSTED_ORIGIN;
        const bearer = inMemoryMachineKey;
        const reqSeq = ++relayRequestSeq;
        relayState = nextReq;
        renderRelay();

        fetch(`${apiOrigin}/v1/relay/verify`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${bearer}`,
          },
          body: JSON.stringify({
            action: "challenge",
            targetUrl,
          }),
        })
          .then((response) => parseJsonSafe(response).then((data) => ({ response, data })))
          .then(({ response, data }) => {
            if (reqSeq !== relayRequestSeq || authState.state !== "connected" || inMemoryMachineKey !== bearer) {
              return;
            }
            if (response.status === 401) {
              clearSessionSecrets({ type: "SESSION_REVOKED" });
              return;
            }
            if (
              !response.ok ||
              !isPlainObject(data) ||
              typeof data.challengeToken !== "string" ||
              typeof data.challengeUrl !== "string"
            ) {
              const info = extractErrorInfo(data, response.status, "Could not issue challenge token");
              applyRelay({
                type: "FAILED",
                message: info.message,
                code: info.code,
                detail: info.detail,
              });
              return;
            }
            applyRelay({
              type: "CHALLENGE_ISSUED",
              challengeToken: data.challengeToken,
              challengeUrl: data.challengeUrl,
              host: typeof data.host === "string" ? data.host : null,
              expiresAtMs: typeof data.expiresAtMs === "number" ? data.expiresAtMs : null,
            });
            announce("Challenge token issued.");
          })
          .catch(() => {
            if (reqSeq !== relayRequestSeq || authState.state !== "connected" || inMemoryMachineKey !== bearer) {
              return;
            }
            applyRelay({
              type: "FAILED",
              message: "Network error while requesting challenge token.",
              code: "network_error",
            });
          });
      });
    }

    if (relayVerifyBtn) {
      relayVerifyBtn.addEventListener("click", () => {
        if (authState.state !== "connected" || !inMemoryMachineKey || !authState.apiOrigin) {
          setStatusMessage(relayStatusEl, "Sign in before verifying domain ownership.", "error");
          focusEl(oauthSignInBtn);
          return;
        }
        if (authState.apiOrigin !== flows.DEFAULT_HOSTED_ORIGIN) {
          setStatusMessage(
            relayStatusEl,
            `Official App Relay verification requires a session on ${flows.DEFAULT_HOSTED_ORIGIN}. Disconnect and sign in under Official App Relay mode.`,
            "error",
          );
          focusEl(authDisconnectBtn);
          return;
        }
        const scopeCheck = flows.validateRelayScopeInput({
          repo: relayScopeRepoInput ? relayScopeRepoInput.value : "",
          installationId: relayScopeInstallInput ? relayScopeInstallInput.value : "",
        });
        if (!scopeCheck.ok) {
          if (scopeCheck.field === "repo") {
            setAttr(relayScopeRepoInput, "aria-invalid", "true");
            focusEl(relayScopeRepoInput);
          } else {
            setAttr(relayScopeInstallInput, "aria-invalid", "true");
            focusEl(relayScopeInstallInput);
          }
          setStatusMessage(relayStatusEl, scopeCheck.error, "error");
          return;
        }

        const targetUrl = relayState.targetUrl || flows.resolveModeContext(modeState).relayTargetUrl;
        if (!targetUrl) {
          focusEl(gatewayInput);
          return;
        }
        const nextVerify = flows.nextRelayVerify(relayState, { type: "START_VERIFY" });
        if (!nextVerify) {
          return;
        }
        const apiOrigin = flows.DEFAULT_HOSTED_ORIGIN;
        const bearer = inMemoryMachineKey;
        const reqSeq = ++relayRequestSeq;
        relayState = nextVerify;
        renderRelay();

        fetch(`${apiOrigin}/v1/relay/verify`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${bearer}`,
          },
          body: JSON.stringify({
            action: "verify",
            targetUrl,
            ...scopeCheck.scope,
          }),
        })
          .then((response) => parseJsonSafe(response).then((data) => ({ response, data })))
          .then(({ response, data }) => {
            if (reqSeq !== relayRequestSeq || authState.state !== "connected" || inMemoryMachineKey !== bearer) {
              return;
            }
            if (response.status === 401) {
              clearSessionSecrets({ type: "SESSION_REVOKED" });
              return;
            }
            if (!response.ok || !isPlainObject(data) || data.verified !== true) {
              const info = extractErrorInfo(data, response.status, "Domain verification failed");
              applyRelay({
                type: "FAILED",
                message: info.message,
                code: info.code,
                detail: info.detail,
              });
              return;
            }
            applyRelay({
              type: "VERIFIED",
              host: typeof data.host === "string" ? data.host : relayState.host,
              checkedUrl:
                typeof data.checkedUrl === "string" ? data.checkedUrl : relayState.challengeUrl,
            });
            announce("Domain ownership verified.");
          })
          .catch(() => {
            if (reqSeq !== relayRequestSeq || authState.state !== "connected" || inMemoryMachineKey !== bearer) {
              return;
            }
            applyRelay({
              type: "FAILED",
              message: "Network error while verifying domain ownership.",
              code: "network_error",
            });
          });
      });
    }

    if (relayResetBtn) {
      relayResetBtn.addEventListener("click", () => {
        relayRequestSeq += 1;
        applyRelay({ type: "RESET" });
      });
    }

    if (relayAgainBtn) {
      relayAgainBtn.addEventListener("click", () => {
        relayRequestSeq += 1;
        applyRelay({ type: "RESET" });
        focusEl(gatewayInput);
      });
    }

    // Event bindings: 2-click Sovereign App Manifest generator
    if (manifestAppNameInput) {
      manifestAppNameInput.addEventListener("input", () => {
        revalidateManifest("VALIDATE", true);
      });
    }

    if (manifestOrgInput) {
      manifestOrgInput.addEventListener("input", () => {
        revalidateManifest("VALIDATE", true);
      });
    }

    if (manifestForm) {
      manifestForm.addEventListener("submit", (event) => {
        const result = revalidateManifest("SUBMIT_INVALID", true);
        if (result.state !== "ready") {
          event.preventDefault();
          applyMode({ type: "SUBMIT_VALIDATE" });
          focusInvalidManifestField();
          return;
        }
        const okNext = flows.nextManifest(manifestState, { type: "SUBMIT_VALID" });
        if (okNext) {
          manifestState = okNext;
        }
      });
    }

    // Fixed-width Copy buttons
    wireCopyButton(setupCopyBtn, () => (setupOutputEl ? setupOutputEl.textContent || "" : ""), "Copy Commands");
    wireCopyButton(
      manifestCopyBtn,
      () => (manifestOutputEl ? manifestOutputEl.textContent || "" : ""),
      "Copy Manifest JSON",
    );
    wireCopyButton(
      mintRevealCopyBtn,
      () => (mintRevealTokenEl ? mintRevealTokenEl.textContent || "" : ""),
      "Copy",
    );
    wireCopyButton(
      relayChallengeCopyBtn,
      () => (relayChallengeTokenEl ? relayChallengeTokenEl.textContent || "" : ""),
      "Copy",
    );

    // Initial pristine render
    renderMode();
    renderAuth();
    renderKeys();
    renderKeyMint();
    renderRelay();
    revalidateManifest("VALIDATE", false);
  }

  document.addEventListener("DOMContentLoaded", initConsole);
})();
