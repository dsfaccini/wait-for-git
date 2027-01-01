# UI States

Explicit UI state machines for the `wait-for-git` (`wfg`) web console (`site/public/console/`). Pure transition tables and `next(state, event)` reducers live in `site/public/console/ui-flows.js` and are wired to DOM `data-flow` and `data-state` attributes by `site/public/console/console.js`.

## Core Invariants

- **R1. One state, one view.** Every flow renders only the controls legal for its current state. Dead or disabled preview mockups are forbidden.
- **R2. Illegal transitions are rejected.** `next(state, event)` validates every `(state, event)` pair against its frozen transition table and returns `null` (keeping current state unchanged) on illegal moves.
- **R3. Zero persistent secret storage.** Raw `wfg_` Machine Keys received via Web OAuth `postMessage` or manual paste live strictly in JS closure memory—never in `localStorage`, `sessionStorage`, cookies, DOM `data-*` attributes, or URL query/hash strings. A `pagehide` listener invokes `clearSessionSecrets()` to scrub in-memory secrets, cancel timers, and wipe rendered token/challenge URL and token nodes before BFCache persistence.
- **R4. Strict `postMessage` origin and source pinning.** The console accepts `wfg:oauth-complete` messages only when `event.source === oauthPopup` and `event.origin === expectedGatewayOrigin` (exact match). Messages from any other window or origin are dropped silently. A 500 ms popup-close poll disarms `awaitingPopup` back to `signedOut` (`CANCEL_OAUTH`) if the user closes the popup manually.
- **R5. Pristine-first validation and focus recovery.** Forms start pristine with zero red `.validation-error` banners. On validation failure, all entered field values are preserved and focus moves to the first invalid control.
- **R6. Destructive revocation uses a 5-second inline Undo window.** Revoking a `wfg_` Machine Key enters a 5-second `pendingUndo` countdown inline without shifting sibling rows, warning that active `wfg` WebSocket waiters disconnect immediately (`1008 key_revoked`). Clicking `Undo` cancels the timer with zero API call; letting the countdown finish commits `DELETE /v1/keys` and refreshes the list in place.
- **R7. Refresh in place and zero unchecked DOM writes.** Returning or refreshing never blanks existing Machine Keys with a loading placeholder; rows update in place once server data arrives. All dynamic DOM nodes are built with `document.createElement` and `textContent` through a `null`-filtering helper—zero `innerHTML`.

---

## 1. `modeFlow` — Deployment Mode & Shared Gateway Origin (`data-flow="mode"`)

One shared deployment-mode selector and one shared Gateway origin input drive CLI setup commands, live API origin resolution, Official App Relay targeting, and the 2-click Sovereign App Manifest without re-typing the Gateway URL.

```mermaid
stateDiagram-v2
  [*] --> hosted
  hosted --> relay: SELECT_MODE(relay)
  hosted --> sovereign: SELECT_MODE(sovereign)
  relay --> hosted: SELECT_MODE(hosted)
  relay --> sovereign: SELECT_MODE(sovereign)
  sovereign --> hosted: SELECT_MODE(hosted)
  sovereign --> relay: SELECT_MODE(relay)
  hosted --> hosted: SELECT_MODE(hosted) / INPUT_GATEWAY / TOGGLE_STDIN / SUBMIT_VALIDATE
  relay --> relay: SELECT_MODE(relay) / INPUT_GATEWAY / TOGGLE_STDIN / SUBMIT_VALIDATE
  sovereign --> sovereign: SELECT_MODE(sovereign) / INPUT_GATEWAY / TOGGLE_STDIN / SUBMIT_VALIDATE
```

| State | Shared Gateway Input Role | Live API Origin | Mode-Specific Panel |
|---|---|---|---|
| `hosted` | Optional origin override (defaults to `https://api.waitforgit.dev`; loopback/custom port is CLI-preview only) | Bare HTTPS override if entered, `https://api.waitforgit.dev` when blank (`null` for loopback or custom-port CLI previews) | None (Hosted onboarding + live keys) |
| `relay` | Required self-hosted Gateway origin (target for Official App Relay; loopback allowed for CLI preview only) | `https://api.waitforgit.dev` (Official Gateway running `/v1/relay/verify`) | `#relay-verify` (2-phase domain verification) |
| `sovereign` | Required bare HTTPS self-hosted Gateway origin (`--own-app`) | Entered bare HTTPS origin (when valid) | `#sovereign-manifest` (2-click GitHub App Manifest) |

Deep-linking to `/console/#sovereign-manifest` selects `sovereign` automatically on load and `hashchange`.

---

## 2. `authSessionFlow` — Live Gateway Session (`data-flow="auth-session"`)

Manages in-memory authentication against the active Gateway origin via GitHub Web OAuth popup (`GET /v1/auth/github/start?mode=popup&return_origin=...`) or manual paste of an existing `wfg_` Machine Key (`GET /v1/keys`).

```mermaid
stateDiagram-v2
  [*] --> signedOut
  signedOut --> awaitingPopup: START_OAUTH
  signedOut --> verifyingManualKey: SUBMIT_MANUAL_KEY
  signedOut --> error: AUTH_FAILED
  awaitingPopup --> connected: OAUTH_COMPLETE
  awaitingPopup --> signedOut: CANCEL_OAUTH
  awaitingPopup --> error: AUTH_FAILED
  verifyingManualKey --> connected: MANUAL_KEY_VERIFIED
  verifyingManualKey --> error: AUTH_FAILED
  connected --> connected: UPDATE_METADATA
  connected --> signedOut: DISCONNECT / SESSION_REVOKED
  error --> awaitingPopup: START_OAUTH
  error --> verifyingManualKey: SUBMIT_MANUAL_KEY
  error --> error: AUTH_FAILED
  error --> signedOut: RESET
```

| State | Screen | Legal Controls |
|---|---|---|
| `signedOut` | Primary `Sign in with GitHub` action + collapsed `Connect existing wfg_ Machine Key` disclosure | `Sign in with GitHub`, manual key form |
| `awaitingPopup` | Status notice naming target Gateway origin and waiting for popup completion | `Cancel` |
| `verifyingManualKey` | Submit button disabled (`aria-busy="true"`), verifying key with `GET /v1/keys` | None (pending read) |
| `connected` | Session bar (`@ownerLogin`, key prefix, connected Gateway origin) + live Machine Keys panel + Mint form + Relay Verify action | `Refresh Keys`, `Disconnect`, key & relay flows |
| `error` | Inline danger notice with recovery action and optional error code under `Error details` | `Sign in with GitHub`, manual key form, `Dismiss` |

---

## 3. `keyMintFlow` — Mint Narrowed Machine Key (`data-flow="key-mint"`)

Creates a scoped sub-key via `POST /v1/keys` (`{ label, repos?, installationIds? }`) while preserving caller scope constraints (`isKeyScopeSubset`).

```mermaid
stateDiagram-v2
  [*] --> idle
  idle --> invalid: VALIDATION_FAILED
  idle --> submitting: SUBMIT
  invalid --> idle: EDIT
  invalid --> invalid: VALIDATION_FAILED
  invalid --> submitting: SUBMIT
  submitting --> revealed: MINT_SUCCEEDED
  submitting --> error: MINT_FAILED
  revealed --> idle: DISMISS_REVEAL / EDIT
  error --> idle: EDIT
  error --> invalid: VALIDATION_FAILED
  error --> submitting: SUBMIT
  idle --> idle: EDIT / RESET
  invalid --> idle: RESET
  submitting --> idle: RESET
  revealed --> idle: RESET
  error --> idle: RESET
```

| State | Screen | Behavior |
|---|---|---|
| `idle` | Pristine mint form (`label`, optional `repos`, optional `installationIds`) | Zero red errors; omits empty optional fields on submit |
| `invalid` | Inline danger notice + field values preserved | Moves focus to first invalid field (`label`, `repos`, or `installationIds`) |
| `submitting` | Mint button disabled (`aria-busy="true"`) | Sends `POST /v1/keys` with `Authorization: Bearer <in-memory key>` |
| `revealed` | Signal Amber-Ink `.code-frame` with one-time raw `wfg_...` token, fixed-width `Copy`, `scro` vault note, `Done — hide key` | Clearing removes the raw token from DOM and state immediately |
| `error` | Inline danger notice with server error code under `Error details`; all form inputs preserved | Retry via `Mint Machine Key` |

---

## 4. `keyRevokeFlow` — 5-Second Delayed-Commit Revocation (`data-flow="key-revoke"`)

Tracked independently per Machine Key ID so revoking one key never blocks or shifts sibling rows.

```mermaid
stateDiagram-v2
  [*] --> idle
  idle --> pendingUndo: REQUEST_REVOKE
  pendingUndo --> pendingUndo: TICK (secondsLeft > 1)
  pendingUndo --> revoking: TICK (secondsLeft == 1) / COMMIT_NOW
  pendingUndo --> idle: UNDO
  revoking --> revoked: REVOKE_SUCCEEDED
  revoking --> error: REVOKE_FAILED
  error --> pendingUndo: REQUEST_REVOKE
  error --> idle: DISMISS
  pendingUndo --> idle: RESET
  revoking --> idle: RESET
  revoked --> idle: RESET
  error --> idle: RESET
```

| State | Row Presentation | Side Effects |
|---|---|---|
| `idle` | Active status pill + `Revoke` button | None |
| `pendingUndo` | Inline warning `"Revoking in Ns — active wfg waiters disconnect (1008 key_revoked)."` + `Undo` button | 1-second interval timer; `Undo` clears timer with zero network calls |
| `revoking` | `"Revoking…"` status (`aria-busy="true"`) | Sends `DELETE /v1/keys` with `{ id }` |
| `revoked` | Row transitions cleanly in place to `Revoked` status pill (honoring `prefers-reduced-motion`); keys already revoked on the server render with `data-key-revoked="true"` while keeping `data-state="idle"` | Triggers in-place `GET /v1/keys` confirmation; disconnects session if revoked key was active session key |
| `error` | Inline row error + `Retry` and `Dismiss` buttons | Preserves row without losing table context |

---

## 5. `relayVerifyFlow` — Official App Relay 2-Phase Verification (`data-flow="relay-verify"`)

Drives `POST https://api.waitforgit.dev/v1/relay/verify` Phase 1 (`action: "challenge"`) and Phase 2 (`action: "verify"`) for the self-hosted Gateway origin entered in `modeFlow`.

```mermaid
stateDiagram-v2
  [*] --> idle
  idle --> requestingChallenge: REQUEST_CHALLENGE
  requestingChallenge --> challengeReady: CHALLENGE_ISSUED
  requestingChallenge --> error: FAILED
  requestingChallenge --> idle: RESET
  challengeReady --> requestingChallenge: REQUEST_CHALLENGE
  challengeReady --> verifying: START_VERIFY
  verifying --> verified: VERIFIED
  verifying --> error: FAILED
  verifying --> idle: RESET
  error --> requestingChallenge: REQUEST_CHALLENGE
  error --> verifying: START_VERIFY (when challenge exists)
  error --> idle: RESET
  challengeReady --> idle: RESET
  verified --> requestingChallenge: REQUEST_CHALLENGE
  verified --> idle: RESET
```

| State | Screen | Behavior |
|---|---|---|
| `idle` | Target origin summary + optional `repo` / `installationId` scope fields + `1. Request Challenge Token` | Prompts sign-in (or hosted-session reconnect) on submit when `authSessionFlow !== connected` or connected to a non-hosted Gateway origin |
| `requestingChallenge` | Step 1 button disabled (`aria-busy="true"`) | Sends `{ action: "challenge", targetUrl }` |
| `challengeReady` | Authoritative `challengeUrl` (`/.well-known/wfg-challenge`) + copyable `challengeToken` `.code-frame` + expiry + `2. Verify Domain Ownership` | Lets operator publish token on self-hosted Gateway before Phase 2 |
| `verifying` | Step 2 button disabled (`aria-busy="true"`) | Sends `{ action: "verify", targetUrl, repo?, installationId? }` |
| `verified` | `ok` banner showing verified `host` and `checkedUrl` | Confirms Official App Relay forwarding is active |
| `error` | Inline danger notice + `Error details` code/detail; preserves active challenge when Phase 2 fails | Allows immediate `Retry Verification` or `Request New Challenge` |

---

## 6. `manifestFlow` — 2-Click Sovereign App Manifest (`data-flow="manifest"`)

Builds the 9 read-only permission, 14 webhook event (`public: false`, zero `contents` access) GitHub App Manifest JSON from the shared Gateway origin, App display name, and optional GitHub Organization slug.

```mermaid
stateDiagram-v2
  [*] --> pristine
  pristine --> pristine: VALIDATE (pristine & invalid)
  pristine --> ready: VALIDATE (valid)
  pristine --> invalid: VALIDATE (dirty & invalid) / SUBMIT_INVALID
  invalid --> ready: VALIDATE (valid)
  invalid --> invalid: VALIDATE (invalid) / SUBMIT_INVALID
  ready --> invalid: VALIDATE (invalid) / SUBMIT_INVALID
  ready --> ready: VALIDATE (valid) / SUBMIT_VALID
```

| State | Screen | Behavior |
|---|---|---|
| `pristine` | Neutral guidance note, example JSON preview, `Copy Manifest JSON` disabled; `Create Sovereign App on GitHub` stays enabled so invalid submit validates and focuses `#console-gateway-url` | Zero red validation errors on cold load |
| `invalid` | Red `.validation-error` banner identifying the first invalid field | Preserves all entered values; invalid submit focuses first invalid input |
| `ready` | Green `.validation-ok` banner, exact pretty JSON preview, hidden `manifest` input populated, form `action` set to personal or org GitHub URL | Submit & Copy enabled |
