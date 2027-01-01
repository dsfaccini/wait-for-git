# wait-for-git (`wfg`) Design System

Current-state UI and UX specification for web surfaces in `wait-for-git` (`site/public/` and browser-facing Gateway screens). Machine-readable semantic tokens live in `docs/design/tokens.json` and are enforced by `scripts/check-ui-static.mjs`; runtime browser accessibility, touch-target, overflow, and computed `theme-color` checks live in `scripts/browser-a11y-checks.mjs` and `site/browser/verify.mjs`.

Security invariants (`AGENTS.md`, `DECISIONS.md` C3, C6, C7, C8, C9) and strict Content Security Policy (`default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self' https:; form-action https://github.com; base-uri 'self'; frame-ancestors 'none'` on static `site/public/` pages; per-request CSP nonces on Gateway `renderSignalPage` responses) always outrank visual polish.

## Brand Identity: Signal Amber-Ink

`wait-for-git` uses the **Signal Amber-Ink** palette across light and dark modes:

- **Warm stone-paper light canvas** (`#f7f6f3`) with crisp `#ffffff` hairline cards and burnt-amber signal accent (`#9a4d06`, `6.11:1` on `#ffffff`).
- **Rich ink dark canvas** (`#0d0e11`) with `#15171c` hairline cards and luminous amber signal accent (`#f0b35a`, `9.65:1` on `#15171c`, `#181004` on-accent text at `10.14:1`).
- **Semantic separation for warnings**: Because the brand accent is warm amber, semantic `warn` states (`BLOCKED`, `TIMEOUT`, Quiet Hours, preview notices) use distinct gold-ochre tokens (`--warn-fg`, `--warn-border`, `--warn-surface`) paired with explicit status labels or inline icons—never relying on hue alone to distinguish brand accent from caution states.
- **Semantic `ok` and `danger`**: Green (`--ok-*`) marks `MATCH` / valid states; crimson (`--danger-*`) marks `NEGATIVE_VERDICT`, `UNAVAILABLE`, validation errors, and destructive actions.
- **Verified WCAG 2.2 AA contrast**: Every text/surface pair meets `>= 4.5:1` (body text `>= 7:1`) and every interactive control border (`--control-border`, `--ok-border`, `--warn-border`, `--danger-border`) meets `>= 3:1` non-text contrast in both light and dark modes.

## Named Rules

- **The Single-Token-Block Rule.** Both `site/public/styles.css` and `gateway/src/html/signal-page.ts` (`SIGNAL_STYLES`) define exactly one top-level light `:root` block and one `@media (prefers-color-scheme: dark)` `:root` block matching `docs/design/tokens.json`. Zero raw hex, `rgb()`, `hsl()`, `oklch()`, or `oklab()` color literals appear outside those two blocks.
- **The No-Colored-Card-Edge Rule.** Never put a one-sided thick colored accent border (`border-top`, `border-left`, `border-right`, or `border-bottom` >= `2px`) on any rounded card or callout. Use a uniform `1px` semantic border (`--card-edge`, `--accent`, `--warn-border`, `--ok-border`, `--danger-border`), a subtle tinted surface, and explicit text labels instead.
- **The 3:1 Control-Border Rule.** Interactive controls (buttons, inputs, selects, textareas) use `--control-border` (`>= 3:1` non-text contrast against both `--bg` and `--surface` in light and dark modes). Passive cards and table dividers use `--card-edge`.
- **The px-Floored Touch Target Rule.** Phone interactive targets in `site/public/` enforce `max(44px, 2.75rem)` height and width (relaxing to `36px` only inside `@media (pointer: fine) and (min-width: 48rem)`), preventing small targets on narrow viewports; Gateway `renderSignalPage` `.btn` targets enforce `44px` minimum height and width across all viewports. Inline hyperlinks inside running prose paragraphs and list sentences follow WCAG 2.2 AA 2.5.8's inline exception; standalone navigation, header, footer, doc-nav, recovery links, summaries, buttons, and form controls always meet the `44px` floor.
- **The 16px Input Floor Rule.** Every visible `<input>`, `<select>`, and `<textarea>` enforces `font-size: max(16px, 1rem)` so iOS Safari never auto-zooms on focus.
- **The Scrim-Over-Blur Rule.** Overlays and modal backdrops use `--scrim` (`rgb(0 0 0 / 38%)` light, `rgb(0 0 0 / 68%)` dark) and never `backdrop-filter: blur()`.
- **The Zero-Runtime-Dependency & Strict CSP Rule.** All public pages load zero external webfonts, zero third-party scripts, zero `style=""` attributes, and zero `on*=` handlers. Static pages under `site/public/` also forbid inline `<style>` and inline executable `<script>` blocks (validated `<script type="application/ld+json">` is permitted). Ephemeral Gateway pages rendered by `gateway/src/html/signal-page.ts` use per-request CSP nonces (`default-src 'none'; style-src 'nonce-…'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'`), emitting `script-src 'nonce-…'` only when a script or JSON data block is rendered (scriptless pages such as `gateway/src/admin.ts` omit `script-src`) and adding `connect-src https://api.github.com` only on the Sovereign App manifest conversion page.
- **The Browser Craft Rule.** Every HTML page (`site/public/` and Gateway `renderSignalPage`) declares:
  - `viewport-fit=cover` with no `user-scalable=no` or `maximum-scale=1` zoom lock.
  - `<meta name="color-scheme" content="light dark">` and dual `<meta name="theme-color">` tags matching `tokens.light.bg` and `tokens.dark.bg`.
  - `min-height: 100dvh` (never `100vh`), explicit property transitions (never `transition: all`), and `@media (prefers-reduced-motion: reduce)`.
  - Static `site/public/` pages additionally include a fixed `.top-edge` status-bar strip (`z-index: var(--z-top-edge)`) matching `<meta name="theme-color">`, `.skip-link` (`z-index: var(--z-skip)`) targeting `<main id="main" tabindex="-1">`, `touch-action: manipulation`, `font-variant-numeric: tabular-nums` on codes/tables/cursors, `text-wrap: balance` on headings, `overflow-wrap: break-word` on prose/inline code (with unbroken tokens inside horizontally scrollable `.table-wrap` containers) for `320px` overflow safety, `::selection`, `caret-color`, `scroll-padding-top`, and dark-calibrated `<option>` styling.
  - Ephemeral Gateway `renderSignalPage` pages render `<main class="shell">` and attach `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`, `X-Robots-Tag: noindex, nofollow`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`, and `Cross-Origin-Resource-Policy: same-origin` (leaving `Cross-Origin-Opener-Policy` unset by default so OAuth popup callbacks can call `window.opener.postMessage`, while `gateway/src/admin.ts` opts into `Cross-Origin-Opener-Policy: same-origin` via `extraHeaders`).
- **The Pristine-Form Rule.** Interactive forms on `/console/` never display red `.validation-error` banners before user interaction. Submitting an invalid form moves focus to the first invalid control, and copy-status confirmations cancel prior timers without shifting sibling controls.

## UI Primitives (`site/public/`)

Progressive-enhancement primitives powered by `site/public/site.js` (strict CSP `'self'`, zero external dependencies, zero `.style.*` mutations):

- **`.doc-bar`** — Compact documentation sub-navigation bar combining borderless `.doc-nav` section links (including `/docs/glossary/`) with a monospace `.doc-md-link` button targeting the page's `.md` twin.
- **`.install-switcher`** — Tabbed `uv` / `npm` install switcher (`role="tablist"` / `role="tabpanel"`) with keyboard navigation (`ArrowLeft`, `ArrowRight`, `Home`, `End`) and a fixed-minimum-width 1-tap `Copy` button (`data-install-copy`). Without JS, both labeled install panels render stacked.
- **`.code-frame`** — Automatic header frame injected around `main pre:not([data-no-auto-copy])` showing the language label (`data-lang`, default `Shell`) and a fixed-minimum-width `.copy-btn` (`min-width: max(5.25rem, 44px)`) that announces clipboard confirmations through an `.sr-only` `aria-live="polite"` region without layout shift.
- **`.flow-compare`** — Side-by-side responsive comparison cards contrasting polling loops (`status-pill-danger`) against `wait-for-git` push + digest metrics (`status-pill`).
- **`.timeline-stepper`** — 4-stage interactive timeline (`data-timeline-stepper`) illustrating `git push`, `Startup Gap Hold`, `Matrix Coalescing`, and `Verdict Emitted`, with arrow-key tab navigation, Previous/Next controls (`.timeline-nav-btn`), and live status readout (`Step N of 4`). Without JS, all 4 stage panels stack visibly.
- **`.exit-code-list`** — Responsive exit-code rows (`0..6`) pairing semantic `.exit-code-num-*` badges with `.verdict-chips` covering every `VerdictSchema` value.
- **`.mode-grid`** — Responsive 3-card deployment-mode grid (`Hosted`, `Official App Relay`, `Sovereign App`) with setup command blocks and zero horizontal overflow at `320px`.
- **`.term` glossary links** — Dotted-underline first-use links to `/docs/glossary/#term-<slug>` carrying canonical first-sentence definitions in `data-term` (CSS hover/focus popover guarded by `site.js` right-edge alignment on hover-capable viewports `>= 48rem`) or `title` inside horizontally scrollable tables.
- **`details.about`** — Quiet secondary disclosure folds for opt-in edge cases, manifest guarantees, and deep technical notes.
- **`.perm-chips`** — Wrapped monospace permission chips summarizing the 9 read-only Sovereign App scopes.

Live console primitives (`site/public/console/ui-flows.js` + `site/public/console/console.js`, state machines specified in `docs/design/ui-states.md`):

- **`.console-mode-group` / `.mode-option`** — Unified 3-option deployment-mode radio cards (`Hosted`, `Official App Relay`, `Sovereign App`) sharing one `#console-gateway-url` origin input (`>= 44px` phone target height, `--accent-subtle` + `1px solid var(--accent)` active border).
- **`.session-bar`** — Compact connected session bar displaying `@ownerLogin`, key prefix, connected Gateway origin, `Refresh Keys`, and `Disconnect` actions.
- **`.keys-list` / `.key-row`** — Responsive Machine Key rows with monospace prefix, label, scope summary, timestamps, semantic status pill, and inline 5-second delayed-commit `Revoke` / `Undo` warning (`.key-row-undo`) that updates in place without shifting sibling rows.
- **`.code-frame-signal`** — Signal Amber-Ink accented `.code-frame` (`1px solid var(--accent)` border and `--accent-subtle` header bar) for one-time reveal of newly minted `wfg_` Machine Keys, paired with `scro` vault guidance and explicit dismissal.
- **`.relay-challenge-box`** — Two-phase Official App Relay verification panel showing the authoritative `/.well-known/wfg-challenge` URL, copyable challenge token frame, expiry timestamp, and retryable verification controls.

Gateway HTML primitives (`gateway/src/html/signal-page.ts`, consumed by `gateway/src/hub-runtime.ts` OAuth/manifest pages and `gateway/src/admin.ts` Operator Status Dashboard):

- **Token parity mapping** — `SIGNAL_STYLES` maps `docs/design/tokens.json` light and dark values 1-for-1 (`--bg`, `--surface`, `--surface-sunken`, `--text`, `--muted`, `--border` → `cardEdge`, `--control-border`, `--accent`, `--accent-hover`, `--on-accent`, `--ok` → `okSolid`, `--warn` → `warnFg`, `--danger` → `dangerSolid`), verified by `scripts/check-ui-static.mjs`.
- **`.shell` / `.topbar` / `.brand`** — Single-column (`max-width: 720px`) container with safe-area padding, `.brand-dot` Signal Amber-Ink mark, and semantic `.badge` (`.badge-{ok,warn,danger,neutral}`).
- **`.card` / `.notice` / `.btn`** — Uniform `1px solid var(--border)` surface cards, status callouts (`.notice-{ok,warn,danger}`), and `44px`-floored action buttons (`.btn`, `.btn-primary`).
- **`.code-block` / `.token-row` / `.field-group` / `.stack`** — Scrollable monospace blocks and stacked field groups for one-time `wfg_` Machine Key and Sovereign App credential handoffs.
- **`.kv-list` / `.meter-grid` / `.meter-card`** — Responsive key-value rows and native `<meter>` platform budget cards (`tabular-nums`) rendered by `gateway/src/admin.ts`.

## Brand Assets & Metadata

- `site/public/favicon.svg` — Geometric Signal Amber-Ink rounded-square mark with a crisp push-signal pulse chevron and terminal node.
- `site/public/apple-touch-icon.png` — `180×180` PNG export of the brand mark.
- `site/public/og-image.png` — `1200×630` Signal Amber-Ink social card for Open Graph and Twitter previews.
- Every HTML page under `site/public/` includes `<link rel="icon">`, `<link rel="apple-touch-icon">`, `<link rel="describedby" href="https://waitforgit.dev/llms.txt">`, Open Graph (`og:title`, `og:description`, `og:type`, `og:url`, `og:image`), and `twitter:card`. Non-error pages also include `SoftwareApplication` or `TechArticle` JSON-LD.
- `/console/` carries `<meta name="robots" content="noindex, nofollow" />` alongside its canonical link and `SoftwareApplication` JSON-LD, and receives `X-Robots-Tag: noindex, nofollow`, `Cache-Control: no-store`, and `Referrer-Policy: no-referrer` (replacing the global `Referrer-Policy` via `! Referrer-Policy`) from `site/_headers`. `404.html` carries `<meta name="robots" content="noindex" />` and omits both `<link rel="canonical">` and JSON-LD.
- `site/_headers` (attached via `infra/main.tf` `assets.config.headers` outside `site/public/`) attaches `Cross-Origin-Opener-Policy: same-origin-allow-popups` globally and `Link: <https://waitforgit.dev/.../>; rel="canonical"` to each `.md` mirror so crawlers index canonical HTML pages while AI agents consume `.md` twins cleanly.

## Verification Gates

| Gate | Command | Enforces |
|---|---|---|
| Static UI & token parity | `node scripts/check-ui-static.mjs` (also in `pnpm --filter @wfg/site run check` and `pnpm --filter @wfg/gateway run check`) | `tokens.json` parity for `site/public/styles.css` and `gateway/src/html/signal-page.ts`, single light/dark `:root`, zero raw colors outside `:root`, no colored card edges, no `transition: all`, no `100vh`, no backdrop blur, no zoom lock, zero inline styles/handlers/scripts, meta (`viewport-fit=cover`, `color-scheme`, dual `theme-color`) & landmark hygiene |
| Site unit & link tests | `pnpm --filter @wfg/site run check` | Internal link/fragment resolution, HTML↔`.md` H2 parity, `llms.txt`/`sitemap.xml`/`_headers` parity (including `connect-src 'self' https:`), protocol `EXIT_CODE`/`VerdictSchema` parity, zero currency pricing, `scro` recommendation, `ui-flows.js` state-machine & `postMessage` origin tests, `console.js` unified gateway & manifest parity |
| Headless Chromium + axe | `pnpm --filter @wfg/site run browser` | Every `site/public/` HTML page at `390×844`, `320×568`, and `1280×800` in light & dark: WCAG 2.2 AA (`0` axe violations), zero horizontal overflow, `>= 44×44px` phone touch targets, `>= 16px` inputs, zero nested interactive controls, `theme-color`/`.top-edge` match, focus-not-obscured, pristine console load |
