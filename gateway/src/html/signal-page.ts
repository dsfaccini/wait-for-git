export type SignalBadgeTone = "ok" | "warn" | "danger" | "neutral";

export interface SignalBadge {
  readonly label: string;
  readonly tone: SignalBadgeTone;
}

export interface SignalJsonScript {
  readonly id: string;
  readonly data: unknown;
}

export interface SignalPageOptions {
  readonly title: string;
  readonly subtitle?: string;
  readonly badge?: SignalBadge;
  readonly bodyHtml: string;
  readonly scriptCode?: string;
  readonly jsonScript?: SignalJsonScript;
  readonly connectSrc?: string;
  readonly status: number;
  readonly extraHeaders?: Readonly<Record<string, string>>;
}

const HEX_BYTES: readonly string[] = Array.from({ length: 256 }, (_, index) =>
  index.toString(16).padStart(2, "0"),
);

export function generateCspNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let out = "";
  for (const byte of bytes) {
    out += HEX_BYTES[byte] ?? "00";
  }
  return out;
}

export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function serializeInlineJson(data: unknown): string {
  const raw = JSON.stringify(data) ?? "null";
  return raw
    .replaceAll("<", "\\u003c")
    .replaceAll(">", "\\u003e")
    .replaceAll("&", "\\u0026")
    .replaceAll("\u2028", "\\u2028")
    .replaceAll("\u2029", "\\u2029");
}

const SIGNAL_STYLES = `
:root {
  --bg: #f7f6f3;
  --surface: #ffffff;
  --surface-sunken: #efede8;
  --text: #161618;
  --muted: #52535a;
  --border: #dedbd3;
  --control-border: #70727a;
  --accent: #9a4d06;
  --accent-hover: #7d3d04;
  --on-accent: #ffffff;
  --ok: #146c38;
  --warn: #735100;
  --danger: #b5261e;
}

@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d0e11;
    --surface: #15171c;
    --surface-sunken: #1c1f26;
    --text: #ecebe8;
    --muted: #9ea2ad;
    --border: #282c35;
    --control-border: #7b808c;
    --accent: #f0b35a;
    --accent-hover: #f5c67e;
    --on-accent: #181004;
    --ok: #58c785;
    --warn: #f2d06b;
    --danger: #ff7a70;
  }
}

*,
*::before,
*::after {
  box-sizing: border-box;
}

html {
  background: var(--bg);
  color: var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  line-height: 1.5;
  -webkit-text-size-adjust: 100%;
}

body {
  margin: 0;
  min-height: 100dvh;
  background: var(--bg);
  color: var(--text);
  display: flex;
  flex-direction: column;
  padding: max(16px, env(safe-area-inset-top)) max(16px, env(safe-area-inset-right)) max(24px, env(safe-area-inset-bottom)) max(16px, env(safe-area-inset-left));
}

.shell {
  width: 100%;
  max-width: 720px;
  margin: 0 auto;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.brand {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-weight: 700;
  font-size: 0.95rem;
  letter-spacing: -0.01em;
  color: var(--text);
  text-decoration: none;
}

.brand-dot {
  width: 10px;
  height: 10px;
  border-radius: 999px;
  background: var(--accent);
  display: inline-block;
  flex-shrink: 0;
}

.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 20px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.section-title {
  margin: 0;
  font-size: 1rem;
  font-weight: 600;
  letter-spacing: -0.01em;
}

h1 {
  margin: 0;
  font-size: 1.5rem;
  line-height: 1.25;
  letter-spacing: -0.02em;
}

p {
  margin: 0;
}

.subtitle {
  color: var(--muted);
  font-size: 0.95rem;
}

.muted {
  color: var(--muted);
  font-size: 0.875rem;
}

.badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--surface-sunken);
  font-size: 0.8125rem;
  font-weight: 600;
  line-height: 1.2;
}

.badge-ok {
  color: var(--ok);
}

.badge-warn {
  color: var(--warn);
}

.badge-danger {
  color: var(--danger);
}

.badge-neutral {
  color: var(--muted);
}

.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  min-height: 44px;
  min-width: 44px;
  padding: 10px 16px;
  border-radius: 8px;
  font: inherit;
  font-size: 0.9375rem;
  font-weight: 600;
  text-decoration: none;
  cursor: pointer;
  border: 1px solid var(--control-border);
  background: var(--surface);
  color: var(--text);
  transition: background-color 120ms ease, border-color 120ms ease, color 120ms ease;
}

.btn:hover {
  background: var(--surface-sunken);
}

.btn:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}

.btn:disabled {
  opacity: 0.65;
  cursor: not-allowed;
}

.btn-primary {
  background: var(--accent);
  border-color: var(--accent);
  color: var(--on-accent);
}

.btn-primary:hover {
  background: var(--accent-hover);
  border-color: var(--accent-hover);
}

.actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
}

.code-block,
pre {
  margin: 0;
  padding: 12px 14px;
  background: var(--surface-sunken);
  border: 1px solid var(--border);
  border-radius: 8px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.8125rem;
  line-height: 1.5;
  overflow-wrap: anywhere;
  white-space: pre-wrap;
  max-height: 220px;
  overflow-y: auto;
}

code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.875em;
  overflow-wrap: anywhere;
  background: var(--surface-sunken);
  padding: 1px 5px;
  border-radius: 4px;
}

pre code {
  background: transparent;
  padding: 0;
}

.token-row {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

@media (min-width: 560px) {
  .token-row-inline {
    flex-direction: row;
    align-items: stretch;
  }
  .token-row-inline .code-block {
    flex: 1;
    min-width: 0;
  }
}

.notice {
  padding: 12px 14px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface-sunken);
  font-size: 0.875rem;
}

.notice-ok {
  color: var(--ok);
}

.notice-warn {
  color: var(--warn);
}

.notice-danger {
  color: var(--danger);
}

.kv-list {
  display: grid;
  grid-template-columns: 1fr;
  gap: 10px;
  margin: 0;
}

@media (min-width: 560px) {
  .kv-list {
    grid-template-columns: 160px 1fr;
    gap: 10px 16px;
    align-items: baseline;
  }
}

.kv-label {
  color: var(--muted);
  font-size: 0.875rem;
  font-weight: 500;
}

.kv-value {
  margin: 0;
  font-size: 0.9375rem;
  overflow-wrap: anywhere;
}

.meter-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 12px;
}

@media (min-width: 560px) {
  .meter-grid {
    grid-template-columns: repeat(2, 1fr);
  }
}

.meter-card {
  background: var(--surface-sunken);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.meter-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.meter-label {
  font-size: 0.875rem;
  font-weight: 600;
  color: var(--text);
}

.meter-count {
  font-variant-numeric: tabular-nums;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.875rem;
  font-weight: 600;
  color: var(--text);
  overflow-wrap: anywhere;
}

.meter-sub {
  font-variant-numeric: tabular-nums;
  font-size: 0.8125rem;
  color: var(--muted);
}

meter {
  width: 100%;
  height: 10px;
  appearance: none;
  border: 1px solid var(--border);
  border-radius: 999px;
  overflow: hidden;
  background: var(--surface);
}

meter::-webkit-meter-bar {
  background: var(--surface);
  border: 0;
  border-radius: 999px;
}

meter::-webkit-meter-optimum-value {
  background: var(--accent);
  border-radius: 999px;
}

meter::-webkit-meter-suboptimum-value {
  background: var(--warn);
  border-radius: 999px;
}

meter::-webkit-meter-even-less-good-value {
  background: var(--danger);
  border-radius: 999px;
}

meter::-moz-meter-bar {
  background: var(--accent);
  border-radius: 999px;
}

.list {
  margin: 0;
  padding-left: 18px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.list li {
  overflow-wrap: anywhere;
}

.hidden {
  display: none;
}

.stack {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.field-group {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.field-label {
  font-size: 0.8125rem;
  font-weight: 600;
  color: var(--muted);
}

.footer {
  color: var(--muted);
  font-size: 0.8125rem;
  padding-top: 4px;
}

@media (prefers-reduced-motion: reduce) {
  .btn {
    transition: none;
  }
}
`;

export function renderSignalPage(options: SignalPageOptions): Response {
  const nonce = generateCspNonce();
  const hasScriptCode = options.scriptCode !== undefined && options.scriptCode.length > 0;
  const hasJsonScript = options.jsonScript !== undefined;
  const needsScript = hasScriptCode || hasJsonScript;

  const cspDirectives: string[] = [
    "default-src 'none'",
    `style-src 'nonce-${nonce}'`,
  ];
  if (needsScript) {
    cspDirectives.push(`script-src 'nonce-${nonce}'`);
  }
  if (options.connectSrc !== undefined && options.connectSrc.length > 0) {
    cspDirectives.push(`connect-src ${options.connectSrc}`);
  }
  cspDirectives.push("base-uri 'none'", "frame-ancestors 'none'", "form-action 'none'");

  const badgeHtml =
    options.badge !== undefined
      ? `<span class="badge badge-${options.badge.tone}">${escapeHtml(options.badge.label)}</span>`
      : "";

  const subtitleHtml =
    options.subtitle !== undefined && options.subtitle.length > 0
      ? `<p class="subtitle">${escapeHtml(options.subtitle)}</p>`
      : "";

  const jsonScriptHtml =
    options.jsonScript !== undefined
      ? `<script id="${escapeHtml(options.jsonScript.id)}" type="application/json" nonce="${nonce}">${serializeInlineJson(options.jsonScript.data)}</script>`
      : "";

  const scriptHtml = hasScriptCode
    ? `<script nonce="${nonce}">${options.scriptCode}</script>`
    : "";

  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<meta name="theme-color" content="#f7f6f3" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#0d0e11" media="(prefers-color-scheme: dark)">
<title>${escapeHtml(options.title)} · wait-for-git</title>
<style nonce="${nonce}">${SIGNAL_STYLES}</style>
</head>
<body>
<main class="shell">
<header class="topbar">
<span class="brand"><span class="brand-dot" aria-hidden="true"></span>wait-for-git</span>
${badgeHtml}
</header>
<section class="card">
<h1>${escapeHtml(options.title)}</h1>
${subtitleHtml}
</section>
${options.bodyHtml}
<footer class="footer">No repository contents stored. Ephemeral pages carry no-store and noindex headers.</footer>
</main>
${jsonScriptHtml}
${scriptHtml}
</body>
</html>`;

  const headers: Record<string, string> = {
    ...(options.extraHeaders ?? {}),
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    Pragma: "no-cache",
    "X-Content-Type-Options": "nosniff",
    "X-Robots-Tag": "noindex, nofollow",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": cspDirectives.join("; "),
  };

  return new Response(html, {
    status: options.status,
    headers,
  });
}
