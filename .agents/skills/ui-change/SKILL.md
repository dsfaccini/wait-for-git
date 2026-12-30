---
name: ui-change
description: "Design system, state machine, and visual verification workflow for wait-for-git web surfaces. Load before non-trivial edits to site/public/, docs/design/tokens.json, gateway/src/html/, gateway/src/admin.ts, or renderSignalPage templates in gateway/src/hub-runtime.ts—including new screens, layout or interaction changes, token updates, or Gateway HTML templates. Skip for routine UI bugfixes, one-line copy tweaks (follow docs/design/design-system.md instead), or backend-only changes."
---

# UI change workflow

Follow these standing rules for non-trivial changes to `site/public/`, `docs/design/tokens.json`, `gateway/src/html/`, `gateway/src/admin.ts`, or `renderSignalPage` screens in `gateway/src/hub-runtime.ts`.

## References

- Read `docs/design/design-system.md` and `docs/design/tokens.json` before editing any web surface.
- Read `docs/design/ui-states.md` before changing interactive flows in `site/public/console/`.
- Inspect the sibling surface (`site/public/` vs `gateway/src/html/signal-page.ts`) before introducing a pattern so both surfaces converge on shared primitives.

## Tokens, primitives, and documentation

- Reuse semantic tokens from `docs/design/tokens.json`.
- Promote a repeated visual value to `docs/design/tokens.json` at 3 reuses with the same semantic intent.
- Extract a shared CSS primitive or JS helper at 3 reuses with the same semantic intent.
- Migrate every call site in the same commit when you promote a token or extract a primitive.
- Update `docs/design/design-system.md` and `docs/design/ui-states.md` in the same commit whenever you change tokens, primitives, or console state machines.

## Verification

- Run `pnpm --filter @wfg/site run check && pnpm --filter @wfg/site run browser` after changing `site/public/` or `docs/design/tokens.json`.
- Run `pnpm --filter @wfg/gateway run check` after changing `gateway/src/html/`, `gateway/src/admin.ts`, or `renderSignalPage` screens in `gateway/src/hub-runtime.ts`.
- For a new screen, layout change, or token edit, capture baseline site and connected/relay console screenshots at phone (`390x844`) and desktop (`1280x800`) in light and dark mode into a temporary directory outside the repository via `node site/browser/verify.mjs --screenshots <dir>`.
- Capture additional light and dark screenshots into that same temporary directory for any new route, interactive, error, empty, or overlong state, or Gateway HTML screen that `site/browser/verify.mjs` does not cover (or add persistent coverage to `site/browser/verify.mjs`).
- Have a fresh-context reviewer inspect only those screenshots, `docs/design/design-system.md`, and the diff (with no build transcript or linter output) for visual hierarchy, spacing, contrast, alignment, and flow clarity.
- Fix material visual findings in one batch.
- Re-capture the affected screenshots after the fix batch.
- Re-run the fresh-context visual review on the updated screenshots.

## Lessons

Keep only lessons not yet enforced by `scripts/check-ui-static.mjs` or `scripts/browser-a11y-checks.mjs`. Delete a lesson in the same commit that adds an automated check for it.

- Preserve every entered form field value on validation or API error.
- Move focus to the first invalid control on form validation failure instead of moving focus to a generic banner.
- Guard destructive Machine Key actions with a 5-second inline Undo window that updates in place without shifting sibling rows, or require explicit confirmation.
- Make hover and focus popovers (such as `.term[data-term]` tooltips) dismissible with `Escape` to satisfy WCAG 1.4.13.
- Keep hover and focus popovers aligned within the viewport so they never clip or trigger horizontal overflow.
- Keep sibling controls tabbable when a focused input opens a helper instead of hiding sibling controls with `display: none`, because `display: none` breaks forward keyboard Tab order.
- Justify UI decisions in design docs and review feedback with measurable invariants (contrast, touch targets, keyboard order, overflow) instead of UX heuristics (Miller's law, Hick's law, above the fold, F-pattern, Zeigarnik effect) or cosmetic trends (squircles, grain, spring physics, bento grids).
