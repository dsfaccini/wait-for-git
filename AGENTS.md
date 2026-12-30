# wait-for-git (`wfg`)

`wait-for-git` replaces GitHub API polling loops with webhook-driven push notifications, server-side GitHub state reconciliation, and inference-safe digest windows for AI coding agents and developers.

Use the terms defined in [GLOSSARY.md](GLOSSARY.md) across code, CLI flags, tests, and documentation. Record durable architectural rules in [DECISIONS.md](DECISIONS.md).

## Non-negotiable constraints

- Write zero `any` types and zero `as` typecasts in TypeScript. Validate external payloads (`unknown`) with runtime schemas (`zod`) at every trust boundary.
- Add, update, or remove dependencies exclusively through the package manager CLI (`pnpm` for TypeScript workspaces, `cargo` for Rust crates). Edit `package.json` or `Cargo.toml` by hand only for fields the CLI cannot write, then re-lock with the CLI.
- Run Wrangler through the workspace dependency (`pnpm --filter @wfg/gateway exec wrangler ...` or `pnpm --filter @wfg/site exec wrangler ...`), never via `npx`, `pnpx`, or `bunx`.
- Keep `workers_dev` and `preview_urls` set to `false` in every Wrangler and OpenTofu configuration.
- Update the route table in `gateway/src/routes.ts` and the OpenTofu WAF allowlist together whenever adding or changing an HTTP endpoint; CI enforces exact route-to-WAF parity so unknown paths drop at the Cloudflare edge before invoking metered Workers.
- Never store repository source code or raw user OAuth tokens (`ghu_...`) in RepoHub SQLite or logs. Hash `wfg_` Machine Keys with SHA-256 before storage.
- Keep CLI stdout quiet during waits: emit progress diagnostics only on stderr when requested, and write exactly one structured verdict or digest record to stdout on completion.

## UI and text on screen

- Load the `ui-change` skill through your harness's skill tool (`Skill` in Claude Code) before non-trivial edits to `site/public/`, `docs/design/tokens.json`, `gateway/src/html/`, `gateway/src/admin.ts`, or `renderSignalPage` screens in `gateway/src/hub-runtime.ts`.
- Follow `docs/design/design-system.md` for routine UI bugfixes and copy edits.
- Keep a sentence visible on screen only when the person needs that sentence to act right now, because extra copy pushes the primary action down on phones.
- Place background explanations, term notes, and raw error codes inside `details.about`, `details.error-details`, or inline hints.
- Keep the words required for an error, a decision, or a destructive action: what failed, the next step, and what the action changes or disconnects.
- Keep the last rendered content visible when refreshing or switching views in `site/public/console/`, because blanking a view with a loading placeholder makes interaction feel slow.
- Update console state in place when server data arrives instead of resetting the view or discarding unchanged form inputs.
- Reserve space for status messages and inline row actions so sibling controls do not shift under a tap.

## Workspace checks

Run the check suite of every directory your change touches before committing:

- `protocol/`: `pnpm --filter @wfg/protocol run check`
- `gateway/`: `pnpm --filter @wfg/gateway run check`
- `site/`: `pnpm --filter @wfg/site run check && pnpm --filter @wfg/site run browser`
- `cli/`: `cargo fmt --manifest-path cli/Cargo.toml --all -- --check && cargo clippy --manifest-path cli/Cargo.toml --workspace --all-targets -- -D warnings && cargo test --manifest-path cli/Cargo.toml --workspace && python3 -I cli/packaging/test_packaging.py`
- `infra/`: `tofu -chdir=infra fmt -check -recursive` (plus `tofu -chdir=infra validate` after `init -backend=false`)

## Workflow

- Cut one branch per concern from `main` in its own worktree using `slimtree new <branch> --from main` (or the checkout's local worktree wrapper when present).
- Open a pull request against `main` for each branch.
- Push over HTTPS only.
- Update an unpushed branch with `git fetch` and `git rebase origin/main` instead of `git pull`.
- Merge `origin/main` to update or resolve conflicts on a pushed branch.
- Never force-push a branch because pushed commits remain public permanently.
- Have a fresh-context reviewer inspect the pull request diff before merging.
- Scope the review to security, state-machine and architectural invariants, documentation parity with [GLOSSARY.md](GLOSSARY.md) and [DECISIONS.md](DECISIONS.md), and regressions.
- Resolve every review finding and every review thread before merging.
- Confirm via `gh api --paginate repos/dsfaccini/wait-for-git/commits/<head_sha>/check-runs` that every `.github/workflows/ci.yml` job is present with status "completed" and conclusion "success", and no check run on `<head_sha>` is queued, in_progress, or failed.
- Squash-merge the pull request at the reviewed `<head_sha>` via `gh pr merge <number> --squash --match-head-commit <head_sha>`.
- From outside the worktree, remove the merged branch worktree with `slimtree rm <worktree-path>` instead of `git worktree remove`.
