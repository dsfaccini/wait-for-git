# Pull Request Waits (`wfg pr`)

`wfg pr` runs a One-Shot Wait against one or more pull requests until the requested condition settles or times out.

Canonical online documentation: https://waitforgit.dev/docs/cli/#pr

## Usage

```sh
wfg pr [<number>] [ready|ci|quiet|review|comment|label|queue|closed|explain] [OPTIONS]
wfg pr <number> '<expression>' [OPTIONS]
wfg pr <number> chain '<expression>' [--dry-run] [OPTIONS]
wfg pr <number> <command> [ARGS...] [--dry-run] [--repo-root <dir>] [OPTIONS]
wfg pr <number> enqueue [--dry-run] [OPTIONS]
wfg pr <number> wake [--dry-run] [OPTIONS]
wfg chain '<expression-or-command>' [--pr <number>] [--dry-run] [--repo-root <dir>] [OPTIONS]
wfg register <name> '<expression>' [--scope personal|repo|local] [--param <p>]* [--description <text>] [--json]
wfg unregister <name> [--scope personal|repo|local] [--json]
wfg commands [--repo <owner/name>] [--json]
wfg describe <name> [--repo <owner/name>] [--json]
wfg expand <name> [ARGS...] [--pr <number>] [--repo <owner/name>] [--json]
wfg validate [--json]
wfg trust [--repo <owner/name>] [--revoke] [--json]
wfg expr '<expression>' [--pr <number>] [OPTIONS]
wfg '<expression>' [OPTIONS]
wfg check '<expression>' [--pr <number>] [--json]
wfg pr --prs 42,43 ready [OPTIONS]
wfg pr --prs-file prs.txt ready [OPTIONS]
wfg explain [--repo <owner/name>] [--pr <number>] [--head <sha>] [--ignore <glob>] [--quiet <stream>=<duration>] [--json]
```

## Custom Commands and Local Chained Actions

Define reusable, parameterized workflows in YAML across three scopes (precedence `local > repo > personal`):

- Personal: `$XDG_CONFIG_HOME/wfg/commands.yaml` (default `~/.config/wfg/commands.yaml`, mode `0600`)
- Repo: `<git-root>/.wfg.yaml` (tracked with the repository, mode `0644`)
- Local: `<git-root>/.wfg.local.yaml` (personal per-repo override, mode `0600`)

Direct edits to the YAML files take effect immediately alongside `wfg register` and `wfg unregister`. Use `wfg commands`, `wfg describe <name>`, `wfg expand <name> [ARGS...] --pr <n>`, and `wfg validate` to inspect and verify definitions offline.

Sequential `then` stages support built-in local action primitives executed via `gh`:

- `label add <label>` (adds a GitHub label; requires `issues:write`)
- `request-review <login|org/team>` (requests reviewer; requires `pull_requests:write`; overridden if a custom command named `request-review` is defined)
- `enqueue` (enqueues PR with `expectedHeadOid` pinned to `headSha`; requires `pull_requests:write`)
- `wake` (terminal no-op marker stage; performs no mutation and cannot be followed by further stages)

Mutating chains pin `headSha` (rejecting `--follow-head` with exit `2`), verify live PR state via `gh api` before acting (aborting with exit `5` `SUPERSEDED` on drift), capture a pre-action Sequence Cursor before mutating when another wait follows, and require explicit `wfg trust` whenever any referenced command originates from `.wfg.yaml`. Pass `--dry-run` to preview the frozen plan, digest, trust state, and required permissions without mutating GitHub, writing the intent journal, or contacting the Gateway.

## Reactive Composite Expressions

Use `wfg expr`, `wfg pr <number> '<expression>'`, `wfg pr <number> chain '<expression>'`, or shorthand `wfg '<expression>'` to combine predicates across one or more PRs (`and`, `or`, `not`, `then`, `for <duration>`, `within <duration> [otherwise wake|fail]`). Run `wfg check '<expression>' [--pr <n>] [--json]` to parse and validate offline without contacting the Gateway. JSON `VerdictOutput` responses include optional `decidedBy` and `clauses` fields identifying which clauses decided the outcome.

Incompatible single-mode flags (`--ignore`, `--fail-fast`, `--allow-threads`, `--quiet`, `--reviewer`, `--marker`, `--exclude-author`, `--added`, `--removed`, `--until complete`, `--cancel-grace`, `--prs`, `--prs-file`) are rejected with exit `2` in composite mode; express them inside the expression instead.

With `--prs` or `--prs-file`, `wfg` waits until all listed PRs pass, or fails fast on the first negative or blocked PR. If omitted, the mode defaults to `ready` and `--repo` is resolved from `git remote get-url origin`.

## Modes

- `ready` (default): Requires checks, commit statuses, zero unresolved review threads (unless `--allow-threads`), and a non-conflicting merge state. Respects the Startup Gap grace timer (`--cancel-grace`, default `90s`). Supports `--quiet <stream>=<duration>` to enforce a silence clock (measured from `max(armedAt, latestActivity)`, running concurrently with CI).
- `ci`: Waits for check suites, check runs, and commit statuses. Use `--until green` (default) or `--until complete` (with optional `--fail-fast`). Supports `--quiet <stream>=<duration>`.
- `quiet`: Waits until the requested silence window elapses (`QUIET`, exit `0`; defaults to `review=2m` if no `--quiet` is given).
- `review`: Waits for a new `pull_request_review` event. Filter with `--reviewer <login>`, `--marker <text>` (matches HTML comment markers `<!-- <MARKER> -->`; accepts bare `tag` or `<!-- tag -->`), or `--exclude-author <login>`.
- `comment`: Waits for a new PR or review comment. Filter with `--marker <text>` (matches HTML comment markers `<!-- <MARKER> -->` inside comments/reviews; accepts bare `tag` or `<!-- tag -->`), `--since <seq_n>`, or `--exclude-author <login>`.
- `label`: Waits for label additions (`--added <label>`) or removals (`--removed <label>`).
- `queue`: Waits for merge-queue completion (`MERGED` exit `0`, `EJECTED` exit `1`, or `CLOSED_UNMERGED` exit `1`).
- `closed`: Waits for the pull request to close (`MERGED` exit `0` or `CLOSED_UNMERGED` exit `1`).
- `explain`: Queries `GET /v1/state` without opening a wait socket and prints current blockers, check hints, and evaluated verdict.

## Key Options

- `--repo <owner/name>`: Target repository override.
- `--head <sha>`: Pin to a commit SHA; returns `SUPERSEDED` (exit `5`) if a new push replaces it unless `--follow-head` is set.
- `--follow-head`: Track newly pushed heads instead of exiting `5`.
- `--timeout <duration>`: Maximum wait duration (`1s..=72h`, default `1h`).
- `--ignore <glob>`: Ignore matching check or status names (repeatable).
- `--await-check <glob>`: Require a named check to register before reporting `READY` or `GREEN` (repeatable).
- `--fail-fast`: Exit immediately on the first failing required check.
- `--allow-threads`: Do not block `ready` on unresolved review threads (`THREADS_OPEN`).
- `--quiet <stream>=<duration>`: Require silence on `review`, `comments`, `checks`, or `all` for `1s..=24h` (repeatable, supported on `ready`, `ci`, `quiet`, and at most once on `explain`).
- `--cancel-grace <duration>`: Startup Gap grace window after push or concurrency cancellation (default `90s`).
- `--since <seq_n>`: Ignore events at or before Sequence Cursor `seq_n`.
- `--json`: Emit a single JSON `VerdictOutput` object on stdout.
- `--repo-root <dir>`: Override git repository root directory when loading `.wfg.yaml` or `.wfg.local.yaml`.
- `--dry-run`: Preview expanded custom command, expression, or chain stages without mutating GitHub, writing the intent journal, or contacting the Gateway (rejected with exit `2` on built-in `PrMode` waits).
- `--progress`: Emit diagnostic progress lines on stderr while waiting.
- `--no-mux`: Bypass the Local Multiplexer daemon and connect directly.
- `--detach`: Register a durable Detached Wait via `POST /v1/waits` and exit immediately (supports `--intent-id`, `--label`, `--destination`, and `--until-action` for mutating chains; see `wfg docs detached`).
