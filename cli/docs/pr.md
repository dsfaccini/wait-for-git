# Pull Request Waits (`wfg pr`)

`wfg pr` runs a One-Shot Wait against one or more pull requests until the requested condition settles or times out.

Canonical online documentation: https://waitforgit.dev/docs/cli/#pr

## Usage

```sh
wfg pr [<number>] [ready|ci|review|comment|label|queue|closed] [OPTIONS]
wfg pr --prs 42,43 ready [OPTIONS]
wfg pr --prs-file prs.txt ready [OPTIONS]
```

With `--prs` or `--prs-file`, `wfg` waits until all listed PRs pass, or fails fast on the first negative or blocked PR. If omitted, the mode defaults to `ready` and `--repo` is resolved from `git remote get-url origin`.

## Modes

- `ready` (default): Requires checks, commit statuses, zero unresolved review threads (unless `--allow-threads`), and a non-conflicting merge state. Respects the Startup Gap grace timer (`--cancel-grace`, default `90s`).
- `ci`: Waits for check suites, check runs, and commit statuses. Use `--until green` (default) or `--until complete` (with optional `--fail-fast`).
- `review`: Waits for a new `pull_request_review` event. Filter with `--reviewer <login>`, `--marker <text>` (matches HTML comment markers `<!-- <MARKER> -->`; accepts bare `tag` or `<!-- tag -->`), or `--exclude-author <login>`.
- `comment`: Waits for a new PR or review comment. Filter with `--marker <text>` (matches HTML comment markers `<!-- <MARKER> -->` inside comments/reviews; accepts bare `tag` or `<!-- tag -->`), `--since <seq_n>`, or `--exclude-author <login>`.
- `label`: Waits for label additions (`--added <label>`) or removals (`--removed <label>`).
- `queue`: Waits for merge-queue completion (`MERGED` exit `0`, `EJECTED` exit `1`, or `CLOSED_UNMERGED` exit `1`).
- `closed`: Waits for the pull request to close (`MERGED` exit `0` or `CLOSED_UNMERGED` exit `1`).

## Key Options

- `--repo <owner/name>`: Target repository override.
- `--head <sha>`: Pin to a commit SHA; returns `SUPERSEDED` (exit `5`) if a new push replaces it unless `--follow-head` is set.
- `--follow-head`: Track newly pushed heads instead of exiting `5`.
- `--timeout <duration>`: Maximum wait duration (`1s..=72h`, default `1h`).
- `--ignore <glob>`: Ignore matching check or status names (repeatable).
- `--await-check <glob>`: Require a named check to register before reporting `READY` or `GREEN` (repeatable).
- `--fail-fast`: Exit immediately on the first failing required check.
- `--allow-threads`: Do not block `ready` on unresolved review threads (`THREADS_OPEN`).
- `--cancel-grace <duration>`: Startup Gap grace window after push or concurrency cancellation (default `90s`).
- `--since <seq_n>`: Ignore events at or before Sequence Cursor `seq_n`.
- `--json`: Emit a single JSON `VerdictOutput` object on stdout.
- `--progress`: Emit diagnostic progress lines on stderr while waiting.
- `--no-mux`: Bypass the Local Multiplexer daemon and connect directly.
