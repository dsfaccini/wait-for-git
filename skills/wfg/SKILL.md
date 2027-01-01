---
name: wfg
description: "Wait on GitHub pull requests, CI checks, workflow runs, reviews, merge queues, deployments, and coalesced repository activity via push instead of polling (`wfg` / `waitforgit` / `wait-for-git`). Load before running `gh pr checks --watch`, `gh run watch`, `sleep` + `gh` loops, or recurring CI polling timers."
---

# Waiting on GitHub events with `wfg`

Use `wfg` (also installed as `waitforgit` and `wait-for-git`) whenever you wait for a GitHub pull request, check run, workflow run, review, label, merge-queue state, release, or repository event. Run `wfg` instead of polling `gh` in a `while`/`sleep` loop or scheduling recurring timer turns.

## Rules

- Run `wfg` directly without piping stdout into `tail`, `head`, or `grep`: `wfg` stays silent while waiting, writes one structured line on completion, and signals the outcome through its exit code.
- Pass `--json` when a script or downstream step reads structured fields:
  - One-Shot Wait (`VerdictOutput`): `verdict`, `exitCode`, `repo`, `target`, `headSha`, `cursor`, `failingChecks`, `pendingChecks`, `unresolvedThreads`, `reason`, `url`, `nextHint`, `failureHints`, `decidedBy`, `clauses`, `actionReceipts`.
  - Continuous Watch (`DigestBatch`): `repo`, `windowStartCursor`, `windowEndCursor`, `latestHeadSha`, `supersededShas`, `urgent`, `urgentTriggers`, `morningDigest`, `droppedCount`, `checksSummary`, `commentSummaries`, `events`.
- For background tasks in your coding harness, launch `wfg` as a single blocking foreground command inside a background task so its exit wakes your session once.
- When monitoring ongoing repository or multi-PR activity (`wfg watch`), keep `--window 5m` (or `1m` / `15m`) with `--exit-on-batch` and re-arm using `--since <windowEndCursor>` rather than `--realtime`, unless immediate per-webhook wakes are explicitly required.
- Run `wfg skill --install` to install this skill into `~/.agents/skills/wfg/SKILL.md` and `~/.claude/skills/wfg/SKILL.md` offline.
- Run `wfg docs` (or `wfg docs <topic>`) to read full offline CLI and event reference pages without fetching external URLs.

## Common waits

- Pull request merge-readiness (checks + commit statuses + zero unresolved threads unless `--allow-threads` + non-conflicting):
  `wfg pr <number> ready --timeout 1h`
- Reactive composite expression (single-PR, multi-PR, or sequential stages; validate offline with `wfg check`):
  `wfg pr <number> 'ci green except "Gate: *" and threads resolved'`
  `wfg expr 'pr 10 merged and pr 11 mergeable' --timeout 1h`
  `wfg check 'ci green then comment new' --pr <number> --json`
- Custom commands and local chained actions (stored in `~/.config/wfg/commands.yaml`, `.wfg.yaml`, or `.wfg.local.yaml`):
  `wfg register <name> '<expr>' [--scope personal|repo|local] [--param <p>]*`
  `wfg commands [--json]`, `wfg describe <name>`, `wfg expand <name> [ARGS...] --pr <n>`, `wfg validate`
  `wfg pr <number> <custom-cmd> [ARGS...] [--dry-run]`
  `wfg chain '<expr-or-cmd>' --pr <number> [--dry-run]`
  `wfg trust [--revoke]` (trust current `.wfg.yaml` SHA-256 digest before running mutating repo-scoped actions; untrusted mutations return exit `3` `BLOCKED` with `REPO_COMMANDS_UNTRUSTED`)
- Wait on multiple PRs (waits until all listed PRs pass, or fails fast on the first negative or blocked PR):
  `wfg pr --prs 42,43 ready --timeout 1h`
- Pull request CI only (ignore specific non-blocking gates, or wait for all checks with `--until complete`):
  `wfg pr <number> ci --ignore "Gate: *" --timeout 45m`
  `wfg pr <number> ci --until complete --timeout 45m`
- Quiet silence window (wait until review/comments/checks/all stay quiet, or combine `--quiet` with `ready`/`ci`):
  `wfg pr <number> quiet --quiet review=2m --timeout 30m`
  `wfg pr <number> ready --quiet review=2m --timeout 1h`
- Inspect cached state and current blockers without waiting:
  `wfg explain --pr <number> [--json]`
  `wfg pr <number> explain [--json]`
- Pin to a commit SHA (exit `5` `SUPERSEDED` on push) or track new pushes with `--follow-head`:
  `wfg pr <number> ready --head <sha>`
  `wfg pr <number> ready --follow-head`
- Specific workflow run (optionally pinned to `--attempt <n>`) or latest run for a commit SHA:
  `wfg run <run-id> [--attempt <n>] --timeout 45m`
  `wfg run --workflow ci.yml --sha <commit-sha> --timeout 45m`
- New review or comment since a Sequence Cursor (`--marker` matches HTML comment markers `<!-- <MARKER> -->` inside comments/reviews; accepts bare `tag` or `<!-- tag -->`):
  `wfg pr <number> review --timeout 1h`
  `wfg pr <number> comment --marker <tag> --since <seq_n> --exclude-author <login>`
- Merge-queue outcome (merged or ejected with reason):
  `wfg pr <number> queue --timeout 2h`
- Release or deployment event (optionally filtered by tag/environment and Sequence Cursor; `wfg release` requires a Sovereign App opted into `Contents: Read-only` + `Release` post-creation):
  `wfg release [<tag>] --since <seq_n> --timeout 1h`
  `wfg deploy [--environment production] --since <seq_n> --timeout 1h`
- Coalesced continuous watch batch:
  `wfg watch --repo <owner/name> --window 5m --exit-on-batch`
- Detached waits, pull inbox, and verified wakeup destinations (no open socket required):
  `wfg pr <number> ready --detach [--intent-id <id>] [--label <text>] [--destination <dst_id>] [--json]`
  `wfg chain '<expr>' --pr <number> --detach --until-action --json` (registers pre-mutation wait stage; run local mutation after claiming verdict)
  `wfg waits list [--repo <owner/name>] [--status active|completed|cancelled|all] [--json]`
  `wfg waits cancel <wait-id> [--repo <owner/name>] [--json]`
  `wfg inbox list [--repo <owner/name>] [--include-acked] [--json]`
  `wfg inbox claim [--repo <owner/name>] [--consumer <id>] [--lease 60s] [--max-items 1] [--wait-id <id>] [--ack] [--json]` (exits `4` when empty)
  `wfg inbox ack <inbox-id> [--repo <owner/name>] --generation <n> [--json]`
  `wfg destinations add <https-url> [--label <text>] [--json]`, `verify <dst-id>`, `list`, `remove <dst-id>`
- Self-hosted Sovereign App manifest generation:
  `wfg setup --self-hosted --own-app --gateway-url https://api.<domain> --print-manifest`
- Optional Local Multiplexer daemon (`start` runs in the foreground):
  `wfg mux start`

## Exit codes

- `0` — target condition satisfied (or non-empty watch digest batch ready)
- `1` — terminal negative verdict (`CI_FAILED`, `CHANGES_REQUESTED`, `EJECTED`, `CLOSED_UNMERGED`)
- `2` — invalid arguments or target not found
- `3` — blocked (`CONFLICTING`, `THREADS_OPEN`, `PENDING_DEPLOYMENT`, `BLOCKED` e.g. `REPO_COMMANDS_UNTRUSTED`, `detached_wait_quota_exceeded`, `lease_generation_mismatch`, `lease_expired`)
- `4` — `--timeout` reached before terminal state, or empty `wfg inbox claim`
- `5` — pinned `headSha` superseded by a newer push
- `6` — authentication or Gateway connection unavailable, or uncertain local action outcome (`ACTION_OUTCOME_UNCERTAIN`, `PRE_ACTION_CURSOR_UNAVAILABLE`)