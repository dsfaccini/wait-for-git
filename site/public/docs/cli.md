# CLI Reference

`wfg` executes deterministic **One-Shot Wait** commands and ongoing **Continuous Watch** subscriptions without polling the GitHub API.

## One-Shot Wait

A One-Shot Wait reconciles initial GitHub state, awaits a terminal condition via push invalidation from **RepoHub**, prints one structured verdict record on stdout, and exits with a semantic exit code (`0..6`).

```bash
wfg pr 42 ready
wfg pr 42 quiet --quiet review=2m
wfg explain --pr 42 --json
wfg run 12345
wfg run --workflow ci.yml --sha <commit-sha> --attempt 1
wfg release --since seq_10
wfg deploy --environment production
```

- `wfg release` matches release webhook events (`EVENT_MATCHED`, or `COMPLETE` once reconciled, exit `0`). Because GitHub requires `Contents: Read-only` for the `Release` webhook event, the default zero-`contents` Sovereign App manifest omits `release`; self-hosted operators must opt into `Contents: Read-only` and `Release` in their private GitHub App settings after creation to use `wfg release`.
- `wfg deploy` returns `DEPLOYED` (exit `0`) on `success`, `CI_FAILED` (exit `1`) on `failure`/`error`, and `PENDING_DEPLOYMENT` (exit `3`) on `waiting` (`pending` continues waiting server-side).

## Key Flags

| Flag | Default | Purpose |
| --- | --- | --- |
| `--quiet <stream>=<duration>` | none (`review=2m` on `pr quiet`) | Requires silence on `review`, `comments`, `checks`, or `all` (`1s..=24h`) before matching (distinct from watch **Quiet Hours**). |
| `--cancel-grace <duration>` | `90s` | Holds premature `READY` or `CANCELLED` verdicts during the **Startup Gap** immediately after a `git push` or concurrency cancellation. |
| `--since seq_<n>` | none | Passes a **Sequence Cursor** so re-arming between agent turns loses zero events. |
| `--timeout <duration>` | command default | Bounds total wait duration before exiting with code `4` (`TIMEOUT`). |
| `--json` | off | Emits the terminal verdict or digest record in structured JSON format on stdout. |
| `--progress` | off | Emits progress diagnostics to stderr only while keeping stdout quiet. |

## Built-In Documentation Commands

- `wfg skill` — Prints the compiled-in agent skill (`SKILL.md`).
- `wfg skill --install` — Installs `SKILL.md` to `~/.agents/skills/wfg/SKILL.md` and `~/.claude/skills/wfg/SKILL.md` offline.
- `wfg docs [topic]` — Prints offline documentation directly from the CLI binary.

## Startup Gap Protection

Immediately after a `git push` or concurrency cancellation, GitHub can take several seconds to create replacement check suites and check runs. During the **Startup Gap**, RepoHub withholds premature `READY` or `CANCELLED` verdicts until `--cancel-grace` (default `90s`) elapses or replacement checks appear.

## Sequence Cursor

RepoHub assigns a monotonic **Sequence Cursor** (`seq_<n>`) to every normalized event and digest batch in its 24-hour ring buffer. Pass `--since seq_<n>` on the next invocation to resume right after the last delivered event.

## Output Discipline

- Stdout stays completely silent during the wait.
- On completion, `wfg` writes exactly one structured verdict or digest record to stdout.
- Progress diagnostics go exclusively to stderr when requested.

## Semantic Exit Codes

| Code | Name | Verdicts |
| --- | --- | --- |
| `0` | `MATCH` | `READY`, `GREEN`, `COMPLETE`, `QUIET`, `MERGED`, `REVIEWED`, `COMMENTED`, `LABEL_MATCHED`, `DEPLOYED`, `EVENT_MATCHED`, `BATCH_READY` |
| `1` | `NEGATIVE_VERDICT` | `CI_FAILED`, `CHANGES_REQUESTED`, `EJECTED`, `CLOSED_UNMERGED` |
| `2` | `USAGE_ERROR` | Invalid CLI flags or arguments |
| `3` | `BLOCKED` | `CONFLICTING`, `THREADS_OPEN`, `PENDING_DEPLOYMENT`, `BLOCKED` |
| `4` | `TIMEOUT` | `TIMEOUT` |
| `5` | `SUPERSEDED` | `SUPERSEDED` |
| `6` | `UNAVAILABLE` | `UNAVAILABLE` |

## Local Multiplexer

When several local CLI processes wait concurrently, `wfg` can route them through the optional per-user **Local Multiplexer** at `$XDG_RUNTIME_DIR/wfg.sock` (started in the foreground with `wfg mux start`). The multiplexer shares one outbound WebSocket connection per repository owner to the Gateway and rotates connections with make-before-break handoff.

## Reactive Expressions and Custom Commands

Use `wfg expr`, `wfg pr <number> '<expression>'`, or `wfg chain` to evaluate composable **Reactive Expressions** (`and`, `or`, `not`, `then`, `for`, `within`) inside RepoHub, and validate them offline with `wfg check '<expression>' [--pr <n>] [--json]`. Define reusable **Custom Commands** in `~/.config/wfg/commands.yaml`, `<git-root>/.wfg.yaml`, or `<git-root>/.wfg.local.yaml` with `wfg register`, inspect them with `wfg commands`, `wfg describe`, `wfg expand`, and `wfg validate`, and approve mutating repo-scoped **Local Actions** with `wfg trust`.

## Detached Waits, Pull Inbox, and Wakeup Destinations

Pass `--detach` on any One-Shot Wait (with optional `--intent-id`, `--label`, `--destination`, and `--until-action` for mutating chains) to register a durable **Detached Wait** inside RepoHub with zero open WebSocket connections:

```bash
wfg pr 42 ready --detach --intent-id pr42-ready --json
wfg waits list --repo owner/name --status active --json
wfg waits cancel <wait-id> --repo owner/name --json
wfg inbox list --repo owner/name --json
wfg inbox claim --repo owner/name --consumer worker-1 --lease 60s --json
wfg inbox ack <inbox-id> --repo owner/name --generation <n> --json
wfg destinations add https://hooks.example.org/wakeup --label "CI wakeup" --json
wfg destinations verify <destination-id> --json
wfg destinations list --json
wfg destinations remove <destination-id> --json
```

- `wfg inbox claim` acquires expiring fenced leases (`leaseGeneration`) and exits `4` when the **Pull Inbox** is empty. Pass `--ack` to acknowledge immediately after claiming.
- Stale or expired `ack` generations exit `3` (`lease_generation_mismatch` or `lease_expired`), while duplicate acks for the current generation succeed idempotently (`0`).
- **Wakeup Destinations** deliver HMAC-SHA256-signed, metadata-only HTTPS notifications with backoff retries and quarantine without losing Pull Inbox items.
