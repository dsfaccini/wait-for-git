# Continuous Watch (`wfg watch`)

`wfg watch` delivers ongoing repository or pull-request activity in inference-safe Digest Windows (`--window 5m` default) or real-time bursts (`--realtime`).

Canonical online documentation: https://waitforgit.dev/docs/watch

## Usage

```sh
wfg watch --repo owner/name --window 5m --exit-on-batch --json
wfg watch --repo owner/name --prs 42,43 --realtime --settle 3s --exit-on-batch --json
```

## Digest Windows vs Real-Time Bursts

- **Digest Window (`--window <duration>`, `1m..=30m`, default `5m`)**: RepoHub buffers and collapses intermediate transitions (matrix check runs, in-place bot edits, superseded commits) into a single summary batch, emitting nothing when idle.
- **Real-Time Settle Window (`--realtime --settle <duration>`, `0s..=3600s`, default `3s`)**: Collects trailing webhook bursts from the same GitHub action before waking the caller. If the upstream connection drops after at least one matching event has already been collected in the Settle Window, `wfg` still flushes the collected batch with exit code `0` (`BATCH_READY`).

## Resume Without Losing Events

Every emitted batch includes `cursor` and `nextCursor` Sequence Cursors (`seq_<n>`). Re-arm the next turn with `--since <nextCursor>` to guarantee zero missed events between turns.

## Noise and Budget Controls

- `--quiet-hours "<HH:MM>-<HH:MM> <TZ>"`: Suppresses non-urgent notifications during quiet hours and delivers a Morning Digest when active hours resume.
- `--urgent-on <glob>`: Immediately flushes matching events (`pull_request.closed`, `deployment_status.*`, etc.) even during Digest Windows or Quiet Hours.
- `--ignore-self`: Filter out events triggered by the authenticated user.
- `--ignore-bots`: Filter out events where `actorIsBot` is `true`.
- `--max-wakes-per-hour <n>`: Cap wake frequency to protect LLM inference budgets during webhook storms.
- `--exit-on-batch`: Print one Digest Batch and exit `0` (ideal for harness background tasks).
- `--stream`: Continue emitting batches until interrupted or `--timeout` expires.
- `--inbox-file <path>`: Append emitted batches to a local file while keeping stdout quiet for the final verdict.
