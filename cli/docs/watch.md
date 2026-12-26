# Continuous Watch (`wfg watch`)

`wfg watch` delivers ongoing repository or pull-request activity in inference-safe Digest Windows (`--window 5m` default) or real-time bursts (`--realtime`).

Canonical online documentation: https://waitforgit.dev/docs/continuous-watch/

## Usage

```sh
wfg watch --repo owner/name --window 5m --exit-on-batch --json
wfg watch --repo owner/name --prs 42,43 --realtime --settle 3s --exit-on-batch --json
wfg watch --repo owner/name --window 5m --stream --inbox-file events.jsonl
```

## Digest Windows vs Real-Time Bursts

- **Digest Window (`--window <duration>`, `1m..=30m`, default `5m`)**: Buffers and collapses intermediate transitions (matrix check runs, in-place bot edits, superseded commits) into a single digest batch, emitting nothing when idle.
- **Real-Time Settle Window (`--realtime --settle <duration>`, `0s..=3600s`, default `3s`)**: Collects trailing webhook bursts from the same GitHub action before waking the caller. If the upstream connection drops after at least one matching event has already been collected in the Settle Window, `wfg` still flushes the collected batch with exit code `0` (`BATCH_READY`).

## Resume Without Losing Events

Every emitted `DigestBatch` includes `windowStartCursor` and `windowEndCursor` (latest event Sequence Cursor, `seq_<n>`). Re-arm the next turn with `--since <windowEndCursor>` to guarantee zero missed events between turns.

## Noise and Budget Controls

- `--quiet-hours "<HH:MM>-<HH:MM> <TZ>"`: Suppresses non-urgent notifications during quiet hours and delivers a Morning Digest when active hours resume.
- `--urgent-on <glob>`: Immediately flushes matching events (`pull_request.closed`, `deployment_status.*`, etc.) even during Digest Windows or Quiet Hours.
- `--ignore-self`: Filter out events triggered by the authenticated user.
- `--ignore-bots`: Filter out events where `actorIsBot` is `true`.
- `--max-wakes-per-hour <n>`: Cap wake frequency to protect LLM inference budgets during webhook storms.
- `--exit-on-batch`: Print one digest batch and exit `0` (cannot be combined with `--stream`).
- `--stream`: Keep the subscription open and emit each digest batch until interrupted or `--timeout` expires.
- `--inbox-file <path>`: Append emitted `DigestBatch` JSON lines to a non-symlink `0600` file, suppressing per-batch stdout and printing one final summary verdict on exit.

## JSON Output (`DigestBatch`)

- `repo` — `owner/name` repository slug
- `windowStartCursor` — starting Sequence Cursor (`seq_<n>`) of the batch window
- `windowEndCursor` — latest event Sequence Cursor (`seq_<n>`); pass to `--since` on the next turn
- `latestHeadSha` — optional latest head commit SHA seen in the window
- `supersededShas` — commit SHAs superseded by newer pushes in the window
- `urgent` — boolean indicating whether an `--urgent-on` rule triggered immediate flush
- `urgentTriggers` — array of matched `--urgent-on` triggers
- `morningDigest` — boolean indicating whether this batch flushed after Quiet Hours
- `droppedCount` — number of events collapsed or suppressed by noise controls
- `checksSummary` — coalesced pass/fail/pending check summary
- `commentSummaries` — coalesced comment and edit summaries
- `events` — array of normalized `WfgEvent` objects
