# Continuous Watch

**Continuous Watch** (`wfg watch`) delivers ongoing repository, pull-request, and workflow activity while protecting AI coding agents from webhook burst loops.

## Digest Windows

By default, `wfg watch` coalesces events inside a 5-minute **Digest Window**:

```bash
wfg watch --repo owner/name --window 5m
```

Supported Digest Window durations:

- `1m` — Near-real-time coalescing
- `5m` — Default balanced coalescing
- `15m` — Low-chatter rollup
- `30m` — Periodic summary

Within each Digest Window, **RepoHub** buffers and collapses intermediate transitions—such as matrix check-run completions, in-place bot comment edits, and superseded commits—into one net summary message. When no relevant events occur, nothing is emitted.

## Real-Time Mode and Settle Window

When lower latency matters more than batching, enable `--realtime` paired with a **Settle Window**:

```bash
wfg watch --repo owner/name --realtime --settle 15s
```

The **Settle Window** (`--settle <duration>`) starts a short quiet timer after the first matching event so trailing webhook bursts from the same GitHub action are collected before waking the caller.

## Quiet Hours and Morning Digest

Configure **Quiet Hours** to suppress non-urgent notifications overnight:

```bash
wfg watch --repo owner/name --window 5m --quiet-hours "22:00-08:00 UTC"
```

During **Quiet Hours**, RepoHub suppresses non-urgent updates and delivers one deduplicated **Morning Digest** when active hours resume.

## Filtering and Backpressure Controls

| Flag | Purpose |
| --- | --- |
| `--urgent-on <event>` | Flushes high-priority events immediately even during Quiet Hours or an open Digest Window. |
| `--ignore-self` | Suppresses events triggered by the authenticated GitHub user to prevent self-wake loops. |
| `--ignore-bots` | Suppresses events from bot accounts (`actorIsBot == true`). |
| `--max-wakes-per-hour <n>` | Applies storm backpressure by capping wakes per hour and coalescing excess events. |
| `--exit-on-batch` | Prints the next non-empty digest batch and exits with code `0` (`BATCH_READY`) so callers can re-arm with `--since seq_<n>`. |
| `--since seq_<n>` | Resumes cleanly from a previous **Sequence Cursor** with zero missed events. |
