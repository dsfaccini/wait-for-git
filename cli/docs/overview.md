# wait-for-git (`wfg`) Overview

`wait-for-git` (`wfg`, also installed as `waitforgit` and `wait-for-git`) replaces GitHub API polling loops with webhook-driven push notifications, server-side state reconciliation, and inference-safe Digest Windows for AI coding agents and developers.

Canonical online documentation: https://waitforgit.dev/docs/

## Core Concepts

- **Gateway**: Cloudflare Worker entry point that verifies GitHub webhook signatures, authenticates `wfg_` Machine Keys, enforces edge route allowlists, and routes traffic to RepoHub or a stateless relay target.
- **RepoHub**: SQLite-backed Durable Object scoped to a repository owner (`owner:<owner>`) that stores a bounded 24-hour normalized event ring buffer, evaluates wait predicates, coalesces Digest Windows, and pushes matches over Hibernatable WebSockets.
- **Machine Key**: Revocable, subscribe-only 256-bit opaque bearer token (`wfg_...`) minted during `wfg setup` after a one-time GitHub OAuth Device Flow exchange, hashed with SHA-256 at rest, and carrying zero GitHub code-read or mutation privileges.
- **One-Shot Wait**: Blocking CLI invocation (`wfg pr 42 ready`, `wfg run 12345`, `wfg status`, `wfg issue`, `wfg release`, `wfg deploy`, `wfg event`) that reconciles initial GitHub state, waits via push invalidation, prints one verdict line on stdout, and exits with a semantic status code (`0..6`).
- **Continuous Watch**: Subscription (`wfg watch`) that delivers ongoing activity in coalesced Digest Windows (`--window 5m` default) or real-time bursts (`--realtime` with `--settle`).
- **Local Multiplexer**: Optional per-user Unix domain socket daemon (`$XDG_RUNTIME_DIR/wfg.sock`) that multiplexes concurrent local CLI waiters onto one outbound WebSocket per repository owner with make-before-break connection rotation.

## Quick Start

1. Run `wfg setup` to authenticate with GitHub Device Flow and mint a `wfg_` Machine Key (or pipe an existing key with `wfg setup --api-key-stdin`).
2. Run `wfg doctor` to verify credential permissions, `scro` detection, installed agent skill drift, and Local Multiplexer health.
3. Wait on a pull request without polling:

   ```sh
   wfg pr 42 ready --timeout 1h --json
   ```

4. Monitor ongoing activity in coalesced 5-minute Digest Windows:

   ```sh
   wfg watch --repo owner/name --window 5m --exit-on-batch --json
   ```

## Management Commands

- `wfg explain [--pr <number>] [--json]` — inspect cached RepoHub state and current PR blockers (with attempt-aware failure hints) without opening a persistent wait.
- `wfg waits list|cancel` — list or cancel durable Detached Waits registered with `--detach` (see `wfg docs detached`).
- `wfg inbox list|claim|ack` — inspect, claim with fenced `leaseGeneration` leases, and acknowledge Detached Wait verdicts.
- `wfg destinations add|verify|list|remove` — register and verify HTTPS Wakeup Destinations (`/.well-known/wfg-wakeup-challenge`).
- `wfg mux start|stop|status` — manage the optional Local Multiplexer daemon (`start` runs in the foreground).
- `wfg skill [--install] [--json]` — print or install the embedded `SKILL.md` offline.
- `wfg doctor [--json]` — verify credential permissions, `scro` detection, installed skill drift, and Local Multiplexer health.
- `wfg update` — print installed version and upgrade instructions (`uv tool upgrade wfg`, `pip install -U wfg`, `npm install -g wait-for-git`).
- `wfg uninstall [--purge]` — stop the Local Multiplexer, remove non-symlink skill files, and remove config/credentials when `--purge` is passed.

## Quiet Stdout Contract

While waiting, `wfg` emits nothing on stdout. Optional progress lines appear on stderr only when `--progress` is passed. On completion, `wfg` prints exactly one structured verdict or digest batch line on stdout (JSON with `--json`) and exits with a code from `0` to `6`.
