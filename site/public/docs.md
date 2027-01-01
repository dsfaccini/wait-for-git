# wait-for-git (wfg) Documentation

`wait-for-git` (`wfg`) replaces GitHub API polling loops with webhook-driven push notifications, server-side GitHub state reconciliation inside **RepoHub**, and inference-safe **Digest Windows** for AI coding agents and developers.

## Quickstart

```bash
uv tool install wfg
# or: npm install -g wait-for-git
wfg setup
```

## Guides

- [Setup Guide](/docs/setup.md): Install `wfg`, authenticate via GitHub Device Flow, mint a subscribe-only `wfg_` Machine Key, and store it in [scro](https://scro.dev).
- [CLI Reference](/docs/cli.md): Run a One-Shot Wait, handle Startup Gaps with `--cancel-grace 90s`, resume cleanly with Sequence Cursor `--since seq_<n>`, branch on semantic exit codes `0..6`, and share sockets with the Local Multiplexer.
- [Continuous Watch](/docs/continuous-watch.md): Stream ongoing repository activity with Digest Windows (`1m`, `5m`, `15m`, `30m`), Settle Window, Quiet Hours Morning Digest, `--urgent-on`, `--ignore-self`, and `--max-wakes-per-hour`.
- [Self-Hosting](/docs/self-hosting.md): Compare hosted vs self-hosted modes, Official App Relay, and 2-click Sovereign App setup (`wfg setup --self-hosted --own-app`) on Cloudflare Workers, RepoHub SQLite Durable Objects, and OpenTofu WAF rules.
- [Security](/docs/security.md): GitHub-only auth, zero raw `ghu_` token retention, 256-bit SHA-256-hashed `wfg_` Machine Keys, read-only Sovereign App permissions with zero `contents` access, Cloudflare Access origin JWT verification, and edge route-to-WAF parity.
- [Glossary](/docs/glossary.md): Canonical definitions for `wait-for-git` domain terms, including Reactive Expressions, Detached Waits, Pull Inbox, and Wakeup Destinations.

## Core Architecture

- **Gateway**: Cloudflare Worker entry point that verifies GitHub webhook signatures, authenticates `wfg_` Machine Keys, enforces edge route policies, and routes traffic to the target RepoHub or relay target.
- **RepoHub**: SQLite-backed Cloudflare Durable Object (`RepoHubDO`) scoped to a repository owner (`owner:<owner>`) that stores a bounded 24-hour normalized event ring buffer, evaluates wait predicates, coalesces Digest Windows, and pushes matches over Hibernatable WebSockets.
- **Machine Key**: Revocable, subscribe-only 256-bit opaque bearer token (`wfg_...`) minted during `wfg setup` after a one-time GitHub OAuth Device Flow exchange, hashed with SHA-256 at rest, and carrying zero GitHub code-read or mutation privileges.
- **Sequence Cursor**: Monotonic integer identifier (`seq_<n>`) assigned by RepoHub to every stored event or digest batch so a caller re-arming with `--since seq_<n>` loses zero events between turns.
