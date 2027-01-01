# Glossary

Canonical terms for `wait-for-git` (`wfg`). Use these terms across code, CLI help, logs, and documentation. Add a term here before introducing a new domain concept, and make the first sentence define the term on its own.

## Gateway
A Cloudflare Worker entry point that verifies GitHub webhook signatures, authenticates `wfg_` Machine Keys, enforces edge route policies, and routes traffic to the target RepoHub or stateless relay target.

## RepoHub
A SQLite-backed Cloudflare Durable Object (`RepoHubDO`) scoped to a repository owner (`owner:<owner>`) that stores a bounded 24-hour normalized event ring buffer, evaluates wait predicates, coalesces digest windows, and pushes matches over Hibernatable WebSockets.

## Machine Key
A revocable, subscribe-only 256-bit opaque bearer token (`wfg_...`) minted during `wfg setup` after a one-time GitHub OAuth Device Flow exchange, hashed with SHA-256 at rest, and carrying zero GitHub code-read or mutation privileges.

## One-Shot Wait
A blocking CLI invocation (such as `wfg pr 42 ready` or `wfg run 12345`) that reconciles initial GitHub state, awaits a terminal condition via push invalidation, prints a single verdict line on stdout, and exits with a semantic status code (`0..6`).

## Continuous Watch
A subscription (`wfg watch ...`) that delivers ongoing repository, pull-request, or workflow activity either in coalesced Digest Windows (`--window 5m` default) or in real-time bursts (`--realtime`).

## Digest Window
A configurable time window (`1m`, `5m`, `15m`, `30m`) during which RepoHub buffers and collapses intermediate transitions—such as matrix check-run completions, in-place bot comment edits, and superseded commits—into one net summary message, emitting nothing when idle.

## Settle Window
A short quiet timer (`--settle <duration>`, for example `--settle 15s`) after the first matching event in real-time mode that collects trailing webhook bursts from the same GitHub action before waking the caller.

## Quiet Hours
A user- or CLI-configured schedule (`--quiet-hours "<HH:MM>-<HH:MM> <TZ>"`) during which RepoHub suppresses non-urgent notifications and delivers one deduplicated Morning Digest when active hours resume.

## Sequence Cursor
A monotonic integer identifier (`seq_<n>`) assigned by RepoHub to every stored event or digest batch so a caller re-arming with `--since seq_<n>` loses zero events between turns.

## Startup Gap
The interval immediately after a `git push` or concurrency cancellation before GitHub registers replacement check suites and check runs, during which `wfg` holds premature `READY` or `CANCELLED` verdicts (`--cancel-grace`, default 90 seconds).

## Official App Relay
A self-hosted mode in which the official `wait-for-git` GitHub App verifies incoming GitHub webhooks and statelessly forwards the signed payload to a domain-verified self-hosted Gateway up to its plan's monthly delivery allowance.

## Sovereign App
A self-hosted mode (`wfg setup --self-hosted --own-app`) that uses the 2-click GitHub App Manifest flow to create the operator's own private GitHub App delivering webhooks directly from GitHub to the operator's Gateway.

## Local Multiplexer
An optional per-user Unix domain socket daemon (`$XDG_RUNTIME_DIR/wfg.sock`) managed by `wfg` that multiplexes concurrent local CLI waiters onto one outbound WebSocket per repository owner with make-before-break connection rotation.

## Custom Command
A named, optionally parameterized `wfg` workflow stored in personal (`commands.yaml`), repository (`.wfg.yaml`), or local override (`.wfg.local.yaml`) YAML files and expanded with AST-token parameter substitution rather than shell interpolation.

## Local Action
A built-in sequential `then` stage (`label add`, `request-review`, `enqueue`, or terminal `wake`) executed locally by the CLI via `gh` with per-PR `headSha` pinning, explicit `.wfg.yaml` digest trust gating, and a single-attempt intent journal.

## Reactive Expression
A composable boolean and temporal wait formula (`and`, `or`, `not`, `then`, `for`, `within`, compiled as `bundle.v1`) evaluated with 3-valued snapshot logic inside RepoHub across one or more pull requests.

## Detached Wait
A durable wait condition registered via `POST /v1/waits` (`--detach`) that executes inside RepoHub across hibernation and restarts with zero open WebSocket or running CLI process, writing its terminal verdict into the Pull Inbox.

## Pull Inbox
A transactional, owner- and repository-scoped verdict queue stored in RepoHub SQLite (`repo_hub_inbox`) where detached-wait completions are claimed under expiring fenced leases (`leaseGeneration`) and acknowledged idempotently.

## Wakeup Destination
A domain-verified (`/.well-known/wfg-wakeup-challenge`), SSRF-guarded HTTPS endpoint receiving HMAC-SHA256-signed, metadata-only notifications when a Detached Wait completes, with retry backoff and quarantine preserving Pull Inbox delivery.
