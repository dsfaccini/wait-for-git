# Security Model

`wait-for-git` minimizes credential blast radius, local attack surface, and token exposure across both the Gateway and CLI.

Canonical online documentation: https://waitforgit.dev/docs/security/

## Subscribe-Only Machine Keys

- During `wfg setup`, GitHub OAuth Device Flow yields a short-lived user token (`ghu_...`).
- The CLI exchanges that token once at `POST /v1/auth/exchange` for a revocable, subscribe-only 256-bit `wfg_` Machine Key, immediately zeroizes the `ghu_` buffer in memory, and never persists or logs `ghu_` tokens.
- `ControlPlaneDO` (the Gateway control plane) stores only SHA-256 hashes of `wfg_` Machine Keys, and RepoHub never stores repository source code.
- Pass keys non-interactively via `--api-key-stdin` or the `WFG_API_KEY` environment variable, never as CLI arguments that expose secrets in process listings.
- WebSocket authentication uses the `Authorization: Bearer` HTTP header exclusively, never URL query strings.
- Detached Waits, Pull Inbox items, and Wakeup Destinations remain scoped to the authenticating owner and repository/installation allowlist. Revoking a Machine Key cancels its active Detached Waits and quarantines pending wakeup deliveries.
- Wakeup Destinations require `/.well-known/wfg-wakeup-challenge` domain verification, pass strict SSRF checks (HTTPS port 443, public hosts only, redirects blocked), and receive metadata-only HMAC-SHA256-signed payloads (`<timestamp>.<rawBody>`) with zero comment bodies, logs, source code, or tokens.

## `scro` Vault Integration

If `scro` is installed on the host, `wfg` detects it automatically during `wfg setup` and `wfg doctor` and recommends storing `WFG_API_KEY` inside the `scro` vault:

```sh
scro run -- wfg pr 42 ready --json
```

`wfg` checks `WFG_API_KEY` in the environment before falling back to the local credentials file (`$XDG_CONFIG_HOME/wfg/credentials.json` or `~/.config/wfg/credentials.json`).

## Local Chained Actions and Repo Trust Gating

- Custom commands execute zero arbitrary shell code: bodies are parsed as `wfg` expressions and built-in `gh` action primitives (`label add`, `request-review`, `enqueue`, `wake`), and `gh` is invoked directly with explicit argv and JSON on stdin (never `sh -c`).
- Parameter substitution operates on the lexed token stream rather than raw string interpolation, rejecting whitespace, control characters, quotes, shell metacharacters, parentheses, `$`, and bare operator keywords.
- Mutating plans that reference any command from `<git-root>/.wfg.yaml` are refused with exit `3` (`BLOCKED`, `REPO_COMMANDS_UNTRUSTED`) unless the exact SHA-256 digest of `.wfg.yaml` is recorded in `$XDG_CONFIG_HOME/wfg/trusted-repos.json` (`0600`) via `wfg trust`. Editing `.wfg.yaml` immediately invalidates the stored digest. Pure-wait `.wfg.yaml` commands and `--dry-run` previews require no trust approval.
- Personal (`commands.yaml`) and local (`.wfg.local.yaml`) command files, `trusted-repos.json`, and the intent journal refuse symlinks, foreign owners, and group/world-writable modes.
- Every mutating action is recorded in `$XDG_STATE_HOME/wfg/intents.json` (`0600`) under an exclusive `flock` (`intents.json.lock`) before calling `gh`: `confirmed` intents reuse their prior receipt idempotently, while `attempting`, `uncertain`, or `stale_after_send` intents refuse blind retries with exit `6` (`ACTION_OUTCOME_UNCERTAIN`). Run `gh` inside `scro run --` when `scro` gates GitHub credentials on the host.

## Local Filesystem and Socket Hardening

- Configuration directories are created with mode `0700`; credential files are written atomically with mode `0600` (`O_CREAT | O_EXCL | O_NOFOLLOW`, `sync_all`, `rename`).
- Installed agent skill files refuse to follow or overwrite symlinks at either the target file or parent directory.
- The Local Multiplexer binds `$XDG_RUNTIME_DIR/wfg.sock` (or a `0700` per-user directory, never bare `/tmp/wfg.sock`) with mode `0600`, verifies real Unix socket type and current effective UID via `symlink_metadata`, and probes liveness before removing stale sockets.
- IPC frames are bounded to 1 MiB newline-delimited JSON to prevent memory exhaustion.
- TLS connections use `rustls` backed by `aws-lc-rs` with post-quantum hybrid key exchange (`X25519MLKEM768`) and Mozilla WebPKI roots.
