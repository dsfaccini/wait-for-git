# Detached Waits, Pull Inbox, and Wakeup Destinations

Use `--detach` to register a durable Detached Wait inside RepoHub without keeping a WebSocket connection or CLI process open.

Canonical online documentation: https://waitforgit.dev/docs/cli/#detached-waits

## Registering Detached Waits

Pass `--detach` on any One-Shot Wait (`wfg pr`, `wfg run`, `wfg status`, `wfg issue`, `wfg release`, `wfg deploy`, `wfg event`, `wfg expr`, `wfg chain`, or custom commands):

```sh
wfg pr 42 ready --detach --intent-id pr42-ready --label "PR #42" --json
wfg pr 42 ready --detach --destination dst_123 --json
wfg waits list [--repo <owner/name>] [--status active|completed|cancelled|all] [--json]
wfg waits cancel <wait-id> [--repo <owner/name>] [--json]
```

- `--intent-id <id>`: Deduplicates retries per `(ownerUserId, repo, clientIntentId)` even at the owner's active quota cap.
- `--destination <dst_id>`: Attaches a verified Wakeup Destination to receive a signed notification when the wait finishes.
- `--label <text>`: Optional human-readable label stored with the wait and its inbox item.
- `--until-action`: Required when detaching a mutating `wfg chain` or custom command (`wfg_` Machine Keys are subscribe-only, so local mutations never run server-side). Registers only the leading wait stage and prints `nextAction` to run after claiming the verdict.

## Pull Inbox Leasing and Fencing

When a Detached Wait finishes or times out, RepoHub atomically completes the wait and inserts one unique item into the owner's Pull Inbox (`repo_hub_inbox`).

```sh
wfg inbox list [--repo <owner/name>] [--include-acked] [--json]
wfg inbox claim [--repo <owner/name>] [--consumer <id>] [--lease 60s] [--max-items 1] [--wait-id <id>] [--ack] [--json]
wfg inbox ack <inbox-id> [--repo <owner/name>] --generation <n> [--json]
```

- `wfg inbox claim` increments `leaseGeneration` on every claim under a synchronous transaction. Lease duration accepts `15s..=10m` (default `60s`), and `--max-items` accepts `1..=20` (default `1`).
- Empty claims return `EMPTY` (or `{"items":[],"claimed":0}` with `--json`) and exit `4`.
- Pass `--ack` on `claim` to acknowledge immediately after claiming.
- Stale or expired `ack` generations are rejected with HTTP `409` (exit `3`, `lease_generation_mismatch` or `lease_expired`). Duplicate `ack` with the current generation succeeds idempotently (exit `0`).

## Wakeup Destinations

Wakeup Destinations deliver metadata-only HMAC-SHA256-signed HTTPS POST notifications (`X-Wfg-Signature-256`, `X-Wfg-Timestamp`, `X-Wfg-Delivery`, `X-Wfg-Audience`) without comment bodies, logs, source code, or tokens.

```sh
wfg destinations add https://hooks.example.org/wakeup --label "CI wakeup" --json
# Serve <challengeToken> at https://hooks.example.org/.well-known/wfg-wakeup-challenge
wfg destinations verify <destination-id> --json
wfg destinations list [--json]
wfg destinations remove <destination-id> --json
```

- `verify` returns the 64-character hex `signingSecret` once. Subsequent `list` calls never expose secrets.
- Verify signatures against `<timestamp>.<rawBody>` using HMAC-SHA256.
- Transient failures (`408`, `429`, `5xx`, timeout, network error) retry via Durable Object alarms (`30s`, `2m`, `10m`, `10m`, max `5` attempts). Persistent `4xx`, redirects, or SSRF rejections quarantine delivery immediately without losing the Pull Inbox item.
- Active Detached Wait caps and daily wakeup delivery budgets are enforced per owner (X3); quota exhaustion returns HTTP `429` (exit `3`, `detached_wait_quota_exceeded`).
