# Workflow Runs, Statuses, Issues, Releases, Deploys, and Events

`wfg` supports One-Shot Waits beyond pull requests using the same quiet stdout contract and exit codes (`0..6`).

Canonical online documentation: https://waitforgit.dev/docs/cli/#run

## Workflow Runs (`wfg run`)

```sh
wfg run <run-id> [--attempt <n>] [--timeout 45m]
wfg run --workflow ci.yml --sha <commit-sha> [--branch <name>] [--timeout 45m]
```

Options: `--repo`, `--workflow`, `--sha`, `--branch`, `--attempt`, `--timeout` (default `1h`), `--json`, `--progress`, `--no-mux`.

## Commit Statuses (`wfg status`)

```sh
wfg status --sha <commit-sha> --context "deploy/*" [--timeout 30m]
```

Matches GitHub `status` webhook events for the specified commit SHA and context glob.

## Issues (`wfg issue`)

```sh
wfg issue <number> --on comment|label|closed|assigned [OPTIONS]
```

Supports `--since <seq_n>`, `--exclude-author <login>`, `--added <label>`, and `--removed <label>`.

## Releases (`wfg release`)

```sh
wfg release [<tag>] [--repo owner/name] [--since <seq_n>] [--timeout 1h]
```

Waits for a `release` webhook matching the optional tag name and Sequence Cursor (`--since`). Because GitHub requires `Contents: Read-only` for the `Release` webhook event, the default zero-`contents` Sovereign App manifest omits `release`; self-hosted operators must opt into `Contents: Read-only` and `Release` in their private GitHub App settings after creation to use `wfg release`.

## Deployments (`wfg deploy`)

```sh
wfg deploy [--environment production] [--sha <commit-sha>] [--since <seq_n>] [--timeout 1h]
```

Returns `DEPLOYED` (`0`) on `success`, `CI_FAILED` (`1`) on `failure`/`error`, or `PENDING_DEPLOYMENT` (`3`) on `waiting`/`pending_approval`/`requested` or `deployment_protection_rule` (while `pending` continues waiting server-side).

## Arbitrary Events (`wfg event`)

```sh
wfg event --on "workflow_dispatch.*" [--since seq_10] [--timeout 1h]
```

Matches normalized `<event>.<action>` or `<event>` webhook keys using glob patterns (`*` and `?`).
