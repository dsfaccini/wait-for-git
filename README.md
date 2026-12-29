# wait-for-git (`wfg`)

Turn GitHub polling into push.

AI coding agents and CI automations burn millions of GitHub REST and GraphQL calls—and thousands of idle LLM timer turns—polling pull requests, workflow runs, review threads, and merge queues. `wait-for-git` (`wfg` / `waitforgit`) turns GitHub webhooks and state reconciliation on Cloudflare Workers + Durable Objects into a deterministic, zero-polling CLI and agent skill.

- **One-shot waits (`wfg pr 42 ready`, `wfg run --workflow ci.yml --sha <sha>`):** Blocks quietly at zero tokens, reconciles post-push startup gaps and reruns on the server, prints one structured verdict line, and exits with a semantic exit code (`0..6`).
- **Inference-safe continuous watches (`wfg watch --repo owner/name --window 5m`):** Collapses matrix check bursts and in-place bot comment edits into coalesced digest windows, supports Quiet Hours morning digests, and prevents webhook storms from draining agent inference budgets.
- **GitHub-only login & `scro` integration (`wfg setup`):** Exchanges a one-time GitHub Device Flow code for a narrow, subscribe-only `wfg_` Machine Key (recommended for storage in [scro](https://scro.dev)), and installs the `wfg` agent skill plus offline `wfg docs`.
- **Self-hostable or hosted (`https://waitforgit.dev`):** Open-source Cloudflare Workers + SQLite Durable Objects (`RepoHubDO` and `ControlPlaneDO`) stack hardened with OpenTofu IaC and edge WAF rules, supporting both Official App Relay (`POST /v1/relay/verify`) and 2-click Sovereign App setup (`wfg setup --self-hosted --own-app --gateway-url https://api.<domain> --print-manifest`). See [infra/README.md](infra/README.md) for deployment and Gateway secret configuration (`GITHUB_WEBHOOK_SECRET`, `RELAY_SIGNING_SECRET`, `RELAY_DEFAULT_MONTHLY_LIMIT`, `GITHUB_API_BASE_URL`, `ACCESS_AUD`, `ACCESS_TEAM_DOMAIN`), plus the optional `WFG_GITHUB_CLIENT_ID` CLI environment variable for `wfg setup`.

## Install

```bash
uv tool install wfg
# or via npm:
npm install -g wait-for-git

wfg setup
```

PyPI publishes `wfg`, `waitforgit`, and `wait-for-git`; npm publishes `wait-for-git` (with `wait-for-git-{linux,darwin}-{x64,arm64}` platform binaries). Every package installs the `wfg`, `waitforgit`, and `wait-for-git` CLI commands.

## Local Playground

Spin up a self-contained local `workerd` Gateway, static Site/Console, mock GitHub OAuth/REST/webhook server, and interactive control dashboard with one command:

```bash
pnpm run playground
```

Run the automated end-to-end smoke test (ephemeral ports, Device Flow, PR readiness, issue close, and automatic teardown):

```bash
pnpm run playground:smoke
```

## Contributing & Security

- Feature requests and bug reports are welcome in GitHub Issues ([CONTRIBUTING.md](CONTRIBUTING.md)). External pull requests are not accepted.
- Report security vulnerabilities privately via GitHub Security Advisories ([SECURITY.md](SECURITY.md)).
- Licensed under [Apache-2.0](LICENSE).
