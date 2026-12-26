# wait-for-git (`wfg`)

Turn GitHub polling into push.

AI coding agents and CI automations burn millions of GitHub REST and GraphQL calls—and thousands of idle LLM timer turns—polling pull requests, workflow runs, review threads, and merge queues. `wait-for-git` (`wfg` / `waitforgit`) turns GitHub webhooks and state reconciliation on Cloudflare Workers + Durable Objects into a deterministic, zero-polling CLI and agent skill.

- **One-shot waits (`wfg pr 42 ready`, `wfg run --workflow ci.yml --sha <sha>`):** Blocks quietly at zero tokens, reconciles post-push startup gaps and reruns on the server, prints one structured verdict line, and exits with a semantic exit code (`0..6`).
- **Inference-safe continuous watches (`wfg watch --repo owner/name --window 5m`):** Collapses matrix check bursts and in-place bot comment edits into coalesced digest windows, supports Quiet Hours morning digests, and prevents webhook storms from draining agent inference budgets.
- **GitHub-only login & `scro` integration (`wfg setup`):** Exchanges a one-time GitHub Device Flow code for a narrow, subscribe-only `wfg_` Machine Key (recommended for storage in [scro](https://scro.dev)), and installs the `wfg` agent skill plus offline `wfg docs`.
- **Self-hostable or hosted (`https://waitforgit.dev`):** Open-source Cloudflare Workers + SQLite Durable Objects stack hardened with OpenTofu IaC and edge WAF rules, supporting both Official App Relay and 2-click Sovereign App setup.

## Install

```bash
uv tool install wfg
wfg setup
```

Also published as `waitforgit` and `wait-for-git` on PyPI and npm.

## Contributing & Security

- Feature requests and bug reports are welcome in GitHub Issues ([CONTRIBUTING.md](CONTRIBUTING.md)). External pull requests are not accepted.
- Report security vulnerabilities privately via GitHub Security Advisories ([SECURITY.md](SECURITY.md)).
- Licensed under [Apache-2.0](LICENSE).
