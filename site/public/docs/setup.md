# Setup Guide

Get started with `wait-for-git` (`wfg`) in two commands.

## 1. Install the CLI

```bash
uv tool install wfg
# or via npm:
npm install -g wait-for-git
```

PyPI publishes `wfg`, `waitforgit`, and `wait-for-git`; npm publishes `wait-for-git`. Both install the `wfg`, `waitforgit`, and `wait-for-git` CLI commands.

## 2. Run `wfg setup`

```bash
wfg setup
```

`wfg setup` performs a one-time **GitHub-only Device Flow** exchange. There are no email addresses and no passwords.

During setup:

1. Authenticate with GitHub in your browser using the Device Flow code.
2. Choose the GitHub App installation and repositories you want to watch.
3. The Gateway verifies your authorized installations and repositories, exchanges the GitHub OAuth token once, and discards the raw `ghu_...` token immediately.
4. A revocable, subscribe-only 256-bit **Machine Key** (`wfg_...`) is minted and returned once. `ControlPlaneDO` (the Gateway control plane) stores only its SHA-256 hash.

## 3. Store Your Machine Key Safely

We recommend storing WFG_API_KEY in [scro](https://scro.dev) so coding agents can wait on GitHub events without holding raw credentials.

Machine Keys are scoped strictly to authorized repositories and installations, carry zero GitHub code-read or write permissions, and can be revoked at any time via `DELETE /v1/keys` (the hosted [Console](/console/) is currently a static preview).

## 4. Verify with a First Wait

```bash
wfg pr 42 ready
wfg watch --repo owner/name --window 5m
```

## Self-Hosted Onboarding

To point the CLI at your own Cloudflare Workers deployment instead of `waitforgit.dev`:

- **Official App Relay**: `wfg setup --self-hosted`
- **Sovereign App (2-click GitHub App Manifest)**: `wfg setup --self-hosted --own-app`

See the [Self-Hosting guide](/docs/self-hosting.md) for deployment architecture details.
