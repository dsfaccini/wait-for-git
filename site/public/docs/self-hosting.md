# Self-Hosting

`wait-for-git` is designed to run cleanly on your own Cloudflare account with OpenTofu-managed infrastructure.

## Hosted vs Self-Hosted Modes

| Mode | Webhook Ingress | Setup Command | Data Boundary |
| --- | --- | --- | --- |
| Hosted (`waitforgit.dev`) | Managed Gateway and RepoHub | `wfg setup` | Operated by `waitforgit.dev` |
| Official App Relay | Official GitHub App verifies signatures and statelessly forwards signed payloads to your domain-verified Gateway | `wfg setup --self-hosted` | Event history lives in your own RepoHub SQLite Durable Object |
| Sovereign App | Your private GitHub App sends webhooks directly from GitHub to your Gateway | `wfg setup --self-hosted --own-app` | Zero-transit sovereign isolation |

## Official App Relay

With **Official App Relay**, you avoid registering and maintaining your own GitHub App. The official GitHub App verifies incoming GitHub webhook signatures and statelessly forwards the signed payload to your domain-verified self-hosted Gateway up to the configured monthly delivery allowance. Hostname validation blocks loopback, private, link-local, and metadata addresses to guard against SSRF.

## 2-Click Sovereign App

For complete webhook isolation, run:

```bash
wfg setup --self-hosted --own-app
```

This uses GitHub's 2-click App Manifest flow to register a private **Sovereign App** (`public: false`) pointing its webhook URL directly to `https://<your-gateway>/webhooks/github`. The generated manifest requests only read-only permissions and explicitly excludes `contents` access and all write permissions.

## Stack Overview

- **Cloudflare Workers Gateway**: Native V8 TypeScript entry point handling webhook HMAC verification, `wfg_` Machine Key authentication, OAuth exchange, and routing.
- **RepoHub SQLite Durable Objects (`RepoHubDO`)**: Repository- or installation-scoped Durable Objects storing a bounded 24-hour normalized event ring buffer, evaluating wait predicates, coalescing Digest Windows, and pushing updates over Hibernatable WebSockets.
- **OpenTofu WAF and Route Parity**: Provisions Workers, Durable Objects, disabled `workers_dev` and `preview_urls`, Cloudflare Access admin protection, and Zone WAF allowlists derived from `gateway/src/routes.ts` so unknown paths drop at the Cloudflare edge before invoking metered Workers.
