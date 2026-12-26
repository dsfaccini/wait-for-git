# Security

`wait-for-git` minimizes credential exposure, GitHub permission scope, and public attack surface by construction.

## GitHub-Only Authentication

Users sign in exclusively through GitHub OAuth Device Flow or web OAuth with PKCE (`S256`) and 256-bit CSRF `state` validation. There are no email accounts and no password stores.

## Zero Raw GitHub Token Retention

During `/v1/auth/exchange`, the Gateway uses the incoming GitHub user access token (`ghu_...`) once to verify the user's identity and authorized GitHub App installations and repositories. The raw `ghu_...` token is never stored in RepoHub SQLite, never returned to callers, and never echoed in sanitized error responses.

## 256-Bit Machine Keys Hashed with SHA-256

Each **Machine Key** (`wfg_...`) is generated with 256 bits of CSPRNG entropy (unpadded base64url, 43 characters after `wfg_`). Only its lowercase hex SHA-256 digest and short display prefix are stored. Incoming bearer tokens are verified with constant-time comparison, revoked keys are rejected immediately, and subscription checks fail closed when scope arrays are empty or do not match the target repository and installation.

We recommend storing WFG_API_KEY in [scro](https://scro.dev) so coding agents can wait on GitHub events without holding raw credentials.

## Read-Only Sovereign App Permissions

The 2-click **Sovereign App** manifest requests only minimal read-only permissions:

- `checks: read`
- `statuses: read`
- `pull_requests: read`
- `issues: read`
- `actions: read`
- `deployments: read`
- `metadata: read`

It explicitly requests zero `contents` permission and zero write permissions. Manifest conversion responses are validated against an exact permission allowlist and rejected if empty or if any unknown or non-`read` permission appears.

## Cloudflare Access Origin JWT Verification

Admin routes protected by Cloudflare Access verify the `Cf-Access-Jwt-Assertion` header with WebCrypto:

- Exact `iss`, `aud`, `exp`, `nbf`, and `iat` checks with bounded clock skew (`0..60s`, default `30s`).
- Verifies the cryptographic signature before parsing payload claims, and rejects `crit` headers.
- Rejects `alg: "none"`, HMAC algorithm confusion (`HS256`/`HS384`/`HS512`), mismatched `jwk.kty`/`jwk.alg`/`jwk.crv`, non-`sig` keys, and keys whose `key_ops` exclude `verify`.
- Enforces RSA modulus >= 3072 bits (`RS256`/`RS384`/`RS512`) and accepts `ES384` (P-384) by default; legacy `ES256` (P-256) is disabled by default and requires explicit opt-in (`allowLegacyEs256: true`).
- Refreshes HTTPS JWKS cache with cooldown throttling and single-flight deduplication on unknown `kid` rotation, failing closed with HTTP `403` (`Cache-Control: no-store`).

## Edge Route-to-WAF Parity

Every HTTP endpoint lives in the closed route table (`gateway/src/routes.ts`) and mirrors the OpenTofu Cloudflare Zone WAF allowlist exactly. `workers_dev` and `preview_urls` remain `false` across Wrangler and OpenTofu configurations so unknown paths drop at the Cloudflare edge before invoking metered Workers.
