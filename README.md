# mcp-oauth-gateway

[![CI](https://github.com/akshaydhawan85/mcp-oauth-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/akshaydhawan85/mcp-oauth-gateway/actions/workflows/ci.yml)
![Node 22](https://img.shields.io/badge/node-22-339933)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

An OAuth 2.1 authorization server and MCP gateway in TypeScript. It lets MCP clients (Claude, ChatGPT, IDE agents, the MCP Inspector) reach a company's internal MCP servers **as the signed-in user**, even when the company's identity provider can't do what MCP clients expect, most often dynamic client registration.

AI clients only ever hold short-lived gateway tokens. The user's upstream IdP tokens stay sealed inside the gateway, and each backend gets either the user's own token or a token exchanged for that backend alone.

## Why this exists

The MCP authorization spec asks a lot of an authorization server: RFC 9728 protected-resource metadata, RFC 8414 discovery, RFC 7591 dynamic client registration, PKCE, and RFC 8707 resource indicators. Many enterprise IdPs (Keycloak, Okta, Entra ID and others, depending on configuration and policy) either lack DCR or won't let unknown clients register. That leaves teams with poor options:

- hand-register every MCP client in the IdP, which breaks for native clients on random loopback ports;
- put a shared service account behind the MCP server, which loses the user's identity and permissions;
- forward whatever token the AI client sends, which the MCP spec explicitly forbids (token passthrough) and which makes every backend a confused deputy.

This gateway sits in between. To MCP clients it is a complete MCP-compliant authorization server and one MCP endpoint. To the IdP it is one ordinary, pre-registered confidential OIDC client. To each backend MCP server it is a caller that presents the user's identity in the form that backend expects.

## What it does

| Area | Behaviour |
| --- | --- |
| Discovery | RFC 8414 `/.well-known/oauth-authorization-server`, RFC 9728 `/.well-known/oauth-protected-resource[/mcp]`; every 401 carries `WWW-Authenticate: Bearer ... resource_metadata="..."` |
| Registration | RFC 7591 `/register`. Redirect URIs must be https, or http on loopback for native apps; private-use schemes only if the operator allows them. Secrets are stored hashed. |
| Authorization | `/authorize` requires PKCE S256, an exact `redirect_uri` match and an RFC 8707 `resource` naming this gateway. Shows a consent page that names the (unverified) client and where the code goes, bound to the browser by a cookie and a CSRF token, then brokers to the upstream IdP with its own code flow, PKCE, state and nonce. Responses carry RFC 9207 `iss`. |
| Tokens | `/token`: `authorization_code` and `refresh_token`. Access tokens are ES256 `at+jwt` (RFC 9068), 5 minutes by default, `aud` = gateway resource, `sub` = upstream subject. Refresh tokens rotate on every use; reuse revokes the whole family (and the upstream session). A replayed authorization code revokes what it produced. RFC 7009 `/revoke`. |
| Upstream tokens | Sealed with AES-256-GCM (key ring with key ids for rotation, AAD bound to the grant id), stored server-side keyed by the gateway grant, refreshed transparently. |
| Federation | N backend MCP servers over Streamable HTTP, exposed as `<server>_<tool>`. |
| Policy | Each backend self-declares `GET /authz/tool-policy` → `{ "<tool>": ["resource:scope", ...] }`. The user's permissions come from upstream ID token claims or a userinfo / permissions endpoint (pluggable). |
| Enforcement | `tools/list` is filtered per user; `tools/call` re-checks. Hidden and non-existent tools get the same "Unknown tool" answer. |
| Credentials | Per backend: forward the user's upstream token, or perform an RFC 8693 token exchange for the backend's audience. A failed exchange is an error, never a fallback to forwarding. |
| Fail closed | Policy endpoint down or invalid: that backend's tools disappear. Tool missing from policy: unknown. Permission lookup fails: no tools. |
| Audit | JSON lines: who, which client, which tool, decision, reason, outcome, latency. Never arguments, results or tokens; the event type has no free-form field to put them in. |
| Rate limits | Per user and per client on `/mcp` (429 + `Retry-After`), per IP on `/register` and `/token`. |

## How the flow works

```mermaid
sequenceDiagram
    autonumber
    participant C as MCP client
    participant B as User's browser
    participant G as Gateway (AS + MCP)
    participant I as Upstream OIDC IdP
    participant S as Backend MCP server

    C->>G: POST /mcp (no token)
    G-->>C: 401 WWW-Authenticate: resource_metadata=...
    C->>G: GET /.well-known/oauth-protected-resource/mcp
    C->>G: GET /.well-known/oauth-authorization-server
    C->>G: POST /register (redirect_uris, auth method none)
    G-->>C: client_id
    C->>B: open /authorize?code_challenge=S256&resource=.../mcp&state
    B->>G: GET /authorize
    G-->>B: consent page + browser-binding cookie
    B->>G: POST /authorize/decision (approve, csrf)
    G-->>B: 302 to IdP (gateway's own PKCE, state, nonce)
    B->>I: user signs in
    I-->>B: 302 /oauth/callback?code&state
    B->>G: GET /oauth/callback (cookie checked)
    G->>I: code + verifier (confidential client)
    I-->>G: id_token, access + refresh token
    Note over G: verify id_token, seal upstream tokens (AES-256-GCM)
    G-->>B: 302 redirect_uri?code&state&iss
    B-->>C: code
    C->>G: POST /token (code, code_verifier, resource)
    G-->>C: gateway JWT (5 min) + rotating refresh token
    C->>G: tools/list (Bearer gateway JWT)
    G->>S: GET /authz/tool-policy
    G->>I: userinfo (permissions)
    G->>S: tools/list (user's upstream or exchanged token)
    G-->>C: only the tools this user may call
    C->>G: tools/call orders_list_orders
    Note over G: re-check policy + permissions, audit (no args)
    G->>S: tools/call list_orders (user's credential)
    S-->>G: result
    G-->>C: result
```

## Quick start

Requires Node 22.

```bash
npm install
npm run dev
```

`npm run dev` starts four local services. Every secret (sealing key, signing key, the gateway's upstream client secret) is generated in memory for that run and never written to disk.

| Service | URL | Notes |
| --- | --- | --- |
| Gateway (AS + MCP endpoint) | `http://127.0.0.1:4000/mcp` | what MCP clients connect to |
| Fake OIDC IdP | `http://127.0.0.1:4200` | no DCR, on purpose; pick a user on its login page |
| `orders` backend | `http://127.0.0.1:4201/mcp` | receives the user's forwarded upstream token |
| `tickets` backend | `http://127.0.0.1:4202/mcp` | only accepts RFC 8693 tokens with `aud=tickets-api` |

Demo users: **alice** (every permission), **bob** (`orders:read`, `tickets:read`), **carol** (none).

### Connect an MCP client

**Claude Code**

```bash
claude mcp add --transport http gateway http://127.0.0.1:4000/mcp
```

Then run `/mcp` in Claude Code and choose to authenticate. The browser shows the gateway consent page, then the fake IdP's user picker. Sign in as bob and ask for open orders: only the read tools are offered, and `orders_cancel_order` doesn't exist as far as the client can tell.

**MCP Inspector**

```bash
npx @modelcontextprotocol/inspector
```

Choose transport *Streamable HTTP* and URL `http://127.0.0.1:4000/mcp`, then start the OAuth flow from its authentication settings. The Inspector registers itself (its loopback redirect is allowed), runs PKCE and lists tools for the user you pick. The discovery, registration and token endpoints send CORS headers for browser-based clients like this one.

Audit events stream to the dev console as JSON lines:

```json
{"audit":true,"type":"tool_call","subject":"user-bob","client_id":"mcp_7DeY...","tool":"tickets_search_tickets","backend":"tickets","decision":"allow","outcome":"ok","latency_ms":14,"ts":"..."}
```

## Endpoints

| Method | Path | Spec | Purpose |
| --- | --- | --- | --- |
| GET | `/.well-known/oauth-authorization-server` | RFC 8414 | AS metadata |
| GET | `/.well-known/oauth-protected-resource`, `/.well-known/oauth-protected-resource/mcp` | RFC 9728 | Resource metadata for the MCP endpoint |
| GET | `/.well-known/jwks.json` | RFC 7517 | Gateway token verification key |
| POST | `/register` | RFC 7591 | Dynamic client registration |
| GET | `/authorize` | OAuth 2.1, RFC 7636, RFC 8707 | Validates the request, renders consent |
| POST | `/authorize/decision` | | Consent approve/deny, then redirect to the IdP |
| GET | `/oauth/callback` | OIDC | Upstream IdP redirect target |
| POST | `/token` | OAuth 2.1 | `authorization_code`, `refresh_token` |
| POST | `/revoke` | RFC 7009 | Revokes the grant behind a refresh or access token |
| POST | `/mcp` | MCP Streamable HTTP | Federated tools (stateless, JSON responses) |
| GET | `/healthz` | | Liveness |

## Configuration

`npm start` (after `npm run build`) reads the environment. See [`.env.example`](.env.example).

| Variable | Default | Description |
| --- | --- | --- |
| `GATEWAY_ISSUER` | required | Public origin of the gateway, e.g. `https://mcp.example.com`. Also the issuer; the MCP resource is `${GATEWAY_ISSUER}/mcp`. |
| `UPSTREAM_ISSUER` | required | OIDC issuer of the company IdP (discovery must echo it exactly). |
| `UPSTREAM_CLIENT_ID` / `UPSTREAM_CLIENT_SECRET` | required / optional | The gateway's own client at the IdP. Register `${GATEWAY_ISSUER}/oauth/callback` as its redirect URI. |
| `UPSTREAM_SCOPES` | `openid profile email offline_access` | Scopes requested upstream. |
| `PERMISSIONS_SOURCE` | `userinfo` | `userinfo` (fresh, one call per request after the cache) or `claims` (from the ID token). |
| `PERMISSIONS_CLAIM` | `permissions` | Claim holding permissions; dotted paths allowed; array or space-delimited string. |
| `PERMISSIONS_URL` | upstream userinfo | Separate permissions service, called with the user's upstream token. |
| `PERMISSIONS_CACHE_TTL_SECONDS` | `60` | Per-grant permission cache. |
| `BACKENDS` / `BACKENDS_FILE` | `[]` | JSON array: `{ "name", "url", "policyUrl"?, "auth": { "mode": "forward" } \| { "mode": "exchange", "audience", "scope"? } }`. Names match `^[a-z][a-z0-9-]{0,31}$`. |
| `TOKEN_SEALING_KEYS` | dev: generated | `kid:base64url32[,kid2:key2]`; the first key seals, all keys open. Required in production. |
| `SIGNING_KEY_PEM` / `SIGNING_KEY_FILE` | dev: generated | PKCS#8 P-256 key for ES256 access tokens. Required in production. |
| `ACCESS_TOKEN_TTL_SECONDS` | `300` | Gateway access token lifetime. |
| `GRANT_LIFETIME_SECONDS` | `2592000` | Absolute lifetime of a grant (refresh family). |
| `POLICY_CACHE_TTL_SECONDS` | `30` | Backend policy cache; failures are never cached. |
| `BACKEND_TIMEOUT_MS` | `15000` | Per backend call. |
| `ALLOWED_REDIRECT_SCHEMES` | empty | Private-use schemes for native clients, e.g. `cursor,vscode`. |
| `RATE_LIMIT_USER_PER_MINUTE` / `RATE_LIMIT_CLIENT_PER_MINUTE` | `120` / `600` | MCP request limits. |
| `RATE_LIMIT_REGISTRATIONS_PER_HOUR` / `RATE_LIMIT_TOKEN_PER_MINUTE` | `20` / `60` | Per-IP limits. |
| `TRUST_PROXY` | `false` | Express `trust proxy`, needed behind a load balancer for per-IP limits. |
| `NODE_ENV` | | `production` requires https, sealing keys and a signing key. |
| `PORT` / `HOST` | `4000` / `0.0.0.0` | Listener. |

## Writing a backend

A backend is any MCP server speaking Streamable HTTP that:

1. validates the bearer token itself (issuer, audience, expiry). In `forward` mode it receives the user's IdP access token; in `exchange` mode, a token minted for its own audience with an `act` claim naming the gateway;
2. serves its tool policy at `GET /authz/tool-policy` (or `policyUrl`):
   ```json
   { "list_orders": ["orders:read"], "cancel_order": ["orders:write"] }
   ```
   A tool needs **all** of the listed permissions. Empty lists, malformed scopes or invalid JSON invalidate the whole policy, and the backend's tools are hidden;
3. ideally checks the permission again inside each tool. The examples in [`dev/backends.ts`](dev/backends.ts) do.

## Threat model

| Threat | What could happen | Mitigation here |
| --- | --- | --- |
| **Token theft from the AI client** | A leaked token is replayed against internal systems. | Clients hold only gateway JWTs: 5-minute lifetime, audience-bound to this gateway, useless at any backend. Refresh tokens rotate and a replay revokes the family and the upstream session. Upstream tokens never leave the gateway and are sealed at rest. |
| **Token theft from the gateway store** | Store dump exposes upstream tokens. | AES-256-GCM sealing with the key outside the store; AAD binds each blob to its grant, so blobs can't be swapped between users. Opaque tokens are stored as SHA-256 hashes. |
| **Confused deputy** (via DCR) | An attacker registers a client and gets a victim to approve it, possibly silently through an existing IdP session. | Consent before any upstream redirect, naming the unverified client and the exact redirect target. Consent and callback are bound to the starting browser (HttpOnly SameSite cookie + CSRF token), so a link to the IdP step alone fails. The gateway never forwards client tokens to backends (no token passthrough) and uses its own PKCE, state and nonce upstream. |
| **Open redirect** | `/authorize` used to bounce users or codes to attacker URLs. | Exact string match against registered URIs; on a mismatch the gateway shows an error page and never redirects. Registration accepts only https, loopback http or allow-listed private schemes, with no fragments, credentials or wildcards. |
| **Client impersonation** | A malicious app claims a trusted name or steals another client's code. | Names are shown as unverified. Codes are bound to `client_id`, `redirect_uri`, the PKCE challenge and `resource`, and burned on first use, even when the checks fail. Confidential clients must use their registered auth method; secrets are compared in constant time. |
| **Tool poisoning via backend descriptions** | A compromised or careless backend publishes descriptions that steer the model, or impersonates another backend's tools. | Descriptions are provenance-prefixed (`[orders] ...`), stripped of invisible and bidi-override characters and length-capped; only allow-listed tool fields are passed on; names are namespaced per backend. A backend can only expose tools it lists in its own policy, and only to users holding the listed permissions. Semantic prompt injection can't be filtered reliably: see limits. |
| **Mix-up / IdP substitution** | Codes or tokens from another issuer are accepted. | Discovery issuer must equal the configured issuer; ID tokens are verified against its JWKS with `aud`, `azp` and nonce; the callback rejects a mismatching `iss`; the gateway sends RFC 9207 `iss` to clients. |
| **Policy or permission outage** | An outage silently widens access. | Every dimension fails closed: no policy, no tools; no permissions, no tools; exchange fails, no call. |
| **Abuse and enumeration** | Registration spam, brute force, tool probing. | Per-IP limits on `/register` and `/token`, per-user and per-client limits on `/mcp`, and the same "Unknown tool" answer for forbidden and non-existent tools. |

## Tests

132 Vitest tests, run in CI on every push:

| Suite | Tests | Covers |
| --- | --- | --- |
| `e2e.sdk` | 1 | The full flow with the official MCP SDK client's OAuth support: 401 → discovery → DCR → authorize (PKCE) → consent → upstream login → token → filtered `tools/list` → `tools/call` → refresh rotation → reuse detection |
| `authorize` | 19 | No redirect on unknown client or mismatched redirect; PKCE required and S256 only; missing or foreign `resource`; consent CSRF, cross-browser and replay; callback bound to the browser; RFC 9207 `iss` |
| `token` | 17 | Wrong verifier burns the code; redirect, resource and client mismatch; code replay revokes; expired code; unregistered client 401; auth-method pinning; rotation; reuse revokes the family; scope escalation; revocation |
| `gateway` | 23 | Per-user filtering (alice, bob, carol); hidden tool refused; unknown tool and backend; forward vs exchange; exchange failure doesn't fall back; policy down, invalid or empty hides the backend; permission lookup failure; expired and wrong-audience tokens; audit without args |
| `sessions-and-limits` | 6 | Per-user and per-client 429s; transparent upstream refresh; failed upstream refresh revokes the grant; sealed-token tamper detected; claims-based permissions |
| `discovery-registration` | 10 | Metadata validated with the SDK's own schemas; registration rules |
| unit | 56 | Sealer (tamper, AAD, rotation), PKCE (RFC 7636 vector), redirect rules, policy schema, name splitting and sanitizing, permission claims, rate limiter, JWT verification (expired, audience, foreign key, `alg=none`), HTML escaping, config |

```bash
npm run typecheck && npm run lint && npm test && npm run build
```

## Honest limits

- **Single instance by default.** Stores, rate limiters, the policy cache and the upstream-refresh deduplication are in memory. A fleet needs the shared adapters described below.
- **Consent is per authorization.** There is no remembered consent, no admin approval of clients and no client allow-list. These matter for a large rollout.
- **Description sanitizing is hygiene, not a defence against prompt injection.** A backend that can publish tools can still write persuasive text. Trust in backends is an operational decision, and pinning tool definitions is not implemented yet.
- **Coarse gateway scope.** Gateway tokens carry `mcp:tools`; fine-grained authorization comes from the user's upstream permissions. A client can't yet be down-scoped to, say, `orders:read` only.
- **Exact-match permissions.** No wildcards or hierarchies (`orders:*`), by design for now.
- **No sender-constrained tokens** (DPoP / mTLS). Short lifetimes and refresh rotation are the mitigation.
- **Stateless MCP only.** No server-initiated notifications, sampling or resumable streams through the gateway; tool calls are request/response.
- **One upstream IdP**, OIDC with an ID token required.
- **SDK line.** Built on `@modelcontextprotocol/sdk` 1.32 (spec 2025-11-25), the v1 maintenance line. The v2 packages (`@modelcontextprotocol/server` / `client`) are now the main line. A move mostly touches the MCP transport code (`src/gateway/mcpEndpoint.ts`, `src/gateway/backendClient.ts`, the examples) plus imports of SDK error and schema types; the authorization server doesn't use the SDK's server-side OAuth router, which v2 dropped.
- The fake IdP and example backends are for development only.

## Production notes

- **Shared store.** Implement `TtlStore<T>` (`src/stores/types.ts`: `get`, `set` with TTL, `setIfAbsent`, `take`, `delete`) on Redis (`SET NX EX`, `GETDEL`) or SQL. `setIfAbsent` and `take` must be atomic: refresh-reuse detection and single-use codes depend on it. Rate limits need a shared counter behind `RateLimiter`.
- **Key management.** Keep `TOKEN_SEALING_KEYS` and the signing key in a secret manager or KMS. Rotate sealing keys by prepending a new `kid:key`; keep old keys until every grant sealed with them has expired (the grant lifetime). For signing keys, publish the new public key in JWKS before signing with it; the current build serves one key, so rotation means a short overlap deployment.
- **Upstream client.** Register the gateway as a confidential client with only the `/oauth/callback` redirect, PKCE required, refresh tokens enabled, token exchange enabled for the backend audiences that need it, and a userinfo or permissions endpoint that returns permissions.
- **Concurrency.** A rotating upstream refresh token must be refreshed by one instance at a time; add a per-grant lock (e.g. Redis `SET NX PX`) around `UpstreamSessionManager.refresh`.
- **Network.** Terminate TLS in front, set `TRUST_PROXY`, expose only the gateway publicly, and let backends accept traffic only from it.
- **Client hygiene.** Expire unused dynamic clients, cap registrations per IP, and consider an allow-list of known MCP client redirect hosts.
- **Audit.** Ship the JSON lines to your SIEM; `tool_call` deny events with `insufficient_permissions` are a useful signal for both access requests and probing.

## Project layout

```
src/
  app.ts                 wiring: createGateway(config, overrides)
  config.ts              env parsing (zod) and defaults
  crypto/                AES-256-GCM sealer, PKCE, ES256 keys, hashing
  oauth/                 authorization server: metadata, DCR, authorize/consent/callback, token, revoke
  upstream/              OIDC client (discovery, code, refresh, RFC 8693, userinfo) and sealed sessions
  gateway/               MCP endpoint, backend client, policy, permissions, credentials, audit, rate limits
  stores/                TtlStore interface and in-memory adapter
dev/                     fake IdP, example backends, `npm run dev`
test/                    unit and integration suites
docs/design.md           key decisions
```

## License

[MIT](LICENSE) © Akshay Dhawan
