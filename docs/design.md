# Design notes

These are the decisions that shape the gateway, why each was made, and what each costs.

## 1. Be the authorization server, don't proxy one

**Decision.** The gateway is a full OAuth 2.1 authorization server for MCP clients and an ordinary confidential OIDC client to the company IdP. It never relays IdP tokens to MCP clients.

**Why.** MCP clients need DCR, PKCE, RFC 8707 resource indicators and RFC 9728 discovery. A transparent proxy in front of an IdP that lacks DCR would have to invent client registrations at the IdP, or share one IdP client among every AI client while handing them IdP-issued tokens. The second option is the MCP spec's "token passthrough" anti-pattern: any backend accepting that token becomes a confused deputy, and a leaked token works everywhere the IdP's token works.

**Cost.** Two token systems to operate (gateway tokens and upstream tokens), and the gateway becomes a high-value component holding sealed upstream sessions.

## 2. Our own handlers instead of the SDK's `mcpAuthRouter`

I read the SDK's server-side OAuth code (`server/auth/router.js`, `handlers/*.js`) before deciding. The SDK's `mcpAuthRouter` plus an `OAuthServerProvider` would have been less code, but it diverges from the requirements in ways that matter for security:

| SDK behaviour (1.32) | Requirement here |
| --- | --- |
| `redirectUriMatches` ignores the port for loopback URIs (RFC 8252 §7.3) | exact string match |
| `resource` is optional at `/authorize` | required, and must name this gateway |
| PKCE is checked through `challengeForAuthorizationCode` *before* the code is consumed | consume first, so a failed attempt burns the code |
| `invalid_client` is returned as HTTP 400 | 401 (RFC 6749 §5.2; mandatory when the client used HTTP Basic) |
| client secrets compared with `!==` | constant-time comparison of hashes |
| no consent or browser-binding step | needed against the DCR confused-deputy attack (section 4) |

So the authorization-server endpoints are written directly on Express, reusing what the SDK does well: the `OAuthClientMetadataSchema` for registration input, its OAuth error classes, `requireBearerAuth` (which emits `WWW-Authenticate` with `resource_metadata`) on the MCP endpoint, `McpServer` and the Streamable HTTP transports, and the SDK **client** as the conformance oracle in the end-to-end test. The v2 SDK line dropped the server-side authorization router entirely, which supports keeping the AS independent of the SDK.

## 3. One grant = one refresh family = one sealed upstream session

A successful authorization creates a **grant** record: client, subject, scopes, resource, absolute expiry, and the upstream session sealed with AAD = grant id. Everything hangs off it:

- the access token's `gid` claim points at it, and the MCP endpoint checks it exists on every request, so revocation is immediate even though access tokens are JWTs;
- refresh tokens are opaque, stored as SHA-256 hashes, and point at it;
- revocation, refresh reuse, code replay and a failed upstream refresh all delete it.

**Rotation with reuse detection.** Each refresh marks the presented token used with `setIfAbsent` (atomic). A second presentation finds the marker and deletes the grant, so the legitimate holder is logged out too. That is intentional (RFC 9700 §4.14): after a reuse the server can't tell thief from owner. Concurrent refreshes from a buggy client trip it too; no grace window is implemented.

**Code replay** (RFC 6749 §4.1.2) works the same way: codes are taken atomically, a used-marker remembers the grant they produced, and a second redemption deletes it.

**Why JWT access tokens plus a lookup**, not opaque tokens: verifying the signature first means forged or foreign tokens are rejected without touching the store; the grant lookup is needed anyway to reach the upstream session.

## 4. Consent before the upstream redirect, bound to the browser

With open DCR, anyone can register a client whose redirect URI they control. Two attacks follow:

1. The attacker sends the victim a gateway `/authorize` link for the attacker's client. If the IdP has an SSO session, login is silent and the code lands at the attacker. **Mitigation:** a consent page before the upstream redirect, naming the client as unverified and showing the exact redirect target.
2. The attacker starts the flow themselves and sends the victim only the IdP step (the upstream authorization URL). **Mitigation:** `/authorize` sets an HttpOnly, SameSite=Lax cookie whose hash is stored with the pending request. The consent POST needs that cookie and a CSRF token, and the upstream callback needs the same cookie. A victim's browser that didn't start the flow fails at the callback.

The upstream leg has its own PKCE verifier, `state` and `nonce`. The client's PKCE challenge is never sent upstream, and the upstream code never reaches the client.

**Cost.** One extra click per connection, and one cookie means one in-flight authorization per browser.

## 5. Redirect URI rules

Registration accepts https anywhere, http only on `127.0.0.1`, `[::1]` or `localhost` (native apps, RFC 8252), and private-use schemes only when the operator lists them, since some IDE clients use them. Fragments, embedded credentials, wildcards and script-capable schemes are always refused. At `/authorize` and `/token` the match is exact, including the port, so a native client that changes ports re-registers. MCP clients already register per session, so this costs little, and it avoids ambiguity about which loopback listener receives the code.

## 6. Sealing upstream tokens

AES-256-GCM with a 96-bit random IV. The envelope is `v1.<kid>.<iv>.<ct>.<tag>`, and the AAD is `v1|kid|grantId`. The key ring's first key seals and every key opens, so rotation means prepending a key, waiting one grant lifetime, then removing the old one. Binding the grant id into the AAD means a store-level attacker can't move a victim's sealed session onto their own grant. In development a random key is generated at startup; production refuses to start without one. The key never lives in the store.

## 7. Policy is published by backends, decisions are made by the gateway

Each backend serves `{ tool: [permissions...] }`. The alternative, a central policy file at the gateway, drifts from the code that implements the tools. Self-declaration keeps policy next to the tool, and the gateway still decides:

- **AND semantics**, non-empty lists, `resource:scope` format. A backend can't publish an unprotected tool by leaving a list empty, and a malformed entry invalidates the whole document. Partial acceptance would turn typos into exposure.
- **Unknown means denied.** A tool the backend implements but leaves out of its policy is neither listed nor callable (`export_all_orders` in the demo).
- **Fail closed per backend.** One backend's broken policy hides only that backend's tools. Failures are never cached and stale policies are not served past their TTL.
- **No existence oracle.** Forbidden and non-existent tools both get "Unknown tool"; the audit log keeps the real reason.

A backend that lies in its policy (declares weaker requirements than intended) is not prevented. That's why the example backends re-check permissions inside each tool.

## 8. Where permissions come from

`PermissionResolver` is a one-method interface. Two implementations ship:

- `claims`: read a claim from the verified ID token. Zero extra calls, but stale until the next login.
- `userinfo`: call the IdP's userinfo, or any permissions service, with the user's current upstream access token. Always fresh, at one call per request, with a short per-grant cache in front.

The default is `userinfo`, because revoking someone's access at the IdP should take effect within a minute, not at the next login. A lookup error resolves to "no permissions" for that request, never to the last known set.

## 9. What a backend receives

Per backend, one of two modes, never both and never a fallback:

- `forward`: the user's upstream access token. Simple, and right when the backend already trusts the IdP's tokens for that audience.
- `exchange`: RFC 8693 token exchange at the IdP, with `audience` set to the backend. The backend gets a token minted for it alone, carrying an `act` claim that names the gateway. Use it when backends must not accept each other's tokens.

If an exchange fails, the call fails. Falling back to forwarding would send a broader token to a backend that asked for a narrower one, which is exactly what the exchange is there to prevent. The gateway's own access token is never sent to any backend.

## 10. Stateless MCP

Each `POST /mcp` builds a fresh `McpServer` bound to the authenticated user, with JSON responses and no session id. Any instance can serve any request, and per-user state can't leak between users through a shared server object. Backend connections are also per operation. The price is an `initialize` round trip per backend call and no server-to-client streaming. For tool-call workloads that's acceptable; connection pooling per (user, backend) would be the next optimisation.

## 11. Audit without content

The audit event type is a closed TypeScript union with no free-form `details` field, so arguments or results can't be logged by accident without a type change that a reviewer will see. Client-controlled strings (tool names, client names) are truncated. The test suite sends a marker string as a tool argument, confirms the marker is in the tool result, and confirms it's absent from every audit record.

## 12. Rate limiting

Fixed windows per user (`sub`) and per client (`client_id`) on `/mcp`, checked after authentication so they can't be triggered for someone else, plus per-IP limits on `/register` and `/token`. The in-memory limiter sits behind an interface: a fleet needs a shared counter, and per-IP limits need `TRUST_PROXY` behind a load balancer.

## 13. Pluggable stores

`TtlStore<T>` has five operations: `get`, `set` with TTL, `setIfAbsent`, `take` (atomic get-and-delete) and `delete`. That's the smallest surface that maps 1:1 onto Redis (`GET`, `SET EX`, `SET NX EX`, `GETDEL`, `DEL`) and onto SQL with an expiry column. Single-use codes and transactions rely on `take`; refresh-reuse detection relies on `setIfAbsent`. The in-memory adapter deep-clones values on the way in and out, so code that would only work with shared object references fails in tests, as it would against a real store.

## 14. Things deliberately left out

- **Remembered consent and admin approval of clients.** Valuable at scale, but they need an admin surface and policy decisions that belong to the deploying organisation.
- **DPoP / mTLS sender-constrained tokens.** MCP client support is uneven; short lifetimes plus rotation are the interim control.
- **Client-requested down-scoping** (`orders:read` only for one client). It needs a scope model that spans gateway and backends; today a client gets what the user has.
- **Tool definition pinning** (alerting when a backend's tool description changes). It's the right next defence against tool poisoning and fits in `ToolGateway.listTools`.
