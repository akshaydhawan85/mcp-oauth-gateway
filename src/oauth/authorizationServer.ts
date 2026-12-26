import { randomUUID } from 'node:crypto';
import express, { type Request, type Response, type Router } from 'express';
import {
  AccessDeniedError,
  CustomOAuthError,
  InvalidClientError,
  InvalidClientMetadataError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  InvalidTargetError,
  OAuthError,
  ServerError,
  TooManyRequestsError,
  UnauthorizedClientError,
  UnsupportedGrantTypeError,
  UnsupportedResponseTypeError,
} from '@modelcontextprotocol/sdk/server/auth/errors.js';
import { OAuthClientMetadataSchema } from '@modelcontextprotocol/sdk/shared/auth.js';
import type { GatewayConfig } from '../config.js';
import { createPkcePair, isValidS256Challenge, verifyPkceS256 } from '../crypto/pkce.js';
import { randomToken, safeEqual, sha256 } from '../crypto/random.js';
import type { SigningKey } from '../crypto/signing.js';
import type { Auditor } from '../gateway/audit.js';
import type { RateLimiter } from '../gateway/rateLimit.js';
import type { GatewayStores, Grant, RegisteredClient, TokenEndpointAuthMethod } from '../stores/types.js';
import type { UpstreamOidcClient } from '../upstream/oidcClient.js';
import type { UpstreamSessionData, UpstreamSessionManager } from '../upstream/session.js';
import type { AccessTokenService } from './accessTokens.js';
import type { GrantService } from './grants.js';
import { clientIp, noStore, pageSecurityHeaders, publicCors, readCookie, sendOAuthError, singleParam } from './http.js';
import { consentPage, errorPage } from './pages.js';
import { checkRedirectUriForRegistration, redirectHost, redirectUriMatches } from './redirectUris.js';

export interface AuthorizationServerDeps {
  config: GatewayConfig;
  stores: GatewayStores;
  accessTokens: AccessTokenService;
  upstream: UpstreamOidcClient;
  sessions: UpstreamSessionManager;
  grants: GrantService;
  audit: Auditor;
  limiter: RateLimiter;
  signingKey: SigningKey;
}

export const BROWSER_COOKIE = 'gw_authz';
export const UPSTREAM_CALLBACK_PATH = '/oauth/callback';
const AUTH_METHODS: TokenEndpointAuthMethod[] = ['none', 'client_secret_basic', 'client_secret_post'];
const GRANT_TYPES = ['authorization_code', 'refresh_token'];
const MAX_REDIRECT_URIS = 10;
const USED_MARKER_TTL_SECONDS = 24 * 3600;

export function authorizationServerMetadata(config: GatewayConfig): Record<string, unknown> {
  const i = config.issuer;
  return {
    issuer: i,
    authorization_endpoint: `${i}/authorize`,
    token_endpoint: `${i}/token`,
    registration_endpoint: `${i}/register`,
    revocation_endpoint: `${i}/revoke`,
    jwks_uri: `${i}/.well-known/jwks.json`,
    scopes_supported: config.scopesSupported,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: GRANT_TYPES,
    token_endpoint_auth_methods_supported: AUTH_METHODS,
    revocation_endpoint_auth_methods_supported: AUTH_METHODS,
    code_challenge_methods_supported: ['S256'],
    authorization_response_iss_parameter_supported: true,
  };
}

export function protectedResourceMetadata(config: GatewayConfig): Record<string, unknown> {
  return {
    resource: config.resource,
    authorization_servers: [config.issuer],
    scopes_supported: config.scopesSupported,
    bearer_methods_supported: ['header'],
    resource_name: config.serviceName,
  };
}

export function protectedResourceMetadataUrl(config: GatewayConfig): string {
  const path = new URL(config.resource).pathname;
  return `${config.issuer}/.well-known/oauth-protected-resource${path === '/' ? '' : path}`;
}

export function authorizationServerRouter(deps: AuthorizationServerDeps): Router {
  const { config, stores, audit, limiter } = deps;
  const router = express.Router();
  const secureCookies = config.issuer.startsWith('https://');
  const now = () => Date.now();

  // ---------------------------------------------------------------- metadata
  const asMetadata = authorizationServerMetadata(config);
  const prm = protectedResourceMetadata(config);
  const resourcePath = new URL(config.resource).pathname;
  router.use('/.well-known', publicCors('GET, OPTIONS'));
  router.get('/.well-known/oauth-authorization-server', (_req, res) => void res.json(asMetadata));
  router.get(['/.well-known/oauth-protected-resource', `/.well-known/oauth-protected-resource${resourcePath}`], (_req, res) => void res.json(prm));
  router.get('/.well-known/jwks.json', (_req, res) => void res.json({ keys: [deps.signingKey.publicJwk] }));

  const ipLimit = (req: Request, bucket: string, limit: number, windowMs: number) => {
    const d = limiter.consume(`ip:${bucket}:${clientIp(req)}`, limit, windowMs);
    if (!d.allowed) throw Object.assign(new TooManyRequestsError('Rate limit exceeded'), { retryAfter: d.retryAfterSeconds });
  };

  // ------------------------------------------------- RFC 7591 registration
  router.use('/register', publicCors('POST, OPTIONS'));
  router.post('/register', express.json({ limit: '64kb' }), async (req, res) => {
    try {
      ipLimit(req, 'register', config.rateLimits.registrationsPerIpPerHour, 3600_000);
      const parsed = OAuthClientMetadataSchema.safeParse(req.body ?? {});
      if (!parsed.success) throw new InvalidClientMetadataError('Client metadata is invalid');
      const m = parsed.data;
      if (m.redirect_uris.length === 0 || m.redirect_uris.length > MAX_REDIRECT_URIS) {
        throw new CustomOAuthError('invalid_redirect_uri', `Between 1 and ${MAX_REDIRECT_URIS} redirect_uris are required`);
      }
      for (const uri of m.redirect_uris) {
        const check = checkRedirectUriForRegistration(uri, config.allowedRedirectSchemes);
        if (!check.ok) throw new CustomOAuthError('invalid_redirect_uri', check.reason);
      }
      // RFC 7591 section 2: the default auth method is client_secret_basic.
      const authMethod = (m.token_endpoint_auth_method ?? 'client_secret_basic') as TokenEndpointAuthMethod;
      if (!AUTH_METHODS.includes(authMethod)) throw new InvalidClientMetadataError('Unsupported token_endpoint_auth_method');
      const grantTypes = m.grant_types ?? ['authorization_code'];
      if (!grantTypes.includes('authorization_code') || grantTypes.some((g) => !GRANT_TYPES.includes(g))) {
        throw new InvalidClientMetadataError('grant_types must include authorization_code and may add refresh_token');
      }
      const responseTypes = m.response_types ?? ['code'];
      if (responseTypes.length !== 1 || responseTypes[0] !== 'code') throw new InvalidClientMetadataError('Only response_type "code" is supported');
      const scopes = (m.scope ?? '').split(' ').filter((s) => config.scopesSupported.includes(s));

      const issuedAt = Math.floor(now() / 1000);
      const secret = authMethod === 'none' ? undefined : randomToken(32);
      const client: RegisteredClient = {
        client_id: `mcp_${randomToken(16)}`,
        client_id_issued_at: issuedAt,
        client_secret_hash: secret ? sha256(secret) : undefined,
        client_secret_expires_at: secret ? 0 : undefined,
        redirect_uris: [...new Set(m.redirect_uris)],
        token_endpoint_auth_method: authMethod,
        grant_types: [...new Set(grantTypes)],
        response_types: ['code'],
        client_name: m.client_name?.slice(0, 100),
        client_uri: m.client_uri,
        scope: scopes.length ? scopes.join(' ') : undefined,
        software_id: m.software_id?.slice(0, 100),
        software_version: m.software_version?.slice(0, 50),
      };
      await stores.clients.set(client.client_id, client);
      audit.record({ type: 'client_registered', client_id: client.client_id, client_name: client.client_name, redirect_hosts: client.redirect_uris.map(redirectHost) });
      const { client_secret_hash: _h, ...publicInfo } = client;
      noStore(res);
      res.status(201).json({ ...publicInfo, ...(secret ? { client_secret: secret } : {}) });
    } catch (err) {
      sendRateLimitedOrError(res, err);
    }
  });

  // ------------------------------------------------------------ /authorize
  router.get('/authorize', async (req, res) => {
    pageSecurityHeaders(res);
    const q = req.query as Record<string, unknown>;
    // Phase 1: until client_id and redirect_uri are verified, never redirect.
    const clientId = singleParam(q, 'client_id');
    const redirectUri = singleParam(q, 'redirect_uri');
    if (!clientId) return void res.status(400).type('html').send(errorPage('Invalid request', 'client_id is missing or repeated.'));
    const client = await stores.clients.get(clientId);
    if (!client) return void res.status(400).type('html').send(errorPage('Unknown application', 'This application is not registered with the gateway.'));
    if (!redirectUri || !redirectUriMatches(redirectUri, client.redirect_uris)) {
      return void res.status(400).type('html').send(errorPage('Invalid redirect', 'The redirect_uri is missing or does not exactly match a registered redirect URI.'));
    }

    // Phase 2: errors go back to the verified redirect_uri.
    const rawState = singleParam(q, 'state');
    const state = typeof rawState === 'string' ? rawState : undefined;
    try {
      if (rawState === null || (state !== undefined && state.length > 1024)) throw new InvalidRequestError('state is repeated or too long');
      const responseType = singleParam(q, 'response_type');
      if (responseType !== 'code') throw new UnsupportedResponseTypeError('response_type must be "code"');
      if (!client.grant_types.includes('authorization_code')) throw new UnauthorizedClientError('Client may not use the authorization code grant');
      const challenge = singleParam(q, 'code_challenge');
      const method = singleParam(q, 'code_challenge_method');
      if (!challenge || method !== 'S256') throw new InvalidRequestError('PKCE with code_challenge_method=S256 is required');
      if (!isValidS256Challenge(challenge)) throw new InvalidRequestError('code_challenge is malformed');
      const resource = singleParam(q, 'resource');
      if (resource === null) throw new InvalidTargetError('Exactly one resource parameter is allowed');
      if (resource === undefined) throw new InvalidTargetError('The resource parameter (RFC 8707) is required');
      if (resource !== config.resource) throw new InvalidTargetError('The requested resource is not served by this gateway');
      const scopes = resolveScopes(singleParam(q, 'scope'), client, config.scopesSupported);

      const requestId = randomToken(24);
      const csrfToken = randomToken(24);
      const binding = randomToken(32);
      await stores.authRequests.set(
        requestId,
        { clientId, redirectUri, state, codeChallenge: challenge, resource, scopes, csrfToken, browserBinding: sha256(binding), createdAt: now() },
        config.authorizationRequestTtlSeconds,
      );
      setBindingCookie(res, binding, config.authorizationRequestTtlSeconds, secureCookies);
      res
        .status(200)
        .type('html')
        .send(consentPage({ serviceName: config.serviceName, client, redirectUri, scopes, requestId, csrfToken }));
    } catch (err) {
      redirectWithError(res, redirectUri, err, state, config.issuer);
    }
  });

  // ------------------------------------------------ consent decision (POST)
  router.post('/authorize/decision', express.urlencoded({ extended: false, limit: '16kb' }), async (req, res) => {
    pageSecurityHeaders(res);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const requestId = singleParam(body, 'request_id');
    const csrf = singleParam(body, 'csrf');
    const pending = requestId ? await stores.authRequests.take(requestId) : undefined;
    if (!pending) return void res.status(400).type('html').send(errorPage('Request expired', 'This sign-in request expired or was already used.'));
    const cookie = readCookie(req, BROWSER_COOKIE);
    if (!cookie || !safeEqual(sha256(cookie), pending.browserBinding) || !csrf || !safeEqual(csrf, pending.csrfToken)) {
      return void res.status(403).type('html').send(errorPage('Request not verified', 'This approval did not come from the browser that started the sign-in.'));
    }
    const decision = singleParam(body, 'decision');
    audit.record({ type: 'consent', client_id: pending.clientId, decision: decision === 'approve' ? 'approve' : 'deny' });
    if (decision !== 'approve') {
      clearBindingCookie(res, secureCookies);
      return redirectWithError(res, pending.redirectUri, new AccessDeniedError('The user denied the request'), pending.state, config.issuer);
    }
    try {
      const upstreamState = randomToken(32);
      const pkce = createPkcePair();
      const nonce = randomToken(24);
      const { csrfToken: _c, ...rest } = pending;
      await stores.upstreamTransactions.set(
        upstreamState,
        { ...rest, upstreamCodeVerifier: pkce.verifier, upstreamNonce: nonce },
        config.authorizationRequestTtlSeconds,
      );
      res.redirect(302, await deps.upstream.authorizationUrl({ state: upstreamState, nonce, codeChallenge: pkce.challenge }));
    } catch {
      redirectWithError(res, pending.redirectUri, new ServerError('The identity provider is unavailable'), pending.state, config.issuer);
    }
  });

  // ---------------------------------------------- upstream IdP callback
  router.get(UPSTREAM_CALLBACK_PATH, async (req, res) => {
    pageSecurityHeaders(res);
    const q = req.query as Record<string, unknown>;
    const upstreamState = singleParam(q, 'state');
    const txn = upstreamState ? await stores.upstreamTransactions.take(upstreamState) : undefined;
    if (!txn) return void res.status(400).type('html').send(errorPage('Sign-in expired', 'Unknown or expired sign-in transaction.'));
    const cookie = readCookie(req, BROWSER_COOKIE);
    clearBindingCookie(res, secureCookies);
    if (!cookie || !safeEqual(sha256(cookie), txn.browserBinding)) {
      audit.record({ type: 'login', client_id: txn.clientId, outcome: 'failed' });
      return void res.status(403).type('html').send(errorPage('Different browser', 'This sign-in was started in a different browser. Start again from your application.'));
    }
    const fail = (err: OAuthError) => {
      audit.record({ type: 'login', client_id: txn.clientId, outcome: 'failed' });
      redirectWithError(res, txn.redirectUri, err, txn.state, config.issuer);
    };
    if (q.error !== undefined) return fail(new AccessDeniedError('Sign-in at the identity provider did not complete'));
    const iss = singleParam(q, 'iss');
    if (iss !== undefined && iss !== deps.upstream.issuer) return fail(new AccessDeniedError('Identity provider issuer mismatch'));
    const code = singleParam(q, 'code');
    if (!code) return fail(new ServerError('The identity provider returned no code'));

    let session: UpstreamSessionData;
    let subject: string;
    try {
      const tokens = await deps.upstream.exchangeCode(code, txn.upstreamCodeVerifier);
      if (!tokens.idToken) throw new Error('missing id_token');
      const claims = await deps.upstream.verifyIdToken(tokens.idToken, txn.upstreamNonce);
      subject = String(claims.sub);
      session = { accessToken: tokens.accessToken, refreshToken: tokens.refreshToken, idToken: tokens.idToken, expiresAt: tokens.expiresAt, claims };
    } catch {
      return fail(new ServerError('Sign-in at the identity provider failed'));
    }

    const grantId = randomToken(24);
    const gatewayCode = randomToken(32);
    await stores.codes.set(
      sha256(gatewayCode),
      {
        clientId: txn.clientId,
        redirectUri: txn.redirectUri,
        codeChallenge: txn.codeChallenge,
        resource: txn.resource,
        scopes: txn.scopes,
        subject,
        grantId,
        sealedUpstream: deps.sessions.seal(grantId, session),
        expiresAt: now() + config.authorizationCodeTtlSeconds * 1000,
      },
      config.authorizationCodeTtlSeconds,
    );
    audit.record({ type: 'login', client_id: txn.clientId, subject, outcome: 'ok' });
    const target = new URL(txn.redirectUri);
    target.searchParams.set('code', gatewayCode);
    if (txn.state !== undefined) target.searchParams.set('state', txn.state);
    target.searchParams.set('iss', config.issuer);
    res.redirect(302, target.href);
  });

  // ---------------------------------------------------------------- /token
  router.use('/token', publicCors('POST, OPTIONS'));
  router.post('/token', express.urlencoded({ extended: false, limit: '16kb' }), async (req, res) => {
    noStore(res);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const grantType = singleParam(body, 'grant_type');
    let clientId = typeof body.client_id === 'string' ? body.client_id : 'unknown';
    try {
      ipLimit(req, 'token', config.rateLimits.tokenRequestsPerIpPerMinute, 60_000);
      const client = await authenticateClient(req, body, stores);
      clientId = client.client_id;
      let result: TokenResponse;
      if (grantType === 'authorization_code') result = await authorizationCodeGrant(client, body);
      else if (grantType === 'refresh_token') result = await refreshTokenGrant(client, body);
      else throw new UnsupportedGrantTypeError('Supported grant types: authorization_code, refresh_token');
      audit.record({ type: 'token', grant_type: grantType, client_id: clientId, subject: result.subject, outcome: 'issued' });
      res.status(200).json(result.body);
    } catch (err) {
      const reason = err instanceof OAuthError ? err.errorCode : 'server_error';
      audit.record({ type: 'token', grant_type: grantType ?? 'missing', client_id: clientId, outcome: 'rejected', reason });
      sendRateLimitedOrError(res, err, req.headers.authorization?.startsWith('Basic ') ? 'Basic realm="token"' : undefined);
    }
  });

  interface TokenResponse {
    subject: string;
    body: Record<string, unknown>;
  }

  async function authorizationCodeGrant(client: RegisteredClient, body: Record<string, unknown>): Promise<TokenResponse> {
    if (!client.grant_types.includes('authorization_code')) throw new UnauthorizedClientError('Grant type not allowed for this client');
    const code = singleParam(body, 'code');
    const verifier = singleParam(body, 'code_verifier');
    const redirectUri = singleParam(body, 'redirect_uri');
    const resource = singleParam(body, 'resource');
    if (!code || !verifier || redirectUri === null || resource === null) throw new InvalidRequestError('code and code_verifier are required; parameters must not repeat');
    const key = sha256(code);
    const rec = await stores.codes.take(key); // single use: consumed even if the checks below fail
    if (!rec || rec.expiresAt <= now()) {
      const used = await stores.usedCodes.get(key);
      // RFC 6749 section 4.1.2: a replayed code revokes what it produced.
      if (used) await deps.grants.revokeById(used.grantId, 'authorization_code_replay');
      throw new InvalidGrantError('Invalid, expired or already used authorization code');
    }
    await stores.usedCodes.set(key, { grantId: rec.grantId, usedAt: now() }, USED_MARKER_TTL_SECONDS);
    if (rec.clientId !== client.client_id) throw new InvalidGrantError('Authorization code was issued to another client');
    if (redirectUri !== undefined && redirectUri !== rec.redirectUri) throw new InvalidGrantError('redirect_uri does not match the authorization request');
    if (resource !== undefined && resource !== rec.resource) throw new InvalidTargetError('resource does not match the authorization request');
    if (!verifyPkceS256(verifier, rec.codeChallenge)) throw new InvalidGrantError('PKCE verification failed');

    const grant: Grant = {
      id: rec.grantId,
      clientId: client.client_id,
      subject: rec.subject,
      scopes: rec.scopes,
      resource: rec.resource,
      createdAt: now(),
      expiresAt: now() + config.grantLifetimeSeconds * 1000,
      sealedUpstream: rec.sealedUpstream,
    };
    await stores.grants.set(grant.id, grant, config.grantLifetimeSeconds);
    return { subject: grant.subject, body: await issueTokens(grant, client, grant.scopes) };
  }

  async function refreshTokenGrant(client: RegisteredClient, body: Record<string, unknown>): Promise<TokenResponse> {
    if (!client.grant_types.includes('refresh_token')) throw new UnauthorizedClientError('Grant type not allowed for this client');
    const token = singleParam(body, 'refresh_token');
    const scope = singleParam(body, 'scope');
    const resource = singleParam(body, 'resource');
    if (!token || scope === null || resource === null) throw new InvalidRequestError('refresh_token is required; parameters must not repeat');
    const key = sha256(token);
    const rec = await stores.refreshTokens.get(key);
    if (!rec) throw new InvalidGrantError('Invalid refresh token');
    if (rec.clientId !== client.client_id) throw new InvalidGrantError('Refresh token was issued to another client');
    const firstUse = await stores.usedRefreshTokens.setIfAbsent(key, { grantId: rec.grantId, usedAt: now() }, USED_MARKER_TTL_SECONDS);
    if (!firstUse) {
      // Reuse of a rotated token means two parties hold the family: end it for both.
      await deps.grants.revokeById(rec.grantId, 'refresh_token_reuse');
      throw new InvalidGrantError('Refresh token was already used; the grant has been revoked');
    }
    const grant = await stores.grants.get(rec.grantId);
    if (!grant || grant.expiresAt <= now()) throw new InvalidGrantError('Grant expired or revoked');
    if (resource !== undefined && resource !== grant.resource) throw new InvalidTargetError('resource does not match the grant');
    let scopes = grant.scopes;
    if (scope !== undefined) {
      const requested = scope.split(' ').filter(Boolean);
      if (requested.some((s) => !grant.scopes.includes(s))) throw new InvalidScopeError('Requested scope exceeds the original grant');
      scopes = requested;
    }
    return { subject: grant.subject, body: await issueTokens(grant, client, scopes) };
  }

  async function issueTokens(grant: Grant, client: RegisteredClient, scopes: string[]): Promise<Record<string, unknown>> {
    const at = await deps.accessTokens.issue({ subject: grant.subject, clientId: grant.clientId, scopes, grantId: grant.id });
    const body: Record<string, unknown> = { access_token: at.token, token_type: 'Bearer', expires_in: at.expiresIn, scope: scopes.join(' ') };
    if (client.grant_types.includes('refresh_token')) {
      const refresh = randomToken(32);
      const ttl = Math.max(1, Math.floor((grant.expiresAt - now()) / 1000));
      await stores.refreshTokens.set(sha256(refresh), { grantId: grant.id, clientId: client.client_id, issuedAt: now() }, ttl);
      body.refresh_token = refresh;
    }
    return body;
  }

  // --------------------------------------------------- RFC 7009 revocation
  router.use('/revoke', publicCors('POST, OPTIONS'));
  router.post('/revoke', express.urlencoded({ extended: false, limit: '16kb' }), async (req, res) => {
    noStore(res);
    const body = (req.body ?? {}) as Record<string, unknown>;
    try {
      ipLimit(req, 'token', config.rateLimits.tokenRequestsPerIpPerMinute, 60_000);
      const client = await authenticateClient(req, body, stores);
      const token = singleParam(body, 'token');
      if (!token) throw new InvalidRequestError('token is required');
      const rec = await stores.refreshTokens.get(sha256(token));
      if (rec && rec.clientId === client.client_id) {
        await deps.grants.revokeById(rec.grantId, 'revocation_request');
      } else if (!rec) {
        const claims = await deps.accessTokens.verify(token).catch(() => undefined);
        if (claims && claims.client_id === client.client_id) await deps.grants.revokeById(claims.gid, 'revocation_request');
      }
      res.status(200).end(); // RFC 7009 section 2.2: 200 even for unknown tokens
    } catch (err) {
      sendRateLimitedOrError(res, err, req.headers.authorization?.startsWith('Basic ') ? 'Basic realm="token"' : undefined);
    }
  });

  return router;
}

// ------------------------------------------------------------------ helpers

function resolveScopes(raw: string | null | undefined, client: RegisteredClient, supported: string[]): string[] {
  if (raw === null) throw new InvalidRequestError('scope must not repeat');
  if (raw === undefined || raw.trim() === '') return client.scope ? client.scope.split(' ') : [...supported];
  // Unknown scopes are ignored (RFC 6749 section 3.3 lets the server narrow the request).
  const known = raw.split(' ').filter((s) => supported.includes(s));
  if (known.length === 0) throw new InvalidScopeError('None of the requested scopes are supported');
  return [...new Set(known)];
}

/** Client authentication at /token and /revoke; the method must match what was registered. */
export async function authenticateClient(req: Request, body: Record<string, unknown>, stores: GatewayStores): Promise<RegisteredClient> {
  const header = req.headers.authorization;
  let method: TokenEndpointAuthMethod;
  let clientId: string | undefined;
  let secret: string | undefined;
  const bodyId = singleParam(body, 'client_id');
  const bodySecret = singleParam(body, 'client_secret');
  if (bodyId === null || bodySecret === null) throw new InvalidRequestError('client_id and client_secret must not repeat');
  if (header?.startsWith('Basic ')) {
    if (bodySecret !== undefined) throw new InvalidRequestError('Use only one client authentication method');
    const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
    const idx = decoded.indexOf(':');
    if (idx < 0) throw new InvalidClientError('Client authentication failed');
    try {
      clientId = decodeURIComponent(decoded.slice(0, idx));
      secret = decodeURIComponent(decoded.slice(idx + 1));
    } catch {
      throw new InvalidClientError('Client authentication failed');
    }
    if (bodyId !== undefined && bodyId !== clientId) throw new InvalidRequestError('client_id mismatch');
    method = 'client_secret_basic';
  } else if (bodySecret !== undefined) {
    method = 'client_secret_post';
    clientId = bodyId;
    secret = bodySecret;
  } else {
    method = 'none';
    clientId = bodyId;
  }
  if (!clientId) throw new InvalidClientError('Client authentication failed');
  const client = await stores.clients.get(clientId);
  if (!client || client.token_endpoint_auth_method !== method) throw new InvalidClientError('Client authentication failed');
  if (method !== 'none') {
    if (!secret || !client.client_secret_hash || !safeEqual(sha256(secret), client.client_secret_hash)) {
      throw new InvalidClientError('Client authentication failed');
    }
    if (client.client_secret_expires_at && client.client_secret_expires_at < Date.now() / 1000) throw new InvalidClientError('Client secret expired');
  }
  return client;
}

function redirectWithError(res: Response, redirectUri: string, err: unknown, state: string | undefined, issuer: string): void {
  const e = err instanceof OAuthError ? err : new ServerError('Internal server error');
  const url = new URL(redirectUri);
  url.searchParams.set('error', e.errorCode);
  url.searchParams.set('error_description', e.message);
  if (state !== undefined) url.searchParams.set('state', state);
  url.searchParams.set('iss', issuer);
  res.redirect(302, url.href);
}

function sendRateLimitedOrError(res: Response, err: unknown, wwwAuthenticate?: string): void {
  if (err instanceof TooManyRequestsError) {
    const retry = (err as TooManyRequestsError & { retryAfter?: number }).retryAfter;
    if (retry) res.setHeader('Retry-After', String(retry));
  } else if (!(err instanceof OAuthError)) {
    console.error(JSON.stringify({ level: 'error', msg: 'oauth endpoint failure', error: err instanceof Error ? err.name : 'unknown', ref: randomUUID() }));
  }
  sendOAuthError(res, err, wwwAuthenticate);
}

function setBindingCookie(res: Response, value: string, maxAgeSeconds: number, secure: boolean): void {
  res.append('Set-Cookie', `${BROWSER_COOKIE}=${value}; Path=/; Max-Age=${maxAgeSeconds}; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`);
}

function clearBindingCookie(res: Response, secure: boolean): void {
  res.append('Set-Cookie', `${BROWSER_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`);
}
