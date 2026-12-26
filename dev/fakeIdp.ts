/**
 * A deliberately small OIDC provider for local development and tests. It has
 * what typical enterprise IdPs have (authorization code + PKCE, refresh,
 * userinfo, JWKS, RFC 8693 token exchange) and, on purpose, no dynamic client
 * registration: the gateway is a pre-registered confidential client.
 *
 * Not for production use: users are hard-coded and login is a button.
 */
import { createHash, randomBytes } from 'node:crypto';
import express, { type Express, type Request, type Response } from 'express';
import { exportJWK, generateKeyPair, jwtVerify, SignJWT, type JWK, type JWTPayload } from 'jose';

export interface FakeUser {
  username: string;
  sub: string;
  name: string;
  email: string;
  permissions: string[];
}

export interface FakeIdpClient {
  client_id: string;
  client_secret?: string;
  redirect_uris: string[];
}

export interface FakeIdpOptions {
  issuer: string;
  clients: FakeIdpClient[];
  users?: FakeUser[];
  accessTokenTtlSeconds?: number;
  /** aud of normal access tokens (what "forward" backends accept). */
  defaultAudience?: string;
  /** Audiences a token exchange may target. */
  exchangeAudiences?: string[];
}

export interface FakeIdp {
  app: Express;
  issuer: string;
  users: FakeUser[];
  /** Fault injection for tests. */
  controls: { failTokenExchange: boolean; failUserinfo: boolean; failRefresh: boolean };
  stats: { tokenExchanges: number; refreshes: number; userinfoCalls: number; revocations: number };
  /** Change a user's permissions at runtime (e.g. revoke a role). */
  setPermissions(username: string, permissions: string[]): void;
  /** Sign an arbitrary access token with the IdP key (tests only). */
  signAccessToken(claims: JWTPayload, ttlSeconds?: number): Promise<string>;
}

export const DEMO_USERS: FakeUser[] = [
  {
    username: 'alice',
    sub: 'user-alice',
    name: 'Alice Admin',
    email: 'alice@example.com',
    permissions: ['orders:read', 'orders:write', 'tickets:read', 'tickets:write', 'tickets:escalate'],
  },
  { username: 'bob', sub: 'user-bob', name: 'Bob Reader', email: 'bob@example.com', permissions: ['orders:read', 'tickets:read'] },
  { username: 'carol', sub: 'user-carol', name: 'Carol Contractor', email: 'carol@example.com', permissions: [] },
];

const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const AT_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const rand = () => randomBytes(24).toString('base64url');
const s256 = (v: string) => createHash('sha256').update(v).digest('base64url');
const esc = (v: string) => v.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

interface Txn {
  clientId: string;
  redirectUri: string;
  state?: string;
  nonce?: string;
  challenge: string;
  scope: string;
}

export async function createFakeIdp(opts: FakeIdpOptions): Promise<FakeIdp> {
  const issuer = opts.issuer.replace(/\/+$/, '');
  const users = structuredClone(opts.users ?? DEMO_USERS);
  const ttl = opts.accessTokenTtlSeconds ?? 300;
  const defaultAudience = opts.defaultAudience ?? 'mcp-backends';
  const exchangeAudiences = new Set(opts.exchangeAudiences ?? []);
  const { privateKey, publicKey } = await generateKeyPair('RS256');
  const kid = rand().slice(0, 8);
  const jwk: JWK = { ...(await exportJWK(publicKey)), kid, alg: 'RS256', use: 'sig' };

  const txns = new Map<string, Txn>();
  const codes = new Map<string, Txn & { sub: string; expiresAt: number }>();
  const refreshTokens = new Map<string, { sub: string; clientId: string; scope: string }>();
  const controls = { failTokenExchange: false, failUserinfo: false, failRefresh: false };
  const stats = { tokenExchanges: 0, refreshes: 0, userinfoCalls: 0, revocations: 0 };
  const findUser = (sub: string) => users.find((u) => u.sub === sub);

  const sign = (claims: JWTPayload, typ: string, lifetime = ttl) =>
    new SignJWT(claims)
      .setProtectedHeader({ alg: 'RS256', kid, typ })
      .setIssuer(issuer)
      .setIssuedAt()
      .setExpirationTime(Math.floor(Date.now() / 1000) + lifetime)
      .setJti(rand())
      .sign(privateKey);

  const accessToken = (u: FakeUser, clientId: string, scope: string, aud = defaultAudience, extra: JWTPayload = {}) =>
    sign({ sub: u.sub, aud, client_id: clientId, scope, permissions: u.permissions, ...extra }, 'at+jwt');

  const verifyOwnAccessToken = async (token: string) =>
    (await jwtVerify(token, publicKey, { issuer, typ: 'at+jwt', algorithms: ['RS256'] })).payload;

  const authClient = (req: Request): FakeIdpClient | undefined => {
    let id: string | undefined;
    let secret: string | undefined;
    const h = req.headers.authorization;
    if (h?.startsWith('Basic ')) {
      const [a, b] = Buffer.from(h.slice(6), 'base64').toString().split(':');
      id = decodeURIComponent(a ?? '');
      secret = decodeURIComponent(b ?? '');
    } else {
      id = req.body?.client_id;
      secret = req.body?.client_secret;
    }
    const c = opts.clients.find((x) => x.client_id === id);
    if (!c) return undefined;
    if (c.client_secret && c.client_secret !== secret) return undefined;
    return c;
  };

  const oauthError = (res: Response, status: number, error: string, description?: string) =>
    void res.status(status).json({ error, ...(description ? { error_description: description } : {}) });

  const app = express();
  app.disable('x-powered-by');
  app.use(express.urlencoded({ extended: false }));

  app.get('/.well-known/openid-configuration', (_req, res) => {
    res.json({
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/token`,
      userinfo_endpoint: `${issuer}/userinfo`,
      jwks_uri: `${issuer}/jwks`,
      revocation_endpoint: `${issuer}/revoke`,
      response_types_supported: ['code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      grant_types_supported: ['authorization_code', 'refresh_token', TOKEN_EXCHANGE],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
      // Deliberately no registration_endpoint: this IdP has no dynamic client registration.
    });
  });

  app.get('/jwks', (_req, res) => void res.json({ keys: [jwk] }));

  app.get('/authorize', (req, res) => {
    const q = req.query as Record<string, string | undefined>;
    const client = opts.clients.find((c) => c.client_id === q.client_id);
    if (!client || !q.redirect_uri || !client.redirect_uris.includes(q.redirect_uri)) {
      return void res.status(400).send('invalid client or redirect_uri');
    }
    if (q.response_type !== 'code' || q.code_challenge_method !== 'S256' || !q.code_challenge) {
      return void res.status(400).send('PKCE S256 and response_type=code are required');
    }
    const txn = rand();
    txns.set(txn, { clientId: client.client_id, redirectUri: q.redirect_uri, state: q.state, nonce: q.nonce, challenge: q.code_challenge, scope: q.scope ?? 'openid' });
    const buttons = users
      .map((u) => `<button name="username" value="${esc(u.username)}">${esc(u.name)}<br><small>${esc(u.permissions.join(', ') || 'no permissions')}</small></button>`)
      .join('');
    res.type('html').send(`<!doctype html><title>Fake IdP sign-in</title>
<style>body{font-family:system-ui;max-width:32rem;margin:3rem auto}button{display:block;width:100%;margin:.5rem 0;padding:.6rem;text-align:left}</style>
<h1>Fake IdP</h1><p>Development identity provider. Pick a user:</p>
<form method="post" action="/login"><input type="hidden" name="txn" value="${esc(txn)}">${buttons}</form>`);
  });

  app.post('/login', (req, res) => {
    const txn = txns.get(String(req.body?.txn));
    const user = users.find((u) => u.username === req.body?.username);
    if (!txn || !user) return void res.status(400).send('unknown transaction or user');
    txns.delete(String(req.body.txn));
    const code = rand();
    codes.set(code, { ...txn, sub: user.sub, expiresAt: Date.now() + 60_000 });
    const target = new URL(txn.redirectUri);
    target.searchParams.set('code', code);
    if (txn.state) target.searchParams.set('state', txn.state);
    target.searchParams.set('iss', issuer);
    res.redirect(302, target.href);
  });

  app.post('/token', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const client = authClient(req);
    if (!client) return oauthError(res, 401, 'invalid_client');
    const b = req.body as Record<string, string | undefined>;

    if (b.grant_type === 'authorization_code') {
      const rec = b.code ? codes.get(b.code) : undefined;
      if (b.code) codes.delete(b.code);
      if (!rec || rec.expiresAt < Date.now() || rec.clientId !== client.client_id || rec.redirectUri !== b.redirect_uri) {
        return oauthError(res, 400, 'invalid_grant');
      }
      if (!b.code_verifier || s256(b.code_verifier) !== rec.challenge) return oauthError(res, 400, 'invalid_grant', 'PKCE failed');
      const user = findUser(rec.sub)!;
      const refresh = rand();
      refreshTokens.set(refresh, { sub: user.sub, clientId: client.client_id, scope: rec.scope });
      return void res.json({
        access_token: await accessToken(user, client.client_id, rec.scope),
        token_type: 'Bearer',
        expires_in: ttl,
        refresh_token: refresh,
        scope: rec.scope,
        id_token: await sign(
          { sub: user.sub, aud: client.client_id, nonce: rec.nonce, name: user.name, email: user.email, permissions: user.permissions, auth_time: Math.floor(Date.now() / 1000) },
          'JWT',
        ),
      });
    }

    if (b.grant_type === 'refresh_token') {
      stats.refreshes++;
      const rec = b.refresh_token ? refreshTokens.get(b.refresh_token) : undefined;
      if (!rec || rec.clientId !== client.client_id || controls.failRefresh) return oauthError(res, 400, 'invalid_grant');
      refreshTokens.delete(b.refresh_token!);
      const user = findUser(rec.sub)!;
      const refresh = rand();
      refreshTokens.set(refresh, rec);
      return void res.json({ access_token: await accessToken(user, client.client_id, rec.scope), token_type: 'Bearer', expires_in: ttl, refresh_token: refresh, scope: rec.scope });
    }

    if (b.grant_type === TOKEN_EXCHANGE) {
      stats.tokenExchanges++;
      if (controls.failTokenExchange) return oauthError(res, 500, 'server_error');
      if (b.subject_token_type !== AT_TYPE || !b.subject_token) return oauthError(res, 400, 'invalid_request');
      if (!b.audience || !exchangeAudiences.has(b.audience)) return oauthError(res, 400, 'invalid_target');
      let subject: JWTPayload;
      try {
        subject = await verifyOwnAccessToken(b.subject_token);
      } catch {
        return oauthError(res, 400, 'invalid_grant');
      }
      const user = findUser(String(subject.sub));
      if (!user) return oauthError(res, 400, 'invalid_grant');
      // RFC 8693 section 4.1: "act" records who is acting on the user's behalf.
      const token = await accessToken(user, client.client_id, b.scope ?? String(subject.scope ?? ''), b.audience, { act: { sub: client.client_id } });
      return void res.json({ access_token: token, issued_token_type: AT_TYPE, token_type: 'Bearer', expires_in: ttl });
    }

    oauthError(res, 400, 'unsupported_grant_type');
  });

  app.get('/userinfo', async (req, res) => {
    stats.userinfoCalls++;
    if (controls.failUserinfo) return void res.status(503).json({ error: 'temporarily_unavailable' });
    const h = req.headers.authorization;
    try {
      const claims = await verifyOwnAccessToken(h?.startsWith('Bearer ') ? h.slice(7) : '');
      const user = findUser(String(claims.sub));
      if (!user) throw new Error('unknown');
      res.json({ sub: user.sub, name: user.name, email: user.email, permissions: user.permissions });
    } catch {
      res.setHeader('WWW-Authenticate', 'Bearer error="invalid_token"');
      res.status(401).json({ error: 'invalid_token' });
    }
  });

  app.post('/revoke', (req, res) => {
    const client = authClient(req);
    if (!client) return oauthError(res, 401, 'invalid_client');
    const t = (req.body as Record<string, string | undefined>).token;
    if (t && refreshTokens.get(t)?.clientId === client.client_id) {
      refreshTokens.delete(t);
      stats.revocations++;
    }
    res.status(200).end();
  });

  return {
    app,
    issuer,
    users,
    controls,
    stats,
    setPermissions(username, permissions) {
      const u = users.find((x) => x.username === username);
      if (u) u.permissions = permissions;
    },
    signAccessToken: (claims, lifetime) => sign(claims, 'at+jwt', lifetime),
  };
}
