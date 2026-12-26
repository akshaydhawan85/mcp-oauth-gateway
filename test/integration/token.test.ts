import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPkcePair } from '../../src/crypto/pkce.js';
import { authorizeUrl, Browser, browserFlow, loginAs, rawMcp, register, REDIRECT_URI, standardAuthorizeParams, token } from '../helpers/oauth.js';
import { startStack, type Stack } from '../helpers/stack.js';

let stack: Stack;
beforeAll(async () => {
  stack = await startStack();
});
afterAll(async () => stack.close());

/** Registers a client and runs the browser flow; returns a fresh code. */
async function codeFor(meta: Record<string, unknown> = {}, username = 'alice') {
  const { json: client } = await register(stack, meta);
  const pkce = createPkcePair();
  const redirect = (client.redirect_uris as string[])[0]!;
  const loc = await browserFlow(new Browser(), authorizeUrl(stack, { ...standardAuthorizeParams(stack, client.client_id, pkce.challenge), redirect_uri: redirect }), username);
  return { client, pkce, code: loc.searchParams.get('code')!, redirect };
}

const exchange = (c: Awaited<ReturnType<typeof codeFor>>, extra: Record<string, string | undefined> = {}) =>
  token(stack, { grant_type: 'authorization_code', code: c.code, code_verifier: c.pkce.verifier, redirect_uri: c.redirect, client_id: c.client.client_id, resource: stack.mcpUrl, ...extra });

describe('authorization_code grant', () => {
  it('issues a short-lived gateway token and never returns upstream tokens', async () => {
    const c = await codeFor();
    const t = await exchange(c);
    expect(t.status).toBe(200);
    expect(t.headers.get('cache-control')).toBe('no-store');
    expect(t.json).toMatchObject({ token_type: 'Bearer', expires_in: 300, scope: 'mcp:tools' });
    expect(Object.keys(t.json).sort()).toEqual(['access_token', 'expires_in', 'refresh_token', 'scope', 'token_type']);
    const claims = JSON.parse(Buffer.from(String(t.json.access_token).split('.')[1]!, 'base64url').toString());
    expect(claims.iss).toBe(stack.issuer);
    expect(claims.aud).toBe(stack.mcpUrl);
    expect(claims.sub).toBe('user-alice');
  });

  it('rejects a wrong PKCE verifier, and the code is burned', async () => {
    const c = await codeFor();
    const bad = await exchange(c, { code_verifier: createPkcePair().verifier });
    expect(bad.status).toBe(400);
    expect(bad.json.error).toBe('invalid_grant');
    expect((await exchange(c)).json.error).toBe('invalid_grant');
  });

  it('rejects a redirect_uri that differs from the authorization request', async () => {
    const c = await codeFor({ redirect_uris: [REDIRECT_URI, 'http://127.0.0.1:53999/other'] });
    const t = await exchange(c, { redirect_uri: 'http://127.0.0.1:53999/other' });
    expect(t.json.error).toBe('invalid_grant');
  });

  it('rejects a foreign resource at the token endpoint', async () => {
    const t = await exchange(await codeFor(), { resource: 'https://other.example.com/mcp' });
    expect(t.json.error).toBe('invalid_target');
  });

  it('rejects a code presented by another client', async () => {
    const c = await codeFor();
    const other = (await register(stack)).json;
    const t = await exchange(c, { client_id: other.client_id });
    expect(t.json.error).toBe('invalid_grant');
  });

  it('a replayed code revokes the grant it produced (RFC 6749 section 4.1.2)', async () => {
    const c = await codeFor();
    const first = await exchange(c);
    expect(first.status).toBe(200);
    expect((await rawMcp(stack, String(first.json.access_token))).status).toBe(200);
    const replay = await exchange(c);
    expect(replay.json.error).toBe('invalid_grant');
    expect((await rawMcp(stack, String(first.json.access_token))).status).toBe(401);
    expect(stack.audit.ofType('grant_revoked').map((e) => e.reason)).toContain('authorization_code_replay');
  });

  it('rejects an expired code', async () => {
    const c = await codeFor();
    // Age the stored code past its expiry instead of sleeping.
    const { sha256 } = await import('../../src/crypto/random.js');
    const rec = (await stack.gateway.stores.codes.get(sha256(c.code)))!;
    await stack.gateway.stores.codes.set(sha256(c.code), { ...rec, expiresAt: Date.now() - 1 }, 60);
    expect((await exchange(c)).json.error).toBe('invalid_grant');
  });

  it('rejects unsupported grant types', async () => {
    const { json: client } = await register(stack);
    const t = await token(stack, { grant_type: 'client_credentials', client_id: client.client_id });
    expect(t.json.error).toBe('unsupported_grant_type');
  });
});

describe('client authentication', () => {
  it('an unregistered client gets 401 invalid_client', async () => {
    const t = await token(stack, { grant_type: 'authorization_code', code: 'x', code_verifier: 'y'.repeat(43), client_id: 'mcp_nobody' });
    expect(t.status).toBe(401);
    expect(t.json.error).toBe('invalid_client');
  });

  it('a confidential client must use its registered method and correct secret', async () => {
    const c = await codeFor({ token_endpoint_auth_method: 'client_secret_basic', redirect_uris: ['https://app.example.com/cb'] });
    const secret = String(c.client.client_secret);
    const asPublic = await exchange(c);
    expect(asPublic.status).toBe(401);
    const wrong = await token(stack, { grant_type: 'authorization_code', code: c.code, code_verifier: c.pkce.verifier, redirect_uri: c.redirect }, { basic: { id: c.client.client_id, secret: 'wrong' } });
    expect(wrong.status).toBe(401);
    expect(wrong.headers.get('www-authenticate')).toMatch(/^Basic/);
    const viaPost = await token(stack, { grant_type: 'authorization_code', code: c.code, code_verifier: c.pkce.verifier, redirect_uri: c.redirect, client_id: c.client.client_id, client_secret: secret });
    expect(viaPost.status).toBe(401); // registered for basic, not post
  });

  it('a confidential client with client_secret_basic gets tokens', async () => {
    const c = await codeFor({ token_endpoint_auth_method: 'client_secret_basic', redirect_uris: ['https://app.example.com/cb'] });
    const t = await token(
      stack,
      { grant_type: 'authorization_code', code: c.code, code_verifier: c.pkce.verifier, redirect_uri: c.redirect, resource: stack.mcpUrl },
      { basic: { id: c.client.client_id, secret: String(c.client.client_secret) } },
    );
    expect(t.status).toBe(200);
  });
});

describe('refresh_token grant', () => {
  it('rotates: new tokens are issued and the old refresh token stops working', async () => {
    const s = await loginAs(stack, 'bob');
    const r1 = await token(stack, { grant_type: 'refresh_token', refresh_token: s.refreshToken, client_id: s.client.client_id });
    expect(r1.status).toBe(200);
    expect(r1.json.refresh_token).not.toBe(s.refreshToken);
    const r2 = await token(stack, { grant_type: 'refresh_token', refresh_token: String(r1.json.refresh_token), client_id: s.client.client_id, resource: stack.mcpUrl });
    expect(r2.status).toBe(200);
  });

  it('reuse of a rotated refresh token revokes the whole family', async () => {
    const s = await loginAs(stack, 'bob');
    const r1 = await token(stack, { grant_type: 'refresh_token', refresh_token: s.refreshToken, client_id: s.client.client_id });
    const stolen = await token(stack, { grant_type: 'refresh_token', refresh_token: s.refreshToken, client_id: s.client.client_id });
    expect(stolen.status).toBe(400);
    expect(String(stolen.json.error_description)).toMatch(/revoked/);
    const legit = await token(stack, { grant_type: 'refresh_token', refresh_token: String(r1.json.refresh_token), client_id: s.client.client_id });
    expect(legit.json.error).toBe('invalid_grant');
    expect((await rawMcp(stack, String(r1.json.access_token))).status).toBe(401);
    expect(stack.idp.stats.revocations).toBeGreaterThan(0); // upstream session ended too
  });

  it('a refresh token presented by another client is rejected and not consumed', async () => {
    const s = await loginAs(stack, 'bob');
    const other = (await register(stack)).json;
    expect((await token(stack, { grant_type: 'refresh_token', refresh_token: s.refreshToken, client_id: other.client_id })).json.error).toBe('invalid_grant');
    expect((await token(stack, { grant_type: 'refresh_token', refresh_token: s.refreshToken, client_id: s.client.client_id })).status).toBe(200);
  });

  it('rejects a foreign resource and scope escalation on refresh', async () => {
    const s = await loginAs(stack, 'bob');
    expect((await token(stack, { grant_type: 'refresh_token', refresh_token: s.refreshToken, client_id: s.client.client_id, resource: 'https://other.example.com/mcp' })).json.error).toBe('invalid_target');
    const s2 = await loginAs(stack, 'bob');
    expect((await token(stack, { grant_type: 'refresh_token', refresh_token: s2.refreshToken, client_id: s2.client.client_id, scope: 'mcp:tools admin:all' })).json.error).toBe('invalid_scope');
  });

  it('no refresh token is issued to a client that did not register the refresh_token grant', async () => {
    const s = await loginAs(stack, 'bob', { grant_types: ['authorization_code'] });
    expect(s.tokenResponse.refresh_token).toBeUndefined();
  });
});

describe('revocation (RFC 7009)', () => {
  it('revoking the refresh token ends the grant', async () => {
    const s = await loginAs(stack, 'alice');
    const res = await fetch(`${stack.issuer}/revoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: s.refreshToken, client_id: s.client.client_id }),
    });
    expect(res.status).toBe(200);
    expect((await rawMcp(stack, s.accessToken)).status).toBe(401);
  });
});
