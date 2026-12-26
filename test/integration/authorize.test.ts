import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPkcePair } from '../../src/crypto/pkce.js';
import { authorizeUrl, Browser, browserFlow, formField, register, REDIRECT_URI, standardAuthorizeParams } from '../helpers/oauth.js';
import { startStack, type Stack } from '../helpers/stack.js';

let stack: Stack;
let clientId: string;
const pkce = createPkcePair();
beforeAll(async () => {
  stack = await startStack();
  clientId = (await register(stack)).json.client_id;
});
afterAll(async () => stack.close());

const params = (extra: Record<string, string | undefined> = {}) => authorizeUrl(stack, standardAuthorizeParams(stack, clientId, pkce.challenge, extra));
const errorRedirect = async (url: string) => {
  const res = await fetch(url, { redirect: 'manual' });
  expect(res.status).toBe(302);
  const loc = new URL(res.headers.get('location')!);
  expect(`${loc.origin}${loc.pathname}`).toBe(REDIRECT_URI);
  expect(loc.searchParams.get('state')).toBe('xyz-state');
  expect(loc.searchParams.get('iss')).toBe(stack.issuer);
  return loc.searchParams.get('error');
};

describe('/authorize: errors that must not redirect', () => {
  it('unregistered client gets a 400 page, no redirect', async () => {
    const res = await fetch(authorizeUrl(stack, standardAuthorizeParams(stack, 'mcp_unknown', pkce.challenge)), { redirect: 'manual' });
    expect(res.status).toBe(400);
    expect(res.headers.get('location')).toBeNull();
  });

  it('redirect_uri mismatch gets a 400 page, no redirect (open redirect defence)', async () => {
    for (const bad of ['https://evil.example.com/cb', 'http://127.0.0.1:53683/callback', `${REDIRECT_URI}/`, `${REDIRECT_URI}?x=1`]) {
      const res = await fetch(params({ redirect_uri: bad }), { redirect: 'manual' });
      expect(res.status).toBe(400);
      expect(res.headers.get('location')).toBeNull();
    }
  });

  it('missing redirect_uri is rejected even with a single registered URI', async () => {
    const res = await fetch(params({ redirect_uri: undefined }), { redirect: 'manual' });
    expect(res.status).toBe(400);
  });

  it('sets anti-framing and no-store headers on pages', async () => {
    const res = await fetch(params(), { redirect: 'manual' });
    expect(res.status).toBe(200);
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(res.headers.get('cache-control')).toBe('no-store');
  });
});

describe('/authorize: errors reported to the client', () => {
  it('requires PKCE', async () => {
    expect(await errorRedirect(params({ code_challenge: undefined }))).toBe('invalid_request');
  });
  it('rejects the plain PKCE method and a missing method', async () => {
    expect(await errorRedirect(params({ code_challenge_method: 'plain' }))).toBe('invalid_request');
    expect(await errorRedirect(params({ code_challenge_method: undefined }))).toBe('invalid_request');
  });
  it('requires the RFC 8707 resource parameter', async () => {
    expect(await errorRedirect(params({ resource: undefined }))).toBe('invalid_target');
  });
  it('rejects a foreign resource', async () => {
    expect(await errorRedirect(params({ resource: 'https://other.example.com/mcp' }))).toBe('invalid_target');
    expect(await errorRedirect(params({ resource: `${stack.mcpUrl}/` }))).toBe('invalid_target');
  });
  it('rejects response types other than code', async () => {
    expect(await errorRedirect(params({ response_type: 'token' }))).toBe('unsupported_response_type');
  });
  it('rejects requests with only unsupported scopes', async () => {
    expect(await errorRedirect(params({ scope: 'admin:everything' }))).toBe('invalid_scope');
  });
  it('rejects repeated parameters', async () => {
    expect(await errorRedirect(`${params()}&resource=${encodeURIComponent('https://other.example.com/mcp')}`)).toBe('invalid_target');
  });
});

describe('consent and upstream callback', () => {
  it('denying consent redirects with access_denied', async () => {
    const loc = await browserFlow(new Browser(), params(), 'alice', { decision: 'deny' });
    expect(loc.searchParams.get('error')).toBe('access_denied');
    expect(loc.searchParams.get('state')).toBe('xyz-state');
  });

  it('a consent POST with a wrong CSRF token is refused', async () => {
    await expect(browserFlow(new Browser(), params(), 'alice', { tamper: (f) => (f.csrf = 'forged') })).rejects.toThrow(/403/);
  });

  it('a consent POST from another browser (no binding cookie) is refused', async () => {
    const attacker = new Browser();
    const html = await (await attacker.get(params())).text();
    const victim = new Browser();
    const res = await victim.post(new URL('authorize/decision', params()), { request_id: formField(html, 'request_id'), csrf: formField(html, 'csrf'), decision: 'approve' });
    expect(res.status).toBe(403);
  });

  it('a consent request id cannot be used twice', async () => {
    const b = new Browser();
    const html = await (await b.get(params())).text();
    const form = { request_id: formField(html, 'request_id'), csrf: formField(html, 'csrf'), decision: 'approve' };
    expect((await b.post(new URL('authorize/decision', params()), form)).status).toBe(302);
    expect((await b.post(new URL('authorize/decision', params()), form)).status).toBe(400);
  });

  it('the upstream callback is refused in a browser that did not start the flow', async () => {
    await expect(browserFlow(new Browser(), params(), 'alice', { dropCookiesBeforeCallback: true })).rejects.toThrow(/403/);
    expect(stack.audit.ofType('login').some((e) => e.outcome === 'failed')).toBe(true);
  });

  it('an unknown upstream state is refused without redirecting', async () => {
    const res = await fetch(`${stack.issuer}/oauth/callback?code=x&state=forged`, { redirect: 'manual' });
    expect(res.status).toBe(400);
    expect(res.headers.get('location')).toBeNull();
  });

  it('the happy path returns code, state and iss (RFC 9207) to the exact redirect URI', async () => {
    const loc = await browserFlow(new Browser(), params(), 'alice');
    expect(`${loc.origin}${loc.pathname}`).toBe(REDIRECT_URI);
    expect(loc.searchParams.get('code')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(loc.searchParams.get('state')).toBe('xyz-state');
    expect(loc.searchParams.get('iss')).toBe(stack.issuer);
  });

  it('the upstream authorization request uses its own PKCE, state and nonce', async () => {
    const b = new Browser();
    const html = await (await b.get(params())).text();
    const res = await b.post(new URL('authorize/decision', params()), { request_id: formField(html, 'request_id'), csrf: formField(html, 'csrf'), decision: 'approve' });
    const up = new URL(res.headers.get('location')!);
    expect(up.origin).toBe(stack.idp.issuer);
    expect(up.searchParams.get('code_challenge_method')).toBe('S256');
    expect(up.searchParams.get('code_challenge')).not.toBe(pkce.challenge);
    expect(up.searchParams.get('state')).not.toBe('xyz-state');
    expect(up.searchParams.get('nonce')).toBeTruthy();
    expect(up.searchParams.get('redirect_uri')).toBe(`${stack.issuer}/oauth/callback`);
  });
});
