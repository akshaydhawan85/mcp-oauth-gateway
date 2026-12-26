import { describe, expect, it } from 'vitest';
import { checkRedirectUriForRegistration as check, redirectUriMatches } from '../../src/oauth/redirectUris.js';

describe('redirect URI registration rules', () => {
  it.each([
    'https://client.example.com/callback',
    'http://127.0.0.1:33418/callback',
    'http://[::1]:8080/cb',
    'http://localhost:6274/oauth/callback',
  ])('accepts %s', (uri) => {
    expect(check(uri).ok).toBe(true);
  });

  it.each([
    ['http://client.example.com/callback', /loopback/],
    ['javascript:alert(1)', /not allowed/],
    ['data:text/html,hi', /not allowed/],
    ['file:///etc/passwd', /not allowed/],
    ['https://client.example.com/cb#frag', /fragment/],
    ['https://user:pass@client.example.com/cb', /credentials/],
    ['https://*.example.com/cb', /wildcard/],
    ['/relative/path', /absolute/],
    ['cursor://anysphere.cursor-retrieval/oauth/callback', /https/],
  ])('rejects %s', (uri, reason) => {
    const r = check(uri);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(reason);
  });

  it('allows a private-use scheme only when the operator lists it', () => {
    expect(check('cursor://anysphere.cursor-retrieval/oauth/callback', ['cursor']).ok).toBe(true);
    expect(check('javascript:alert(1)', ['javascript']).ok).toBe(false);
  });
});

describe('redirect URI matching', () => {
  const registered = ['http://127.0.0.1:33418/callback', 'https://app.example.com/cb'];
  it('requires an exact match', () => {
    expect(redirectUriMatches('https://app.example.com/cb', registered)).toBe(true);
    expect(redirectUriMatches('http://127.0.0.1:33419/callback', registered)).toBe(false); // other port
    expect(redirectUriMatches('https://app.example.com/cb/', registered)).toBe(false); // trailing slash
    expect(redirectUriMatches('https://app.example.com/cb?x=1', registered)).toBe(false); // added query
    expect(redirectUriMatches('https://APP.example.com/cb', registered)).toBe(false); // case
  });
});
