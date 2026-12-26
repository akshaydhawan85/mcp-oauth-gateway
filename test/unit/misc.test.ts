import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { decodeJwt, decodeProtectedHeader, SignJWT } from 'jose';
import { loadConfigFromEnv } from '../../src/config.js';
import { generateSigningKey } from '../../src/crypto/signing.js';
import { Auditor, MemoryAuditSink } from '../../src/gateway/audit.js';
import { MemoryRateLimiter } from '../../src/gateway/rateLimit.js';
import { AccessTokenService } from '../../src/oauth/accessTokens.js';
import { consentPage, escapeHtml } from '../../src/oauth/pages.js';
import { MemoryTtlStore } from '../../src/stores/memory.js';
import { VERSION } from '../../src/version.js';

describe('rate limiter', () => {
  it('allows up to the limit per window, then reports Retry-After', () => {
    let now = 0;
    const l = new MemoryRateLimiter(() => now);
    for (let i = 0; i < 3; i++) expect(l.consume('user:a', 3, 60_000).allowed).toBe(true);
    const d = l.consume('user:a', 3, 60_000);
    expect(d.allowed).toBe(false);
    expect(d.retryAfterSeconds).toBe(60);
    expect(l.consume('user:b', 3, 60_000).allowed).toBe(true);
    now = 60_000;
    expect(l.consume('user:a', 3, 60_000).allowed).toBe(true);
  });
});

describe('access tokens', async () => {
  const key = await generateSigningKey();
  const svc = new AccessTokenService({ issuer: 'https://gw.example', audience: 'https://gw.example/mcp', ttlSeconds: 300, key });

  it('issues an RFC 9068 at+jwt with the expected claims', async () => {
    const { token } = await svc.issue({ subject: 'user-1', clientId: 'c1', scopes: ['mcp:tools'], grantId: 'g1' });
    expect(decodeProtectedHeader(token)).toMatchObject({ alg: 'ES256', typ: 'at+jwt', kid: key.kid });
    expect(decodeJwt(token)).toMatchObject({ iss: 'https://gw.example', aud: 'https://gw.example/mcp', sub: 'user-1', client_id: 'c1', scope: 'mcp:tools', gid: 'g1' });
    await expect(svc.verify(token)).resolves.toMatchObject({ sub: 'user-1' });
  });

  const forge = (claims: Record<string, unknown>, opts: { typ?: string; exp?: number; aud?: string; k?: typeof key } = {}) =>
    new SignJWT({ client_id: 'c1', scope: 'mcp:tools', gid: 'g1', ...claims })
      .setProtectedHeader({ alg: 'ES256', typ: opts.typ ?? 'at+jwt', kid: key.kid })
      .setIssuer('https://gw.example')
      .setAudience(opts.aud ?? 'https://gw.example/mcp')
      .setSubject('user-1')
      .setIssuedAt()
      .setJti('j')
      .setExpirationTime(opts.exp ?? Math.floor(Date.now() / 1000) + 60)
      .sign((opts.k ?? key).privateKey);

  it('rejects expired tokens', async () => {
    await expect(svc.verify(await forge({}, { exp: Math.floor(Date.now() / 1000) - 120 }))).rejects.toThrow(/expired/);
  });
  it('rejects tokens for another audience', async () => {
    await expect(svc.verify(await forge({}, { aud: 'https://other.example/mcp' }))).rejects.toThrow(/not issued for this resource/);
  });
  it('rejects tokens signed by another key or with the wrong typ', async () => {
    await expect(svc.verify(await forge({}, { k: await generateSigningKey() }))).rejects.toThrow(/Invalid access token/);
    await expect(svc.verify(await forge({}, { typ: 'JWT' }))).rejects.toThrow(/Invalid access token/);
  });
  it('rejects unsigned (alg=none) tokens', async () => {
    const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const unsigned = `${b64({ alg: 'none', typ: 'at+jwt' })}.${b64(decodeJwt(await forge({})))}.`;
    await expect(svc.verify(unsigned)).rejects.toThrow(/Invalid access token/);
  });
});

describe('consent page', () => {
  it('escapes attacker-controlled client names', () => {
    const html = consentPage({
      serviceName: 'GW',
      client: { client_id: 'c', client_id_issued_at: 0, redirect_uris: [], token_endpoint_auth_method: 'none', grant_types: [], response_types: [], client_name: '<script>alert(1)</script>' },
      redirectUri: 'https://evil.example/cb?x="><img>',
      scopes: ['mcp:tools'],
      requestId: 'r',
      csrfToken: 't',
    });
    expect(html).not.toContain('<script>alert(1)');
    expect(html).not.toContain('"><img>');
    expect(html).toContain('&#60;script&#62;');
    expect(escapeHtml(`'"&`)).toBe('&#39;&#34;&#38;');
  });
});

describe('audit', () => {
  it('truncates long client-controlled strings', () => {
    const sink = new MemoryAuditSink();
    new Auditor([sink]).record({ type: 'consent', client_id: 'x'.repeat(500), decision: 'approve' });
    expect(sink.records[0]!.client_id.length).toBeLessThan(140);
    expect(sink.records[0]!.ts).toBeTruthy();
  });
});

describe('memory store', () => {
  it('expires entries, supports setIfAbsent and atomic take', async () => {
    let now = 0;
    const s = new MemoryTtlStore<{ v: number }>(() => now);
    await s.set('a', { v: 1 }, 10);
    expect(await s.setIfAbsent('a', { v: 2 })).toBe(false);
    expect(await s.take('a')).toEqual({ v: 1 });
    expect(await s.take('a')).toBeUndefined();
    await s.set('b', { v: 1 }, 10);
    now = 10_000;
    expect(await s.get('b')).toBeUndefined();
    s.close();
  });
});

describe('configuration', () => {
  const base = {
    GATEWAY_ISSUER: 'https://gw.example',
    UPSTREAM_ISSUER: 'https://idp.example',
    UPSTREAM_CLIENT_ID: 'gw',
    BACKENDS: JSON.stringify([{ name: 'orders', url: 'https://orders.internal/mcp' }]),
  };
  it('generates ephemeral keys in development, with warnings', () => {
    const { config, warnings } = loadConfigFromEnv(base);
    expect(config.resource).toBe('https://gw.example/mcp');
    expect(config.backends[0]!.auth).toEqual({ mode: 'forward' });
    expect(config.sealingKeys).toHaveLength(1);
    expect(warnings.length).toBe(2);
  });
  it('refuses to start in production without sealing and signing keys', () => {
    expect(() => loadConfigFromEnv({ ...base, NODE_ENV: 'production' })).toThrow(/TOKEN_SEALING_KEYS/);
    expect(() => loadConfigFromEnv({ ...base, NODE_ENV: 'production', TOKEN_SEALING_KEYS: `k:${Buffer.alloc(32).toString('base64url')}` })).toThrow(/SIGNING_KEY/);
  });
  it('rejects backend names that would make tool names ambiguous', () => {
    expect(() => loadConfigFromEnv({ ...base, BACKENDS: JSON.stringify([{ name: 'my_orders', url: 'https://o.internal/mcp' }]) })).toThrow();
    expect(() => loadConfigFromEnv({ ...base, BACKENDS: JSON.stringify([{ name: 'a', url: 'https://a/mcp' }, { name: 'a', url: 'https://b/mcp' }]) })).toThrow(/Duplicate/);
  });
  it('keeps VERSION in sync with package.json', () => {
    expect(VERSION).toBe(JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')).version);
  });
});
