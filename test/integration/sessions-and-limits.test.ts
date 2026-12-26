import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loginAs, mcpClient, rawMcp } from '../helpers/oauth.js';
import { startStack, type Stack } from '../helpers/stack.js';

describe('rate limits', () => {
  let stack: Stack;
  beforeAll(async () => {
    stack = await startStack({ configure: (c) => ({ ...c, rateLimits: { ...c.rateLimits, perUserPerMinute: 3, perClientPerMinute: 5 } }) });
  });
  afterAll(async () => stack.close());

  it('limits each user, with 429 and Retry-After', async () => {
    const s = await loginAs(stack, 'bob');
    for (let i = 0; i < 3; i++) expect((await rawMcp(stack, s.accessToken)).status).toBe(200);
    const limited = await rawMcp(stack, s.accessToken);
    expect(limited.status).toBe(429);
    expect(Number(limited.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(stack.audit.ofType('rate_limited').at(-1)).toMatchObject({ subject: 'user-bob', scope: 'user' });
  });

  it('limits each client across its users', async () => {
    const a = await loginAs(stack, 'alice');
    // Reuse alice's client for carol by logging carol in through the same registration.
    const { createPkcePair } = await import('../../src/crypto/pkce.js');
    const { authorizeUrl, Browser, browserFlow, standardAuthorizeParams, token, REDIRECT_URI } = await import('../helpers/oauth.js');
    const pkce = createPkcePair();
    const loc = await browserFlow(new Browser(), authorizeUrl(stack, standardAuthorizeParams(stack, a.client.client_id, pkce.challenge)), 'carol');
    const t = await token(stack, { grant_type: 'authorization_code', code: loc.searchParams.get('code')!, code_verifier: pkce.verifier, redirect_uri: REDIRECT_URI, client_id: a.client.client_id });
    const carol = String(t.json.access_token);
    const statuses: number[] = [];
    for (const tok of [a.accessToken, a.accessToken, a.accessToken, carol, carol, carol]) statuses.push((await rawMcp(stack, tok)).status);
    expect(statuses).toEqual([200, 200, 200, 200, 200, 429]);
    expect(stack.audit.ofType('rate_limited').at(-1)).toMatchObject({ scope: 'client' });
  });
});

describe('upstream session handling', () => {
  let stack: Stack;
  beforeAll(async () => {
    // Upstream access tokens that are already inside the refresh window.
    stack = await startStack({ idp: { accessTokenTtlSeconds: 20 } });
  });
  afterAll(async () => stack.close());

  it('refreshes the upstream token transparently and re-seals it', async () => {
    const s = await loginAs(stack, 'bob');
    const before = (await stack.gateway.stores.grants.get(JSON.parse(Buffer.from(s.accessToken.split('.')[1]!, 'base64url').toString()).gid))!;
    const refreshes = stack.idp.stats.refreshes;
    const client = await mcpClient(stack, s.accessToken);
    const r = await client.callTool({ name: 'orders_list_orders', arguments: {} });
    expect(r.isError).toBeFalsy();
    expect(stack.idp.stats.refreshes).toBeGreaterThan(refreshes);
    const after = (await stack.gateway.stores.grants.get(before.id))!;
    expect(after.sealedUpstream).not.toBe(before.sealedUpstream);
    await client.close();
  });

  it('a failed upstream refresh revokes the gateway grant', async () => {
    const s = await loginAs(stack, 'bob');
    stack.idp.controls.failRefresh = true;
    const client = await mcpClient(stack, s.accessToken);
    await expect(client.callTool({ name: 'orders_list_orders', arguments: {} })).rejects.toThrow();
    stack.idp.controls.failRefresh = false;
    expect(stack.audit.ofType('grant_revoked').at(-1)).toMatchObject({ reason: 'upstream_refresh_failed' });
    expect((await rawMcp(stack, s.accessToken)).status).toBe(401);
    await client.close().catch(() => undefined);
  });

  it('upstream tokens are stored only sealed, and tampering is detected', async () => {
    const s = await loginAs(stack, 'alice');
    const gid = JSON.parse(Buffer.from(s.accessToken.split('.')[1]!, 'base64url').toString()).gid as string;
    const grant = (await stack.gateway.stores.grants.get(gid))!;
    const plain = stack.gateway.sealer.open(grant.sealedUpstream, gid);
    const upstreamAccess = JSON.parse(plain).accessToken as string;
    expect(JSON.stringify(grant)).not.toContain(upstreamAccess);
    const parts = grant.sealedUpstream.split('.');
    parts[3] = `A${parts[3]!.slice(1)}` === parts[3] ? `B${parts[3]!.slice(1)}` : `A${parts[3]!.slice(1)}`;
    await stack.gateway.stores.grants.set(gid, { ...grant, sealedUpstream: parts.join('.') }, 3600);
    const res = await rawMcp(stack, s.accessToken);
    expect(res.status).toBe(401);
  });
});

describe('claims-based permissions', () => {
  let stack: Stack;
  beforeAll(async () => {
    stack = await startStack({ configure: (c) => ({ ...c, permissions: { ...c.permissions, source: 'claims' } }) });
  });
  afterAll(async () => stack.close());

  it('reads permissions from the verified ID token without calling userinfo', async () => {
    const s = await loginAs(stack, 'bob');
    const calls = stack.idp.stats.userinfoCalls;
    const client = await mcpClient(stack, s.accessToken);
    expect((await client.listTools()).tools.map((t) => t.name).sort()).toEqual(['orders_get_order', 'orders_list_orders', 'tickets_search_tickets']);
    expect(stack.idp.stats.userinfoCalls).toBe(calls);
    await client.close();
  });
});
