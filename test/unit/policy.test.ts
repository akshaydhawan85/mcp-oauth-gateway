import { afterEach, describe, expect, it, vi } from 'vitest';
import { isToolAllowed, parsePolicy, ToolPolicyProvider } from '../../src/gateway/policy.js';

describe('tool policy schema', () => {
  it('accepts a well-formed policy', () => {
    expect(parsePolicy({ list_orders: ['orders:read'], cancel_order: ['orders:write', 'orders:read'] })).toBeDefined();
  });
  it('rejects a scope that is not resource:scope', () => {
    expect(parsePolicy({ list_orders: ['read'] })).toBeUndefined();
    expect(parsePolicy({ list_orders: ['orders:read write'] })).toBeUndefined();
  });
  it('rejects an empty requirement list (no accidental public tools)', () => {
    expect(parsePolicy({ list_orders: [] })).toBeUndefined();
  });
  it('rejects non-objects, strings and invalid tool names', () => {
    expect(parsePolicy(['orders:read'])).toBeUndefined();
    expect(parsePolicy({ list_orders: 'orders:read' })).toBeUndefined();
    expect(parsePolicy({ 'bad name': ['orders:read'] })).toBeUndefined();
    expect(parsePolicy(null)).toBeUndefined();
  });
});

describe('isToolAllowed', () => {
  it('requires every listed permission', () => {
    expect(isToolAllowed(['a:x', 'a:y'], new Set(['a:x', 'a:y', 'b:z']))).toBe(true);
    expect(isToolAllowed(['a:x', 'a:y'], new Set(['a:x']))).toBe(false);
  });
  it('denies tools that have no policy entry', () => {
    expect(isToolAllowed(undefined, new Set(['a:x']))).toBe(false);
    expect(isToolAllowed([], new Set(['a:x']))).toBe(false);
  });
});

describe('ToolPolicyProvider', () => {
  afterEach(() => vi.unstubAllGlobals());
  const backend = { name: 'orders', url: 'http://backend.test/mcp', auth: { mode: 'forward' as const } };

  it('caches a valid policy for its TTL and does not cache failures', async () => {
    let calls = 0;
    let healthy = true;
    vi.stubGlobal('fetch', async () => {
      calls++;
      return healthy ? new Response(JSON.stringify({ t: ['a:b'] })) : new Response('down', { status: 503 });
    });
    let now = 0;
    const p = new ToolPolicyProvider({ ttlSeconds: 30, timeoutMs: 1000, now: () => now });
    expect((await p.get(backend)).status).toBe('ok');
    expect((await p.get(backend)).status).toBe('ok');
    expect(calls).toBe(1);
    healthy = false;
    now = 31_000;
    expect(await p.get(backend)).toEqual({ status: 'unavailable', reason: 'http_error' });
    expect(await p.get(backend)).toEqual({ status: 'unavailable', reason: 'http_error' });
    expect(calls).toBe(3);
  });

  it('defaults the policy URL to /authz/tool-policy on the backend origin', () => {
    expect(ToolPolicyProvider.policyUrl(backend)).toBe('http://backend.test/authz/tool-policy');
  });
});
