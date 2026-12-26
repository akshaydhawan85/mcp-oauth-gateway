import { describe, expect, it } from 'vitest';
import { CachingPermissionResolver, permissionsFromClaims, type PermissionContext, type PermissionResolver } from '../../src/gateway/permissions.js';

const ctx = (grantId = 'g1'): PermissionContext => ({ subject: 's', grantId, idTokenClaims: {}, upstreamAccessToken: async () => 't' });

describe('permissionsFromClaims', () => {
  it('reads arrays and space-delimited strings', () => {
    expect([...permissionsFromClaims({ permissions: ['a:b', 'c:d', 3] }, 'permissions')]).toEqual(['a:b', 'c:d']);
    expect([...permissionsFromClaims({ scope: 'a:b c:d' }, 'scope')]).toEqual(['a:b', 'c:d']);
  });
  it('follows dotted paths and returns nothing for missing claims', () => {
    expect([...permissionsFromClaims({ authz: { permissions: ['x:y'] } }, 'authz.permissions')]).toEqual(['x:y']);
    expect(permissionsFromClaims({}, 'authz.permissions').size).toBe(0);
    expect(permissionsFromClaims({ authz: 'flat' }, 'authz.permissions').size).toBe(0);
  });
});

describe('CachingPermissionResolver', () => {
  it('caches per grant for the TTL and never caches errors', async () => {
    let calls = 0;
    let fail = true;
    const inner: PermissionResolver = {
      async resolve() {
        calls++;
        if (fail) throw new Error('down');
        return new Set(['a:b']);
      },
    };
    let now = 0;
    const r = new CachingPermissionResolver(inner, 60, () => now);
    await expect(r.resolve(ctx())).rejects.toThrow('down');
    fail = false;
    expect([...(await r.resolve(ctx()))]).toEqual(['a:b']);
    await r.resolve(ctx());
    expect(calls).toBe(2);
    await r.resolve(ctx('g2'));
    expect(calls).toBe(3);
    now = 61_000;
    await r.resolve(ctx());
    expect(calls).toBe(4);
  });
});
