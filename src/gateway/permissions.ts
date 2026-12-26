import type { UpstreamOidcClient } from '../upstream/oidcClient.js';

/**
 * Where a user's permissions come from is deployment specific, so it is a
 * small interface. Implementations must throw on failure; the gateway turns a
 * failure into "no permissions" (fail closed).
 */
export interface PermissionContext {
  subject: string;
  grantId: string;
  /** Verified upstream ID token claims captured at login. */
  idTokenClaims: Record<string, unknown>;
  /** The user's current upstream access token (refreshed if needed). */
  upstreamAccessToken(): Promise<string>;
}

export interface PermissionResolver {
  resolve(ctx: PermissionContext): Promise<ReadonlySet<string>>;
}

/** Reads a claim by dotted path ("permissions", "authz.permissions"). Accepts an array or a space-delimited string. */
export function permissionsFromClaims(claims: Record<string, unknown>, claimPath: string): Set<string> {
  let v: unknown = claims;
  for (const part of claimPath.split('.')) {
    if (!v || typeof v !== 'object' || Array.isArray(v)) return new Set();
    v = (v as Record<string, unknown>)[part];
  }
  if (typeof v === 'string') return new Set(v.split(' ').filter(Boolean));
  if (Array.isArray(v)) return new Set(v.filter((x): x is string => typeof x === 'string'));
  return new Set();
}

/** Permissions embedded in the upstream ID token (fast, but stale until next login). */
export class ClaimsPermissionResolver implements PermissionResolver {
  constructor(private readonly claim: string) {}
  async resolve(ctx: PermissionContext): Promise<ReadonlySet<string>> {
    return permissionsFromClaims(ctx.idTokenClaims, this.claim);
  }
}

/** Permissions from a userinfo-style endpoint called with the user's upstream token (fresh, one extra call). */
export class UserinfoPermissionResolver implements PermissionResolver {
  constructor(
    private readonly upstream: UpstreamOidcClient,
    private readonly claim: string,
    private readonly url?: string,
  ) {}
  async resolve(ctx: PermissionContext): Promise<ReadonlySet<string>> {
    const claims = await this.upstream.fetchUserClaims(await ctx.upstreamAccessToken(), this.url);
    if (claims.sub !== undefined && claims.sub !== ctx.subject) throw new Error('Permission lookup returned a different subject');
    return permissionsFromClaims(claims, this.claim);
  }
}

/** Short per-grant cache in front of any resolver. Errors are not cached. */
export class CachingPermissionResolver implements PermissionResolver {
  private readonly cache = new Map<string, { perms: ReadonlySet<string>; at: number }>();
  constructor(
    private readonly inner: PermissionResolver,
    private readonly ttlSeconds: number,
    private readonly now: () => number = Date.now,
  ) {}
  async resolve(ctx: PermissionContext): Promise<ReadonlySet<string>> {
    const t = this.now();
    const hit = this.cache.get(ctx.grantId);
    if (hit && t - hit.at < this.ttlSeconds * 1000) return hit.perms;
    const perms = await this.inner.resolve(ctx);
    if (this.cache.size > 10_000) this.cache.clear();
    this.cache.set(ctx.grantId, { perms, at: t });
    return perms;
  }
}
