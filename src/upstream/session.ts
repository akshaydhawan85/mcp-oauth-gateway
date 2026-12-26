import { z } from 'zod';
import type { TokenSealer } from '../crypto/sealer.js';
import type { Grant, GatewayStores } from '../stores/types.js';
import { UpstreamError, type UpstreamOidcClient } from './oidcClient.js';

/** What the gateway keeps about the user's upstream login, always sealed at rest. */
export const UpstreamSessionSchema = z.object({
  accessToken: z.string(),
  refreshToken: z.string().optional(),
  idToken: z.string().optional(),
  expiresAt: z.number().optional(),
  claims: z.record(z.string(), z.unknown()),
});
export type UpstreamSessionData = z.infer<typeof UpstreamSessionSchema>;

const REFRESH_SKEW_SECONDS = 30;

export class UpstreamSessionExpiredError extends Error {
  constructor() {
    super('Upstream session expired; the user must authorize again');
    this.name = 'UpstreamSessionExpiredError';
  }
}

export interface GrantRevoker {
  revoke(grant: Grant, reason: 'upstream_refresh_failed'): Promise<void>;
}

/**
 * Per-request view of a grant's upstream session. Decrypts lazily, refreshes the
 * upstream access token when it is about to expire, and re-seals the result.
 * Concurrent refreshes for the same grant share one upstream call.
 */
export class UpstreamSessionManager {
  private readonly inflight = new Map<string, Promise<UpstreamSessionData>>();

  constructor(
    private readonly deps: {
      sealer: TokenSealer;
      stores: GatewayStores;
      upstream: UpstreamOidcClient;
      revoker: GrantRevoker;
      now?: () => number;
    },
  ) {}

  open(grant: Grant): UpstreamSessionData {
    return UpstreamSessionSchema.parse(JSON.parse(this.deps.sealer.open(grant.sealedUpstream, grant.id)));
  }

  seal(grantId: string, data: UpstreamSessionData): string {
    return this.deps.sealer.seal(JSON.stringify(data), grantId);
  }

  async freshAccessToken(snapshot: Grant): Promise<string> {
    // Always start from the stored grant: an earlier call (this request or another)
    // may already have rotated the upstream refresh token.
    const grant = await this.deps.stores.grants.get(snapshot.id);
    if (!grant) throw new UpstreamSessionExpiredError();
    const data = this.open(grant);
    const nowS = Math.floor((this.deps.now ?? Date.now)() / 1000);
    if (data.expiresAt === undefined || data.expiresAt - REFRESH_SKEW_SECONDS > nowS) return data.accessToken;
    let p = this.inflight.get(grant.id);
    if (!p) {
      p = this.refresh(grant, data).finally(() => this.inflight.delete(grant.id));
      this.inflight.set(grant.id, p);
    }
    return (await p).accessToken;
  }

  private async refresh(grant: Grant, data: UpstreamSessionData): Promise<UpstreamSessionData> {
    if (!data.refreshToken) {
      await this.deps.revoker.revoke(grant, 'upstream_refresh_failed');
      throw new UpstreamSessionExpiredError();
    }
    let next: UpstreamSessionData;
    try {
      const set = await this.deps.upstream.refresh(data.refreshToken);
      next = { ...data, accessToken: set.accessToken, refreshToken: set.refreshToken, expiresAt: set.expiresAt, idToken: set.idToken ?? data.idToken };
    } catch (err) {
      if (err instanceof UpstreamError && err.oauthError === 'invalid_grant') {
        await this.deps.revoker.revoke(grant, 'upstream_refresh_failed');
        throw new UpstreamSessionExpiredError();
      }
      throw err;
    }
    const current = await this.deps.stores.grants.get(grant.id);
    if (current) {
      const ttl = Math.max(1, Math.floor((current.expiresAt - (this.deps.now ?? Date.now)()) / 1000));
      await this.deps.stores.grants.set(grant.id, { ...current, sealedUpstream: this.seal(grant.id, next) }, ttl);
    }
    return next;
  }
}
