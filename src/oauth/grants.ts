import type { Auditor } from '../gateway/audit.js';
import type { TokenSealer } from '../crypto/sealer.js';
import type { Grant, GatewayStores } from '../stores/types.js';
import type { UpstreamOidcClient } from '../upstream/oidcClient.js';
import { UpstreamSessionSchema, type GrantRevoker } from '../upstream/session.js';

export type RevocationReason = 'refresh_token_reuse' | 'authorization_code_replay' | 'revocation_request' | 'upstream_refresh_failed';

/**
 * Deleting the grant is the revocation: access tokens are checked against it
 * on every request and refresh tokens resolve through it.
 */
export class GrantService implements GrantRevoker {
  constructor(
    private readonly deps: { stores: GatewayStores; audit: Auditor; upstream: UpstreamOidcClient; sealer: TokenSealer },
  ) {}

  async revokeById(grantId: string, reason: RevocationReason): Promise<void> {
    const grant = await this.deps.stores.grants.get(grantId);
    if (grant) await this.revoke(grant, reason);
  }

  async revoke(grant: Grant, reason: RevocationReason): Promise<void> {
    await this.deps.stores.grants.delete(grant.id);
    this.deps.audit.record({ type: 'grant_revoked', client_id: grant.clientId, subject: grant.subject, reason });
    if (reason === 'upstream_refresh_failed') return;
    // Best effort: end the upstream session too, so a stolen gateway family cannot outlive it.
    try {
      const data = UpstreamSessionSchema.parse(JSON.parse(this.deps.sealer.open(grant.sealedUpstream, grant.id)));
      if (data.refreshToken) await this.deps.upstream.revoke(data.refreshToken);
    } catch {
      // Upstream revocation is advisory; the gateway grant is already gone.
    }
  }
}
