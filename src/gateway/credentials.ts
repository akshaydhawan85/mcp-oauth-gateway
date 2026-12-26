import type { BackendConfig } from '../config.js';
import type { UpstreamOidcClient } from '../upstream/oidcClient.js';
import type { GatewayUser } from './toolGateway.js';

export class CredentialError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CredentialError';
  }
}

/**
 * Chooses what a backend receives, per backend:
 * - forward: the user's upstream access token, as is;
 * - exchange: an RFC 8693 token for the backend's audience.
 * The gateway's own access token is never sent to a backend, and a failed
 * exchange is an error, never a reason to forward instead.
 */
export class CredentialBroker {
  constructor(private readonly upstream: UpstreamOidcClient) {}

  async tokenFor(user: GatewayUser, backend: BackendConfig): Promise<string> {
    const subjectToken = await user.upstreamAccessToken();
    if (backend.auth.mode === 'forward') return subjectToken;
    try {
      const exchanged = await this.upstream.exchangeToken({ subjectToken, audience: backend.auth.audience, scope: backend.auth.scope });
      return exchanged.accessToken;
    } catch {
      throw new CredentialError(`Token exchange for backend ${backend.name} failed`);
    }
  }
}
