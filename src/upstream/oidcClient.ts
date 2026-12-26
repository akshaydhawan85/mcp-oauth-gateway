import { createRemoteJWKSet, jwtVerify, type JWTPayload } from 'jose';
import { z } from 'zod';

const DiscoverySchema = z.looseObject({
  issuer: z.string(),
  authorization_endpoint: z.url(),
  token_endpoint: z.url(),
  jwks_uri: z.url(),
  userinfo_endpoint: z.url().optional(),
  revocation_endpoint: z.url().optional(),
  id_token_signing_alg_values_supported: z.array(z.string()).optional(),
});
export type UpstreamMetadata = z.infer<typeof DiscoverySchema>;

const TokenResponseSchema = z.looseObject({
  access_token: z.string().min(1),
  token_type: z.string(),
  expires_in: z.coerce.number().optional(),
  refresh_token: z.string().optional(),
  id_token: z.string().optional(),
  scope: z.string().optional(),
  issued_token_type: z.string().optional(),
});

export interface UpstreamTokenSet {
  accessToken: string;
  refreshToken?: string;
  idToken?: string;
  /** Epoch seconds. */
  expiresAt?: number;
}

export interface UpstreamClientConfig {
  issuer: string;
  clientId: string;
  clientSecret?: string;
  scopes: string[];
  redirectUri: string;
  timeoutMs?: number;
}

export class UpstreamError extends Error {
  constructor(
    message: string,
    /** OAuth error code from the upstream response, if any. */
    readonly oauthError?: string,
  ) {
    super(message);
    this.name = 'UpstreamError';
  }
}

const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const TOKEN_EXCHANGE_GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ALLOWED_ID_TOKEN_ALGS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'];

/**
 * Confidential OIDC client used by the gateway towards the company IdP.
 * Only the gateway holds its client secret; MCP clients never see it.
 */
export class UpstreamOidcClient {
  private metadataPromise?: Promise<UpstreamMetadata>;
  private jwks?: ReturnType<typeof createRemoteJWKSet>;

  constructor(private readonly cfg: UpstreamClientConfig) {}

  get issuer(): string {
    return this.cfg.issuer;
  }

  metadata(): Promise<UpstreamMetadata> {
    this.metadataPromise ??= this.discover().catch((err: unknown) => {
      this.metadataPromise = undefined; // retry on next call
      throw err;
    });
    return this.metadataPromise;
  }

  async authorizationUrl(p: { state: string; nonce: string; codeChallenge: string }): Promise<string> {
    const md = await this.metadata();
    const url = new URL(md.authorization_endpoint);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('client_id', this.cfg.clientId);
    url.searchParams.set('redirect_uri', this.cfg.redirectUri);
    url.searchParams.set('scope', this.cfg.scopes.join(' '));
    url.searchParams.set('state', p.state);
    url.searchParams.set('nonce', p.nonce);
    url.searchParams.set('code_challenge', p.codeChallenge);
    url.searchParams.set('code_challenge_method', 'S256');
    return url.href;
  }

  async exchangeCode(code: string, codeVerifier: string): Promise<UpstreamTokenSet> {
    const res = await this.tokenRequest({
      grant_type: 'authorization_code',
      code,
      code_verifier: codeVerifier,
      redirect_uri: this.cfg.redirectUri,
    });
    return toTokenSet(res);
  }

  async refresh(refreshToken: string): Promise<UpstreamTokenSet> {
    const res = await this.tokenRequest({ grant_type: 'refresh_token', refresh_token: refreshToken });
    const set = toTokenSet(res);
    // Upstreams that do not rotate keep the old refresh token valid.
    return { ...set, refreshToken: set.refreshToken ?? refreshToken };
  }

  /** RFC 8693 token exchange: trade the user's upstream token for one scoped to a backend audience. */
  async exchangeToken(p: { subjectToken: string; audience: string; scope?: string }): Promise<UpstreamTokenSet> {
    const body: Record<string, string> = {
      grant_type: TOKEN_EXCHANGE_GRANT,
      subject_token: p.subjectToken,
      subject_token_type: ACCESS_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TYPE,
      audience: p.audience,
    };
    if (p.scope) body.scope = p.scope;
    const res = await this.tokenRequest(body);
    if (res.issued_token_type !== undefined && res.issued_token_type !== ACCESS_TOKEN_TYPE) {
      throw new UpstreamError('Token exchange returned an unexpected token type');
    }
    return toTokenSet(res);
  }

  async verifyIdToken(idToken: string, expectedNonce: string): Promise<JWTPayload> {
    const md = await this.metadata();
    this.jwks ??= createRemoteJWKSet(new URL(md.jwks_uri));
    const algs = (md.id_token_signing_alg_values_supported ?? ALLOWED_ID_TOKEN_ALGS).filter((a) => ALLOWED_ID_TOKEN_ALGS.includes(a));
    const { payload } = await jwtVerify(idToken, this.jwks, {
      issuer: this.cfg.issuer,
      audience: this.cfg.clientId,
      algorithms: algs,
      requiredClaims: ['sub', 'exp', 'iat'],
    });
    if (payload.nonce !== expectedNonce) throw new UpstreamError('ID token nonce mismatch');
    if (Array.isArray(payload.aud) && payload.aud.length > 1 && payload.azp !== this.cfg.clientId) {
      throw new UpstreamError('ID token azp mismatch');
    }
    return payload;
  }

  /** GET a userinfo-style endpoint with the user's upstream access token. */
  async fetchUserClaims(accessToken: string, url?: string): Promise<Record<string, unknown>> {
    const target = url ?? (await this.metadata()).userinfo_endpoint;
    if (!target) throw new UpstreamError('Upstream has no userinfo endpoint');
    const res = await fetch(target, {
      headers: { authorization: `Bearer ${accessToken}`, accept: 'application/json' },
      signal: AbortSignal.timeout(this.cfg.timeoutMs ?? 10_000),
    });
    if (!res.ok) throw new UpstreamError(`Permission lookup failed with HTTP ${res.status}`);
    const json: unknown = await res.json();
    if (!json || typeof json !== 'object' || Array.isArray(json)) throw new UpstreamError('Permission lookup returned a non-object');
    return json as Record<string, unknown>;
  }

  /** Best effort; the gateway grant is already gone when this runs. */
  async revoke(refreshToken: string): Promise<void> {
    const md = await this.metadata();
    if (!md.revocation_endpoint) return;
    await fetch(md.revocation_endpoint, {
      method: 'POST',
      headers: this.clientAuthHeaders(),
      body: new URLSearchParams({ token: refreshToken, token_type_hint: 'refresh_token', ...this.clientIdParam() }),
      signal: AbortSignal.timeout(this.cfg.timeoutMs ?? 10_000),
    });
  }

  private async discover(): Promise<UpstreamMetadata> {
    const url = `${this.cfg.issuer.replace(/\/+$/, '')}/.well-known/openid-configuration`;
    const res = await fetch(url, { signal: AbortSignal.timeout(this.cfg.timeoutMs ?? 10_000) });
    if (!res.ok) throw new UpstreamError(`OIDC discovery failed with HTTP ${res.status}`);
    const md = DiscoverySchema.parse(await res.json());
    // OIDC Discovery 1.0 section 4.3: the document must name the issuer we asked for (mix-up defence).
    if (md.issuer !== this.cfg.issuer) throw new UpstreamError('OIDC discovery issuer mismatch');
    return md;
  }

  private async tokenRequest(params: Record<string, string>): Promise<z.infer<typeof TokenResponseSchema>> {
    const md = await this.metadata();
    const res = await fetch(md.token_endpoint, {
      method: 'POST',
      headers: { ...this.clientAuthHeaders(), accept: 'application/json' },
      body: new URLSearchParams({ ...params, ...this.clientIdParam() }),
      signal: AbortSignal.timeout(this.cfg.timeoutMs ?? 10_000),
    });
    const json: unknown = await res.json().catch(() => undefined);
    if (!res.ok) {
      const err = json && typeof json === 'object' && 'error' in json && typeof json.error === 'string' ? json.error : undefined;
      throw new UpstreamError(`Upstream token endpoint returned HTTP ${res.status}`, err);
    }
    const parsed = TokenResponseSchema.safeParse(json);
    if (!parsed.success) throw new UpstreamError('Upstream token response was malformed');
    if (parsed.data.token_type.toLowerCase() !== 'bearer') throw new UpstreamError('Upstream returned a non-bearer token');
    return parsed.data;
  }

  private clientAuthHeaders(): Record<string, string> {
    const h: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded' };
    if (this.cfg.clientSecret) {
      // RFC 6749 section 2.3.1: form-encode before base64.
      const id = encodeURIComponent(this.cfg.clientId);
      const secret = encodeURIComponent(this.cfg.clientSecret);
      h.authorization = `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`;
    }
    return h;
  }

  private clientIdParam(): Record<string, string> {
    return this.cfg.clientSecret ? {} : { client_id: this.cfg.clientId };
  }
}

function toTokenSet(res: z.infer<typeof TokenResponseSchema>): UpstreamTokenSet {
  return {
    accessToken: res.access_token,
    refreshToken: res.refresh_token,
    idToken: res.id_token,
    expiresAt: res.expires_in !== undefined ? Math.floor(Date.now() / 1000) + res.expires_in : undefined,
  };
}
