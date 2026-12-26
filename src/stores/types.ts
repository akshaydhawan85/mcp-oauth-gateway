/**
 * Minimal key-value contract the gateway needs from a store. It maps directly
 * onto Redis (GET / SET EX / SET NX EX / GETDEL / DEL) or a SQL table with an
 * expiry column. Every operation is per-key atomic.
 */
export interface TtlStore<T> {
  get(key: string): Promise<T | undefined>;
  /** Insert or replace. `ttlSeconds` undefined means no expiry. */
  set(key: string, value: T, ttlSeconds?: number): Promise<void>;
  /** Insert only if absent; returns false if the key already existed. */
  setIfAbsent(key: string, value: T, ttlSeconds?: number): Promise<boolean>;
  /** Atomic get-and-delete. Used for single-use values (codes, transactions). */
  take(key: string): Promise<T | undefined>;
  delete(key: string): Promise<void>;
}

export type TokenEndpointAuthMethod = 'none' | 'client_secret_basic' | 'client_secret_post';

export interface RegisteredClient {
  client_id: string;
  client_id_issued_at: number;
  /** SHA-256 of the secret; the plaintext is returned once at registration. */
  client_secret_hash?: string;
  /** 0 = never expires. */
  client_secret_expires_at?: number;
  redirect_uris: string[];
  token_endpoint_auth_method: TokenEndpointAuthMethod;
  grant_types: string[];
  response_types: string[];
  client_name?: string;
  client_uri?: string;
  scope?: string;
  software_id?: string;
  software_version?: string;
}

/** Created at /authorize, consumed when the user approves or denies consent. */
export interface PendingAuthorization {
  clientId: string;
  redirectUri: string;
  state?: string;
  codeChallenge: string;
  resource: string;
  scopes: string[];
  csrfToken: string;
  /** SHA-256 of the browser-binding cookie set alongside the consent page. */
  browserBinding: string;
  createdAt: number;
}

/** Created when the user approves consent, consumed at the upstream callback. */
export interface UpstreamTransaction extends Omit<PendingAuthorization, 'csrfToken'> {
  upstreamCodeVerifier: string;
  upstreamNonce: string;
}

export interface AuthorizationCodeRecord {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  resource: string;
  scopes: string[];
  subject: string;
  grantId: string;
  /** Upstream session sealed with AAD = grantId. */
  sealedUpstream: string;
  expiresAt: number;
}

/**
 * One grant per successful authorization. It is the refresh-token family:
 * deleting it invalidates every refresh and access token derived from it.
 */
export interface Grant {
  id: string;
  clientId: string;
  subject: string;
  scopes: string[];
  resource: string;
  createdAt: number;
  expiresAt: number;
  sealedUpstream: string;
}

export interface RefreshTokenRecord {
  grantId: string;
  clientId: string;
  issuedAt: number;
}

export interface UsedMarker {
  grantId: string;
  usedAt: number;
}

export interface GatewayStores {
  clients: TtlStore<RegisteredClient>;
  authRequests: TtlStore<PendingAuthorization>;
  upstreamTransactions: TtlStore<UpstreamTransaction>;
  codes: TtlStore<AuthorizationCodeRecord>;
  usedCodes: TtlStore<UsedMarker>;
  grants: TtlStore<Grant>;
  refreshTokens: TtlStore<RefreshTokenRecord>;
  usedRefreshTokens: TtlStore<UsedMarker>;
}
