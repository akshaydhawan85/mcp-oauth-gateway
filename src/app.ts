import express, { type Express } from 'express';
import type { GatewayConfig } from './config.js';
import { assertUniqueBackends } from './config.js';
import { TokenSealer } from './crypto/sealer.js';
import { generateSigningKey, importSigningKey, type SigningKey } from './crypto/signing.js';
import { Auditor, JsonLinesAuditSink, type AuditSink } from './gateway/audit.js';
import { McpBackendClient } from './gateway/backendClient.js';
import { CredentialBroker } from './gateway/credentials.js';
import { mcpEndpointRouter } from './gateway/mcpEndpoint.js';
import {
  CachingPermissionResolver,
  ClaimsPermissionResolver,
  UserinfoPermissionResolver,
  type PermissionResolver,
} from './gateway/permissions.js';
import { ToolPolicyProvider } from './gateway/policy.js';
import { MemoryRateLimiter, type RateLimiter } from './gateway/rateLimit.js';
import { ToolGateway } from './gateway/toolGateway.js';
import { AccessTokenService } from './oauth/accessTokens.js';
import { authorizationServerRouter, protectedResourceMetadataUrl, UPSTREAM_CALLBACK_PATH } from './oauth/authorizationServer.js';
import { GrantService } from './oauth/grants.js';
import { createMemoryStores } from './stores/memory.js';
import type { GatewayStores } from './stores/types.js';
import { UpstreamOidcClient } from './upstream/oidcClient.js';
import { UpstreamSessionManager } from './upstream/session.js';
import { VERSION } from './version.js';


export interface GatewayOverrides {
  stores?: GatewayStores;
  auditSinks?: AuditSink[];
  permissionResolver?: PermissionResolver;
  rateLimiter?: RateLimiter;
  signingKey?: SigningKey;
}

export interface Gateway {
  app: Express;
  config: GatewayConfig;
  stores: GatewayStores;
  sealer: TokenSealer;
  signingKey: SigningKey;
  accessTokens: AccessTokenService;
}

export async function createGateway(config: GatewayConfig, overrides: GatewayOverrides = {}): Promise<Gateway> {
  const issuerUrl = new URL(config.issuer);
  if (issuerUrl.pathname !== '/' || issuerUrl.search || issuerUrl.hash) throw new Error('issuer must be an origin without path, query or fragment');
  if (new URL(config.resource).origin !== issuerUrl.origin) throw new Error('resource must be served from the issuer origin');
  assertUniqueBackends(config.backends);

  const stores = overrides.stores ?? createMemoryStores();
  const sealer = new TokenSealer(config.sealingKeys);
  const signingKey = overrides.signingKey ?? (config.signingKeyPem ? await importSigningKey(config.signingKeyPem) : await generateSigningKey());
  const audit = new Auditor(overrides.auditSinks ?? [new JsonLinesAuditSink()]);
  const limiter = overrides.rateLimiter ?? new MemoryRateLimiter();
  const accessTokens = new AccessTokenService({ issuer: config.issuer, audience: config.resource, ttlSeconds: config.accessTokenTtlSeconds, key: signingKey });
  const upstream = new UpstreamOidcClient({
    issuer: config.upstream.issuer,
    clientId: config.upstream.clientId,
    clientSecret: config.upstream.clientSecret,
    scopes: config.upstream.scopes,
    redirectUri: `${config.issuer}${UPSTREAM_CALLBACK_PATH}`,
  });
  const grants = new GrantService({ stores, audit, upstream, sealer });
  const sessions = new UpstreamSessionManager({ sealer, stores, upstream, revoker: grants });

  const baseResolver =
    config.permissions.source === 'claims'
      ? new ClaimsPermissionResolver(config.permissions.claim)
      : new UserinfoPermissionResolver(upstream, config.permissions.claim, config.permissions.url);
  const permissions = overrides.permissionResolver ?? new CachingPermissionResolver(baseResolver, config.permissions.cacheTtlSeconds);

  const gateway = new ToolGateway({
    backends: config.backends.map((b) => new McpBackendClient(b, { timeoutMs: config.backendTimeoutMs, version: VERSION })),
    policies: new ToolPolicyProvider({ ttlSeconds: config.policyCacheTtlSeconds, timeoutMs: Math.min(config.backendTimeoutMs, 5000) }),
    permissions,
    credentials: new CredentialBroker(upstream),
    audit,
    maxDescriptionLength: config.maxDescriptionLength,
  });

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', config.trustProxy);
  app.set('query parser', 'simple');
  app.get('/healthz', (_req, res) => void res.json({ status: 'ok' }));
  app.use(authorizationServerRouter({ config, stores, accessTokens, upstream, sessions, grants, audit, limiter, signingKey }));
  app.use(
    mcpEndpointRouter({
      config,
      stores,
      accessTokens,
      sessions,
      gateway,
      limiter,
      audit,
      resourceMetadataUrl: protectedResourceMetadataUrl(config),
      version: VERSION,
    }),
  );
  app.use((_req, res) => void res.status(404).json({ error: 'not_found' }));

  return { app, config, stores, sealer, signingKey, accessTokens };
}
