import { readFileSync } from 'node:fs';
import { z } from 'zod';
import { TokenSealer, type SealingKey } from './crypto/sealer.js';

/** Backend names become tool-name prefixes, so no underscores are allowed. */
export const BACKEND_NAME_RE = /^[a-z][a-z0-9-]{0,31}$/;

const BackendAuthSchema = z.discriminatedUnion('mode', [
  z.object({ mode: z.literal('forward') }),
  z.object({
    mode: z.literal('exchange'),
    audience: z.string().min(1),
    scope: z.string().min(1).optional(),
  }),
]);

export const BackendConfigSchema = z.object({
  name: z.string().regex(BACKEND_NAME_RE, 'backend name must match ^[a-z][a-z0-9-]{0,31}$'),
  url: z.url(),
  policyUrl: z.url().optional(),
  auth: BackendAuthSchema.default({ mode: 'forward' }),
});

export type BackendAuth = z.infer<typeof BackendAuthSchema>;
export type BackendConfig = z.infer<typeof BackendConfigSchema>;

export interface GatewayConfig {
  /** Public base URL of the gateway; also the OAuth issuer identifier. */
  issuer: string;
  /** RFC 8707 resource identifier of the MCP endpoint, `${issuer}/mcp`. */
  resource: string;
  serviceName: string;
  scopesSupported: string[];
  accessTokenTtlSeconds: number;
  authorizationCodeTtlSeconds: number;
  authorizationRequestTtlSeconds: number;
  grantLifetimeSeconds: number;
  /** Extra private-use URI schemes allowed for native-app redirect URIs (e.g. "cursor"). */
  allowedRedirectSchemes: string[];
  upstream: {
    issuer: string;
    clientId: string;
    clientSecret?: string;
    scopes: string[];
  };
  permissions: {
    source: 'claims' | 'userinfo';
    /** Claim holding the user's permissions; dotted paths reach into nested objects. */
    claim: string;
    /** Optional permissions service; defaults to the upstream userinfo endpoint. */
    url?: string;
    cacheTtlSeconds: number;
  };
  backends: BackendConfig[];
  policyCacheTtlSeconds: number;
  backendTimeoutMs: number;
  maxDescriptionLength: number;
  rateLimits: {
    perUserPerMinute: number;
    perClientPerMinute: number;
    registrationsPerIpPerHour: number;
    tokenRequestsPerIpPerMinute: number;
  };
  sealingKeys: SealingKey[];
  /** PKCS#8 PEM ES256 key; generated per process when absent (dev only). */
  signingKeyPem?: string;
  trustProxy: boolean | number | string;
}

export const DEFAULT_SCOPES = ['mcp:tools'];

export function defaultsFor(issuer: string): Omit<GatewayConfig, 'upstream' | 'backends' | 'sealingKeys'> {
  const base = issuer.replace(/\/+$/, '');
  return {
    issuer: base,
    resource: `${base}/mcp`,
    serviceName: 'MCP OAuth Gateway',
    scopesSupported: DEFAULT_SCOPES,
    accessTokenTtlSeconds: 300,
    authorizationCodeTtlSeconds: 60,
    authorizationRequestTtlSeconds: 600,
    grantLifetimeSeconds: 30 * 24 * 3600,
    allowedRedirectSchemes: [],
    permissions: { source: 'userinfo', claim: 'permissions', cacheTtlSeconds: 60 },
    policyCacheTtlSeconds: 30,
    backendTimeoutMs: 15_000,
    maxDescriptionLength: 1024,
    rateLimits: {
      perUserPerMinute: 120,
      perClientPerMinute: 600,
      registrationsPerIpPerHour: 20,
      tokenRequestsPerIpPerMinute: 60,
    },
    trustProxy: false,
  };
}

const int = (def: number) => z.coerce.number().int().positive().default(def);

const EnvSchema = z.object({
  NODE_ENV: z.string().optional(),
  GATEWAY_ISSUER: z.url(),
  UPSTREAM_ISSUER: z.url(),
  UPSTREAM_CLIENT_ID: z.string().min(1),
  UPSTREAM_CLIENT_SECRET: z.string().min(1).optional(),
  UPSTREAM_SCOPES: z.string().default('openid profile email offline_access'),
  PERMISSIONS_SOURCE: z.enum(['claims', 'userinfo']).default('userinfo'),
  PERMISSIONS_CLAIM: z.string().default('permissions'),
  PERMISSIONS_URL: z.url().optional(),
  PERMISSIONS_CACHE_TTL_SECONDS: int(60),
  BACKENDS: z.string().optional(),
  BACKENDS_FILE: z.string().optional(),
  TOKEN_SEALING_KEYS: z.string().optional(),
  SIGNING_KEY_PEM: z.string().optional(),
  SIGNING_KEY_FILE: z.string().optional(),
  ACCESS_TOKEN_TTL_SECONDS: int(300),
  GRANT_LIFETIME_SECONDS: int(30 * 24 * 3600),
  POLICY_CACHE_TTL_SECONDS: z.coerce.number().int().min(0).default(30),
  BACKEND_TIMEOUT_MS: int(15_000),
  ALLOWED_REDIRECT_SCHEMES: z.string().default(''),
  RATE_LIMIT_USER_PER_MINUTE: int(120),
  RATE_LIMIT_CLIENT_PER_MINUTE: int(600),
  RATE_LIMIT_REGISTRATIONS_PER_HOUR: int(20),
  RATE_LIMIT_TOKEN_PER_MINUTE: int(60),
  TRUST_PROXY: z.string().optional(),
});

export interface LoadedConfig {
  config: GatewayConfig;
  warnings: string[];
}

/** Builds the gateway config from environment variables (see README, Configuration). */
export function loadConfigFromEnv(env: NodeJS.ProcessEnv = process.env): LoadedConfig {
  const e = EnvSchema.parse(env);
  const production = e.NODE_ENV === 'production';
  const warnings: string[] = [];

  const backendsJson = e.BACKENDS ?? (e.BACKENDS_FILE ? readFileSync(e.BACKENDS_FILE, 'utf8') : '[]');
  const backends = z.array(BackendConfigSchema).parse(JSON.parse(backendsJson));
  assertUniqueBackends(backends);

  let sealingKeys: SealingKey[];
  if (e.TOKEN_SEALING_KEYS) {
    sealingKeys = TokenSealer.parseKeys(e.TOKEN_SEALING_KEYS);
  } else if (production) {
    throw new Error('TOKEN_SEALING_KEYS is required when NODE_ENV=production');
  } else {
    sealingKeys = [TokenSealer.generateKey()];
    warnings.push('TOKEN_SEALING_KEYS not set: generated an ephemeral sealing key (sessions end on restart).');
  }

  const signingKeyPem = e.SIGNING_KEY_PEM ?? (e.SIGNING_KEY_FILE ? readFileSync(e.SIGNING_KEY_FILE, 'utf8') : undefined);
  if (!signingKeyPem) {
    if (production) throw new Error('SIGNING_KEY_PEM or SIGNING_KEY_FILE is required when NODE_ENV=production');
    warnings.push('SIGNING_KEY_PEM not set: generated an ephemeral ES256 signing key.');
  }

  const d = defaultsFor(e.GATEWAY_ISSUER);
  if (production && !d.issuer.startsWith('https://')) throw new Error('GATEWAY_ISSUER must be https in production');

  const config: GatewayConfig = {
    ...d,
    accessTokenTtlSeconds: e.ACCESS_TOKEN_TTL_SECONDS,
    grantLifetimeSeconds: e.GRANT_LIFETIME_SECONDS,
    policyCacheTtlSeconds: e.POLICY_CACHE_TTL_SECONDS,
    backendTimeoutMs: e.BACKEND_TIMEOUT_MS,
    allowedRedirectSchemes: splitList(e.ALLOWED_REDIRECT_SCHEMES, ','),
    upstream: {
      issuer: e.UPSTREAM_ISSUER.replace(/\/+$/, ''),
      clientId: e.UPSTREAM_CLIENT_ID,
      clientSecret: e.UPSTREAM_CLIENT_SECRET,
      scopes: splitList(e.UPSTREAM_SCOPES, ' '),
    },
    permissions: {
      source: e.PERMISSIONS_SOURCE,
      claim: e.PERMISSIONS_CLAIM,
      url: e.PERMISSIONS_URL,
      cacheTtlSeconds: e.PERMISSIONS_CACHE_TTL_SECONDS,
    },
    backends,
    rateLimits: {
      perUserPerMinute: e.RATE_LIMIT_USER_PER_MINUTE,
      perClientPerMinute: e.RATE_LIMIT_CLIENT_PER_MINUTE,
      registrationsPerIpPerHour: e.RATE_LIMIT_REGISTRATIONS_PER_HOUR,
      tokenRequestsPerIpPerMinute: e.RATE_LIMIT_TOKEN_PER_MINUTE,
    },
    sealingKeys,
    signingKeyPem,
    trustProxy: parseTrustProxy(e.TRUST_PROXY),
  };
  return { config, warnings };
}

export function assertUniqueBackends(backends: readonly BackendConfig[]): void {
  const seen = new Set<string>();
  for (const b of backends) {
    if (seen.has(b.name)) throw new Error(`Duplicate backend name: ${b.name}`);
    seen.add(b.name);
  }
}

function splitList(value: string, sep: string): string[] {
  return value
    .split(sep)
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseTrustProxy(v: string | undefined): boolean | number | string {
  if (v === undefined || v === '' || v === 'false') return false;
  if (v === 'true') return true;
  const n = Number(v);
  return Number.isInteger(n) ? n : v;
}
