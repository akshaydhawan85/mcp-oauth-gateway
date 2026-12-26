import { createGateway, type Gateway, type GatewayOverrides } from '../../src/app.js';
import { defaultsFor, type GatewayConfig } from '../../src/config.js';
import { TokenSealer } from '../../src/crypto/sealer.js';
import { MemoryAuditSink } from '../../src/gateway/audit.js';
import { createOrdersBackend, createTicketsBackend } from '../../dev/backends.js';
import type { ExampleBackend } from '../../dev/exampleBackend.js';
import { createFakeIdp, type FakeIdp, type FakeIdpOptions } from '../../dev/fakeIdp.js';
import { listen } from '../../dev/listen.js';

export const UPSTREAM_CLIENT_ID = 'mcp-gateway';
const UPSTREAM_SECRET = 'test-only-upstream-secret';

export interface Stack {
  gateway: Gateway;
  config: GatewayConfig;
  idp: FakeIdp;
  orders: ExampleBackend;
  tickets: ExampleBackend;
  audit: MemoryAuditSink;
  issuer: string;
  mcpUrl: string;
  close(): Promise<void>;
}

export interface StackOptions {
  configure?: (c: GatewayConfig) => GatewayConfig;
  idp?: Partial<Omit<FakeIdpOptions, 'issuer' | 'clients'>>;
  overrides?: GatewayOverrides;
}

export async function startStack(opts: StackOptions = {}): Promise<Stack> {
  const [gwL, idpL, ordersL, ticketsL] = await Promise.all([listen(), listen(), listen(), listen()]);
  const idp = await createFakeIdp({
    issuer: idpL.url,
    clients: [{ client_id: UPSTREAM_CLIENT_ID, client_secret: UPSTREAM_SECRET, redirect_uris: [`${gwL.url}/oauth/callback`] }],
    exchangeAudiences: ['tickets-api'],
    ...opts.idp,
  });
  idpL.use(idp.app);
  const orders = createOrdersBackend({ idpIssuer: idp.issuer });
  const tickets = createTicketsBackend({ idpIssuer: idp.issuer });
  ordersL.use(orders.app);
  ticketsL.use(tickets.app);

  let config: GatewayConfig = {
    ...defaultsFor(gwL.url),
    upstream: { issuer: idp.issuer, clientId: UPSTREAM_CLIENT_ID, clientSecret: UPSTREAM_SECRET, scopes: ['openid', 'profile', 'offline_access'] },
    backends: [
      { name: 'orders', url: `${ordersL.url}/mcp`, auth: { mode: 'forward' } },
      { name: 'tickets', url: `${ticketsL.url}/mcp`, auth: { mode: 'exchange', audience: 'tickets-api' } },
    ],
    sealingKeys: [TokenSealer.generateKey('test')],
    policyCacheTtlSeconds: 0,
    backendTimeoutMs: 5000,
  };
  config = { ...config, permissions: { ...config.permissions, cacheTtlSeconds: 0 } };
  if (opts.configure) config = opts.configure(config);

  const audit = new MemoryAuditSink();
  const gateway = await createGateway(config, { auditSinks: [audit], ...opts.overrides });
  gwL.use(gateway.app);

  return {
    gateway,
    config,
    idp,
    orders,
    tickets,
    audit,
    issuer: config.issuer,
    mcpUrl: config.resource,
    close: async () => {
      await Promise.all([gwL.close(), idpL.close(), ordersL.close(), ticketsL.close()]);
    },
  };
}
