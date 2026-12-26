/**
 * npm run dev: fake IdP + two backend MCP servers + the gateway, all on
 * 127.0.0.1. Secrets are generated per run and never written to disk.
 */
import { createGateway } from '../src/app.js';
import { defaultsFor, type GatewayConfig } from '../src/config.js';
import { randomToken } from '../src/crypto/random.js';
import { TokenSealer } from '../src/crypto/sealer.js';
import { createOrdersBackend, createTicketsBackend } from './backends.js';
import { createFakeIdp } from './fakeIdp.js';
import { listen } from './listen.js';

const port = (name: string, def: number) => Number(process.env[name] ?? def);
const [gw, idpL, ordersL, ticketsL] = await Promise.all([
  listen(port('GATEWAY_PORT', 4000)),
  listen(port('IDP_PORT', 4200)),
  listen(port('ORDERS_PORT', 4201)),
  listen(port('TICKETS_PORT', 4202)),
]);

const upstreamSecret = randomToken(24);
const idp = await createFakeIdp({
  issuer: idpL.url,
  clients: [{ client_id: 'mcp-gateway', client_secret: upstreamSecret, redirect_uris: [`${gw.url}/oauth/callback`] }],
  exchangeAudiences: ['tickets-api'],
});
idpL.use(idp.app);
ordersL.use(createOrdersBackend({ idpIssuer: idp.issuer }).app);
ticketsL.use(createTicketsBackend({ idpIssuer: idp.issuer }).app);

const config: GatewayConfig = {
  ...defaultsFor(gw.url),
  upstream: { issuer: idp.issuer, clientId: 'mcp-gateway', clientSecret: upstreamSecret, scopes: ['openid', 'profile', 'email', 'offline_access'] },
  backends: [
    { name: 'orders', url: `${ordersL.url}/mcp`, auth: { mode: 'forward' } },
    { name: 'tickets', url: `${ticketsL.url}/mcp`, auth: { mode: 'exchange', audience: 'tickets-api' } },
  ],
  sealingKeys: [TokenSealer.generateKey()],
};
const gateway = await createGateway(config);
gw.use(gateway.app);

console.log(`
  MCP OAuth Gateway dev stack
  ---------------------------
  MCP endpoint     ${config.resource}
  Gateway issuer   ${config.issuer}
  Fake IdP         ${idp.issuer}   (users: alice = all, bob = read-only, carol = none)
  orders backend   ${ordersL.url}/mcp   (forwarded user token)
  tickets backend  ${ticketsL.url}/mcp   (RFC 8693 exchanged token)

  Connect an MCP client to ${config.resource}
  e.g.  claude mcp add --transport http gateway ${config.resource}
        npx @modelcontextprotocol/inspector   (Streamable HTTP, URL above)
  Audit events are printed below as JSON lines.
`);

const shutdown = async () => {
  await Promise.all([gw.close(), idpL.close(), ordersL.close(), ticketsL.close()]);
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
