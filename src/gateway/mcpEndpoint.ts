import express, { type Router } from 'express';
import { InvalidTokenError } from '@modelcontextprotocol/sdk/server/auth/errors.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import type { GatewayConfig } from '../config.js';
import type { AccessTokenService } from '../oauth/accessTokens.js';
import { publicCors } from '../oauth/http.js';
import type { GatewayStores, Grant } from '../stores/types.js';
import type { UpstreamSessionManager } from '../upstream/session.js';
import type { Auditor } from './audit.js';
import type { RateLimiter } from './rateLimit.js';
import type { GatewayUser, ToolGateway } from './toolGateway.js';

export interface McpEndpointDeps {
  config: GatewayConfig;
  stores: GatewayStores;
  accessTokens: AccessTokenService;
  sessions: UpstreamSessionManager;
  gateway: ToolGateway;
  limiter: RateLimiter;
  audit: Auditor;
  resourceMetadataUrl: string;
  version: string;
}

/**
 * The MCP resource server. Stateless Streamable HTTP: every POST gets a fresh
 * McpServer bound to the authenticated user, so instances can scale
 * horizontally without sticky sessions.
 */
export function mcpEndpointRouter(deps: McpEndpointDeps): Router {
  const { config, stores } = deps;
  const router = express.Router();
  const path = new URL(config.resource).pathname;

  const verifier = {
    async verifyAccessToken(token: string): Promise<AuthInfo> {
      const claims = await deps.accessTokens.verify(token);
      const grant = await stores.grants.get(claims.gid);
      // The grant is the revocation list: reuse detection or logout deletes it.
      if (!grant || grant.subject !== claims.sub || grant.clientId !== claims.client_id || grant.expiresAt <= Date.now()) {
        throw new InvalidTokenError('Token is no longer valid');
      }
      return {
        token,
        clientId: claims.client_id,
        scopes: claims.scope.split(' ').filter(Boolean),
        expiresAt: claims.exp,
        resource: new URL(config.resource),
        extra: { grant },
      };
    },
  };

  const bearer = requireBearerAuth({
    verifier,
    requiredScopes: ['mcp:tools'],
    resourceMetadataUrl: deps.resourceMetadataUrl,
    expectedResource: new URL(config.resource),
  });

  router.use(path, publicCors('GET, POST, DELETE, OPTIONS'));
  router.all(path, bearer, (req, res, next) => {
    const auth = (req as typeof req & { auth: AuthInfo }).auth;
    const grant = auth.extra?.grant as Grant;
    for (const [scope, key, limit] of [
      ['user', `user:${grant.subject}`, config.rateLimits.perUserPerMinute],
      ['client', `client:${grant.clientId}`, config.rateLimits.perClientPerMinute],
    ] as const) {
      const d = deps.limiter.consume(key, limit, 60_000);
      if (!d.allowed) {
        deps.audit.record({ type: 'rate_limited', subject: grant.subject, client_id: grant.clientId, scope });
        res.setHeader('Retry-After', String(d.retryAfterSeconds));
        res.status(429).json({ jsonrpc: '2.0', error: { code: -32000, message: `Rate limit exceeded (${scope})` }, id: null });
        return;
      }
    }
    next();
  });

  router.post(path, express.json({ limit: '1mb' }), async (req, res) => {
    const auth = (req as typeof req & { auth: AuthInfo }).auth;
    const grant = auth.extra?.grant as Grant;
    let claims: Record<string, unknown>;
    try {
      claims = deps.sessions.open(grant).claims;
    } catch {
      res.status(401).json({ jsonrpc: '2.0', error: { code: -32001, message: 'Session could not be restored' }, id: null });
      return;
    }
    const user: GatewayUser = {
      subject: grant.subject,
      clientId: grant.clientId,
      grant,
      idTokenClaims: claims,
      upstreamAccessToken: () => deps.sessions.freshAccessToken(grant),
    };

    const server = new McpServer(
      { name: 'mcp-oauth-gateway', version: deps.version },
      { capabilities: { tools: { listChanged: false } }, instructions: 'Tools are federated from internal MCP servers and named <server>_<tool>.' },
    );
    server.server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: await deps.gateway.listTools(user) }));
    server.server.setRequestHandler(CallToolRequestSchema, async (request) => deps.gateway.callTool(user, request.params.name, request.params.arguments));

    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on('close', () => {
      void transport.close();
      void server.close();
    });
    try {
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch {
      if (!res.headersSent) res.status(500).json({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal error' }, id: null });
    }
  });

  // Stateless server: no standalone SSE stream and no sessions to delete.
  router.all(path, (_req, res) => {
    res.setHeader('Allow', 'POST');
    res.status(405).json({ jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed' }, id: null });
  });

  return router;
}
