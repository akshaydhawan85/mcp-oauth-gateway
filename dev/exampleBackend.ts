/**
 * Shared scaffolding for the example backend MCP servers: Streamable HTTP
 * (stateless), bearer validation against the IdP's JWKS with a fixed
 * audience, a self-declared tool policy, and a second permission check inside
 * every tool (defence in depth: the backend does not trust the gateway alone).
 */
import express, { type Express } from 'express';
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from 'jose';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';

export interface SeenRequest {
  iss: string | undefined;
  aud: string | string[] | undefined;
  sub: string | undefined;
  actor: string | undefined;
}

export interface ExampleBackend {
  app: Express;
  name: string;
  controls: { policy: 'ok' | 'down' | 'invalid' | 'empty-scopes'; mcpDown: boolean; descriptionOverride?: string };
  /** Token facts (never the token itself) of each authenticated request. */
  seen: SeenRequest[];
}

export interface ExampleBackendOptions {
  name: string;
  idpIssuer: string;
  audience: string;
  policy: Record<string, string[]>;
  register(server: McpServer, ctx: { claims: JWTPayload; require(permission: string): CallToolResult | undefined }, backend: ExampleBackend): void;
}

export function createExampleBackend(opts: ExampleBackendOptions): ExampleBackend {
  const jwks = createRemoteJWKSet(new URL(`${opts.idpIssuer}/jwks`));
  const app = express();
  app.disable('x-powered-by');
  const backend: ExampleBackend = { app, name: opts.name, controls: { policy: 'ok', mcpDown: false }, seen: [] };

  app.get('/authz/tool-policy', (_req, res) => {
    switch (backend.controls.policy) {
      case 'down':
        return void res.status(503).json({ error: 'unavailable' });
      case 'invalid':
        return void res.type('json').send('{"list_orders": "orders:read"');
      case 'empty-scopes':
        return void res.json(Object.fromEntries(Object.keys(opts.policy).map((k) => [k, []])));
      default:
        return void res.json(opts.policy);
    }
  });

  app.post('/mcp', express.json({ limit: '1mb' }), async (req, res) => {
    if (backend.controls.mcpDown) return void res.status(503).json({ error: 'down' });
    const h = req.headers.authorization;
    let claims: JWTPayload;
    try {
      ({ payload: claims } = await jwtVerify(h?.startsWith('Bearer ') ? h.slice(7) : '', jwks, { issuer: opts.idpIssuer, audience: opts.audience }));
    } catch {
      res.setHeader('WWW-Authenticate', 'Bearer error="invalid_token"');
      return void res.status(401).json({ error: 'invalid_token' });
    }
    const act = claims.act as { sub?: string } | undefined;
    backend.seen.push({ iss: claims.iss, aud: claims.aud, sub: claims.sub, actor: act?.sub });
    const perms = new Set(Array.isArray(claims.permissions) ? (claims.permissions as string[]) : []);
    const ctx = {
      claims,
      require(permission: string): CallToolResult | undefined {
        return perms.has(permission) ? undefined : { isError: true, content: [{ type: 'text', text: `Forbidden: ${permission} required` }] };
      },
    };
    const server = new McpServer({ name: `${opts.name}-backend`, version: '0.1.0' });
    opts.register(server, ctx, backend);
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on('close', () => {
      void transport.close();
      void server.close();
    });
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  });

  app.all('/mcp', (_req, res) => void res.status(405).set('Allow', 'POST').end());
  return backend;
}

export const text = (value: unknown): CallToolResult => ({ content: [{ type: 'text', text: JSON.stringify(value) }] });
