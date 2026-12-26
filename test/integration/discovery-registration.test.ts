import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { OAuthMetadataSchema, OAuthProtectedResourceMetadataSchema } from '@modelcontextprotocol/sdk/shared/auth.js';
import { rawMcp, register } from '../helpers/oauth.js';
import { startStack, type Stack } from '../helpers/stack.js';

let stack: Stack;
beforeAll(async () => {
  stack = await startStack();
});
afterAll(async () => stack.close());

describe('discovery', () => {
  it('serves RFC 8414 metadata that the SDK schema accepts', async () => {
    const md = OAuthMetadataSchema.parse(await (await fetch(`${stack.issuer}/.well-known/oauth-authorization-server`)).json());
    expect(md.issuer).toBe(stack.issuer);
    expect(md.code_challenge_methods_supported).toEqual(['S256']);
    expect(md.response_types_supported).toEqual(['code']);
    expect(md.grant_types_supported).toEqual(['authorization_code', 'refresh_token']);
    expect(md.registration_endpoint).toBe(`${stack.issuer}/register`);
    expect((md as Record<string, unknown>).authorization_response_iss_parameter_supported).toBe(true);
  });

  it('serves RFC 9728 protected resource metadata at the root and path-specific URLs', async () => {
    for (const path of ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp']) {
      const prm = OAuthProtectedResourceMetadataSchema.parse(await (await fetch(`${stack.issuer}${path}`)).json());
      expect(prm.resource).toBe(stack.mcpUrl);
      expect(prm.authorization_servers).toEqual([stack.issuer]);
    }
  });

  it('publishes the ES256 verification key', async () => {
    const jwks = (await (await fetch(`${stack.issuer}/.well-known/jwks.json`)).json()) as { keys: Array<Record<string, unknown>> };
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0]).toMatchObject({ kty: 'EC', crv: 'P-256', alg: 'ES256', use: 'sig' });
    expect(jwks.keys[0]).not.toHaveProperty('d');
  });

  it('answers unauthenticated MCP requests with 401 and resource_metadata', async () => {
    const res = await rawMcp(stack, undefined);
    expect(res.status).toBe(401);
    const h = res.headers.get('www-authenticate')!;
    expect(h).toMatch(/^Bearer /);
    expect(h).toContain(`resource_metadata="${stack.issuer}/.well-known/oauth-protected-resource/mcp"`);
  });

  it('allows CORS preflight for browser-based MCP clients', async () => {
    const res = await fetch(`${stack.issuer}/token`, { method: 'OPTIONS' });
    expect(res.status).toBe(204);
    expect(res.headers.get('access-control-allow-origin')).toBe('*');
  });
});

describe('dynamic client registration (RFC 7591)', () => {
  it('registers a public native client on loopback', async () => {
    const r = await register(stack);
    expect(r.status).toBe(201);
    expect(r.json.client_id).toMatch(/^mcp_/);
    expect(r.json.client_secret).toBeUndefined();
    expect(r.json).not.toHaveProperty('client_secret_hash');
    expect(r.json.token_endpoint_auth_method).toBe('none');
  });

  it('issues a secret to confidential clients and stores only its hash', async () => {
    const r = await register(stack, { token_endpoint_auth_method: 'client_secret_basic', redirect_uris: ['https://app.example.com/cb'] });
    expect(r.status).toBe(201);
    expect(r.json.client_secret).toBeTruthy();
    const stored = await stack.gateway.stores.clients.get(r.json.client_id);
    expect(JSON.stringify(stored)).not.toContain(r.json.client_secret!);
  });

  it('rejects http redirect URIs that are not loopback', async () => {
    const r = await register(stack, { redirect_uris: ['http://evil.example.com/cb'] });
    expect(r.status).toBe(400);
    expect(r.json.error).toBe('invalid_redirect_uri');
  });

  it('rejects missing redirect URIs', async () => {
    const r = await register(stack, { redirect_uris: [] });
    expect(r.status).toBe(400);
    expect(r.json.error).toBe('invalid_redirect_uri');
  });

  it('rejects unsupported grant types and auth methods', async () => {
    expect((await register(stack, { grant_types: ['client_credentials'] })).json.error).toBe('invalid_client_metadata');
    expect((await register(stack, { grant_types: ['authorization_code', 'implicit'] })).json.error).toBe('invalid_client_metadata');
    expect((await register(stack, { token_endpoint_auth_method: 'private_key_jwt' })).json.error).toBe('invalid_client_metadata');
    expect((await register(stack, { response_types: ['token'] })).json.error).toBe('invalid_client_metadata');
  });
});
