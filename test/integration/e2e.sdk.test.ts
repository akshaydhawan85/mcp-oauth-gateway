/**
 * The whole flow driven by the official MCP SDK client's OAuth support:
 * 401 -> RFC 9728 discovery -> RFC 8414 metadata -> RFC 7591 registration ->
 * authorize with PKCE -> (consent + upstream login in a scripted browser) ->
 * token -> tools/list (filtered) -> tools/call -> refresh rotation.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { auth, UnauthorizedError, type OAuthClientProvider } from '@modelcontextprotocol/sdk/client/auth.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { OAuthClientInformationMixed, OAuthClientMetadata, OAuthTokens } from '@modelcontextprotocol/sdk/shared/auth.js';
import { Browser, browserFlow, REDIRECT_URI, token } from '../helpers/oauth.js';
import { startStack, type Stack } from '../helpers/stack.js';

class InMemoryOAuthProvider implements OAuthClientProvider {
  info?: OAuthClientInformationMixed;
  saved?: OAuthTokens;
  verifier = '';
  lastAuthorizationUrl?: URL;
  readonly redirectUrl = REDIRECT_URI;
  readonly clientMetadata: OAuthClientMetadata = {
    client_name: 'SDK e2e client',
    redirect_uris: [REDIRECT_URI],
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    token_endpoint_auth_method: 'none',
  };
  state() {
    return 'sdk-state-123';
  }
  clientInformation() {
    return this.info;
  }
  saveClientInformation(info: OAuthClientInformationMixed) {
    this.info = info;
  }
  tokens() {
    return this.saved;
  }
  saveTokens(tokens: OAuthTokens) {
    this.saved = tokens;
  }
  redirectToAuthorization(url: URL) {
    this.lastAuthorizationUrl = url;
  }
  saveCodeVerifier(v: string) {
    this.verifier = v;
  }
  codeVerifier() {
    return this.verifier;
  }
}

describe('end to end with the MCP SDK client', () => {
  let stack: Stack;
  beforeAll(async () => {
    stack = await startStack();
  });
  afterAll(async () => stack.close());

  it('discovers, registers, authorizes, lists filtered tools, calls a tool, and rotates the refresh token', async () => {
    const provider = new InMemoryOAuthProvider();
    const transport = new StreamableHTTPClientTransport(new URL(stack.mcpUrl), { authProvider: provider });
    const client = new Client({ name: 'e2e', version: '1.0.0' });

    // 1. The unauthenticated connect triggers discovery + DCR + an authorization redirect.
    await expect(client.connect(transport)).rejects.toBeInstanceOf(UnauthorizedError);
    expect(provider.info?.client_id).toMatch(/^mcp_/);
    const authUrl = provider.lastAuthorizationUrl!;
    expect(authUrl.origin).toBe(stack.issuer);
    expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256');
    expect(authUrl.searchParams.get('resource')).toBe(stack.mcpUrl);
    expect(authUrl.searchParams.get('scope')).toBe('mcp:tools');

    // 2. The user approves and signs in upstream as bob (read-only).
    const back = await browserFlow(new Browser(), authUrl.href, 'bob');
    expect(back.searchParams.get('state')).toBe('sdk-state-123');
    expect(back.searchParams.get('iss')).toBe(stack.issuer);
    await transport.finishAuth(back.searchParams.get('code')!);
    const first = provider.saved!;
    expect(first.token_type).toBe('Bearer');
    expect(first.refresh_token).toBeTruthy();

    // 3. Reconnect with the token; tools are filtered to bob's permissions.
    const authed = new Client({ name: 'e2e', version: '1.0.0' });
    await authed.connect(new StreamableHTTPClientTransport(new URL(stack.mcpUrl), { authProvider: provider }));
    const names = (await authed.listTools()).tools.map((t) => t.name).sort();
    expect(names).toEqual(['orders_get_order', 'orders_list_orders', 'tickets_search_tickets']);

    const result = await authed.callTool({ name: 'orders_list_orders', arguments: { status: 'open' } });
    expect(result.isError).toBeFalsy();
    expect(JSON.stringify(result.content)).toContain('ord-1001');
    await authed.close();

    // 4. The SDK refreshes with the stored refresh token; the gateway rotates it.
    expect(await auth(provider, { serverUrl: stack.mcpUrl })).toBe('AUTHORIZED');
    const second = provider.saved!;
    expect(second.refresh_token).toBeTruthy();
    expect(second.refresh_token).not.toBe(first.refresh_token);
    expect(second.access_token).not.toBe(first.access_token);

    // 5. Replaying the rotated-out refresh token is detected and kills the family.
    const replay = await token(stack, { grant_type: 'refresh_token', refresh_token: first.refresh_token, client_id: String(provider.info!.client_id) });
    expect(replay.status).toBe(400);
    expect(replay.json.error).toBe('invalid_grant');
    const afterReplay = await token(stack, { grant_type: 'refresh_token', refresh_token: second.refresh_token, client_id: String(provider.info!.client_id) });
    expect(afterReplay.status).toBe(400);
    const dead = new Client({ name: 'e2e', version: '1.0.0' });
    await expect(
      dead.connect(new StreamableHTTPClientTransport(new URL(stack.mcpUrl), { requestInit: { headers: { authorization: `Bearer ${second.access_token}` } } })),
    ).rejects.toThrow();
    expect(stack.audit.ofType('grant_revoked').map((e) => e.reason)).toContain('refresh_token_reuse');
  });
});
