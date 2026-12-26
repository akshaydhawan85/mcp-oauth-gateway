import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createPkcePair } from '../../src/crypto/pkce.js';
import type { Stack } from './stack.js';

export const REDIRECT_URI = 'http://127.0.0.1:53682/callback';

/** Minimal user agent: manual redirects and a cookie jar, like a browser would keep. */
export class Browser {
  readonly cookies = new Map<string, string>();

  async get(url: string | URL): Promise<Response> {
    return this.capture(await fetch(url, { redirect: 'manual', headers: this.cookieHeader() }));
  }

  async post(url: string | URL, form: Record<string, string>): Promise<Response> {
    return this.capture(
      await fetch(url, {
        method: 'POST',
        redirect: 'manual',
        headers: { 'content-type': 'application/x-www-form-urlencoded', ...this.cookieHeader() },
        body: new URLSearchParams(form),
      }),
    );
  }

  private cookieHeader(): Record<string, string> {
    if (this.cookies.size === 0) return {};
    return { cookie: [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ') };
  }

  private capture(res: Response): Response {
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(';');
      const idx = pair!.indexOf('=');
      const name = pair!.slice(0, idx);
      const value = pair!.slice(idx + 1);
      if (/max-age=0/i.test(c) || value === '') this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
    return res;
  }
}

export function formField(html: string, name: string): string {
  const m = new RegExp(`name="${name}" value="([^"]*)"`).exec(html);
  if (!m) throw new Error(`form field ${name} not found`);
  return m[1]!;
}

export interface RegisteredTestClient {
  client_id: string;
  client_secret?: string;
  redirect_uris: string[];
  [k: string]: unknown;
}

export async function register(stack: Stack, meta: Record<string, unknown> = {}): Promise<{ status: number; json: RegisteredTestClient & { error?: string } }> {
  const res = await fetch(`${stack.issuer}/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      client_name: 'Test Client',
      redirect_uris: [REDIRECT_URI],
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      ...meta,
    }),
  });
  return { status: res.status, json: (await res.json()) as RegisteredTestClient & { error?: string } };
}

export function authorizeUrl(stack: Stack, params: Record<string, string | undefined>): string {
  const u = new URL(`${stack.issuer}/authorize`);
  for (const [k, v] of Object.entries(params)) if (v !== undefined) u.searchParams.set(k, v);
  return u.href;
}

export function standardAuthorizeParams(stack: Stack, clientId: string, challenge: string, extra: Record<string, string | undefined> = {}) {
  return {
    response_type: 'code',
    client_id: clientId,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state: 'xyz-state',
    resource: stack.mcpUrl,
    scope: 'mcp:tools',
    ...extra,
  };
}

/** Consent page -> approve -> upstream login as `username` -> gateway callback. Returns the final redirect to the client. */
export async function browserFlow(
  browser: Browser,
  url: string,
  username: string,
  opts: { decision?: 'approve' | 'deny'; tamper?: (form: Record<string, string>) => void; dropCookiesBeforeCallback?: boolean } = {},
): Promise<URL> {
  const consent = await browser.get(url);
  if (consent.status !== 200) throw new Error(`consent page returned ${consent.status}`);
  const html = await consent.text();
  const form = { request_id: formField(html, 'request_id'), csrf: formField(html, 'csrf'), decision: opts.decision ?? 'approve' };
  opts.tamper?.(form);
  const decided = await browser.post(new URL('authorize/decision', url), form);
  if (decided.status !== 302) throw new Error(`consent decision returned ${decided.status}: ${await decided.text()}`);
  const toUpstream = new URL(decided.headers.get('location')!);
  if (opts.decision === 'deny') return toUpstream;
  const login = await browser.get(toUpstream);
  const txn = formField(await login.text(), 'txn');
  const back = await browser.post(new URL('/login', toUpstream), { txn, username });
  const callback = new URL(back.headers.get('location')!);
  if (opts.dropCookiesBeforeCallback) browser.cookies.clear();
  const final = await browser.get(callback);
  if (final.status !== 302) throw new Error(`callback returned ${final.status}: ${await final.text()}`);
  return new URL(final.headers.get('location')!);
}

export async function token(
  stack: Stack,
  params: Record<string, string | undefined>,
  opts: { basic?: { id: string; secret: string } } = {},
): Promise<{ status: number; json: Record<string, unknown>; headers: Headers }> {
  const body = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined) body.set(k, v);
  const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded' };
  if (opts.basic) headers.authorization = `Basic ${Buffer.from(`${encodeURIComponent(opts.basic.id)}:${encodeURIComponent(opts.basic.secret)}`).toString('base64')}`;
  const res = await fetch(`${stack.issuer}/token`, { method: 'POST', headers, body });
  return { status: res.status, json: (await res.json()) as Record<string, unknown>, headers: res.headers };
}

export interface LoggedIn {
  client: RegisteredTestClient;
  accessToken: string;
  refreshToken: string;
  tokenResponse: Record<string, unknown>;
}

/** Full happy path for a fresh public client. */
export async function loginAs(stack: Stack, username: string, meta: Record<string, unknown> = {}): Promise<LoggedIn> {
  const { json: client } = await register(stack, meta);
  const pkce = createPkcePair();
  const back = await browserFlow(new Browser(), authorizeUrl(stack, standardAuthorizeParams(stack, client.client_id, pkce.challenge)), username);
  const code = back.searchParams.get('code');
  if (!code) throw new Error(`no code: ${back.href}`);
  const t = await token(stack, {
    grant_type: 'authorization_code',
    code,
    code_verifier: pkce.verifier,
    redirect_uri: REDIRECT_URI,
    client_id: client.client_id,
    resource: stack.mcpUrl,
  });
  if (t.status !== 200) throw new Error(`token failed: ${JSON.stringify(t.json)}`);
  return { client, accessToken: String(t.json.access_token), refreshToken: String(t.json.refresh_token), tokenResponse: t.json };
}

export async function mcpClient(stack: Stack, accessToken: string): Promise<Client> {
  const client = new Client({ name: 'test-client', version: '1.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(stack.mcpUrl), { requestInit: { headers: { authorization: `Bearer ${accessToken}` } } }));
  return client;
}

export async function rawMcp(stack: Stack, accessToken: string | undefined, body: unknown = { jsonrpc: '2.0', id: 1, method: 'tools/list' }): Promise<Response> {
  return fetch(stack.mcpUrl, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...(accessToken ? { authorization: `Bearer ${accessToken}` } : {}),
    },
    body: JSON.stringify(body),
  });
}
