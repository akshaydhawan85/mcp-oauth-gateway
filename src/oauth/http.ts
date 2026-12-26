import type { Request, RequestHandler, Response } from 'express';
import { OAuthError, ServerError } from '@modelcontextprotocol/sdk/server/auth/errors.js';

export function noStore(res: Response): void {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
}

/** Headers for HTML pages the user's browser renders (consent, errors). */
export function pageSecurityHeaders(res: Response): void {
  noStore(res);
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'");
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

export function sendOAuthError(res: Response, err: unknown, wwwAuthenticate?: string): void {
  const e = err instanceof OAuthError ? err : new ServerError('Internal server error');
  const status = e.errorCode === 'invalid_client' ? 401 : e instanceof ServerError ? 500 : e.errorCode === 'too_many_requests' ? 429 : 400;
  if (status === 401 && wwwAuthenticate) res.setHeader('WWW-Authenticate', wwwAuthenticate);
  noStore(res);
  res.status(status).json(e.toResponseObject());
}

/** Permissive CORS for endpoints browser-based MCP clients call directly. Bearer-only, no cookies. */
export function publicCors(methods: string): RequestHandler {
  return (req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', methods);
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, Mcp-Protocol-Version, Mcp-Session-Id, Last-Event-Id');
    res.setHeader('Access-Control-Expose-Headers', 'WWW-Authenticate, Mcp-Session-Id, Mcp-Protocol-Version, Retry-After');
    res.setHeader('Access-Control-Max-Age', '600');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  };
}

/** Reads a single-valued parameter; rejects repeated parameters (RFC 6749 section 3.1). */
export function singleParam(source: Record<string, unknown>, name: string): string | undefined | null {
  const v = source[name];
  if (v === undefined) return undefined;
  if (typeof v !== 'string') return null;
  return v;
}

export function clientIp(req: Request): string {
  return req.ip ?? req.socket.remoteAddress ?? 'unknown';
}

export function readCookie(req: Request, name: string): string | undefined {
  const header = req.headers.cookie;
  if (!header) return undefined;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    if (part.slice(0, idx).trim() === name) return decodeURIComponent(part.slice(idx + 1).trim());
  }
  return undefined;
}
