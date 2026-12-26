/**
 * Redirect URI rules for dynamically registered clients.
 *
 * - https: allowed for any host (web-hosted clients).
 * - http: only on loopback (RFC 8252 section 7.3, native apps). We accept
 *   127.0.0.1, [::1] and "localhost"; the port is part of the exact match.
 * - private-use schemes (RFC 8252 section 7.1, e.g. "cursor:"): only if the
 *   operator allows the scheme explicitly. They must contain a period-free
 *   scheme from the allow-list; script-capable schemes are never allowed.
 * - never: fragments, embedded credentials, wildcards.
 *
 * At /authorize the requested redirect_uri must equal a registered one
 * character for character. No port relaxation, no prefix matching.
 */
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]', 'localhost']);
const FORBIDDEN_SCHEMES = new Set(['javascript', 'data', 'file', 'vbscript', 'blob', 'about', 'ftp', 'ws', 'wss']);

export type RedirectCheck = { ok: true } | { ok: false; reason: string };

export function checkRedirectUriForRegistration(uri: string, allowedCustomSchemes: readonly string[] = []): RedirectCheck {
  if (uri.length > 2048) return { ok: false, reason: 'redirect_uri is too long' };
  if (uri.includes('*')) return { ok: false, reason: 'redirect_uri must not contain wildcards' };
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    return { ok: false, reason: 'redirect_uri must be an absolute URI' };
  }
  if (u.hash || uri.includes('#')) return { ok: false, reason: 'redirect_uri must not contain a fragment' };
  if (u.username || u.password) return { ok: false, reason: 'redirect_uri must not contain credentials' };
  const scheme = u.protocol.slice(0, -1).toLowerCase();
  if (FORBIDDEN_SCHEMES.has(scheme)) return { ok: false, reason: `redirect_uri scheme "${scheme}" is not allowed` };
  if (scheme === 'https') {
    if (!u.hostname) return { ok: false, reason: 'https redirect_uri needs a host' };
    return { ok: true };
  }
  if (scheme === 'http') {
    return LOOPBACK_HOSTS.has(u.hostname)
      ? { ok: true }
      : { ok: false, reason: 'http redirect_uri is only allowed on loopback (127.0.0.1, [::1], localhost)' };
  }
  if (allowedCustomSchemes.map((s) => s.toLowerCase()).includes(scheme)) return { ok: true };
  return { ok: false, reason: 'redirect_uri must be https, or http on a loopback address' };
}

/** Exact string comparison: the only matching rule at /authorize and /token. */
export function redirectUriMatches(requested: string, registered: readonly string[]): boolean {
  return registered.includes(requested);
}

export function redirectHost(uri: string): string {
  try {
    const u = new URL(uri);
    return u.host || u.protocol;
  } catch {
    return 'invalid';
  }
}
