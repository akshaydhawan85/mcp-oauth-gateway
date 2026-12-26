import { z } from 'zod';
import type { BackendConfig } from '../config.js';

/**
 * Tool policy a backend publishes at GET /authz/tool-policy:
 *   { "<tool>": ["resource:scope", ...] }
 * A tool is usable only if the user holds every listed permission (AND).
 * Lists must be non-empty: a backend cannot publish an unprotected tool by
 * leaving the list empty. Tools missing from the policy are treated as unknown.
 */
export const PERMISSION_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}:[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const BACKEND_TOOL_NAME_RE = /^[A-Za-z0-9_.-]{1,64}$/;

export const ToolPolicySchema = z
  .record(z.string().regex(BACKEND_TOOL_NAME_RE), z.array(z.string().regex(PERMISSION_RE)).min(1).max(32))
  .refine((p) => Object.keys(p).length <= 500, 'too many tools');

export type ToolPolicy = z.infer<typeof ToolPolicySchema>;

export type PolicyLookup =
  | { status: 'ok'; policy: ToolPolicy }
  | { status: 'unavailable'; reason: 'unreachable' | 'http_error' | 'invalid' };

export function isToolAllowed(required: readonly string[] | undefined, granted: ReadonlySet<string>): boolean {
  if (!required || required.length === 0) return false;
  return required.every((p) => granted.has(p));
}

export function parsePolicy(json: unknown): ToolPolicy | undefined {
  const r = ToolPolicySchema.safeParse(json);
  return r.success ? r.data : undefined;
}

const MAX_POLICY_BYTES = 256 * 1024;

/**
 * Fetches and caches each backend's policy. Failures are never cached and
 * never fall back to a stale copy past its TTL: the backend's tools disappear
 * until a valid policy is served again.
 */
export class ToolPolicyProvider {
  private readonly cache = new Map<string, { policy: ToolPolicy; fetchedAt: number }>();

  constructor(
    private readonly opts: { ttlSeconds: number; timeoutMs: number; now?: () => number },
  ) {}

  static policyUrl(backend: BackendConfig): string {
    return backend.policyUrl ?? new URL('/authz/tool-policy', backend.url).href;
  }

  async get(backend: BackendConfig): Promise<PolicyLookup> {
    const now = (this.opts.now ?? Date.now)();
    const hit = this.cache.get(backend.name);
    if (hit && now - hit.fetchedAt < this.opts.ttlSeconds * 1000) return { status: 'ok', policy: hit.policy };
    this.cache.delete(backend.name);
    let res: Response;
    try {
      res = await fetch(ToolPolicyProvider.policyUrl(backend), {
        headers: { accept: 'application/json' },
        redirect: 'error',
        signal: AbortSignal.timeout(this.opts.timeoutMs),
      });
    } catch {
      return { status: 'unavailable', reason: 'unreachable' };
    }
    if (!res.ok) return { status: 'unavailable', reason: 'http_error' };
    let json: unknown;
    try {
      const text = await res.text();
      if (text.length > MAX_POLICY_BYTES) return { status: 'unavailable', reason: 'invalid' };
      json = JSON.parse(text);
    } catch {
      return { status: 'unavailable', reason: 'invalid' };
    }
    const policy = parsePolicy(json);
    if (!policy) return { status: 'unavailable', reason: 'invalid' };
    this.cache.set(backend.name, { policy, fetchedAt: now });
    return { status: 'ok', policy };
  }
}
