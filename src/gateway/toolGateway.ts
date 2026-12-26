import { ErrorCode, McpError, type CallToolResult, type Tool } from '@modelcontextprotocol/sdk/types.js';
import type { BackendConfig } from '../config.js';
import type { Grant } from '../stores/types.js';
import type { Auditor, DenyReason } from './audit.js';
import type { McpBackendClient } from './backendClient.js';
import type { CredentialBroker } from './credentials.js';
import type { PermissionResolver } from './permissions.js';
import { isToolAllowed, type ToolPolicyProvider } from './policy.js';
import { republishTool, splitGatewayToolName } from './toolNames.js';

export interface GatewayUser {
  subject: string;
  clientId: string;
  grant: Grant;
  idTokenClaims: Record<string, unknown>;
  upstreamAccessToken(): Promise<string>;
}

/**
 * Federates N backends behind one MCP surface. Every decision fails closed,
 * one dimension at a time: no permissions -> nothing visible; a backend
 * without a valid policy -> that backend's tools hidden; a tool not in its
 * backend's policy -> unknown.
 */
export class ToolGateway {
  private readonly byName: Map<string, McpBackendClient>;

  constructor(
    private readonly deps: {
      backends: McpBackendClient[];
      policies: ToolPolicyProvider;
      permissions: PermissionResolver;
      credentials: CredentialBroker;
      audit: Auditor;
      maxDescriptionLength: number;
    },
  ) {
    this.byName = new Map(deps.backends.map((b) => [b.name, b]));
  }

  async listTools(user: GatewayUser): Promise<Tool[]> {
    const started = performance.now();
    const perms = await this.permissionsOf(user);
    const unavailable: string[] = [];
    const lists = await Promise.all(
      this.deps.backends.map(async (backend) => {
        const policy = await this.deps.policies.get(backend.config);
        if (policy.status !== 'ok') {
          unavailable.push(backend.name);
          return [];
        }
        const allowed = Object.entries(policy.policy).filter(([, req]) => isToolAllowed(req, perms ?? new Set()));
        if (allowed.length === 0) return [];
        try {
          const bearer = await this.deps.credentials.tokenFor(user, backend.config);
          const tools = await backend.listTools(bearer);
          const allowedNames = new Set(allowed.map(([n]) => n));
          return tools.filter((t) => allowedNames.has(t.name)).map((t) => republishTool(backend.name, t, this.deps.maxDescriptionLength));
        } catch {
          unavailable.push(backend.name);
          return [];
        }
      }),
    );
    const tools = lists.flat();
    this.deps.audit.record({
      type: 'tools_list',
      subject: user.subject,
      client_id: user.clientId,
      visible_tools: tools.length,
      unavailable_backends: unavailable.sort(),
      latency_ms: Math.round(performance.now() - started),
    });
    return tools;
  }

  async callTool(user: GatewayUser, name: string, args: Record<string, unknown> | undefined): Promise<CallToolResult> {
    const started = performance.now();
    const base = { type: 'tool_call' as const, subject: user.subject, client_id: user.clientId, tool: name };
    const deny = (reason: DenyReason, backend?: string, message = `Unknown tool: ${name}`): never => {
      this.deps.audit.record({ ...base, backend, decision: 'deny', reason, latency_ms: Math.round(performance.now() - started) });
      // Same answer for "does not exist" and "not allowed": no existence oracle.
      throw new McpError(ErrorCode.InvalidParams, message);
    };

    const parsed = splitGatewayToolName(name, new Set(this.byName.keys()));
    if (!parsed) return deny('unknown_backend');
    const backend = this.byName.get(parsed.backend) as McpBackendClient;
    const policy = await this.deps.policies.get(backend.config);
    if (policy.status !== 'ok') return deny('policy_unavailable', backend.name, `Tool temporarily unavailable: ${name}`);
    const required = policy.policy[parsed.tool];
    if (!required) return deny('unknown_tool', backend.name);
    const perms = await this.permissionsOf(user);
    if (!perms) return deny('permission_lookup_failed', backend.name);
    if (!isToolAllowed(required, perms)) return deny('insufficient_permissions', backend.name);

    const finish = (outcome: 'ok' | 'tool_error' | 'backend_error' | 'credential_error') =>
      this.deps.audit.record({ ...base, backend: backend.name, decision: 'allow', outcome, latency_ms: Math.round(performance.now() - started) });

    let bearer: string;
    try {
      bearer = await this.deps.credentials.tokenFor(user, backend.config);
    } catch {
      // Never fall back to a different credential mode.
      finish('credential_error');
      throw new McpError(ErrorCode.InternalError, 'Could not obtain a credential for this backend');
    }
    try {
      const result = await backend.callTool(bearer, parsed.tool, args);
      finish(result.isError ? 'tool_error' : 'ok');
      return result;
    } catch {
      finish('backend_error');
      throw new McpError(ErrorCode.InternalError, 'Backend call failed');
    }
  }

  backendConfigs(): BackendConfig[] {
    return this.deps.backends.map((b) => b.config);
  }

  /** undefined = lookup failed (callers treat it as no permissions). */
  private async permissionsOf(user: GatewayUser): Promise<ReadonlySet<string> | undefined> {
    try {
      return await this.deps.permissions.resolve({
        subject: user.subject,
        grantId: user.grant.id,
        idTokenClaims: user.idTokenClaims,
        upstreamAccessToken: () => user.upstreamAccessToken(),
      });
    } catch {
      return undefined;
    }
  }
}
