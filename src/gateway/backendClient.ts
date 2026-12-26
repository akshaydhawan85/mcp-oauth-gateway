import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { CallToolResult, Tool } from '@modelcontextprotocol/sdk/types.js';
import type { BackendConfig } from '../config.js';
import { BACKEND_TOOL_NAME_RE } from './policy.js';

const MAX_PAGES = 10;

/**
 * Talks MCP (Streamable HTTP) to one backend as the user. A connection is
 * opened per operation with the user's credential in the Authorization header;
 * nothing is shared between users.
 */
export class McpBackendClient {
  constructor(
    readonly config: BackendConfig,
    private readonly opts: { timeoutMs: number; version: string },
  ) {}

  get name(): string {
    return this.config.name;
  }

  async listTools(bearer: string): Promise<Tool[]> {
    return this.withClient(bearer, async (client) => {
      const tools: Tool[] = [];
      let cursor: string | undefined;
      for (let page = 0; page < MAX_PAGES; page++) {
        const res = await client.listTools(cursor ? { cursor } : undefined, { timeout: this.opts.timeoutMs });
        tools.push(...res.tools.filter((t) => BACKEND_TOOL_NAME_RE.test(t.name)));
        cursor = res.nextCursor;
        if (!cursor) break;
      }
      return tools;
    });
  }

  async callTool(bearer: string, name: string, args: Record<string, unknown> | undefined): Promise<CallToolResult> {
    return this.withClient(bearer, async (client) => {
      const res = await client.callTool({ name, arguments: args ?? {} }, undefined, { timeout: this.opts.timeoutMs });
      return res as CallToolResult;
    });
  }

  private async withClient<T>(bearer: string, fn: (c: Client) => Promise<T>): Promise<T> {
    const client = new Client({ name: 'mcp-oauth-gateway', version: this.opts.version });
    const transport = new StreamableHTTPClientTransport(new URL(this.config.url), {
      requestInit: { headers: { authorization: `Bearer ${bearer}` } },
    });
    try {
      await client.connect(transport, { timeout: this.opts.timeoutMs });
      return await fn(client);
    } finally {
      await client.close().catch(() => undefined);
    }
  }
}
