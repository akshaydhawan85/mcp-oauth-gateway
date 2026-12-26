import type { Tool } from '@modelcontextprotocol/sdk/types.js';

/** Gateway tool name: "<backend>_<tool>". Backend names contain no "_", so the first "_" splits. */
export function gatewayToolName(backend: string, tool: string): string {
  return `${backend}_${tool}`;
}

export function splitGatewayToolName(name: string, backends: ReadonlySet<string>): { backend: string; tool: string } | undefined {
  const idx = name.indexOf('_');
  if (idx <= 0 || idx === name.length - 1) return undefined;
  const backend = name.slice(0, idx);
  if (!backends.has(backend)) return undefined;
  return { backend, tool: name.slice(idx + 1) };
}

// C0/C1 controls except tab and newline, zero-width and bidi-override characters.
// eslint-disable-next-line no-control-regex
const UNSAFE_CHARS = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/g;

export function sanitizeText(text: string, maxLength: number): string {
  const clean = text.replace(UNSAFE_CHARS, '');
  return clean.length > maxLength ? `${clean.slice(0, maxLength)}…` : clean;
}

/**
 * Re-publishes a backend tool under the gateway name. Description and title are
 * untrusted text that the model will read: strip invisible characters, cap the
 * length, and prefix the provenance so a backend cannot pose as another.
 */
export function republishTool(backend: string, tool: Tool, maxDescriptionLength: number): Tool {
  // Allow-list the fields we pass on; anything else a backend adds is dropped.
  const out: Tool = {
    name: gatewayToolName(backend, tool.name),
    description: `[${backend}] ${sanitizeText(tool.description ?? '', maxDescriptionLength)}`.trimEnd(),
    inputSchema: tool.inputSchema,
  };
  if (tool.title !== undefined) out.title = sanitizeText(tool.title, 128);
  if (tool.outputSchema !== undefined) out.outputSchema = tool.outputSchema;
  if (tool.annotations !== undefined) {
    out.annotations = { ...tool.annotations, ...(tool.annotations.title !== undefined ? { title: sanitizeText(tool.annotations.title, 128) } : {}) };
  }
  return out;
}
