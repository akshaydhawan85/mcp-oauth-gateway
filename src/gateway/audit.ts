import { randomUUID } from 'node:crypto';

/**
 * Audit events are a closed set of shapes with no free-form payload field, so
 * tool arguments and results cannot end up in the log by accident. Free-text
 * values that a client controls (tool names, client names) are truncated.
 */
export type DenyReason =
  | 'unknown_backend'
  | 'unknown_tool'
  | 'policy_unavailable'
  | 'insufficient_permissions'
  | 'permission_lookup_failed';

export type AuditEvent =
  | {
      type: 'tool_call';
      subject: string;
      client_id: string;
      tool: string;
      backend?: string;
      decision: 'allow' | 'deny';
      reason?: DenyReason;
      outcome?: 'ok' | 'tool_error' | 'backend_error' | 'credential_error';
      latency_ms: number;
    }
  | {
      type: 'tools_list';
      subject: string;
      client_id: string;
      visible_tools: number;
      unavailable_backends: string[];
      latency_ms: number;
    }
  | { type: 'client_registered'; client_id: string; client_name?: string; redirect_hosts: string[] }
  | { type: 'consent'; client_id: string; decision: 'approve' | 'deny' }
  | { type: 'login'; client_id: string; subject?: string; outcome: 'ok' | 'failed' }
  | {
      type: 'token';
      grant_type: string;
      client_id: string;
      subject?: string;
      outcome: 'issued' | 'rejected';
      reason?: string;
    }
  | {
      type: 'grant_revoked';
      client_id: string;
      subject: string;
      reason: 'refresh_token_reuse' | 'authorization_code_replay' | 'revocation_request' | 'upstream_refresh_failed';
    }
  | { type: 'rate_limited'; subject: string; client_id: string; scope: 'user' | 'client' };

export type AuditRecord = AuditEvent & { ts: string; event_id: string };

export interface AuditSink {
  write(record: AuditRecord): void;
}

const MAX_FIELD = 128;

export class Auditor {
  constructor(private readonly sinks: AuditSink[]) {}

  record(event: AuditEvent): void {
    const rec = { ...truncate(event), ts: new Date().toISOString(), event_id: randomUUID() } as AuditRecord;
    for (const s of this.sinks) {
      try {
        s.write(rec);
      } catch {
        // Audit sinks must never break request handling.
      }
    }
  }
}

function truncate(event: AuditEvent): AuditEvent {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(event)) out[k] = typeof v === 'string' && v.length > MAX_FIELD ? `${v.slice(0, MAX_FIELD)}…` : v;
  return out as AuditEvent;
}

/** JSON lines on stdout: ship to the SIEM with the platform's log agent. */
export class JsonLinesAuditSink implements AuditSink {
  constructor(private readonly out: (line: string) => void = (l) => process.stdout.write(`${l}\n`)) {}
  write(record: AuditRecord): void {
    this.out(JSON.stringify({ audit: true, ...record }));
  }
}

export class MemoryAuditSink implements AuditSink {
  readonly records: AuditRecord[] = [];
  write(record: AuditRecord): void {
    this.records.push(record);
  }
  ofType<T extends AuditRecord['type']>(type: T): Extract<AuditRecord, { type: T }>[] {
    return this.records.filter((r): r is Extract<AuditRecord, { type: T }> => r.type === type);
  }
  clear(): void {
    this.records.length = 0;
  }
}
