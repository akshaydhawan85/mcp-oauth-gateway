import { describe, expect, it } from 'vitest';
import { republishTool, sanitizeText, splitGatewayToolName } from '../../src/gateway/toolNames.js';

const backends = new Set(['orders', 'tickets', 'hr-records']);

describe('gateway tool names', () => {
  it('splits on the first underscore; tool names may contain underscores', () => {
    expect(splitGatewayToolName('orders_list_orders', backends)).toEqual({ backend: 'orders', tool: 'list_orders' });
    expect(splitGatewayToolName('hr-records_get', backends)).toEqual({ backend: 'hr-records', tool: 'get' });
  });
  it('rejects unknown backends and malformed names', () => {
    expect(splitGatewayToolName('payroll_run', backends)).toBeUndefined();
    expect(splitGatewayToolName('orders_', backends)).toBeUndefined();
    expect(splitGatewayToolName('_orders', backends)).toBeUndefined();
    expect(splitGatewayToolName('orders', backends)).toBeUndefined();
  });
});

describe('tool description hygiene', () => {
  it('strips invisible and bidi-override characters', () => {
    expect(sanitizeText('ok\u200Bhidden\u202Eevil\u0007', 100)).toBe('okhiddenevil');
    expect(sanitizeText('line1\nline2\ttab', 100)).toBe('line1\nline2\ttab');
  });
  it('caps the length', () => {
    expect(sanitizeText('x'.repeat(50), 10)).toBe(`${'x'.repeat(10)}…`);
  });
  it('re-publishes only allow-listed fields with a provenance prefix', () => {
    const t = republishTool(
      'orders',
      { name: 'list_orders', description: 'Lists orders', inputSchema: { type: 'object' }, _meta: { secret: 1 }, icons: [] } as never,
      100,
    );
    expect(t.name).toBe('orders_list_orders');
    expect(t.description).toBe('[orders] Lists orders');
    expect(t).not.toHaveProperty('_meta');
    expect(t).not.toHaveProperty('icons');
  });
});
