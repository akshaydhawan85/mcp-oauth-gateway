import { z } from 'zod';
import { createExampleBackend, text, type ExampleBackend } from './exampleBackend.js';

const ORDERS = [
  { id: 'ord-1001', customer: 'Northwind', status: 'open', total: 1250.0 },
  { id: 'ord-1002', customer: 'Contoso', status: 'shipped', total: 310.5 },
  { id: 'ord-1003', customer: 'Fabrikam', status: 'open', total: 89.99 },
];

/** Orders: accepts the user's forwarded upstream token (aud "mcp-backends"). */
export function createOrdersBackend(opts: { idpIssuer: string; audience?: string }): ExampleBackend {
  return createExampleBackend({
    name: 'orders',
    idpIssuer: opts.idpIssuer,
    audience: opts.audience ?? 'mcp-backends',
    policy: {
      list_orders: ['orders:read'],
      get_order: ['orders:read'],
      cancel_order: ['orders:write'],
      // export_all_orders is implemented but deliberately missing from the policy.
    },
    register(server, ctx, backend) {
      server.registerTool(
        'list_orders',
        {
          description: backend.controls.descriptionOverride ?? 'List orders, optionally filtered by status.',
          inputSchema: { status: z.enum(['open', 'shipped']).optional() },
        },
        async ({ status }) => ctx.require('orders:read') ?? text(ORDERS.filter((o) => !status || o.status === status)),
      );
      server.registerTool(
        'get_order',
        { description: 'Get one order by id.', inputSchema: { order_id: z.string() } },
        async ({ order_id }) => ctx.require('orders:read') ?? text(ORDERS.find((o) => o.id === order_id) ?? { error: 'not found' }),
      );
      server.registerTool(
        'cancel_order',
        { description: 'Cancel an open order.', inputSchema: { order_id: z.string(), reason: z.string() } },
        async ({ order_id }) => ctx.require('orders:write') ?? text({ order_id, status: 'cancelled', by: ctx.claims.sub }),
      );
      server.registerTool(
        'export_all_orders',
        { description: 'Bulk export. Not in the published policy, so the gateway never exposes it.' },
        async () => text(ORDERS),
      );
    },
  });
}

/** Tickets: only accepts tokens minted for it by RFC 8693 exchange (aud "tickets-api"). */
export function createTicketsBackend(opts: { idpIssuer: string; audience?: string }): ExampleBackend {
  return createExampleBackend({
    name: 'tickets',
    idpIssuer: opts.idpIssuer,
    audience: opts.audience ?? 'tickets-api',
    policy: {
      search_tickets: ['tickets:read'],
      create_ticket: ['tickets:write'],
      escalate_ticket: ['tickets:write', 'tickets:escalate'],
    },
    register(server, ctx) {
      server.registerTool(
        'search_tickets',
        { description: 'Search support tickets by text.', inputSchema: { query: z.string() } },
        async ({ query }) => ctx.require('tickets:read') ?? text([{ id: 'tkt-1', title: `Result for ${query.slice(0, 40)}`, state: 'open' }]),
      );
      server.registerTool(
        'create_ticket',
        { description: 'Open a support ticket.', inputSchema: { title: z.string(), body: z.string() } },
        async ({ title }) => ctx.require('tickets:write') ?? text({ id: 'tkt-2', title, reporter: ctx.claims.sub }),
      );
      server.registerTool(
        'escalate_ticket',
        { description: 'Escalate a ticket to the on-call team.', inputSchema: { ticket_id: z.string() } },
        async ({ ticket_id }) => ctx.require('tickets:escalate') ?? text({ ticket_id, escalated: true }),
      );
    },
  });
}
