import type { RegisteredClient } from '../stores/types.js';

export function escapeHtml(value: string): string {
  return value.replace(/[&<>"'`]/g, (c) => `&#${c.charCodeAt(0)};`);
}

const STYLE = `body{font-family:system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;color:#1f2328}
h1{font-size:1.3rem}.box{border:1px solid #d0d7de;border-radius:8px;padding:1rem 1.25rem;margin:1rem 0}
.warn{background:#fff8c5;border-color:#d4a72c}code{word-break:break-all}button{font-size:1rem;padding:.5rem 1.2rem;margin-right:.5rem;border-radius:6px;border:1px solid #d0d7de;cursor:pointer}
button.primary{background:#1f883d;color:#fff;border-color:#1f883d}`;

function layout(title: string, body: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)}</title><style>${STYLE}</style></head><body>${body}</body></html>`;
}

export function consentPage(p: {
  serviceName: string;
  client: RegisteredClient;
  redirectUri: string;
  scopes: string[];
  requestId: string;
  csrfToken: string;
}): string {
  const name = p.client.client_name?.trim() || 'An unnamed application';
  const target = new URL(p.redirectUri);
  const loopback = target.protocol === 'http:';
  const where = loopback ? `an application on this computer (port ${escapeHtml(target.port || '80')})` : `<strong>${escapeHtml(target.host || target.protocol)}</strong>`;
  return layout(
    `Authorize ${name}`,
    `<h1>${escapeHtml(name)} wants to use your tools</h1>
<div class="box warn"><p>This application registered itself and its name is <strong>not verified</strong>. Only continue if you started this connection yourself.</p></div>
<div class="box"><p>After you approve, you will sign in with your organization's identity provider. ${escapeHtml(p.serviceName)} will then send an authorization code to ${where}:</p>
<p><code>${escapeHtml(p.redirectUri)}</code></p>
<p>Requested access: <code>${escapeHtml(p.scopes.join(' '))}</code>. Which tools it can call is limited to what your own account may do.</p></div>
<form method="post" action="authorize/decision">
<input type="hidden" name="request_id" value="${escapeHtml(p.requestId)}">
<input type="hidden" name="csrf" value="${escapeHtml(p.csrfToken)}">
<button class="primary" type="submit" name="decision" value="approve">Approve and sign in</button>
<button type="submit" name="decision" value="deny">Deny</button>
</form>`,
  );
}

export function errorPage(title: string, message: string): string {
  return layout(title, `<h1>${escapeHtml(title)}</h1><div class="box"><p>${escapeHtml(message)}</p></div><p>You can close this window and try connecting again.</p>`);
}
