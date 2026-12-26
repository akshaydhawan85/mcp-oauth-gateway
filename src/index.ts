import { createServer } from 'node:http';
import { createGateway } from './app.js';
import { loadConfigFromEnv } from './config.js';

const { config, warnings } = loadConfigFromEnv();
for (const w of warnings) console.warn(`[warn] ${w}`);
const gateway = await createGateway(config);
const port = Number(process.env.PORT ?? 4000);
const host = process.env.HOST ?? '0.0.0.0';
createServer(gateway.app).listen(port, host, () => {
  console.log(`mcp-oauth-gateway listening on ${host}:${port} (issuer ${config.issuer}, ${config.backends.length} backends)`);
});
