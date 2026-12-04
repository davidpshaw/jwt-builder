import { loadConfig } from './config.js';
import { loadKeyStore } from './keystore.js';
import { buildServer } from './server.js';

const config = loadConfig(process.env);
const store = await loadKeyStore(config.keyDir);
const app = await buildServer({ config, store });

await app.listen({ port: config.port, host: '0.0.0.0' });
console.log(`JWT Workbench listening on :${config.port} (kid ${store.kid})`);
if (!config.authSecret) console.log('Access control is OFF (set AUTH_SECRET to enable)');
