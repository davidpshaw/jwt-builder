import { describe, expect, test } from 'vitest';
import { loadKeyStore } from '../src/keystore.js';
import { buildServer } from '../src/server.js';
import { makeKeyDir } from './helpers.js';

describe('static UI', () => {
  test('serves the page, assets, date helper and a local copy of Alpine', async () => {
    const store = await loadKeyStore(makeKeyDir());
    const app = await buildServer({ config: { port: 0, keyDir: '', authSecret: undefined }, store });

    const page = await app.inject({ url: '/' });
    expect(page.statusCode).toBe(200);
    expect(page.headers['content-type']).toContain('text/html');
    expect(page.body).toContain('JWT Workbench');

    for (const url of ['/app.js', '/styles.css', '/lib/dates.js']) {
      expect((await app.inject({ url })).statusCode).toBe(200);
    }
    const alpine = await app.inject({ url: '/vendor/alpine.js' });
    expect(alpine.statusCode).toBe(200);
    expect(alpine.headers['content-type']).toContain('javascript');
  });
});
