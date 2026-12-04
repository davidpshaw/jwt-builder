import { describe, expect, test } from 'vitest';
import { loadKeyStore } from '../src/keystore.js';
import { buildServer } from '../src/server.js';
import { makeKeyDir } from './helpers.js';

/**
 * Builds a test server with a fresh key pair and the given access-control secret.
 * @param authSecret - the secret, or undefined for an open server
 */
async function appWith(authSecret: string | undefined) {
  const store = await loadKeyStore(makeKeyDir());
  return buildServer({ config: { port: 0, keyDir: '', authSecret }, store });
}
/** Builds an HTTP Basic Authorization header value. */
const basic = (user: string, pass: string) => `Basic ${Buffer.from(`${user}:${pass}`).toString('base64')}`;

describe('access control', () => {
  test('is off when no secret is set', async () => {
    const app = await appWith(undefined);
    expect((await app.inject({ url: '/api/fields' })).statusCode).toBe(200);
  });

  describe('with AUTH_SECRET set', () => {
    test('rejects requests without credentials, with a Basic challenge', async () => {
      const app = await appWith('s3cret');
      for (const url of ['/api/fields', '/']) {
        const res = await app.inject({ url });
        expect(res.statusCode).toBe(401);
        expect(res.headers['www-authenticate']).toContain('Basic');
      }
      expect((await app.inject({ method: 'POST', url: '/api/sign', payload: {} })).statusCode).toBe(401);
    });

    test('accepts Basic auth with any username, and Bearer', async () => {
      const app = await appWith('s3cret');
      const ok = [basic('anyone', 's3cret'), basic('', 's3cret'), 'Bearer s3cret'];
      for (const authorization of ok) {
        expect((await app.inject({ url: '/api/fields', headers: { authorization } })).statusCode).toBe(200);
      }
    });

    test('rejects wrong secrets, including one that contains the real one', async () => {
      const app = await appWith('s3cret');
      for (const authorization of [basic('u', 'wrong'), 'Bearer wrong', 'Bearer s3cret-extra', 'Basic !!!', 'Token s3cret']) {
        expect((await app.inject({ url: '/api/fields', headers: { authorization } })).statusCode).toBe(401);
      }
    });

    test('keeps public key endpoints and /healthz open', async () => {
      const app = await appWith('s3cret');
      for (const url of ['/public-key.pem', '/cert.pem', '/.well-known/jwks.json', '/healthz']) {
        expect((await app.inject({ url })).statusCode).toBe(200);
      }
    });
  });
});
