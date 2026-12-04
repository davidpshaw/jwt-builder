import { beforeAll, describe, expect, test } from 'vitest';
import { loadKeyStore, type KeyStore } from '../src/keystore.js';
import { buildServer } from '../src/server.js';
import { makeKeyDir } from './helpers.js';

let store: KeyStore;
let app: Awaited<ReturnType<typeof buildServer>>;

beforeAll(async () => {
  store = await loadKeyStore(makeKeyDir());
  app = await buildServer({ config: { port: 0, keyDir: '', authSecret: undefined }, store });
});

describe('public key endpoints', () => {
  test('GET /public-key.pem returns the SPKI PEM', async () => {
    const res = await app.inject({ method: 'GET', url: '/public-key.pem' });
    expect(res.statusCode).toBe(200);
    expect(res.body).toBe(store.publicKeyPem);
    expect(res.headers['content-type']).toContain('application/x-pem-file');
  });

  test('GET /cert.pem returns the certificate', async () => {
    const res = await app.inject({ method: 'GET', url: '/cert.pem' });
    expect(res.statusCode).toBe(200);
    expect(res.body).toContain('-----BEGIN CERTIFICATE-----');
  });

  test('GET /.well-known/jwks.json returns a public-only JWKS', async () => {
    const res = await app.inject({ method: 'GET', url: '/.well-known/jwks.json' });
    expect(res.statusCode).toBe(200);
    const jwks = res.json();
    expect(jwks.keys[0].kid).toBe(store.kid);
    expect(jwks.keys[0]).not.toHaveProperty('d');
  });

  test.each(['/public-key.pem', '/cert.pem', '/.well-known/jwks.json'])('%s sends CORS *', async (url) => {
    const res = await app.inject({ method: 'GET', url, headers: { origin: 'http://other.example' } });
    expect(res.headers['access-control-allow-origin']).toBe('*');
  });

  test('API responses do not carry the open CORS header', async () => {
    const res = await app.inject({
      method: 'POST', url: '/api/sign', payload: {}, headers: { origin: 'http://other.example' },
    });
    expect(res.headers['access-control-allow-origin']).toBeUndefined();
  });
});
