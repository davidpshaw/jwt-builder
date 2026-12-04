import { decodeProtectedHeader, importJWK, jwtVerify } from 'jose';
import { beforeAll, describe, expect, test } from 'vitest';
import { buildServer } from '../src/server.js';
import { loadKeyStore, type KeyStore } from '../src/keystore.js';
import { makeKeyDir } from './helpers.js';

let store: KeyStore;
let app: Awaited<ReturnType<typeof buildServer>>;
/** A NumericDate one hour from now. */
const future = () => Math.floor(Date.now() / 1000) + 3600;

beforeAll(async () => {
  store = await loadKeyStore(makeKeyDir());
  app = await buildServer({ config: { port: 0, keyDir: '', authSecret: undefined }, store });
});

/** POSTs a body to /api/sign. */
const sign = (payload: unknown) => app.inject({ method: 'POST', url: '/api/sign', payload: payload as object });

describe('POST /api/sign', () => {
  test('signs a token that verifies against the published JWK', async () => {
    const res = await sign({ claims: { iss: 'x', sub: 'u1', exp: future() } });
    expect(res.statusCode).toBe(200);
    const { token } = res.json();
    const key = await importJWK(store.jwk, 'RS256');
    const { payload, protectedHeader } = await jwtVerify(token, key);
    expect(payload.iss).toBe('x');
    expect(protectedHeader.alg).toBe('RS256');
    expect(protectedHeader.kid).toBe(store.kid);
    expect(protectedHeader.typ).toBe('JWT');
  });

  test('includes custom claims with their types', async () => {
    const res = await sign({ custom: [{ key: 'admin', type: 'boolean', value: 'true' }] });
    const key = await importJWK(store.jwk, 'RS256');
    const { payload } = await jwtVerify(res.json().token, key);
    expect(payload.admin).toBe(true);
  });

  test('autofill adds thumbprint and certificate headers from the built-in cert', async () => {
    const res = await sign({ claims: {}, autofill: { 'x5t#S256': true, x5t: true, x5c: true, jwk: true } });
    const header = decodeProtectedHeader(res.json().token);
    expect(header['x5t#S256']).toBe(store.x5tS256);
    expect(header.x5t).toBe(store.x5t);
    expect(header.x5c).toEqual([store.x5c]);
    expect(header.jwk?.kty).toBe('RSA');
  });

  test('a user-supplied kid overrides the default', async () => {
    const res = await sign({ header: { kid: 'mine' } });
    expect(decodeProtectedHeader(res.json().token).kid).toBe('mine');
  });

  test('still signs an expired token but returns a warning', async () => {
    const res = await sign({ claims: { exp: 1000 } });
    expect(res.statusCode).toBe(200);
    expect(res.json().warnings.join(' ')).toContain('expired');
  });

  test('returns 400 with a field error for a bad exp', async () => {
    const res = await sign({ claims: { exp: 'abc' } });
    expect(res.statusCode).toBe(400);
    expect(res.json().errors[0].field).toBe('exp');
  });

  test('rejects a body over 256 KiB with 413', async () => {
    const res = await sign({ claims: { sub: 'a'.repeat(300 * 1024) } });
    expect(res.statusCode).toBe(413);
  });
});

describe('GET /api/fields', () => {
  test('returns the field metadata', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/fields' });
    expect(res.statusCode).toBe(200);
    expect(res.json().some((f: { name: string }) => f.name === 'iss')).toBe(true);
  });
});
