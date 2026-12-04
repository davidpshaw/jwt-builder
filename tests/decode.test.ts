import { generateKeyPairSync } from 'node:crypto';
import { SignJWT } from 'jose';
import { beforeAll, describe, expect, test } from 'vitest';
import { DecodeError, KeyInputError, decodeToken, verifyToken } from '../src/decode.js';
import { loadKeyStore, type KeyStore } from '../src/keystore.js';
import { buildServer } from '../src/server.js';
import { signToken } from '../src/sign.js';
import { makeKeyDir } from './helpers.js';

const NOW = 1_800_000_000;
let store: KeyStore;
let token: string;

beforeAll(async () => {
  store = await loadKeyStore(makeKeyDir());
  token = await signToken(store, { claims: { iss: 'x', exp: NOW + 3600 }, header: {} }, {});
});

describe('verifyToken', () => {
  test('verifies a built-in token with no key supplied', async () => {
    const r = await verifyToken(token, undefined, store, NOW);
    expect(r.signature).toBe('valid');
    expect(r.keySource).toBe('built-in');
  });

  test.each([
    ['PEM certificate', () => store.certPem],
    ['PEM public key', () => store.publicKeyPem],
    ['JWKS', () => JSON.stringify({ keys: [store.jwk] })],
    ['single JWK', () => JSON.stringify(store.jwk)],
  ])('verifies with a supplied %s', async (_n, input) => {
    const r = await verifyToken(token, input(), store, NOW);
    expect(r.signature).toBe('valid');
    expect(r.keySource).toBe('supplied');
  });

  test('reports invalid when the payload was tampered with', async () => {
    const [h, , s] = token.split('.');
    const forged = Buffer.from(JSON.stringify({ iss: 'evil' })).toString('base64url');
    const r = await verifyToken(`${h}.${forged}.${s}`, undefined, store, NOW);
    expect(r.signature).toBe('invalid');
  });

  test('never reports alg none as valid', async () => {
    const r = await verifyToken('eyJhbGciOiJub25lIn0.e30.', undefined, store, NOW);
    expect(r.signature).toBe('unverified');
  });

  test('never accepts HS256 keyed with the public key text', async () => {
    const hs = await new SignJWT({ a: 1 })
      .setProtectedHeader({ alg: 'HS256' })
      .sign(new TextEncoder().encode(store.publicKeyPem));
    expect((await verifyToken(hs, store.publicKeyPem, store, NOW)).signature).not.toBe('valid');
    expect((await verifyToken(hs, undefined, store, NOW)).signature).not.toBe('valid');
  });

  test('says "no matching key" for a JWKS without the token kid', async () => {
    const jwks = JSON.stringify({ keys: [{ ...store.jwk, kid: 'other' }] });
    const r = await verifyToken(token, jwks, store, NOW);
    expect(r.signature).not.toBe('valid');
    expect(r.reason).toContain('no matching key');
  });

  test('flags an expired token while the signature stays valid', async () => {
    const old = await signToken(store, { claims: { exp: 1000 }, header: {} }, {});
    const r = await verifyToken(old, undefined, store, NOW);
    expect(r.signature).toBe('valid');
    expect(r.timing.expired).toBe(true);
  });

  test('refuses a private key and does not echo it', async () => {
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const body = pem.split('\n')[1];
    const err = await verifyToken(token, pem, store, NOW).catch((e) => e);
    expect(err).toBeInstanceOf(KeyInputError);
    expect(err.message).not.toContain(body);
  });

  test('rejects unrecognised key text', async () => {
    await expect(verifyToken(token, 'hello', store, NOW)).rejects.toBeInstanceOf(KeyInputError);
  });
});

describe('decodeToken', () => {
  test('decodes header and payload', () => {
    const d = decodeToken(token);
    expect(d.header).toMatchObject({ alg: 'RS256', kid: store.kid });
    expect(d.payload).toMatchObject({ iss: 'x' });
  });

  test.each([
    ['empty string', ''],
    ['two segments', 'a.b'],
    ['non-base64', '!!!.!!!.!!!'],
    ['header that is not JSON', `${Buffer.from('notjson').toString('base64url')}.e30.`],
  ])('throws DecodeError for %s', (_n, input) => {
    expect(() => decodeToken(input)).toThrow(DecodeError);
  });
});

describe('POST /api/decode', () => {
  test('returns 400 (not 500) for garbage and 200 for a good token', async () => {
    const app = await buildServer({ config: { port: 0, keyDir: '', authSecret: undefined }, store });
    const bad = await app.inject({ method: 'POST', url: '/api/decode', payload: { token: 'a.b' } });
    expect(bad.statusCode).toBe(400);
    expect(bad.json().error).toBeTruthy();
    const good = await app.inject({ method: 'POST', url: '/api/decode', payload: { token } });
    expect(good.statusCode).toBe(200);
    expect(good.json().verify.signature).toBe('valid');
    const noBody = await app.inject({ method: 'POST', url: '/api/decode', payload: {} });
    expect(noBody.statusCode).toBe(400);
  });
});
