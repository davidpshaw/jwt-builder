import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import { loadKeyStore } from '../src/keystore.js';
import { makeKeyDir, tempDir } from './helpers.js';

describe('loadKeyStore', () => {
  test('loads RS256 material with a public-only JWK', async () => {
    const store = await loadKeyStore(makeKeyDir());
    expect(store.alg).toBe('RS256');
    expect(store.kid).toBe(store.x5tS256);
    expect(store.jwk.kty).toBe('RSA');
    expect(store.jwk).not.toHaveProperty('d');
    expect(store.jwk.kid).toBe(store.kid);
    expect(store.publicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----')).toBe(true);
    expect(store.certPem.startsWith('-----BEGIN CERTIFICATE-----')).toBe(true);
    expect(store.x5c.length).toBeGreaterThan(100);
  });

  test('gives the same kid when loaded twice', async () => {
    const dir = makeKeyDir();
    expect((await loadKeyStore(dir)).kid).toBe((await loadKeyStore(dir)).kid);
  });

  test('rejects a half-present pair with "incomplete key pair"', async () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'jwt-signing.crt'), 'x');
    await expect(loadKeyStore(dir)).rejects.toThrow(/incomplete key pair/);
  });

  test('rejects an empty dir with "no key pair"', async () => {
    await expect(loadKeyStore(tempDir())).rejects.toThrow(/no key pair/);
  });
});
