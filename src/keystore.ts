import { X509Certificate, createHash, createPrivateKey, type KeyObject } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { exportJWK, type JWK } from 'jose';

export interface KeyStore {
  kid: string;
  alg: 'RS256';
  privateKey: KeyObject;
  publicKey: KeyObject;
  certPem: string;
  publicKeyPem: string;
  jwk: JWK;
  /** base64url SHA-256 thumbprint of the certificate DER (x5t#S256). */
  x5tS256: string;
  /** base64url SHA-1 thumbprint of the certificate DER (x5t). */
  x5t: string;
  /** base64 (standard) certificate DER, as used in the x5c header. */
  x5c: string;
}

export const KEY_FILE = 'jwt-signing.key';
export const CERT_FILE = 'jwt-signing.crt';

/**
 * Loads the signing key and certificate from a directory and derives thumbprints and JWK.
 * @param dir - directory holding jwt-signing.key and jwt-signing.crt
 * @returns the loaded key material
 * @throws Error when neither or only one of the two files exists
 */
export async function loadKeyStore(dir: string): Promise<KeyStore> {
  const keyPath = join(dir, KEY_FILE);
  const certPath = join(dir, CERT_FILE);
  const hasKey = existsSync(keyPath);
  const hasCert = existsSync(certPath);
  if (hasKey !== hasCert) {
    throw new Error(`incomplete key pair in ${dir}: need both ${KEY_FILE} and ${CERT_FILE}`);
  }
  if (!hasKey) {
    throw new Error(`no key pair in ${dir}: run docker/entrypoint.sh to generate one`);
  }

  const certPem = await readFile(certPath, 'utf8');
  const privateKey = createPrivateKey(await readFile(keyPath, 'utf8'));
  const cert = new X509Certificate(certPem);
  const der = cert.raw;
  const x5tS256 = createHash('sha256').update(der).digest('base64url');
  const x5t = createHash('sha1').update(der).digest('base64url');
  const kid = x5tS256;

  const publicKey = cert.publicKey;
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const jwk: JWK = { ...(await exportJWK(publicKey)), kid, alg: 'RS256', use: 'sig' };

  return { kid, alg: 'RS256', privateKey, publicKey, certPem, publicKeyPem, jwk, x5tS256, x5t, x5c: der.toString('base64') };
}
