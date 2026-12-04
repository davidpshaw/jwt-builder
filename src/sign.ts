import { CompactSign } from 'jose';
import type { KeyStore } from './keystore.js';
import type { SignRequest } from './validate.js';

/**
 * Signs the payload with the built-in key. CompactSign is used (not SignJWT) so the
 * payload is emitted exactly as given, with no claim coercion. User-supplied header
 * values win over defaults and autofill, so deliberately odd tokens can be produced.
 * @param store - key material to sign with
 * @param validated - payload claims and user-supplied header values
 * @param autofill - header parameters to fill from the built-in certificate
 * @returns the compact JWS token
 */
export async function signToken(
  store: KeyStore,
  validated: { claims: Record<string, unknown>; header: Record<string, unknown> },
  autofill: SignRequest['autofill'],
): Promise<string> {
  const filled: Record<string, unknown> = {};
  if (autofill.kid) filled.kid = store.kid;
  if (autofill.x5t) filled.x5t = store.x5t;
  if (autofill['x5t#S256']) filled['x5t#S256'] = store.x5tS256;
  if (autofill.x5c) filled.x5c = [store.x5c];
  if (autofill.jwk) filled.jwk = store.jwk;

  const header = { typ: 'JWT', kid: store.kid, ...filled, ...validated.header, alg: store.alg };
  const payload = new TextEncoder().encode(JSON.stringify(validated.claims));
  return new CompactSign(payload).setProtectedHeader(header as { alg: string }).sign(store.privateKey);
}
