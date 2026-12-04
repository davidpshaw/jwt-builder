import { X509Certificate, createPublicKey, type KeyObject } from 'node:crypto';
import { compactVerify, importJWK, type JWK } from 'jose';
import type { KeyStore } from './keystore.js';

export class DecodeError extends Error {}
export class KeyInputError extends Error {}

export interface VerifyResult {
  signature: 'valid' | 'invalid' | 'unverified';
  reason: string;
  keySource: 'built-in' | 'supplied' | 'none';
  timing: { expired: boolean; notYetValid: boolean };
}

type Json = Record<string, unknown>;
const B64URL = /^[A-Za-z0-9_-]*$/;

/**
 * Decodes one base64url segment to UTF-8 text.
 * @param seg - the segment
 * @param what - name used in the error message
 * @throws DecodeError when the segment is not base64url
 */
function decodeSegment(seg: string, what: string): string {
  if (!B64URL.test(seg)) throw new DecodeError(`The ${what} is not valid base64url`);
  return Buffer.from(seg, 'base64url').toString('utf8');
}

/**
 * Splits and decodes a compact JWS without verifying it.
 * @param token - the token text (surrounding whitespace is ignored)
 * @returns header, payload (text if not a JSON object) and the raw signature segment
 * @throws DecodeError when the token is empty, not 3 parts, or has a bad header/payload
 */
export function decodeToken(token: string): { header: Json; payload: Json | string; signatureB64: string } {
  const t = (token ?? '').trim();
  if (t === '') throw new DecodeError('Paste a token to decode');
  const parts = t.split('.');
  if (parts.length === 5) throw new DecodeError('This looks like an encrypted token (JWE); only signed tokens (JWS) are supported');
  if (parts.length !== 3) throw new DecodeError(`A JWT has 3 dot-separated parts; this has ${parts.length}`);

  let header: unknown;
  try {
    header = JSON.parse(decodeSegment(parts[0], 'header'));
  } catch (e) {
    if (e instanceof DecodeError) throw e;
    throw new DecodeError('The header is not valid JSON');
  }
  if (typeof header !== 'object' || header === null || Array.isArray(header)) {
    throw new DecodeError('The header must be a JSON object');
  }

  const raw = decodeSegment(parts[1], 'payload');
  let payload: Json | string = raw;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) payload = parsed as Json;
  } catch {
    /* non-JSON payload is shown as text */
  }
  return { header: header as Json, payload, signatureB64: parts[2] };
}

type ParsedKey = { kind: 'key'; key: KeyObject } | { kind: 'jwks'; keys: JWK[]; single: boolean };

const PRIVATE_JWK_FIELDS = ['d', 'p', 'q', 'dp', 'dq', 'qi'];

/**
 * Detects and parses pasted key material: PEM certificate, PEM public key, JWK or JWKS.
 * Private keys are refused and never echoed back.
 * @param input - the pasted text
 * @throws KeyInputError for private keys and unrecognised text
 */
export function parseVerificationKey(input: string): ParsedKey {
  const text = input.trim();
  /** Creates the error shown when a private key is pasted. */
  const refusePrivate = () =>
    new KeyInputError('That is a private key. Paste the public key, certificate or JWK(S) instead.');

  if (text.startsWith('-----BEGIN')) {
    if (/PRIVATE KEY-----/.test(text)) throw refusePrivate();
    try {
      if (text.startsWith('-----BEGIN CERTIFICATE-----')) {
        return { kind: 'key', key: new X509Certificate(text).publicKey };
      }
      return { kind: 'key', key: createPublicKey(text) };
    } catch {
      throw new KeyInputError('Could not read that PEM as a certificate or public key');
    }
  }

  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    throw new KeyInputError('Unrecognised key. Paste a PEM certificate, a PEM public key, or a JWK/JWKS');
  }
  const asObj = json as { keys?: unknown; kty?: unknown } | null;
  const keys = Array.isArray(asObj?.keys) ? (asObj!.keys as JWK[]) : typeof asObj?.kty === 'string' ? [asObj as JWK] : null;
  if (!keys || keys.length === 0 || keys.some((k) => typeof k !== 'object' || k === null || typeof k.kty !== 'string')) {
    throw new KeyInputError('That JSON is not a JWK or JWKS');
  }
  if (keys.some((k) => PRIVATE_JWK_FIELDS.some((f) => f in k))) throw refusePrivate();
  return { kind: 'jwks', keys, single: !Array.isArray(asObj?.keys) };
}

/**
 * Whether the token is expired or not yet valid at the given time.
 * @param payload - decoded payload
 * @param now - current NumericDate
 */
function timingOf(payload: Json | string, now: number) {
  const p = typeof payload === 'string' ? {} : payload;
  return {
    expired: typeof p.exp === 'number' && p.exp <= now,
    notYetValid: typeof p.nbf === 'number' && p.nbf > now,
  };
}

/**
 * Checks a signature with one key, restricted to the token's own alg.
 * @returns null on success, otherwise the failure message
 */
async function tryVerify(token: string, alg: string, key: KeyObject | Uint8Array): Promise<string | null> {
  try {
    await compactVerify(token, key, { algorithms: [alg] });
    return null;
  } catch (e) {
    return (e as Error).message || 'verification failed';
  }
}

/**
 * Verifies a token's signature. With no key supplied, tries the built-in key (matching
 * alg and kid). `alg: none` is never reported as valid.
 * @param token - the compact JWS
 * @param keyInput - optional pasted verification key
 * @param store - the built-in key material
 * @param nowSeconds - current NumericDate, for the expiry flags
 * @throws DecodeError or KeyInputError for unreadable input
 */
export async function verifyToken(
  token: string,
  keyInput: string | undefined,
  store: KeyStore,
  nowSeconds: number,
): Promise<VerifyResult> {
  const t = token.trim();
  const { header, payload } = decodeToken(t);
  const timing = timingOf(payload, nowSeconds);
  const alg = typeof header.alg === 'string' ? header.alg : '';
  const kid = typeof header.kid === 'string' ? header.kid : undefined;
  /** Builds a VerifyResult carrying this token's timing flags. */
  const result = (signature: VerifyResult['signature'], reason: string, keySource: VerifyResult['keySource']): VerifyResult =>
    ({ signature, reason, keySource, timing });

  if (alg === '' || alg.toLowerCase() === 'none') {
    return result('unverified', 'The token is unsecured (alg "none"): there is no signature to verify', 'none');
  }

  const supplied = keyInput !== undefined && keyInput.trim() !== '';
  if (!supplied) {
    if (alg !== store.alg || (kid !== undefined && kid !== store.kid)) {
      return result('unverified', `Not signed by the built-in key (token alg ${alg}${kid ? `, kid ${kid}` : ''}); supply a verification key`, 'none');
    }
    const err = await tryVerify(t, alg, store.publicKey);
    return err === null
      ? result('valid', 'Signature matches the built-in key', 'built-in')
      : result('invalid', 'Signature does not match the built-in key', 'built-in');
  }

  const parsed = parseVerificationKey(keyInput!);
  const candidates: (KeyObject | Uint8Array)[] = [];
  if (parsed.kind === 'key') {
    candidates.push(parsed.key);
  } else {
    const matching = parsed.single || kid === undefined ? parsed.keys : parsed.keys.filter((k) => k.kid === kid);
    if (matching.length === 0) {
      return result('unverified', `no matching key in the supplied JWKS for kid "${kid}"`, 'supplied');
    }
    for (const jwk of matching) {
      try {
        candidates.push((await importJWK(jwk, alg)) as KeyObject | Uint8Array);
      } catch {
        /* key unusable with this alg; skipped */
      }
    }
    if (candidates.length === 0) {
      return result('invalid', `No key in the supplied set can be used with alg ${alg}`, 'supplied');
    }
  }

  let lastError = '';
  for (const key of candidates) {
    const err = await tryVerify(t, alg, key);
    if (err === null) return result('valid', 'Signature matches the supplied key', 'supplied');
    lastError = err;
  }
  return result('invalid', `Signature check failed: ${lastError}`, 'supplied');
}
