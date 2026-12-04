import { createHash, timingSafeEqual } from 'node:crypto';
import type { FastifyInstance } from 'fastify';

export const OPEN_PATHS = ['/public-key.pem', '/cert.pem', '/.well-known/jwks.json', '/healthz'];

/** SHA-256 of a string, so compared values have equal length. */
const digest = (s: string) => createHash('sha256').update(s).digest();

/** Constant-time comparison of a presented secret against the real one. */
const matches = (given: string, secret: string) => timingSafeEqual(digest(given), digest(secret));

/**
 * Extracts the secret from an Authorization header: a Bearer token, or the password of Basic auth.
 * @param header - the raw header value
 * @returns the presented secret, or null when absent or malformed
 */
function credentialFrom(header: string | undefined): string | null {
  if (!header) return null;
  const space = header.indexOf(' ');
  if (space < 0) return null;
  const scheme = header.slice(0, space).toLowerCase();
  const value = header.slice(space + 1).trim();
  if (scheme === 'bearer') return value;
  if (scheme === 'basic') {
    const decoded = Buffer.from(value, 'base64').toString('utf8');
    const colon = decoded.indexOf(':');
    return colon < 0 ? null : decoded.slice(colon + 1);
  }
  return null;
}

/**
 * Optional access control: a no-op without a secret; otherwise requires Basic (any
 * username) or Bearer credentials on everything except OPEN_PATHS.
 * @param app - the server to protect
 * @param secret - the shared secret, or undefined to leave the app open
 */
export function registerAuth(app: FastifyInstance, secret: string | undefined): void {
  if (!secret) return;
  app.addHook('onRequest', async (request, reply) => {
    const path = request.url.split('?')[0];
    if (OPEN_PATHS.includes(path) || request.method === 'OPTIONS') return;
    const given = credentialFrom(request.headers.authorization);
    if (given !== null && matches(given, secret)) return;
    return reply
      .code(401)
      .header('WWW-Authenticate', 'Basic realm="jwt-workbench", charset="UTF-8"')
      .send({ error: 'Authentication required' });
  });
}
