import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import cors from '@fastify/cors';
import fastifyStatic from '@fastify/static';
import Fastify, { type FastifyInstance, type FastifyReply } from 'fastify';
import { registerAuth } from './auth.js';
import type { Config } from './config.js';
import { DecodeError, KeyInputError, decodeToken, verifyToken } from './decode.js';
import { FIELDS } from './fields.js';
import type { KeyStore } from './keystore.js';
import { signToken } from './sign.js';
import { normalizeAutofill, validateSignRequest } from './validate.js';

export interface ServerDeps {
  config: Config;
  store: KeyStore;
}

// src/ (dev, tsx) and dist/ (built) are both one level below the project root.
const ROOT = join(import.meta.dirname, '..');
const PUBLIC_DIR = join(ROOT, 'public');
export const BODY_LIMIT = 256 * 1024;
export const PUBLIC_PATHS = ['/public-key.pem', '/cert.pem', '/.well-known/jwks.json'];

/**
 * Builds the HTTP server: UI, JSON API, public key endpoints and optional access control.
 * @param deps - configuration and loaded key material
 * @returns a configured, not yet listening, Fastify instance
 */
export async function buildServer({ config, store }: ServerDeps): Promise<FastifyInstance> {
  const app = Fastify({ bodyLimit: BODY_LIMIT });
  registerAuth(app, config.authSecret);

  /** Liveness probe used by the container healthcheck; always open. */
  app.get('/healthz', async () => ({ ok: true }));

  // Public key endpoints are readable from any origin so other apps can fetch them.
  await app.register(cors, {
    /** Per-request CORS: open (*) for the public key paths only, closed everywhere else. */
    delegator: (req, cb) =>
      cb(null, { origin: PUBLIC_PATHS.includes((req.url ?? '').split('?')[0]) ? '*' : false, methods: ['GET'] }),
  });
  /** Sends PEM text with the PEM media type. */
  const pem = (body: string, reply: FastifyReply) => reply.type('application/x-pem-file').send(body);
  /** The PEM public key (SPKI). */
  app.get('/public-key.pem', async (_req, reply) => pem(store.publicKeyPem, reply));
  /** The PEM certificate. */
  app.get('/cert.pem', async (_req, reply) => pem(store.certPem, reply));
  /** The public key as a JWKS, for JWT libraries. */
  app.get('/.well-known/jwks.json', async () => ({ keys: [store.jwk] }));

  await app.register(fastifyStatic, { root: PUBLIC_DIR });
  const alpineJs = readFileSync(join(ROOT, 'node_modules/alpinejs/dist/cdn.min.js'), 'utf8');
  /** Serves the local Alpine.js build so the UI needs no CDN. */
  app.get('/vendor/alpine.js', async (_req, reply) => reply.type('application/javascript').send(alpineJs));

  /** Field metadata (labels, tooltips, type restrictions) that drives the Build form. */
  app.get('/api/fields', async () => FIELDS);

  /** Validates the form payload and signs it with the built-in key; 400 with field errors if invalid. */
  app.post('/api/sign', async (request, reply) => {
    const body = request.body;
    const now = Math.floor(Date.now() / 1000);
    const { errors, warnings, claims, header } = validateSignRequest(body, now);
    if (errors.length > 0) return reply.code(400).send({ errors });
    const autofill = normalizeAutofill((body as { autofill?: unknown }).autofill);
    try {
      const token = await signToken(store, { claims, header }, autofill);
      return { token, warnings };
    } catch (e) {
      return reply.code(400).send({ errors: [{ field: 'header', message: (e as Error).message }] });
    }
  });

  /** Decodes a pasted token and verifies its signature; 400 with a message for unreadable input. */
  app.post('/api/decode', async (request, reply) => {
    const body = request.body as { token?: unknown; key?: unknown } | null;
    if (typeof body?.token !== 'string') return reply.code(400).send({ error: 'Request needs a "token" string' });
    if (body.key !== undefined && typeof body.key !== 'string') return reply.code(400).send({ error: '"key" must be a string' });
    try {
      const { header, payload } = decodeToken(body.token);
      const verify = await verifyToken(body.token, body.key, store, Math.floor(Date.now() / 1000));
      return { header, payload, verify };
    } catch (e) {
      if (e instanceof DecodeError || e instanceof KeyInputError) return reply.code(400).send({ error: e.message });
      throw e;
    }
  });

  return app;
}
