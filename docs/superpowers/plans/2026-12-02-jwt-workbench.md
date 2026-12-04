# JWT Workbench Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A single-container Node web app to build, sign (built-in RSA key only), decode and verify JWTs, and to serve the public key.

**Architecture:** One Fastify server serves a static no-build UI (HTML + Alpine.js) and a small JSON API. Signing and verification run server-side with `jose`. A container entrypoint script creates a long-lived self-signed cert/key on a mounted volume if missing; the server loads it at start and refuses to start on a half-present pair.

**Tech Stack:** Node 22, TypeScript (run with `tsx`, built with `tsc`), Fastify 5, `@fastify/static`, `@fastify/cors`, `jose`, `alpinejs` (served from node_modules, no CDN), Vitest, openssl, Alpine-based Docker image.

**Spec:** `docs/superpowers/specs/2026-12-02-jwt-workbench-design.md`

## Global Constraints

- Node.js, run in one Docker container; no database; small Alpine-based image.
- Sign with the built-in key only: RSA 2048, RS256. No HS256, no user-supplied private keys.
- Cert is self-signed, valid about 100 years (36500 days), created at start if missing, stored on a mounted volume. Refuse to start if only one of key/cert exists.
- `kid` = base64url SHA-256 thumbprint of the certificate DER (same value as `x5t#S256`).
- Public key endpoints: `GET /public-key.pem`, `GET /cert.pem`, `GET /.well-known/jwks.json`; open even when access control is on; send `Access-Control-Allow-Origin: *`.
- Registered claims and types: `iss` string or URI; `sub` string; `aud` string or list of strings; `exp`, `nbf`, `iat` NumericDate (integer seconds); `jti` string. Header params: `kid typ cty x5t x5t#S256 x5c x5u jku jwk crit` (`alg` read-only RS256).
- Type restrictions are shown in the UI and enforced in the input AND on the server. Semantic problems (expired `exp`, future `nbf`, etc.) are warnings, never blockers.
- UI: tabs Build (default), Decode, Public key; one visible at a time. Themes Light, Dark, System, default System. Body text about 20px, headings about 24px, accordion arrows about 30px, about 28px under each field. Every field has a keyboard-accessible tooltip. Registered claims show human-readable names ("Issuer") with the raw name (`iss`) in a popover; Decode uses the same friendly names.
- Custom claims: key/value rows with type string, number, boolean or JSON (any valid JSON value); duplicate keys and registered names rejected.
- Relative dates ("+1h") are resolved when entered, then frozen.
- Decode: any algorithm `jose` supports using the supplied key; never treat `alg: none` as verified; never use a public key as an HMAC secret; blank key box tries the built-in key matched on `kid` and `alg`. Key box accepts PEM certificate, PEM public key, JWK or JWKS (auto-detected); a private key PEM is rejected with a clear message.
- Optional access control: env var `AUTH_SECRET`. Unset = open. Set = HTTP Basic (any username, secret as password) or `Authorization: Bearer <secret>` on UI and `/api/*`. Compare in constant time.
- `jku` and `x5u` values are never fetched.
- Colors via CSS variables with neutral placeholders; Omnissa brand tokens swapped in when supplied.

## Review Focus

- Garbage into Decode (empty string, two segments, non-base64, non-JSON header): clear error, no 500.
- `aud` as empty list or list with empty strings: rejected with a field message.
- `exp` as float, negative, or numeric string: type error on the field.
- Custom claim key equal to a registered name (`iss`) or duplicated: rejected.
- Pasting a private key PEM into the verification box: refused, not echoed back.
- `alg: none` and HS256 tokens in Decode: never reported as valid.
- Oversized request bodies: rejected with 413 (limit 256 KiB).
- Container restarted with an existing volume: same key, same `kid`; half-present pair: start aborts.

---

### Task 1: Project scaffold and config

**Files:**
- Create: `package.json`, `tsconfig.json`, `vitest.config.ts`, `.gitignore`, `src/config.ts`, `tests/config.test.ts`

**Interfaces:**
- Produces: `loadConfig(env: NodeJS.ProcessEnv): Config` where `Config = { port: number; keyDir: string; authSecret: string | undefined }`. Defaults: `PORT` 3000, `KEY_DIR` `/data/keys`, empty `AUTH_SECRET` treated as unset.

- [ ] **Step 1: `git init`, create `package.json` (type module; scripts `dev`, `build`, `start`, `test`), `tsconfig.json` (strict, ES2022, NodeNext, outDir `dist`), `vitest.config.ts`, `.gitignore` (node_modules, dist, .superpowers, keys)**
- [ ] **Step 2: Write failing test `tests/config.test.ts`**: `loadConfig({})` equals `{port:3000,keyDir:'/data/keys',authSecret:undefined}`; `loadConfig({PORT:'8080',KEY_DIR:'/k',AUTH_SECRET:'s'})` returns those; `AUTH_SECRET:''` gives `undefined`; `PORT:'abc'` throws.
- [ ] **Step 3: Run `npx vitest run tests/config.test.ts`; expected FAIL (module missing)**
- [ ] **Step 4: Implement `loadConfig` in `src/config.ts`**
- [ ] **Step 5: Run again; expected PASS. Commit `chore: scaffold project and config`**

### Task 2: Key store and cert generation

**Files:**
- Create: `docker/entrypoint.sh`, `src/keystore.ts`, `tests/keystore.test.ts`, `tests/entrypoint.test.ts`

**Interfaces:**
- Consumes: `Config.keyDir`.
- Produces: `loadKeyStore(dir: string): Promise<KeyStore>` with `KeyStore = { kid: string; alg: 'RS256'; privateKey: KeyObject; certPem: string; publicKeyPem: string; jwk: JWK; x5tS256: string; x5c: string }` (`x5c` = base64 DER; `jwk` includes `kid`, `alg`, `use: 'sig'`). Files: `<dir>/jwt-signing.key`, `<dir>/jwt-signing.crt`. Throws `Error` with message containing "incomplete key pair" when exactly one file exists, and containing "no key pair" when neither exists.
- Produces: `docker/entrypoint.sh`: if neither file exists, runs `openssl req -x509 -newkey rsa:2048 -nodes -days 36500 -subj "/CN=jwt-workbench"` into KEY_DIR (key mode 600); if exactly one exists, prints a clear error and exits 1; then `exec "$@"`.

- [ ] **Step 1: Write failing `tests/entrypoint.test.ts`** (uses a temp dir, runs `sh docker/entrypoint.sh true`): empty dir produces both files and `openssl x509 -enddate` is more than 90 years out; a second run leaves the key file bytes unchanged; dir containing only the `.key` exits non-zero and does not create the `.crt`.
- [ ] **Step 2: Write failing `tests/keystore.test.ts`** (generates a pair via the entrypoint in a temp dir): `loadKeyStore` returns `alg` RS256, `kid` equals `x5tS256`, `jwk.kty` is `RSA` with no `d` property, `publicKeyPem` begins `-----BEGIN PUBLIC KEY-----`; loading twice gives the same `kid`; half-present dir rejects with "incomplete key pair"; empty dir rejects with "no key pair".
- [ ] **Step 3: Run both; expected FAIL**
- [ ] **Step 4: Implement `docker/entrypoint.sh` and `loadKeyStore` (use `node:crypto` X509Certificate for DER and thumbprint, `jose` `exportJWK`)**
- [ ] **Step 5: Run both; expected PASS. Commit `feat: key store and cert generation`**

### Task 3: Field metadata and request validation

**Files:**
- Create: `src/fields.ts`, `src/validate.ts`, `tests/validate.test.ts`

**Interfaces:**
- Produces from `fields.ts`: `FIELDS: FieldMeta[]` with `FieldMeta = { name: string; label: string; group: 'claim' | 'header'; placement: 'top' | 'accordion'; type: 'string' | 'uri' | 'string-or-list' | 'numeric-date' | 'json' | 'string-list'; tooltip: string; restriction: string }`. Labels: iss "Issuer", sub "Subject", aud "Audience", exp "Expiration Time", nbf "Not Before", iat "Issued At", jti "JWT ID", plus header params with friendly names (kid "Key ID", typ "Type", cty "Content Type", x5t "X.509 Thumbprint (SHA-1)", x5t#S256 "X.509 Thumbprint (SHA-256)", x5c "X.509 Certificate Chain", x5u "X.509 URL", jku "JWK Set URL", jwk "JSON Web Key", crit "Critical Extensions").
- Produces from `validate.ts`:
  - `type SignRequest = { claims: Partial<{iss:string;sub:string;aud:string|string[];exp:number;nbf:number;iat:number;jti:string}>; custom: {key:string;type:'string'|'number'|'boolean'|'json';value:string}[]; header: Partial<{kid:string;typ:string;cty:string;x5t:string;'x5t#S256':string;x5c:string[];x5u:string;jku:string;jwk:object;crit:string[]}>; autofill: Partial<Record<'kid'|'x5t'|'x5t#S256'|'x5c'|'jwk', boolean>> }`
  - `validateSignRequest(req: unknown, nowSeconds: number): { errors: {field:string;message:string}[]; warnings: string[]; claims: Record<string,unknown>; header: Record<string,unknown> }`. `claims` is the final payload (custom rows converted to typed values); `header` excludes autofill (the signer adds those).

- [ ] **Step 1: Write failing `tests/validate.test.ts`** covering: valid minimal request (`{claims:{iss:'https://a.example'}}`) gives no errors; `exp: 1.5`, `exp: -1`, `exp: '123'` each give an error on field `exp`; `aud: []` and `aud: ['']` error on `aud`; `aud: ['a','b']` accepted; `iss: 'not a uri'` is accepted (spec: string or URI); `jku`/`x5u` non-URL error; custom row `{key:'iss',...}` and duplicate custom keys error on `custom`; custom type number with value `'abc'` errors; json value `'{"a":1}'` becomes an object; json `'{bad'` errors; `exp` in the past gives a warning containing "expired" and no error; `nbf` in the future gives a warning containing "not yet valid"; non-object input yields a single error.
- [ ] **Step 2: Run; expected FAIL**
- [ ] **Step 3: Implement `FIELDS` (restriction text e.g. "NumericDate: integer seconds since 1970-01-01 UTC") and `validateSignRequest`**
- [ ] **Step 4: Run; expected PASS. Commit `feat: field metadata and validation`**

### Task 4: Signing and `/api/sign`, `/api/fields`

**Files:**
- Create: `src/sign.ts`, `src/server.ts`, `tests/sign.test.ts`

**Interfaces:**
- Consumes: `KeyStore` (Task 2), `validateSignRequest` (Task 3).
- Produces: `signToken(store: KeyStore, validated: {claims: Record<string,unknown>; header: Record<string,unknown>}, autofill: SignRequest['autofill']): Promise<string>`. Header always has `alg: 'RS256'`, `typ` defaults to `JWT` when not supplied, `kid` defaults to `store.kid` unless the user set one. Autofill fills x5t (SHA-1 thumbprint), `x5t#S256`, `x5c`, `jwk` from the store.
- Produces: `buildServer(deps: { config: Config; store: KeyStore }): Promise<FastifyInstance>` in `src/server.ts` (body limit 262144). Routes: `POST /api/sign` returns `{token, warnings}` or 400 `{errors}`; `GET /api/fields` returns `FIELDS`.

- [ ] **Step 1: Write failing `tests/sign.test.ts`** using `buildServer` with `app.inject` and a temp key store: POST `{claims:{iss:'x',sub:'u1',exp:<future>}}` returns 200; decoding the token with `jose` `jwtVerify` against `store.jwk` succeeds and `iss` is `x`; protected header has `alg` RS256 and `kid` equal to `store.kid`; with `autofill:{'x5t#S256':true,x5c:true}` header contains them; an expired `exp` still signs and returns a warning; `exp:'abc'` returns 400 with an error on `exp`; a body over 256 KiB returns 413.
- [ ] **Step 2: Run; expected FAIL**
- [ ] **Step 3: Implement `signToken` with `jose` `SignJWT`/`CompactSign` (payload is an arbitrary object, so use `CompactSign` to avoid `SignJWT` claim coercion) and the routes**
- [ ] **Step 4: Run; expected PASS. Commit `feat: sign endpoint`**

### Task 5: Decode and verify

**Files:**
- Create: `src/decode.ts`, `tests/decode.test.ts`; modify `src/server.ts`

**Interfaces:**
- Consumes: `KeyStore`, `signToken`.
- Produces: `decodeToken(token: string): { header: object; payload: object | string; signatureB64: string }` throwing `DecodeError` (message states which part is bad). `parseVerificationKey(input: string): Promise<KeyLike | JWKSet-resolver>` auto-detecting PEM certificate, PEM public key, JWK, JWKS; throws `KeyInputError` for private keys and unrecognized text. `verifyToken(token: string, keyInput: string | undefined, store: KeyStore, nowSeconds: number): Promise<VerifyResult>` with `VerifyResult = { signature: 'valid' | 'invalid' | 'unverified'; reason: string; keySource: 'built-in' | 'supplied' | 'none'; timing: { expired: boolean; notYetValid: boolean } }`.
- Produces route: `POST /api/decode` body `{token, key?}` returns `{header, payload, verify}`; 400 `{error}` for decode/key errors.

- [ ] **Step 1: Write failing `tests/decode.test.ts`**: token from `signToken` with blank key verifies `valid`, `keySource` `built-in`; same token with the PEM from `store.certPem` and again with `store.publicKeyPem` and again with `{keys:[store.jwk]}` JSON all give `valid`/`supplied`; payload tampered after signing gives `invalid`; `alg:none` token (`eyJhbGciOiJub25lIn0.e30.`) gives `unverified`, never `valid`; HS256 token signed with the public key PEM text as secret gives not `valid`; JWKS without matching `kid` gives reason containing "no matching key"; private key PEM input rejects with `KeyInputError` and the error message does not contain any key text; inputs `''`, `'a.b'`, `'!!!.!!!.!!!'`, and a header segment that is valid base64url but not JSON each produce `DecodeError` (HTTP 400, not 500); expired token reports `timing.expired` true and signature still `valid`.
- [ ] **Step 2: Run; expected FAIL**
- [ ] **Step 3: Implement with `jose` (`decodeProtectedHeader`, `decodeJwt`/manual base64url decode, `compactVerify`, `importX509`, `importSPKI`, `importJWK`, `createLocalJWKSet`); restrict `algorithms` to what the key type permits so a public key can never act as an HMAC secret**
- [ ] **Step 4: Run; expected PASS. Commit `feat: decode and verify`**

### Task 6: Public key endpoints

**Files:**
- Modify: `src/server.ts`; Create: `tests/publickey.test.ts`

**Interfaces:**
- Consumes: `KeyStore`.
- Produces: `GET /public-key.pem` (`application/x-pem-file`), `GET /cert.pem`, `GET /.well-known/jwks.json` (`{keys:[jwk]}`), each with `Access-Control-Allow-Origin: *`, registered via `@fastify/cors` limited to these paths.

- [ ] **Step 1: Write failing `tests/publickey.test.ts`**: each endpoint returns 200 with the expected body (PEM headers; JWKS `keys[0].kid` equals `store.kid`, no `d`); `access-control-allow-origin` is `*`; `/api/sign` responses do not carry that header.
- [ ] **Step 2: Run; expected FAIL**
- [ ] **Step 3: Implement routes**
- [ ] **Step 4: Run; expected PASS. Commit `feat: public key endpoints`**

### Task 7: Optional access control

**Files:**
- Create: `src/auth.ts`, `tests/auth.test.ts`; modify `src/server.ts`

**Interfaces:**
- Consumes: `Config.authSecret`.
- Produces: `registerAuth(app: FastifyInstance, secret: string | undefined): void` adding an `onRequest` hook. With no secret: no-op. With secret: all requests need Basic (password equals secret) or Bearer, except the three public key paths and `/healthz` (new route returning `{ok:true}`). Failure: 401 with `WWW-Authenticate: Basic realm="jwt-workbench"`. Comparison via `crypto.timingSafeEqual` on equal-length hashes.

- [ ] **Step 1: Write failing `tests/auth.test.ts`**: with no secret, `/api/fields` is 200; with secret `s`, `/api/fields` and `/` are 401 without credentials, 200 with `Authorization: Basic base64('any:s')`, 200 with `Bearer s`, 401 with wrong secret; `/public-key.pem`, `/.well-known/jwks.json`, `/cert.pem` and `/healthz` stay 200 without credentials.
- [ ] **Step 2: Run; expected FAIL**
- [ ] **Step 3: Implement and register in `buildServer`**
- [ ] **Step 4: Run; expected PASS. Commit `feat: optional access control`**

### Task 8: UI shell, theme, and Build tab

**Files:**
- Create: `public/index.html`, `public/styles.css`, `public/app.js`, `public/lib/dates.js`, `tests/dates.test.ts`; modify `src/server.ts` (serve `public/` and `/vendor/alpine.js` from `node_modules/alpinejs/dist/cdn.min.js` via `@fastify/static`)

**Interfaces:**
- Consumes: `GET /api/fields`, `POST /api/sign`.
- Produces: `parseDateInput(text: string, nowSeconds: number): number | null` in `public/lib/dates.js` (ES module, plain JS). Accepts integer seconds, `now`, relative `+1h`, `-30m`, `+2d`, `+10s`, and ISO date strings; returns `null` when invalid.

- [ ] **Step 1: Write failing `tests/dates.test.ts`**: `parseDateInput('now',1000)` is 1000; `'+1h'` is 4600; `'-30m'` is -800; `'+2d'` is 173800; `'1700000000'` passes through; `'2030-01-01T00:00:00Z'` is 1893456000; `'1.5'`, `'abc'`, `''` give `null`.
- [ ] **Step 2: Run; expected FAIL; implement `parseDateInput`; run; expected PASS**
- [ ] **Step 3: Build the page.** Tab bar (Build default, Decode, Public key) with only one panel visible. CSS variables for Light/Dark; theme selector (Light/Dark/System, persisted in localStorage, default System via `prefers-color-scheme`). Build panel is generated from `/api/fields`: top fields (iss, sub, aud, exp, iat) always open; accordions "Other registered claims" (nbf, jti) and "Header parameters" collapsed, with ~30px arrows. Each label shows the friendly name, a `?` button (focusable) opening the tooltip, and the raw name plus type restriction in a popover and visible hint text. Input enforcement: date fields run `parseDateInput` on blur and show the resolved number and readable date; `aud` is a comma-separated input split into a list; invalid values show an inline error and disable Copy. Custom claims rows: key, type select, value, remove button, "+ Add claim". Header auto-fill toggles for kid, x5t, x5t#S256, x5c, jwk. Debounced (300 ms) `POST /api/sign`; shows token, server errors per field, and warnings in a visible banner; Copy button.
- [ ] **Step 4: Manual check (`npm run dev`, open `http://localhost:3000`)**: Build tab loads by default; sizes match the spec; entering `exp` of `+1h` freezes to a number; `exp` of `abc` shows an error; token appears and changes when a claim changes; theme switch works in all three modes.
- [ ] **Step 5: Commit `feat: build tab UI`**

### Task 9: Decode and Public key tabs

**Files:**
- Modify: `public/index.html`, `public/app.js`, `public/styles.css`

**Interfaces:**
- Consumes: `POST /api/decode`, `GET /public-key.pem`, `/cert.pem`, `/.well-known/jwks.json`.

- [ ] **Step 1: Decode panel**: token textarea, optional verification key textarea (hint "PEM certificate, PEM public key or JWK/JWKS; leave blank to try the built-in key"), result block with signature status, key source, expired/not-yet-valid markers, header and payload JSON panes with friendly claim names next to raw names and date claims also shown in readable local and UTC form. Errors from the API shown inline. A "Decode" action also runs automatically on paste.
- [ ] **Step 2: Public key panel**: three sections (PEM public key, certificate, JWKS), each fetched on tab open, with Copy and Download buttons and the endpoint URL shown.
- [ ] **Step 3: Manual check**: build a token, click "Send to Decode" (button on Build tab, my addition for convenience), see `valid` / `built-in`; change one character in the token, see `invalid`; paste the public PEM in the key box, see `valid` / `supplied`; paste garbage, see a clear error with no stack trace.
- [ ] **Step 4: Commit `feat: decode and public key tabs`**

### Task 10: Docker image and end-to-end verification

**Files:**
- Create: `Dockerfile`, `.dockerignore`, `README.md`

**Interfaces:**
- Produces: image running as non-root `node` user, `ENTRYPOINT ["/app/docker/entrypoint.sh"]`, `CMD ["node","dist/index.js"]`, `VOLUME /data/keys`, `EXPOSE 3000`, `HEALTHCHECK` hitting `/healthz`. `src/index.ts` (create here if not yet present) calls `loadConfig`, `loadKeyStore`, `buildServer`, listens on `0.0.0.0:port`.

- [ ] **Step 1: Write Dockerfile (multi-stage on `node:22-alpine`, `apk add openssl`, `npm ci --omit=dev` in final stage), `.dockerignore`, and a README covering run command with `-v jwt-keys:/data/keys`, `AUTH_SECRET`, endpoints, and the rotate-by-deleting-files note**
- [ ] **Step 2: `docker build -t jwt-workbench .` ; expected: build succeeds**
- [ ] **Step 3: Run `docker run -d --name jwtw -p 3000:3000 -v jwt-keys:/data/keys jwt-workbench`; `curl -s localhost:3000/healthz` expected `{"ok":true}`**
- [ ] **Step 4: Persistence**: record `curl -s localhost:3000/.well-known/jwks.json`; `docker rm -f jwtw`; run again with the same volume; expected: identical JWKS. Create a new empty volume; expected: different `kid`.
- [ ] **Step 5: Half-present pair**: delete only the `.crt` in a scratch volume and start; expected: container exits non-zero with "incomplete key pair" in logs.
- [ ] **Step 6: External verification**: sign a token via `curl -X POST localhost:3000/api/sign` and verify it in a Node one-liner using `jose` `createRemoteJWKSet` pointed at `http://localhost:3000/.well-known/jwks.json`; expected success. Run with `-e AUTH_SECRET=s`; expected 401 on `/` and 200 on the JWKS endpoint.
- [ ] **Step 7: Run full suite `npm test`; expected all PASS. Commit `feat: docker image and docs`**

---

## Self-review notes

- Spec coverage: fields/types/tooltips/friendly names (Tasks 3, 8); build with warnings (3, 4, 8); decode/verify scope and safeguards (5, 9); public key endpoints and CORS (6); optional auth (7); key persistence, half-pair refusal, 100-year cert (2, 10); tabs, themes, sizing (8, 9); theme tokens deferred per spec.
- "Send to Decode" button in Task 9 is an addition not in the spec; drop it if unwanted.
- `src/index.ts` (calls `loadConfig`, `loadKeyStore`, `buildServer`, listens on `0.0.0.0:port`) is created in Task 4 so `npm run dev` works from then on; Task 10 only wires it into the image. For local dev, run once `KEY_DIR=./keys sh docker/entrypoint.sh true` to generate a key pair.
