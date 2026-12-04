# JWT Workbench: Design

Status: draft for approval. Items marked **(my call)** were decided by the author of this document, not by the user.

## Intent

A personal, self-hosted web tool for creating, decoding and verifying JWTs while the user builds other web apps. The user mints tokens with any claims they like, fetches the public key so their other apps can verify those tokens, and decodes tokens to inspect them. Primary user: the owner. It may later be shared with others, so it should be safe to hand over, but it is not a hardened production service.

## Goals

- One Docker container, one `docker run`, no database.
- Build tab: form to configure and sign a JWT with the built-in key.
- Decode tab: decode any JWT; verify its signature.
- Public key tab and endpoints to fetch the verification key.
- Every field has a tooltip explaining it. Fields with a type restriction display that restriction in the UI and enforce it in the input.
- Large, readable UI (user asked for bigger fonts, bigger accordion arrows, more space between fields).

## Non-goals

- Signing with keys other than the built-in one. No HS256 or user-supplied secrets or private keys.
- Multi-user accounts, token storage or history, or a database.
- Being an identity provider (no login flows, OAuth, token issuance policy).

## Anti-goals

- A tool that silently produces invalid or misleading tokens (for example, a string where `exp` needs a number).
- Regenerating the key on restart, which would invalidate every previously issued token.

## Decided by the user

- **Stack:** Node.js, in a Docker container.
- **Signing:** built-in key only.
- **Fields:** all registered claims and all JOSE header parameters, plus custom claims entered as key/value rows.
- **Required and common fields at the top; the rest in collapsed accordions.**
- **Certificate:** created at deploy/start if one does not exist; very long lived; public key available from a web endpoint.
- **Decode and verify:** the user can supply a verification key. Tokens made by this app verify without supplying one. The user is most familiar with PEM.
- **Layout:** three tabs: Build (default), Decode, Public key. One tab visible at a time.
- **Theme:** Light, Dark and System, defaulting to System.
- **Access control:** optional. Off by default; if enabled, protects the app.
- **Tooltips on every field.**

## Fields

Payload, registered claims (types enforced in the input):

| Claim | Type | Placement |
|---|---|---|
| iss | string or URI | top |
| sub | string | top |
| aud | string, or list of strings | top |
| exp | NumericDate (integer seconds since epoch) | top |
| iat | NumericDate | top |
| nbf | NumericDate | accordion |
| jti | string | accordion |

Header parameters (accordion): kid, typ, cty, x5t, x5t#S256, x5c, x5u, jku, jwk, crit. `alg` is shown read-only (RS256).

Custom claims: rows of key, type (string, number, boolean, JSON) and value. Reserved registered names should not be duplicated as custom rows.

**Labels:** registered claims (and header parameters) are labelled with human-readable names, such as "Issuer", "Subject", "Audience", "Expiration Time", "Issued At", "Not Before", "JWT ID". The raw claim name (`iss`, `sub`, ...) is shown in a popover (hover, focus or tap) alongside the tooltip, and is also shown in the generated token's JSON. The Decode tab uses the same friendly names next to the raw names **(my call)**.

Date inputs accept a date picker and relative values (for example "+1h"), converted to NumericDate **(my call)**.

## Behaviour

**Build.** Live token output as the form changes, with a Copy button. Invalid fields block signing and say why.

**Decode.** Paste a JWT. Header and payload shown as JSON, with date claims also shown in readable form. Optional verification key box accepts a PEM certificate, a bare PEM public key or a JWK/JWKS, auto-detected. With the box blank, the app tries the built-in key, matching on `kid` and `alg`. Result shows signature valid/invalid and whether the token is expired or not yet valid.

**Public key.** UI tab with copy/download. Endpoints **(my call on paths)**: `GET /public-key.pem`, `GET /cert.pem`, `GET /.well-known/jwks.json`.

## Key and certificate

- Generated on first start if missing, by the container start-up script, using openssl **(my call)**.
- RSA 2048, RS256 **(my call)**. Self-signed certificate valid about 100 years **(my call)**.
- Stored on a mounted volume so it survives container rebuilds. If the volume is not mounted, the key is regenerated on each fresh container and the UI/docs should say so.
- `kid` derived from the key (for example the certificate thumbprint) **(my call)** so auto-verify can match.

## Constraints

- Node 22 and TypeScript; Fastify; `jose` for signing, verification and JWK handling; UI is plain HTML with Alpine.js and no frontend build step **(my call on libraries)**.
- Small Alpine-based image **(my call)**.
- UI styling follows the Omnissa brand design system by default; the exact tokens still need to be supplied or looked up at build time. Dark/light/system via CSS variables.
- Accessibility basics: tooltips usable by keyboard, not only hover.

## Optional access control

Off by default. Enabled by setting an environment variable (for example a password or API key) **(my call on mechanism)**. When enabled, the UI and all endpoints except possibly the public key endpoints require it. Whether public key endpoints stay open when it is on is left to the builder; default to open so verifying apps can fetch them.

## Resolved after review

Decided by the user:
- **Deliberately invalid tokens are allowed.** Type rules are enforced (for example `exp` must be a number). Semantic problems (expired `exp`, future `nbf`, odd header values) show a visible warning but do not block signing.

My calls (marked for the user to check):
- **Access control mechanism:** one env var holds the credential. The UI uses HTTP Basic (any username, the credential as password); API calls also accept a bearer header. Public key endpoints stay open and send CORS headers (`Access-Control-Allow-Origin: *`).
- **x5t, x5t#S256, x5c, jwk headers:** each has an "auto-fill from built-in cert" toggle; free-text entry is also allowed (and may be deliberately wrong, per the warnings rule). `crit` is free text; the builder decides how to handle `jose` refusing unknown critical extensions.
- **Decode verification scope:** any algorithm `jose` supports, using the supplied key. `alg: none` is never accepted as verified. A public key is never used as an HMAC secret. With a JWKS and no matching `kid`, report "no matching key". A wrong key type reports a clear error.
- **Signing happens server-side** via a debounced `/api/sign` call; the private key never reaches the browser. This endpoint is covered by access control.
- **Relative dates ("+1h")** are resolved when entered and then frozen, so the token does not change on every keystroke.
- **`jku` and `x5u` are never fetched** by the app.
- **Startup:** if only one of the key and cert files exists, refuse to start with a clear message instead of regenerating. Default key directory is a mounted volume path chosen by the builder.
- **`aud` list entry, custom JSON claims, duplicate custom keys:** builder's choice. Duplicates are rejected; JSON claims accept any valid JSON value.
- **Notes only:** no key rotation feature (to rotate, delete the key files and restart; old tokens stop verifying). Omnissa brand tokens to be supplied or looked up at build time; use neutral CSS variables until then.

## Left to the builder

Project layout, validation library choice, test approach, exact wording of tooltips, Dockerfile details, port number, healthcheck.

## Verification

Container builds and starts; key persists across restart; token built in the UI verifies in the Decode tab with no key supplied; the same token verifies externally using the PEM from `/public-key.pem` and the JWKS endpoint; a tampered token fails; type restrictions reject bad input.
