# JWT Workbench

A small self-hosted web app to build, decode and verify JWTs. Tokens are signed with one built-in RSA key (RS256). The key and a long-lived self-signed certificate are created on first start.

## Run

With Docker Compose, using the published image [`davidshawcodes/jwt-workbench`](https://hub.docker.com/r/davidshawcodes/jwt-workbench) (also available in VS Code: Run and Debug, "Docker Compose: pull and run"):

```
docker compose pull
docker compose up -d
```

Or plain Docker:

```
docker run -d -p 3000:3000 -v jwt-keys:/data/keys davidshawcodes/jwt-workbench
```

To build the image yourself from source:

```
docker build -t davidshawcodes/jwt-workbench .
```

Open http://localhost:3000.

The signing key lives in the `jwt-keys` volume. Without a mounted volume, a fresh container makes a new key and old tokens stop verifying. To rotate the key, delete the files in the volume and restart.

## Optional access control

Set `AUTH_SECRET` to require a login for the UI and API: HTTP Basic (any username, the secret as password) or `Authorization: Bearer <secret>`. The public key endpoints and `/healthz` stay open so other apps can fetch the key.

```
AUTH_SECRET=choose-a-secret docker compose up -d
```

## Public key endpoints

| Endpoint | Content |
|---|---|
| `GET /public-key.pem` | PEM public key |
| `GET /cert.pem` | PEM certificate |
| `GET /.well-known/jwks.json` | JWKS (point JWT libraries here) |

## Development

```
KEY_DIR=$TMPDIR/jwtw-keys sh docker/entrypoint.sh true   # create a dev key pair
KEY_DIR=$TMPDIR/jwtw-keys npm run dev
npm test
```

Settings: `PORT` (default 3000), `KEY_DIR` (default `/data/keys`), `AUTH_SECRET` (optional).
