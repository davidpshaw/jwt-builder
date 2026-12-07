#!/bin/sh
# Creates the signing key and a long-lived self-signed certificate if neither exists,
# then runs the given command. Refuses to start if only one of the two files exists,
# so a half-present pair never silently triggers regeneration (which would invalidate
# every previously issued token).
set -eu

KEY_DIR="${KEY_DIR:-/data/keys}"
KEY="$KEY_DIR/jwt-signing.key"
CRT="$KEY_DIR/jwt-signing.crt"

mkdir -p "$KEY_DIR"

if [ -e "$KEY" ] && [ -e "$CRT" ]; then
  :
elif [ -e "$KEY" ] || [ -e "$CRT" ]; then
  echo "ERROR: incomplete key pair in $KEY_DIR (need both jwt-signing.key and jwt-signing.crt)." >&2
  echo "Restore the missing file, or delete the remaining one to generate a new pair." >&2
  exit 1
else
  echo "No key pair found in $KEY_DIR; generating RSA 2048 key and self-signed certificate (36500 days)..." >&2
  umask 077
  openssl req -x509 -newkey rsa:2048 -nodes -days 36500 \
    -subj "/CN=jwt-workbench" -keyout "$KEY" -out "$CRT" >/dev/null 2>&1
  chmod 600 "$KEY"
  chmod 644 "$CRT"
fi

exec "$@"
