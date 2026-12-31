#!/bin/sh
set -eu
cd "$(dirname "$0")/.." || exit 1
umask 077
if [ ! -e .env ]; then
  command -v openssl >/dev/null || { echo "Install OpenSSL, then run setup again." >&2; exit 1; }
  password=$(openssl rand -hex 24)
  runtime=$(openssl rand -hex 24)
  key=$(openssl rand -base64 32)
  internal=$(openssl rand -hex 32)
  (set -C
   printf '%s\n' 'TP_PUBLIC_URL=http://localhost:4020' \
    "POSTGRES_PASSWORD=$password" "POSTGRES_APP_PASSWORD=$runtime" \
    "TP_ENCRYPTION_KEY=v1:$key" "TP_INTERNAL_TOKEN=$internal" > .env)
fi
docker compose up --build --wait
printf '%s\n' 'Open /setup at the public URL of this instance. The default is http://localhost:4020/setup.'
