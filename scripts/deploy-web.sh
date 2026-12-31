#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1
export WRANGLER_SEND_METRICS=false WRANGLER_HIDE_BANNER=true ASTRO_TELEMETRY_DISABLED=1 DO_NOT_TRACK=1
exec 9>"${TMPDIR:-/tmp}/outhey-web-deploy.lock"
lockf 9
git fetch --quiet origin main
if [ -n "$(git status --porcelain -- web)" ] || [ "$(git rev-parse HEAD)" != "$(git rev-parse origin/main)" ]; then
  echo 'Deploy from origin/main. Commit and push the web changes first.' >&2
  exit 1
fi
scratch=$(mktemp -d)
trap 'find "$scratch" -depth -delete' EXIT
if [ "${1:-}" = '--first-deploy' ]; then
  printf '{}\n' > "$scratch/before.json"
else
  curl -fsS --doh-url https://cloudflare-dns.com/dns-query --max-time 30 https://outhey.com/page-dates.json -o "$scratch/before.json"
fi
cd web || exit 1
pnpm install --frozen-lockfile
pnpm format
pnpm lint
pnpm test
pnpm build
node scripts/page-dates.mjs "$scratch/before.json"
acct cloudflare pnpm exec wrangler deploy
if ! acct cloudflare pnpm exec wrangler secret list | grep -q MICAFORGE_INGEST_KEY; then
  acct micaforge-admin curl -fsS --variable '%MICAFORGE_ADMIN_TOKEN' --expand-header 'Authorization: Bearer {{MICAFORGE_ADMIN_TOKEN}}' https://api.micaforge.com/api/admin/sites/65/ingest-key |
    acct cloudflare pnpm exec wrangler secret put MICAFORGE_INGEST_KEY >/dev/null
fi
if [ "${2:-}" != '--no-index' ]; then
  acct rapid-indexer node scripts/notify-indexers.mjs "$scratch/before.json"
fi
