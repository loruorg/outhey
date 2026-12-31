#!/bin/sh
# Run the database tests against an isolated PostgreSQL cluster.
set -eu
set +x
umask 077
cd "$(dirname "$0")/.." || exit 1
for tool in cargo docker openssl; do
  command -v "$tool" >/dev/null || { printf 'Install %s and try again.\n' "$tool" >&2; exit 1; }
done
scratch=$(mktemp -d "${TMPDIR:-/tmp}/outhey-db.XXXXXXXX")
container=
cleanup() {
  if [ -n "$container" ]; then
    docker stop --time 5 "$container" >/dev/null || printf 'Check Docker. The test database did not stop.\n' >&2
  fi
  find "$scratch" -depth -delete
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

POSTGRES_PASSWORD=$(openssl rand -hex 24)
POSTGRES_APP_PASSWORD=$(openssl rand -hex 24)
export POSTGRES_PASSWORD POSTGRES_APP_PASSWORD
container=$(docker run --detach --rm --publish 127.0.0.1::5432 \
  --tmpfs /var/lib/postgresql/data:rw,size=2g \
  --env POSTGRES_USER=outhey --env POSTGRES_DB=outhey \
  --env POSTGRES_PASSWORD --env POSTGRES_APP_PASSWORD postgres:17-alpine)
port=$(docker port "$container" 5432/tcp)
case "$port" in
  127.0.0.1:*) ;;
  *) echo 'Docker did not bind the test database to localhost. Check Docker networking.' >&2; exit 1 ;;
esac
attempt=0
until docker exec "$container" pg_isready -q -h 127.0.0.1 -U outhey -d outhey; do
  if ! docker inspect --format '{{.State.Running}}' "$container" 2>/dev/null | grep -q '^true$'; then
    container=
    echo 'The test database exited during startup. Check Docker permissions and memory.' >&2
    exit 1
  fi
  attempt=$((attempt + 1))
  if [ "$attempt" -gt 60 ]; then
    echo 'PostgreSQL did not start. Check the database role setup and Docker resources.' >&2
    exit 1
  fi
  sleep 1
done

# A bind mount can hide the script from the PostgreSQL user when the
# checkout belongs to another UID. Input on stdin has no such restriction.
docker exec --interactive --user postgres "$container" sh -s < deploy/init-roles.sh
export TP_OFFLINE_MODE=true TP_PUBLIC_URL=http://localhost:4020 TP_DATA_DIR="$scratch/data"
TP_ENCRYPTION_KEY="v1:$(openssl rand -base64 32)"
TP_INTERNAL_TOKEN=$(openssl rand -hex 32)
export TP_ENCRYPTION_KEY TP_INTERNAL_TOKEN
export DATABASE_URL="postgres://outhey_runtime:$POSTGRES_APP_PASSWORD@$port/outhey"
export DATABASE_MIGRATION_URL="postgres://outhey:$POSTGRES_PASSWORD@$port/outhey"
export OUTHEY_TEST_DATABASE_URL="$DATABASE_MIGRATION_URL"
unset POSTGRES_PASSWORD POSTGRES_APP_PASSWORD
cd backend || exit 1
cargo run --locked --quiet --bin outhey -- migrate
# Some tests share the scheduler and the database roles. Run them in sequence.
if [ "$#" -eq 0 ]; then
  set -- --workspace --tests
fi
cargo test --locked --no-fail-fast "$@" -- --ignored --test-threads=1
