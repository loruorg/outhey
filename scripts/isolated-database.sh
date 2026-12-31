#!/bin/sh
# Source this file from the project root. Each test run owns its database.
set +x
set -eu
umask 077
for tool in docker openssl; do
  command -v "$tool" >/dev/null || { printf 'Install %s and try again.\n' "$tool" >&2; exit 1; }
done
scratch=$(mktemp -d "${TMPDIR:-/tmp}/outhey-db.XXXXXXXX")
container=
cleanup() {
  status=$?
  if [ -n "$container" ]; then
    if ! docker stop --time 5 "$container" >/dev/null 2>&1; then
      printf 'Check Docker. The test database did not stop.\n' >&2
      status=1
    fi
  fi
  find "$scratch" -depth -delete
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

POSTGRES_PASSWORD=$(openssl rand -hex 24)
POSTGRES_APP_PASSWORD=$(openssl rand -hex 24)
export POSTGRES_PASSWORD POSTGRES_APP_PASSWORD
start_test_postgres() {
  docker run --detach --rm "$@" \
    --tmpfs /var/lib/postgresql/data:rw,size=2g \
    --env POSTGRES_USER=outhey --env POSTGRES_DB=outhey \
    --env POSTGRES_PASSWORD --env POSTGRES_APP_PASSWORD postgres:17-alpine 2>/dev/null || {
    echo 'Check the Docker service and access to postgres:17-alpine.' >&2
    return 1
  }
}
# Linux can share a Unix socket with a container. Docker Desktop uses a VM,
# so the client on macOS needs a localhost port.
if [ "$(uname -s)" = Linux ]; then
  mkdir "$scratch/pg"
  container=$(start_test_postgres --network none --volume "$scratch/pg:/var/run/postgresql")
  endpoint="localhost/outhey?host=$scratch/pg"
else
  container=$(start_test_postgres --publish 127.0.0.1::5432)
  port=$(docker port "$container" 5432/tcp 2>/dev/null) || port=
  case "$port" in
    127.0.0.1:*) endpoint="$port/outhey" ;;
    *) echo 'Docker did not bind the test database to localhost. Check Docker networking.' >&2; exit 1 ;;
  esac
fi
attempt=0
until docker exec "$container" pg_isready -q -h 127.0.0.1 -U outhey -d outhey >/dev/null 2>&1; do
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
docker exec --interactive --user postgres "$container" sh -s < deploy/init-roles.sh >/dev/null 2>&1 || {
  echo 'Cannot set up the test database. Check deploy/init-roles.sh.' >&2
  exit 1
}
export TP_OFFLINE_MODE=true TP_PUBLIC_URL=http://localhost:4020 TP_DATA_DIR="$scratch/data"
TP_ENCRYPTION_KEY="v1:$(openssl rand -base64 32)"
TP_INTERNAL_TOKEN=$(openssl rand -hex 32)
export TP_ENCRYPTION_KEY TP_INTERNAL_TOKEN
export DATABASE_URL="postgres://outhey_runtime:$POSTGRES_APP_PASSWORD@$endpoint"
export DATABASE_MIGRATION_URL="postgres://outhey:$POSTGRES_PASSWORD@$endpoint"
export OUTHEY_TEST_DATABASE_URL="$DATABASE_MIGRATION_URL"
unset POSTGRES_PASSWORD POSTGRES_APP_PASSWORD
