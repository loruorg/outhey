#!/bin/sh
# Run the database tests against an isolated PostgreSQL cluster.
set -eu
set +x
umask 077
cd "$(dirname "$0")/.." || exit 1
command -v cargo >/dev/null || { echo 'Install Cargo and try again.' >&2; exit 1; }
. ./scripts/isolated-database.sh
cd backend || exit 1
cargo run --locked --quiet --bin outhey -- migrate
# Some tests share the scheduler and the database roles. Run them in sequence.
if [ "$#" -eq 0 ]; then
  set -- --workspace --tests
fi
cargo test --locked --no-fail-fast "$@" -- --ignored --test-threads=1
