#!/bin/sh
set +x
set -eu
# Node diagnostics can include the environment of a child process.
unset NODE_OPTIONS NODE_DEBUG NODE_DEBUG_NATIVE
cd "$(dirname "$0")/.." || exit 1
binary=${CARGO_TARGET_DIR:-backend/target}/debug/outhey
if [ ! -x "$binary" ]; then
  echo 'Build the host binary first. Run cargo build --locked --bin outhey in backend.' >&2
  exit 1
fi
if ! node -e 'process.exit(Number(process.versions.node.split(".")[0]) < 22 ? 1 : 0)' 2>/dev/null; then
  echo 'Install Node.js 22 or later to run the sending check.' >&2
  exit 1
fi
. ./scripts/isolated-database.sh
node scripts/test-sending.mjs "$binary" "$scratch" "$container"
