#!/usr/bin/env bash
# Usage: run.sh <label> [--with-db] [--include-ignored]
#
# Runs the backend suite into .harness-runs/<label>.log and records the exact
# source tree it ran against in .harness-runs/<label>.md5.
#
# Two deliberate deviations from CI's `cargo test --workspace`, both forced by
# sharing this machine with three other agents:
#
#  1. CARGO_TARGET_DIR is private. The shared backend/target build lock starved
#     this run for ten minutes, and a private dir also means "before" and
#     "after" come off the same uncontended toolchain state.
#  2. Integration targets are named one by one, minus $EXCLUDE. `cargo test
#     --workspace` aborts the entire run when any single test target fails to
#     compile, and another agent's in-flight edit to tests/crypto_rotation.rs
#     does not compile. Naming the targets keeps the other 128 measurable.
#     Whatever is excluded is excluded from BOTH sides of the comparison.
set -u
label="$1"; shift || true
export TMPDIR=/home/user/prod/outhey/.tmp
export CARGO_BUILD_JOBS=4
export CARGO_TARGET_DIR=/home/user/prod/outhey/backend/.harness-runs/target
mkdir -p "$TMPDIR" "$CARGO_TARGET_DIR"
cd /home/user/prod/outhey/backend || exit 1

EXCLUDE="${EXCLUDE:-crypto_rotation}"
withdb=0
extra=()
for arg in "$@"; do
  case "$arg" in
    --with-db) withdb=1 ;;
    --include-ignored) extra+=(--include-ignored) ;;
  esac
done

# `outhey_harness`, not `outhey`. The pre-existing `outhey` database in
# the tp-suite container has NO `_sqlx_migrations` ledger and its
# `tp_audit_log_append()` still carries the 0011 body, so migration 0197 was
# never applied to it — measured, not assumed. `outhey_harness` was created
# empty and brought up with `cargo run --bin outhey -- migrate`, so it is the
# schema the migrations directory actually describes.
if [ "$withdb" = 1 ]; then
  export OUTHEY_TEST_DATABASE_URL="${HARNESS_DB:-postgres://outhey:outhey@127.0.0.1:54321/outhey_harness}"
else
  unset OUTHEY_TEST_DATABASE_URL
fi

targets=(--lib --bins)
for f in tests/*.rs; do
  name=$(basename "$f" .rs)
  case " $EXCLUDE " in *" $name "*) continue ;; esac
  targets+=(--test "$name")
done

out="/home/user/prod/outhey/backend/.harness-runs/$label.log"
find crates src tests -name '*.rs' | sort | xargs md5sum | md5sum \
  > "/home/user/prod/outhey/backend/.harness-runs/$label.md5"
echo "HARNESS_EXCLUDED=$EXCLUDE" > "$out"
echo "HARNESS_ARGS=$*" >> "$out"
if [ ${#extra[@]} -gt 0 ]; then
  cargo test --no-fail-fast --workspace "${targets[@]}" -- "${extra[@]}" >> "$out" 2>&1
else
  cargo test --no-fail-fast --workspace "${targets[@]}" >> "$out" 2>&1
fi
echo "HARNESS_EXIT=$?" >> "$out"
find crates src tests -name '*.rs' | sort | xargs md5sum | md5sum \
  >> "/home/user/prod/outhey/backend/.harness-runs/$label.md5"
