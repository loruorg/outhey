#!/bin/sh
# Start the daily job with docker compose --profile backup up -d.
# To make one archive, run docker compose --profile backup run --rm backup now.
# Copy the archive and its checksum to a separate host. Keep the encryption
# key in a separate secret store. Deleting the Compose volumes removes backups.
#
# On a fresh cluster, initialize the roles first. Use the same owner name
# because PostgreSQL stores it in the default privileges. Restore into an
# empty database with pg_restore --no-owner --single-transaction --exit-on-error.

set -eu

BACKUP_DIR="${BACKUP_DIR:-/backups}"
BACKUP_AT="${BACKUP_AT:-03:17}"
BACKUP_KEEP_DAYS="${BACKUP_KEEP_DAYS:-14}"
BACKUP_ON_START="${BACKUP_ON_START:-0}"

# Dumps contain every mailbox credential ciphertext, every lead and every
# message body. Nothing about them should be group- or world-readable.
umask 077

log() {
	printf '%s %s %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$1" "$2"
}

die() {
	log error "$1"
	exit 1
}

[ -n "${PGDATABASE:-}" ] || die "Set PGDATABASE to the name of the database."
[ -n "${PGUSER:-}" ]     || die "PGUSER is unset."
[ -n "${PGPASSWORD:-}" ] || die "PGPASSWORD is unset. Set POSTGRES_PASSWORD for the database owner."

case "$BACKUP_AT" in
	[0-9][0-9]:[0-9][0-9]) ;;
	*) die "BACKUP_AT must be HH:MM in 24-hour form (got '$BACKUP_AT')." ;;
esac

# ${x#0} strips one leading zero so `08` is not read as an invalid octal number.
at_h="${BACKUP_AT%:*}"; at_h="${at_h#0}"; at_h="${at_h:-0}"
at_m="${BACKUP_AT#*:}"; at_m="${at_m#0}"; at_m="${at_m:-0}"
[ "$at_h" -le 23 ] || die "BACKUP_AT hour must be 00-23 (got '$BACKUP_AT')."
[ "$at_m" -le 59 ] || die "BACKUP_AT minute must be 00-59 (got '$BACKUP_AT')."
at_sod=$(( at_h * 3600 + at_m * 60 ))

case "$BACKUP_KEEP_DAYS" in
	'' | *[!0-9]*) die "BACKUP_KEEP_DAYS must be a whole number of days (got '$BACKUP_KEEP_DAYS')." ;;
esac
[ "$BACKUP_KEEP_DAYS" -ge 1 ] || die "BACKUP_KEEP_DAYS must be at least 1 (got '$BACKUP_KEEP_DAYS')."

mkdir -p "$BACKUP_DIR"
[ -w "$BACKUP_DIR" ] || die "$BACKUP_DIR is not writable. Check the outhey-backups volume mount."

# --- helpers ----------------------------------------------------------------

seconds_of_day() {
	h="$(date '+%H')"; h="${h#0}"; h="${h:-0}"
	m="$(date '+%M')"; m="${m#0}"; m="${m:-0}"
	s="$(date '+%S')"; s="${s#0}"; s="${s:-0}"
	echo $(( h * 3600 + m * 60 + s ))
}

# Wait for Postgres. depends_on: service_healthy already gates this, but a `db`
# restart under us should be waited out rather than turned into a failed dump.
wait_for_db() {
	i=0
	while ! pg_isready -q; do
		i=$(( i + 1 ))
		if [ "$i" -ge 30 ]; then
			log error "database at ${PGHOST:-localhost} still unreachable after 5 minutes; skipping this run"
			return 1
		fi
		log warn "database not ready, retrying in 10s ($i/30)"
		nap 10
		[ "$terminating" -eq 0 ] || return 1
	done
	return 0
}

prune() {
	# Delete dumps older than the retention window, but never leave the volume
	# empty: if every dump is older than BACKUP_KEEP_DAYS (because backups have
	# been failing), the last good one is worth more than the policy.
	total="$(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'outhey-*.dump' | wc -l)"
	[ "$total" -gt 1 ] || return 0

	newest="$(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'outhey-*.dump' | sort | tail -n 1)"
	find "$BACKUP_DIR" -maxdepth 1 -type f -name 'outhey-*.dump' \
		-mtime "+$BACKUP_KEEP_DAYS" | sort | while IFS= read -r old; do
		[ "$old" != "$newest" ] || continue
		rm -f -- "$old" "$old.sha256"
		log info "pruned $(basename "$old") (older than ${BACKUP_KEEP_DAYS}d)"
	done
}

run_backup() {
	wait_for_db || return 1

	stamp="$(date -u '+%Y%m%dT%H%M%SZ')"
	out="$BACKUP_DIR/outhey-$PGDATABASE-$stamp.dump"
	tmp="$out.part"

	log info "Writing $(basename "$out")"

	# Keep the grants for the application and analytics roles. Publish the
	# archive only after PostgreSQL can read its table of contents.
	if ! pg_dump --format=custom --compress=6 --no-owner \
		--file="$tmp" "$PGDATABASE"; then
		rm -f -- "$tmp"
		log error "pg_dump failed; no file written"
		return 1
	fi

	if ! pg_restore --list "$tmp" >/dev/null 2>&1; then
		rm -f -- "$tmp"
		log error "dump failed its own pg_restore --list check; discarded"
		return 1
	fi

	if ! mv -- "$tmp" "$out" ||
		! ( cd "$BACKUP_DIR" && sha256sum "$(basename "$out")" > "$(basename "$out").sha256" ) ||
		! ln -sfn "$(basename "$out")" "$BACKUP_DIR/latest.dump"; then
		log error "Cannot publish the backup. Check free space and write access."
		return 1
	fi

	size="$(du -h "$out" | cut -f1)"
	log info "wrote $(basename "$out") ($size)"

	free="$(df -Pm "$BACKUP_DIR" | awk 'NR==2 {print $4}')"
	if [ -n "$free" ] && [ "$free" -lt 1024 ]; then
		log warn "only ${free}MB free in $BACKUP_DIR; lower BACKUP_KEEP_DAYS or grow the volume"
	fi

	prune
	return 0
}

# --- signal handling --------------------------------------------------------
# `docker compose stop` sends TERM. Sleeping in the background and `wait`ing on
# it means the trap runs immediately instead of after the remaining minute.

terminating=0
trap 'terminating=1' TERM INT HUP

nap() {
	sleep "$1" &
	wait "$!" 2>/dev/null || true
}

# --- one-shot mode ----------------------------------------------------------

case "${1:-}" in
	now | once)
		log info "one-shot backup requested"
		run_backup || exit 1
		exit 0
		;;
	'') ;;
	*) die "unknown argument '$1' (expected: no arguments, or 'now')" ;;
esac

# --- scheduler --------------------------------------------------------------
# A minute-resolution poll rather than arithmetic on a single long sleep: it is
# immune to clock jumps, DST, and a container that was paused, and it costs one
# wakeup a minute.

log info "backup profile started: $PGDATABASE at $BACKUP_AT daily, keeping ${BACKUP_KEEP_DAYS}d, into $BACKUP_DIR"

last_run="$(date '+%Y-%m-%d')"
if [ "$BACKUP_ON_START" = "1" ]; then
	run_backup || log warn "startup backup failed; the scheduled run will try again"
else
	# Do not dump on every container restart. Today's slot is considered spent
	# only if it has already passed; a restart at 01:00 still backs up at 03:17.
	[ "$(seconds_of_day)" -ge "$at_sod" ] || last_run=''
fi

while [ "$terminating" -eq 0 ]; do
	today="$(date '+%Y-%m-%d')"
	if [ "$today" != "$last_run" ] && [ "$(seconds_of_day)" -ge "$at_sod" ]; then
		# Mark the slot spent before running: a failure must not put the loop
		# into a retry-every-minute spin against a database that is down.
		last_run="$today"
		run_backup || log warn "backup failed; next attempt is tomorrow at $BACKUP_AT (or run: docker compose --profile backup run --rm backup now)"
	fi
	nap 60
done

log info "received termination signal; exiting"
exit 0
