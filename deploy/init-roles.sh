#!/bin/sh
set -eu
: "${POSTGRES_APP_PASSWORD:?Set a separate password for the application role.}"
if [ "$POSTGRES_APP_PASSWORD" = "$POSTGRES_PASSWORD" ]; then
  echo "Set different passwords for the database owner and the application." >&2
  exit 1
fi

# The API must connect before the migrator creates its first table.
psql -X --set=ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv app_password POSTGRES_APP_PASSWORD
BEGIN;
SET LOCAL statement_timeout = '60s';
CREATE ROLE outhey_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
CREATE ROLE outhey_analytics_ro NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
CREATE ROLE outhey_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE
  IN ROLE outhey_app PASSWORD :'app_password';
DO $$
BEGIN
  IF NOT EXISTS (
      SELECT 1 FROM pg_roles
      WHERE rolname = 'outhey_runtime' AND rolcanlogin AND NOT rolsuper AND NOT rolbypassrls
        AND pg_has_role('outhey_runtime', 'outhey_app', 'USAGE')
  ) THEN
    RAISE EXCEPTION 'The application role does not enforce workspace access.';
  END IF;
END
$$;
COMMIT;
SQL
