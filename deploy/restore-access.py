#!/usr/bin/env python3
"""Restore access after importing a Dokploy archive that omits PostgreSQL grants.

Run this before starting the API. Use the source revision that made the archive.
Set PGHOST and PGUSER for the restored cluster, then run
python3 deploy/restore-access.py DATABASE as the database owner. Initialize the
roles first. The owner needs permission to create a temporary database.
"""

import argparse
import hashlib
import re
import secrets
import subprocess
import tempfile
from pathlib import Path

MIGRATIONS = Path(__file__).resolve().parents[1] / "backend" / "migrations"
PSQL = ["psql", "-XqAtw", "-v", "ON_ERROR_STOP=1"]


def run(*args, data=None):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, check=True).stdout


def query(db, sql):
    return run(*PSQL, "-d", db, "-c", "SET statement_timeout = '60s'; " + sql).decode()


def verify_source(db):
    metadata = query(
        db,
        "SELECT version, encode(checksum, 'hex') FROM public._sqlx_migrations "
        "WHERE success ORDER BY version",
    )
    files = sorted(MIGRATIONS.glob("*.sql"))
    expected = [
        f"{int(path.name.split('_')[0])}|{hashlib.sha384(path.read_bytes()).hexdigest()}"
        for path in files
    ]
    if not files or metadata.splitlines() != expected:
        raise SystemExit(
            "Use the source revision that matches the restored migrations."
        )
    if (
        query(
            db, "SELECT has_table_privilege('outhey_app', 'public.workspace', 'SELECT')"
        ).strip()
        == "t"
    ):
        raise SystemExit(
            "The application role already has access. Use a fresh restore."
        )
    return files


def grants(reference, db, folder):
    # The reference has no customer data. Ask PostgreSQL for the precise
    # function, column, table and schema permissions set by the migrations.
    archive = folder / "schema.dump"
    run("pg_dump", "-w", "-Fc", "--schema-only", "-f", archive, reference)
    relations = set(
        query(
            db,
            "SELECT relname FROM pg_class WHERE relnamespace = 'public'::regnamespace",
        ).splitlines()
    )
    entries = []
    for line in run("pg_restore", "-l", archive).decode().splitlines():
        if " ACL " not in line:
            continue
        # Each migration creates partitions relative to its execution date.
        # A restore can predate a partition in the reference database.
        partition = re.search(r" ACL public TABLE (\w+_p\d+) ", line)
        if partition and partition[1] not in relations:
            continue
        entries.append(line)
    selected = folder / "grants.list"
    selected.write_text("\n".join(entries) + "\n")
    return run("pg_restore", "-L", selected, "-f", "-", archive)


CHECK = b"""
DO $$
BEGIN
    IF NOT has_table_privilege('outhey_runtime', 'public.workspace', 'SELECT')
       OR has_table_privilege('outhey_runtime', 'public._sqlx_migrations', 'INSERT')
       OR has_column_privilege('outhey_runtime', 'public.partition_registry', 'reloptions', 'UPDATE')
       OR has_schema_privilege('outhey_runtime', 'public', 'CREATE')
       OR NOT has_function_privilege('outhey_runtime', 'public.tp_maintain_partitions(timestamptz)', 'EXECUTE')
       OR has_function_privilege('outhey_analytics_ro', 'public.tp_maintain_partitions(timestamptz)', 'EXECUTE') THEN
        RAISE EXCEPTION 'Check the database roles and the source revision before starting the API.';
    END IF;
END
$$;
"""


def restore(db):
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]{0,62}", db):
        raise SystemExit(
            "Give the database name only. Use PGHOST and PGUSER for the connection."
        )
    files = verify_source(db)
    reference = "outhey_access_" + secrets.token_hex(8)
    run("createdb", "-w", "-T", "template0", reference)
    try:
        for migration in files:
            run(*PSQL, "-d", reference, "-1", "-f", migration)
        # The first worker pass creates partitions beyond the migration set.
        failures = query(
            reference,
            "SELECT count(*) FROM public.tp_maintain_partitions() WHERE action = 'failed'",
        )
        if int(failures):
            raise SystemExit("Check partition creation in the reference database.")
        with tempfile.TemporaryDirectory() as folder:
            sql = grants(reference, db, Path(folder))
        run(*PSQL, "-d", db, "-1", "-f", "-", data=sql + CHECK)
    finally:
        run("dropdb", "-w", reference)
    print("Restored and checked the application permissions.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database")
    restore(parser.parse_args().database)
