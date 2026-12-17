"""One-time, verified MySQL -> PostgreSQL data migration for the ISTE portal.

Usage (from the project root, with the venv active):

    python migrate_mysql_to_postgres.py            # migrate into an empty target
    python migrate_mysql_to_postgres.py --force    # truncate target and try again

Credentials are read from .env (gitignored). No secrets are stored in this file:

    mysql_host, mysql_port, mysql_user, mysql_password, mysql_db   # source
    pg_host, pg_port, pg_user, pg_password, pg_db, pg_sslmode      # target
    stud_pwd                                                       # new role password

The script copies every row, re-creates the least-privilege `stud` role with the
same grants it had on MySQL, and verifies row counts plus a content fingerprint
for every table before reporting success.
"""

import argparse
import hashlib
import json
import os
from datetime import date, datetime
from decimal import Decimal

import psycopg2
import pymysql
from dotenv import load_dotenv
from psycopg2 import sql as pgsql
from psycopg2.extras import Json

load_dotenv()

# Insert order respects foreign keys.
TABLES = [
    "users",
    "questions",
    "assessments",
    "assessment_questions",
    "student_submissions",
    "user_devices",
    "sent_notifications",
    "push_queue",
    "student_messages",
]

JSON_COLUMNS = {
    "users": {"details"},
    "questions": {"answer", "option_images"},
    "assessments": {"reminders"},
    "student_submissions": {"detailed_log"},
}

IDENTITY_TABLES = {
    "questions": "id",
    "assessments": "id",
    "user_devices": "id",
    "push_queue": "id",
    "student_messages": "id",
}


def _env_int(name, default):
    return int(os.environ.get(name, default))


def mysql_connection():
    return pymysql.connect(
        host=os.environ["mysql_host"],
        port=_env_int("mysql_port", 3306),
        user=os.environ["mysql_user"],
        password=os.environ["mysql_password"],
        database=os.environ["mysql_db"],
        charset="utf8mb4",
    )


def pg_connection():
    return psycopg2.connect(
        host=os.environ["pg_host"],
        port=_env_int("pg_port", 5432),
        user=os.environ["pg_user"],
        password=os.environ["pg_password"],
        dbname=os.environ["pg_db"],
        sslmode=os.environ.get("pg_sslmode", "require"),
    )


def _clean_json(value):
    """jsonb normalises -0.0 to 0.0; make both sides compare equal."""
    if isinstance(value, dict):
        return {k: _clean_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean_json(v) for v in value]
    if isinstance(value, float) and value == 0.0:
        return 0.0
    return value


def _normalise(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, (dict, list)):
        return json.dumps(_clean_json(value), sort_keys=True, separators=(",", ":"))
    if isinstance(value, float) and value == 0.0:
        return 0.0
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


def _fingerprint(rows):
    # SELECT without ORDER BY has no guaranteed order, so compare canonically.
    canonical = sorted(
        tuple(repr(_normalise(value)) for value in row) for row in rows
    )
    digest = hashlib.sha256()
    for row in canonical:
        for value in row:
            digest.update(value.encode("utf-8"))
            digest.update(b"\x1f")
        digest.update(b"\x1e")
    return digest.hexdigest()


def _adapt_row(row, columns, json_columns):
    """Wrap JSON values so psycopg2 sends them as jsonb rather than plain text."""
    return tuple(
        Json(value) if (col in json_columns and value is not None) else value
        for col, value in zip(columns, row)
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true",
                        help="Truncate target tables before copying (for retries).")
    args = parser.parse_args()

    mconn = mysql_connection()
    pconn = pg_connection()
    pconn.autocommit = False

    try:
        mcur = mconn.cursor()
        pcur = pconn.cursor()

        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql"),
                  encoding="utf-8") as fh:
            schema_sql = fh.read()

        pcur.execute("""
            SELECT COUNT(*) FROM information_schema.tables
            WHERE table_schema = 'public' AND table_name = ANY(%s)
        """, (TABLES,))
        existing_tables = pcur.fetchone()[0]

        if existing_tables and not args.force:
            raise SystemExit(
                "Target already contains ISTE tables. Re-run with --force to truncate "
                "and copy again (this discards the target data, not the source)."
            )

        if existing_tables:
            print("Truncating target tables (--force)...")
            for table in reversed(TABLES):
                pcur.execute(pgsql.SQL("TRUNCATE TABLE {} RESTART IDENTITY CASCADE")
                             .format(pgsql.Identifier(table)))

        # Apply the translated schema only when there is nothing to truncate.
        if not existing_tables:
            pcur.execute(schema_sql)
            print("Applied PostgreSQL schema from schema.sql")

        fingerprints = {}
        source_rows = {}
        for table in TABLES:
            mcur.execute(f"SELECT * FROM `{table}`")
            columns = [d[0] for d in mcur.description]
            rows = mcur.fetchall()

            json_cols = JSON_COLUMNS.get(table, set())
            converted = []
            for row in rows:
                values = list(row)
                for idx, col in enumerate(columns):
                    if col in json_cols and isinstance(values[idx], str):
                        values[idx] = json.loads(values[idx])
                converted.append(tuple(values))

            fingerprints[table] = _fingerprint(converted)
            source_rows[table] = (columns, converted)

            cols_sql = ", ".join(f'"{c}"' for c in columns)
            placeholders = ", ".join(["%s"] * len(columns))
            adapted = [_adapt_row(row, columns, json_cols) for row in converted]
            pcur.executemany(f"INSERT INTO {table} ({cols_sql}) VALUES ({placeholders})", adapted)
            print(f"  {table}: copied {len(rows)} rows")

            if table in IDENTITY_TABLES:
                col = IDENTITY_TABLES[table]
                pcur.execute(
                    pgsql.SQL(
                        "SELECT setval(pg_get_serial_sequence({qualified}, {col_lit}), "
                        "COALESCE((SELECT MAX({col_id}) FROM {schema}.{table}), 1))"
                    ).format(
                        qualified=pgsql.Literal(f"public.{table}"),
                        col_lit=pgsql.Literal(col),
                        col_id=pgsql.Identifier(col),
                        schema=pgsql.Identifier("public"),
                        table=pgsql.Identifier(table),
                    )
                )

        # Recreate the least-privilege student role with the exact MySQL grants.
        stud_pwd = os.environ["stud_pwd"]
        pcur.execute("SELECT 1 FROM pg_roles WHERE rolname = 'stud'")
        if pcur.fetchone():
            pcur.execute(pgsql.SQL("ALTER ROLE stud LOGIN PASSWORD {}")
                         .format(pgsql.Literal(stud_pwd)))
        else:
            pcur.execute(pgsql.SQL("CREATE ROLE stud LOGIN PASSWORD {}")
                         .format(pgsql.Literal(stud_pwd)))
        pcur.execute("GRANT USAGE ON SCHEMA public TO stud")
        pcur.execute("GRANT SELECT ON assessment_questions, assessments, "
                     "questions, student_messages TO stud")
        pcur.execute("GRANT SELECT, INSERT ON sent_notifications TO stud")
        pcur.execute("GRANT SELECT, INSERT, UPDATE ON student_submissions, "
                     "user_devices, users TO stud")
        pcur.execute("GRANT USAGE ON SEQUENCE user_devices_id_seq TO stud")
        print("Created/updated role 'stud' with least-privilege grants")

        # Verify: counts and content must match exactly.
        ok = True
        for table in TABLES:
            cols, _ = source_rows[table]
            source_cols = ", ".join(f'"{c}"' for c in cols)
            pcur.execute(f"SELECT {source_cols} FROM {table}")
            pg_rows = pcur.fetchall()
            pg_fp = _fingerprint(pg_rows)
            mcur.execute(f"SELECT COUNT(*) FROM `{table}`")
            mysql_count = mcur.fetchone()[0]
            match = (len(pg_rows) == mysql_count and pg_fp == fingerprints[table])
            print(f"  verify {table}: MySQL={mysql_count} PG={len(pg_rows)} "
                  f"fingerprint={'MATCH' if match else 'MISMATCH'}")
            if not match:
                cols, src = source_rows[table]
                a = sorted(tuple(repr(_normalise(v)) for v in r) for r in src)
                b = sorted(tuple(repr(_normalise(v)) for v in r) for r in pg_rows)
                for i, (x, y) in enumerate(zip(a, b)):
                    if x != y:
                        print(f"    first differing row #{i}:")
                        print(f"      MySQL: {dict(zip(cols, x))}")
                        print(f"      PG:    {dict(zip(cols, y))}")
                        break
            ok = ok and match

        if not ok:
            pconn.rollback()
            raise SystemExit("Verification failed; PostgreSQL changes rolled back.")
        pconn.commit()
        print("Migration complete — all tables verified, no data loss.")
    finally:
        mconn.close()
        pconn.close()


if __name__ == "__main__":
    main()
