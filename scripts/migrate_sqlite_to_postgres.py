import os
import sqlite3
import asyncio
import sys
from pathlib import Path
from datetime import datetime

from dotenv import load_dotenv
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

# Load local environment
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
load_dotenv(ROOT / ".env")

SQLITE_PATH = ROOT / "deepsecure.db"
raw_url = os.getenv("POSTGRES_DATABASE_URL")

if not raw_url or "your_neon_connection_string" in raw_url:
    raise RuntimeError("Configure POSTGRES_DATABASE_URL in .env")

# Import all models so SQLAlchemy registers their tables
from app.core.database import Base
from app.models.user import User
from app.models.scan import Scan
from app.models.vulnerability import Vulnerability
from app.models.login_security import LoginSecurityState

from sqlalchemy.engine import make_url

url = make_url(raw_url)

if url.drivername == "postgresql":
    url = url.set(drivername="postgresql+asyncpg")

url = url.difference_update_query(["sslmode", "channel_binding"])

TABLE_ORDER = [
    "users",
    "login_security_state",
    "scans",
    "vulnerabilities",
]


def read_sqlite_data():
    if not SQLITE_PATH.exists():
        raise FileNotFoundError(f"SQLite database not found: {SQLITE_PATH}")

    db = sqlite3.connect(f"file:{SQLITE_PATH}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row

    data = {}

    try:
        for table_name in TABLE_ORDER:
            rows = db.execute(
                f'SELECT * FROM "{table_name}"'
            ).fetchall()

            data[table_name] = [dict(row) for row in rows]

        # Convert SQLite datetime strings to Python datetime objects
        for row in data["login_security_state"]:
            value = row["locked_until"]
            if value:
                row["locked_until"] = datetime.fromisoformat(
                    value.replace("Z", "+00:00")
                )

    finally:
        db.close()

    return data


async def migrate():
    data = read_sqlite_data()

    print("===== SQLITE SOURCE COUNTS =====")
    for table_name in TABLE_ORDER:
        print(f"{table_name}: {len(data[table_name])}")

    engine = create_async_engine(
        url,
        echo=False,
        connect_args={"ssl": "require"},
    )

    try:
        async with engine.begin() as conn:
            # Create tables from the application's actual SQLAlchemy models
            await conn.run_sync(Base.metadata.create_all)

            # Ensure every expected table exists in model metadata
            for table_name in TABLE_ORDER:
                if table_name not in Base.metadata.tables:
                    raise RuntimeError(
                        f"Model metadata missing table: {table_name}"
                    )

            # Verify target tables are empty
            for table_name in TABLE_ORDER:
                count = await conn.scalar(
                    text(f'SELECT COUNT(*) FROM "{table_name}"')
                )
                if count != 0:
                    raise RuntimeError(
                        f"Target table {table_name} is not empty. "
                        "Migration aborted."
                    )

            # Verify source and destination column names match
            for table_name in TABLE_ORDER:
                table = Base.metadata.tables[table_name]
                model_columns = set(table.columns.keys())
                source_columns = set(data[table_name][0].keys()) if data[table_name] else {
                    row[1] for row in sqlite3.connect(
                        f"file:{SQLITE_PATH}?mode=ro", uri=True
                    ).execute(f'PRAGMA table_info("{table_name}")')
                }

                if model_columns != source_columns:
                    raise RuntimeError(
                        f"Column mismatch in {table_name}. "
                        f"SQLite: {source_columns}; "
                        f"Models: {model_columns}"
                    )

            # Insert in foreign-key dependency order
            for table_name in TABLE_ORDER:
                rows = data[table_name]

                if rows:
                    table = Base.metadata.tables[table_name]
                    await conn.execute(table.insert(), rows)

                print(
                    f"Inserted {len(rows)} records into {table_name}"
                )

            # Synchronize PostgreSQL auto-generated ID sequences
            for table_name in TABLE_ORDER:
                await conn.execute(
                    text("""
                        SELECT setval(
                            pg_get_serial_sequence(:table_name, 'id'),
                            COALESCE(MAX(id), 1),
                            MAX(id) IS NOT NULL
                        )
                        FROM """ + f'"{table_name}"'
                    ),
                    {"table_name": table_name},
                )

            # Verify destination record counts
            print("\n===== POSTGRESQL VALIDATION =====")

            for table_name in TABLE_ORDER:
                actual = await conn.scalar(
                    text(f'SELECT COUNT(*) FROM "{table_name}"')
                )
                expected = len(data[table_name])

                print(
                    f"{table_name}: {actual} / {expected}"
                )

                if actual != expected:
                    raise RuntimeError(
                        f"Record count mismatch in {table_name}"
                    )

        print("\nMIGRATION SUCCESSFUL!")
        print("Original SQLite database remains unchanged.")

    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(migrate())
