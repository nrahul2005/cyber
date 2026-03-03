from sqlalchemy import text

from backend.app.db.session import engine


def _column_names(table_name: str) -> set[str]:
    with engine.connect() as conn:
        rows = conn.execute(text(f"PRAGMA table_info({table_name})")).fetchall()
    return {row[1] for row in rows}


def _add_column_if_missing(table_name: str, column_name: str, ddl: str) -> None:
    cols = _column_names(table_name)
    if column_name in cols:
        return
    with engine.begin() as conn:
        conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {ddl}"))


def run_migrations() -> None:
    # SQLite-safe additive migrations for existing local databases.
    _add_column_if_missing("users", "failed_login_count", "failed_login_count INTEGER NOT NULL DEFAULT 0")
    _add_column_if_missing("users", "last_failed_login_at", "last_failed_login_at DATETIME")
    _add_column_if_missing("users", "locked_until", "locked_until DATETIME")

