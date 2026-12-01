"""PostgreSQL database connection helpers using psycopg (v3)."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterator

from src.config import SentinelConfig


def connect_db(config: SentinelConfig) -> Any:
    """Open a PostgreSQL connection configured for UTC session timestamps."""
    try:
        import psycopg
    except ImportError as exc:
        raise RuntimeError(
            "PostgreSQL driver 'psycopg[binary]' is not installed. "
            "Install it with: pip install -r requirements.txt"
        ) from exc

    return psycopg.connect(
        host=config.db_host,
        port=config.db_port,
        dbname=config.db_name,
        user=config.db_user,
        password=config.db_password,
        sslmode=config.db_sslmode,
        connect_timeout=config.db_connect_timeout,
        options="-c timezone=UTC",
    )


@contextmanager
def db_connection(config: SentinelConfig) -> Iterator[Any]:
    """Context manager that opens a DB connection and guarantees cleanup."""
    conn = connect_db(config)
    try:
        yield conn
    finally:
        conn.close()
