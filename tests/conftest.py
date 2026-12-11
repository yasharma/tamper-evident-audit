"""Shared fixtures.

PostgreSQL tests run only when ``TEA_TEST_DATABASE_URL`` points at a database the tests
may create and drop schemas in, e.g.
``TEA_TEST_DATABASE_URL=postgresql://postgres:postgres@localhost:5432/postgres``.
Each test gets its own freshly migrated schema, dropped afterwards.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from typing import Any

import pytest

from tamper_evident_audit.migrate import apply_migrations

DATABASE_URL_ENV = "TEA_TEST_DATABASE_URL"


@pytest.fixture
def pg_url() -> str:
    """Connection string of the test server; skips the test if none is configured."""
    url = os.environ.get(DATABASE_URL_ENV)
    if not url:
        pytest.skip(f"set {DATABASE_URL_ENV} to run PostgreSQL tests")
    pytest.importorskip("psycopg")
    return url


@pytest.fixture
def pg_schema(pg_url: str) -> Iterator[str]:
    """Name of a new, empty schema; dropped (with everything in it) after the test."""
    import psycopg

    name = f"tea_test_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(pg_url, autocommit=True) as admin:
        admin.execute(f'CREATE SCHEMA "{name}"'.encode())
        try:
            yield name
        finally:
            admin.execute(f'DROP SCHEMA "{name}" CASCADE'.encode())


@pytest.fixture
def connect(pg_url: str, pg_schema: str) -> Iterator[Any]:
    """Factory for autocommit connections whose search_path is the test schema."""
    import psycopg

    opened: list[psycopg.Connection[Any]] = []

    def factory() -> psycopg.Connection[Any]:
        conn = psycopg.connect(pg_url, autocommit=True, options=f"-c search_path={pg_schema}")
        opened.append(conn)
        return conn

    try:
        yield factory
    finally:
        for conn in opened:
            conn.close()


@pytest.fixture
def raw_db(connect: Any) -> Any:
    """A connection to an empty test schema (no migrations applied)."""
    return connect()


@pytest.fixture
def db(raw_db: Any) -> Any:
    """A connection to a test schema with all migrations applied."""
    apply_migrations(raw_db)
    return raw_db
