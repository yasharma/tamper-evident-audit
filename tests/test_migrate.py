"""Tests for migration discovery and the migrate CLI (no database needed)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from tamper_evident_audit import MigrationError
from tamper_evident_audit.migrate import Migration, _check_history, load_migrations, main


def test_packaged_migrations_load_in_order() -> None:
    migrations = load_migrations()
    assert [m.version for m in migrations] == list(range(1, len(migrations) + 1))
    assert migrations[0].name == "audit_log"
    assert "CREATE TABLE audit_events" in migrations[0].sql


def test_checksum_is_sha256_of_text() -> None:
    migration = Migration(1, "x", "SELECT 1;\n")
    assert migration.checksum == hashlib.sha256(b"SELECT 1;\n").hexdigest()


def test_load_from_directory_ignores_other_files(tmp_path: Path) -> None:
    (tmp_path / "0002_second.sql").write_text("SELECT 2;", encoding="utf-8")
    (tmp_path / "0001_first.sql").write_text("SELECT 1;", encoding="utf-8")
    (tmp_path / "README.md").write_text("notes", encoding="utf-8")
    migrations = load_migrations(tmp_path)
    assert [(m.version, m.name, m.sql) for m in migrations] == [
        (1, "first", "SELECT 1;"),
        (2, "second", "SELECT 2;"),
    ]


@pytest.mark.parametrize("filename", ["1_short.sql", "0001-dash.sql", "0001_Upper.sql"])
def test_bad_file_name_is_rejected(tmp_path: Path, filename: str) -> None:
    (tmp_path / filename).write_text("SELECT 1;", encoding="utf-8")
    with pytest.raises(MigrationError, match="bad migration file name"):
        load_migrations(tmp_path)


@pytest.mark.parametrize(
    "names",
    [["0002_b.sql"], ["0001_a.sql", "0003_c.sql"], ["0001_a.sql", "0001_b.sql"]],
)
def test_versions_must_be_contiguous_from_one(tmp_path: Path, names: list[str]) -> None:
    for name in names:
        (tmp_path / name).write_text("SELECT 1;", encoding="utf-8")
    with pytest.raises(MigrationError, match="must run 1, 2, 3"):
        load_migrations(tmp_path)


def test_history_check_accepts_matching_prefix() -> None:
    known = [Migration(1, "a", "A"), Migration(2, "b", "B")]
    _check_history({1: ("a", known[0].checksum)}, known)
    _check_history({}, known)


def test_history_check_rejects_edited_migration() -> None:
    known = [Migration(1, "a", "A")]
    with pytest.raises(MigrationError, match="changed after it was applied"):
        _check_history({1: ("a", "0" * 64)}, known)


def test_history_check_rejects_unknown_migration() -> None:
    known = [Migration(1, "a", "A")]
    with pytest.raises(MigrationError, match="does not know"):
        _check_history({1: ("a", known[0].checksum), 2: ("b", "f" * 64)}, known)


def test_cli_requires_a_database(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2
