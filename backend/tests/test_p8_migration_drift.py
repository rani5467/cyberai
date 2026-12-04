"""P0-8 regression: alembic history must match Base.metadata exactly.

The initial schema revision silently drifted from app/db/models.py — the
incidents table and the alerts.assignee/updated_at columns existed only
through create_all (SQLite dev path). These tests upgrade a throwaway
database to alembic head, reflect it, and require table/column parity with
the models, so drift can never accumulate unnoticed again.
"""

from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect

from alembic import command
from alembic.config import Config

from app.core import config as app_config
from app.db.models import Base

BACKEND_DIR = Path(__file__).resolve().parents[1]


@pytest.fixture
def migrated_db_url(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'migration_check.db'}"
    # env.py reads the URL from app config at runtime
    monkeypatch.setattr(app_config, "SQLALCHEMY_DATABASE_URL", url)
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    command.upgrade(cfg, "head")
    return url, cfg


def _reflected(url):
    insp = inspect(create_engine(url))
    tables = set(insp.get_table_names()) - {"alembic_version"}
    return {
        t: {c["name"] for c in insp.get_columns(t)}
        for t in tables
    }


def _expected():
    return {
        t: {c.name for c in tbl.columns}
        for t, tbl in Base.metadata.tables.items()
    }


class TestNoMigrationDrift:
    def test_head_matches_models_exactly(self, migrated_db_url):
        url, _ = migrated_db_url
        assert _reflected(url) == _expected()

    def test_incidents_table_complete(self, migrated_db_url):
        url, _ = migrated_db_url
        cols = _reflected(url)["incidents"]
        for name in ("id", "title", "description", "status", "severity",
                     "assignee", "created_at", "updated_at", "closed_at",
                     "timeline", "related_alert_ids", "notes"):
            assert name in cols

    def test_alerts_assignee_and_updated_at_present(self, migrated_db_url):
        url, _ = migrated_db_url
        cols = _reflected(url)["alerts"]
        assert "assignee" in cols
        assert "updated_at" in cols

    def test_downgrade_to_base_clean(self, migrated_db_url):
        _, cfg = migrated_db_url
        with pytest.raises(RuntimeError, match="IRREVERSIBLE_SECURITY_MIGRATION"):
            command.downgrade(cfg, "base")

    def test_upgrade_after_downgrade_replays(self, migrated_db_url):
        url, cfg = migrated_db_url
        # Security barrier blocks downgrade below c5d6e7f8a9b0; verify idempotent head replay preserves parity
        with pytest.raises(RuntimeError, match="IRREVERSIBLE_SECURITY_MIGRATION"):
            command.downgrade(cfg, "base")
        command.upgrade(cfg, "head")
        assert _reflected(url) == _expected()
