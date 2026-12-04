"""Phase 3B.1.5.2: Production Migration Governance, Alembic Bypass Prevention & Disaster Recovery Hardening.

Verifies:
1. Authoritative legacy tenant identifiers across models, migrations, and database.
2. Fail-closed production migration policy rejecting 'stamp', 'stamp --purge', and 'downgrade' via CLI and programmatic APIs.
3. Policy permits 'upgrade head' and forward migrations across all environments (including production).
4. Development and test environments retain the ability to test historical migrations when AEGISCORE_ENV is set to 'test' or 'development'.
5. Alembic '-x db_url=...' CLI target resolution correctly isolates staging database migrations without touching live database.
6. Production deployment entrypoint (scripts/production_migrate.py) enforcement.
7. Atomic SQLite disaster recovery with same-filesystem staging, POSIX rename(2), and WAL/SHM cleanup.
8. Disposable PostgreSQL 18.3 cluster verification of forward migration and policy enforcement.
"""
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from app.db import models

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
ALEMBIC_INI = BACKEND_DIR / "alembic.ini"
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
from db_backup import DatabaseBackupManager, scrub_sensitive_url


def get_alembic_config(db_url: str) -> Config:
    cfg = Config(str(ALEMBIC_INI))
    cfg.set_main_option("sqlalchemy.url", db_url)
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    return cfg


def test_authoritative_legacy_identifiers_and_models():
    """Verify that authoritative legacy UUIDv4 constants match in models and live database."""
    expected_org_id = "00000000-0000-4000-8000-000000000001"
    expected_ws_id = "00000000-0000-4000-8000-000000000002"

    assert models.LEGACY_ORG_ID == expected_org_id
    assert models.LEGACY_WS_ID == expected_ws_id

    # Verify against an isolated upgraded SQLite database
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        command.upgrade(get_alembic_config(f"sqlite:///{tmp.name}"), "head")
        conn = sqlite3.connect(tmp.name)
        try:
            org = conn.execute("SELECT id, slug FROM organizations WHERE id = ?", (expected_org_id,)).fetchone()
            assert org is not None
            assert org[0] == expected_org_id
            assert org[1] == "default"

            ws = conn.execute("SELECT id, organization_id, slug FROM workspaces WHERE id = ?", (expected_ws_id,)).fetchone()
            assert ws is not None
            assert ws[0] == expected_ws_id
            assert ws[1] == expected_org_id
            assert ws[2] == "default"

            # Verify Alembic version at head c5d6e7f8a9b0
            ver = conn.execute("SELECT version_num FROM alembic_version").fetchone()[0]
            assert ver == "c5d6e7f8a9b0"

            # Verify immutability trigger exists
            trg = conn.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND name='trg_workspace_immutable_org'").fetchone()
            assert trg is not None
        finally:
            conn.close()


def test_policy_rejects_stamp_cli_fail_closed_when_env_unset():
    """Verify that 'alembic stamp' is rejected with exit code != 0 when AEGISCORE_ENV is unset."""
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        env = os.environ.copy()
        if "AEGISCORE_ENV" in env:
            del env["AEGISCORE_ENV"]

        cmd = [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI), "-x", f"db_url=sqlite:///{tmp.name}", "stamp", "head"]
        res = subprocess.run(cmd, cwd=str(BACKEND_DIR), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        assert res.returncode != 0
        err_output = res.stderr + res.stdout
        assert "PRODUCTION MIGRATION POLICY VIOLATION" in err_output
        assert "not set (fail-closed to production policy)" in err_output


def test_policy_rejects_stamp_purge_cli_when_production():
    """Verify that 'alembic stamp --purge' is rejected in production mode."""
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        env = os.environ.copy()
        env["AEGISCORE_ENV"] = "production"

        cmd = [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI), "-x", f"db_url=sqlite:///{tmp.name}", "stamp", "--purge", "head"]
        res = subprocess.run(cmd, cwd=str(BACKEND_DIR), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        assert res.returncode != 0
        err_output = res.stderr + res.stdout
        assert "PRODUCTION MIGRATION POLICY VIOLATION" in err_output
        assert "stamp --purge" in err_output


def test_policy_rejects_downgrade_cli_when_production():
    """Verify that 'alembic downgrade' is rejected in production mode."""
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        env = os.environ.copy()
        env["AEGISCORE_ENV"] = "production"

        cmd = [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI), "-x", f"db_url=sqlite:///{tmp.name}", "downgrade", "-1"]
        res = subprocess.run(cmd, cwd=str(BACKEND_DIR), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        assert res.returncode != 0
        err_output = res.stderr + res.stdout
        assert "PRODUCTION MIGRATION POLICY VIOLATION" in err_output
        assert "downgrade" in err_output


def test_policy_rejects_programmatic_stamp_and_downgrade():
    """Verify programmatic command.stamp() and command.downgrade() are rejected when AEGISCORE_ENV=production."""
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        cfg = get_alembic_config(f"sqlite:///{tmp.name}")

        orig_env = os.environ.get("AEGISCORE_ENV")
        try:
            os.environ["AEGISCORE_ENV"] = "production"

            # 1. Programmatic stamp
            with pytest.raises(RuntimeError, match="PRODUCTION MIGRATION POLICY VIOLATION"):
                command.stamp(cfg, "b4c5d6e7f8a9")

            # 2. Programmatic stamp with purge
            with pytest.raises(RuntimeError, match="PRODUCTION MIGRATION POLICY VIOLATION"):
                command.stamp(cfg, "b4c5d6e7f8a9", purge=True)

            # 3. Programmatic downgrade
            with pytest.raises(RuntimeError, match="PRODUCTION MIGRATION POLICY VIOLATION"):
                command.downgrade(cfg, "-1")
        finally:
            if orig_env is not None:
                os.environ["AEGISCORE_ENV"] = orig_env
            else:
                os.environ.pop("AEGISCORE_ENV", None)


def test_policy_permits_upgrade_in_production():
    """Verify that 'alembic upgrade head' is allowed and succeeds in production mode."""
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        env = os.environ.copy()
        env["AEGISCORE_ENV"] = "production"

        cmd = [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI), "-x", f"db_url=sqlite:///{tmp.name}", "upgrade", "head"]
        res = subprocess.run(cmd, cwd=str(BACKEND_DIR), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        assert res.returncode == 0, f"Upgrade failed: {res.stderr}\n{res.stdout}"

        # Verify database is at head c5d6e7f8a9b0
        conn = sqlite3.connect(tmp.name)
        try:
            ver = conn.execute("SELECT version_num FROM alembic_version").fetchone()[0]
            assert ver == "c5d6e7f8a9b0"

            # Verify immutability trigger was created
            trg = conn.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND name='trg_workspace_immutable_org'").fetchone()
            assert trg is not None
        finally:
            conn.close()


def test_policy_permits_historical_testing_in_test_env():
    """Verify that development/test environments retain the ability to test historical migrations."""
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        env = os.environ.copy()
        env["AEGISCORE_ENV"] = "test"

        # 1. Upgrade to initial schema
        cmd_up = [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI), "-x", f"db_url=sqlite:///{tmp.name}", "upgrade", "2b12046a75a4"]
        res_up = subprocess.run(cmd_up, cwd=str(BACKEND_DIR), env=env, check=True)
        assert res_up.returncode == 0

        # 2. Stamp to a1f9c3d24b17
        cmd_stamp = [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI), "-x", f"db_url=sqlite:///{tmp.name}", "stamp", "a1f9c3d24b17"]
        res_stamp = subprocess.run(cmd_stamp, cwd=str(BACKEND_DIR), env=env, check=True)
        assert res_stamp.returncode == 0

        conn = sqlite3.connect(tmp.name)
        try:
            ver = conn.execute("SELECT version_num FROM alembic_version").fetchone()[0]
            assert ver == "a1f9c3d24b17"
        finally:
            conn.close()


def test_alembic_x_db_url_override_targets_staging_database():
    """Verify that -x db_url=... directs migrations strictly to the specified staging database."""
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        env = os.environ.copy()
        env["AEGISCORE_ENV"] = "test"

        cmd = [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI), "-x", f"db_url=sqlite:///{tmp.name}", "upgrade", "2b12046a75a4"]
        res = subprocess.run(cmd, cwd=str(BACKEND_DIR), env=env, check=True)
        assert res.returncode == 0

        # Verify staging DB received tables
        conn = sqlite3.connect(tmp.name)
        try:
            tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            assert "alembic_version" in tables
            assert "users" in tables
            assert "audit_log" in tables
        finally:
            conn.close()


def test_production_migrate_cli_runner():
    """Verify scripts/production_migrate.py enforces forward-only commands and rejects rollbacks."""
    prod_script = SCRIPTS_DIR / "production_migrate.py"
    assert prod_script.exists()

    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        # 1. Downgrade rejected with exit code 1
        res_down = subprocess.run([sys.executable, str(prod_script), "--db-url", f"sqlite:///{tmp.name}", "downgrade"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert res_down.returncode == 1
        assert "PROHIBITED" in res_down.stdout

        # 2. Stamp rejected with exit code 1
        res_stamp = subprocess.run([sys.executable, str(prod_script), "--db-url", f"sqlite:///{tmp.name}", "stamp"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert res_stamp.returncode == 1
        assert "PROHIBITED" in res_stamp.stdout

        # 3. Status succeeds with exit code 0
        res_status = subprocess.run([sys.executable, str(prod_script), "status"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert res_status.returncode == 0
        assert "c5d6e7f8a9b0" in res_status.stdout

        # 4. Upgrade forward succeeds
        res_up = subprocess.run([sys.executable, str(prod_script), "--db-url", f"sqlite:///{tmp.name}", "upgrade", "head"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert res_up.returncode == 0
        assert "Migration applied successfully" in res_up.stdout

        # 5. Current succeeds with exit code 0 when inspecting upgraded isolated database
        res_curr = subprocess.run([sys.executable, str(prod_script), "--db-url", f"sqlite:///{tmp.name}", "current"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert res_curr.returncode == 0
        assert "c5d6e7f8a9b0" in res_curr.stdout


def test_atomic_sqlite_disaster_recovery():
    """Verify DatabaseBackupManager atomic restoration with same-filesystem staging and WAL cleanup."""
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        live_db = tdp / "cyberai_test.db"
        backup_dir = tdp / "backups"

        # Create initial database with test table and data
        conn = sqlite3.connect(str(live_db))
        conn.execute("CREATE TABLE test_data (id INTEGER PRIMARY KEY, msg TEXT);")
        conn.execute("INSERT INTO test_data (msg) VALUES ('original_data');")
        conn.commit()
        conn.close()

        # Create backup
        mgr = DatabaseBackupManager(db_url=f"sqlite:///{live_db}", backup_dir=str(backup_dir))
        arch, chk, sha = mgr.create_backup(label="disaster_recovery_test")
        assert mgr.verify_backup(arch)

        # Mutate database (simulate catastrophic failure or corruption)
        conn = sqlite3.connect(str(live_db))
        conn.execute("UPDATE test_data SET msg = 'corrupted_state';")
        conn.commit()
        conn.close()

        # Create simulated stale WAL and SHM sidecars
        wal_file = tdp / "cyberai_test.db-wal"
        shm_file = tdp / "cyberai_test.db-shm"
        wal_file.write_text("stale_wal_data")
        shm_file.write_text("stale_shm_data")
        assert wal_file.exists()
        assert shm_file.exists()

        # Execute atomic restoration
        mgr.restore_backup(arch, target_db_url=f"sqlite:///{live_db}", force=True, atomic=True)

        # Verify sidecars were unlinked
        assert not wal_file.exists(), "Stale WAL file was not cleaned up during atomic restore!"
        assert not shm_file.exists(), "Stale SHM file was not cleaned up during atomic restore!"

        # Verify database content was restored cleanly
        conn = sqlite3.connect(str(live_db))
        row = conn.execute("SELECT msg FROM test_data WHERE id = 1;").fetchone()
        conn.close()
        assert row is not None
        assert row[0] == "original_data"


def test_postgresql_18_production_migration_policy():
    """Verify forward migration and policy rejection on PostgreSQL 18.3 disposable cluster."""
    pg_ctl_bin = "/usr/lib/postgresql/18/bin/pg_ctl"
    initdb_bin = "/usr/lib/postgresql/18/bin/initdb"
    if not os.path.exists(pg_ctl_bin):
        pytest.skip("PostgreSQL 18 binaries not found")

    pg_dir = tempfile.mkdtemp(prefix="pg18_p3b152_")
    cluster_dir = os.path.join(pg_dir, "data")
    port = 54346

    try:
        subprocess.run([initdb_bin, "-D", cluster_dir, "--no-locale", "-E", "UTF8"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run([pg_ctl_bin, "-D", cluster_dir, "-o", f"-p {port} -k {pg_dir}", "-l", f"{pg_dir}/pg.log", "start"], check=True)
        time.sleep(1)

        db_name = os.environ.get("USER", "kam")
        subprocess.run(["createdb", "-h", pg_dir, "-p", str(port), db_name], check=True)
        pg_url = f"postgresql://{db_name}@/{db_name}?host={pg_dir}&port={port}"

        # 1. Forward migration in production mode
        env = os.environ.copy()
        env["AEGISCORE_ENV"] = "production"
        cmd_up = [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI), "-x", f"db_url={pg_url}", "upgrade", "head"]
        res_up = subprocess.run(cmd_up, cwd=str(BACKEND_DIR), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert res_up.returncode == 0, f"PostgreSQL forward migration failed: {res_up.stderr}\n{res_up.stdout}"

        # Verify revision
        engine = sa.create_engine(pg_url)
        with engine.connect() as conn:
            ver = conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar()
            assert ver == "c5d6e7f8a9b0"

        # 2. Reject stamp in production mode
        cmd_stamp = [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI), "-x", f"db_url={pg_url}", "stamp", "b4c5d6e7f8a9"]
        res_stamp = subprocess.run(cmd_stamp, cwd=str(BACKEND_DIR), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert res_stamp.returncode != 0
        assert "PRODUCTION MIGRATION POLICY VIOLATION" in (res_stamp.stderr + res_stamp.stdout)

        # 3. Reject downgrade in production mode
        cmd_down = [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI), "-x", f"db_url={pg_url}", "downgrade", "-1"]
        res_down = subprocess.run(cmd_down, cwd=str(BACKEND_DIR), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert res_down.returncode != 0
        assert "PRODUCTION MIGRATION POLICY VIOLATION" in (res_down.stderr + res_down.stdout)

    finally:
        subprocess.run([pg_ctl_bin, "-D", cluster_dir, "stop", "-m", "immediate"], stderr=subprocess.DEVNULL)
        shutil.rmtree(pg_dir, ignore_errors=True)
