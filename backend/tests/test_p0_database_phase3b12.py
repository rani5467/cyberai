"""Phase 3B.1.2 Database Hardening Test Battery.

Covers:
1. Deterministic Alembic migration history (single linear chain, parent-child validity).
2. Clean installation upgrade and downgrade lifecycle.
3. Bidirectional workspace/organization membership trigger enforcement (SQLite).
4. Referential deletion safety and composite integrity across operational entities.
5. Native PostgreSQL 18 disposable cluster migration, triggers, and rollback validation.
6. Live database catalog integrity, foreign key validation, and row accounting.
"""

import os
import shutil
import sqlite3
import subprocess
import tempfile
import time
import pytest
import sqlalchemy as sa
from sqlalchemy import text
from alembic.config import Config
from alembic import command
from alembic.script import ScriptDirectory


_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def get_alembic_config(db_url: str) -> Config:
    config = Config(os.path.join(_BACKEND_DIR, "alembic.ini"))
    config.set_main_option("script_location", os.path.join(_BACKEND_DIR, "migrations"))
    config.set_main_option("sqlalchemy.url", db_url)
    return config


# ─────────────────────────────────────────────────────────────────────────────
# Task 1: Migration History Integrity Tests
# ─────────────────────────────────────────────────────────────────────────────

def test_alembic_history_integrity():
    """Verify single linear migration history with no branches and correct down-revisions."""
    config = Config(os.path.join(_BACKEND_DIR, "alembic.ini"))
    config.set_main_option("script_location", os.path.join(_BACKEND_DIR, "migrations"))
    script = ScriptDirectory.from_config(config)

    # 1. Single head check
    heads = script.get_heads()
    assert len(heads) == 1, f"Expected exactly 1 migration head, found {len(heads)}: {heads}"
    head_rev = heads[0]
    assert head_rev in ("f2a3b4c5d6e7", "a3b4c5d6e7f8", "b4c5d6e7f8a9", "c5d6e7f8a9b0"), f"Expected valid head, got {head_rev}"

    # 2. Revisions chain audit
    if head_rev == "c5d6e7f8a9b0":
        rev_c5 = script.get_revision("c5d6e7f8a9b0")
        assert rev_c5 is not None
        assert rev_c5.down_revision == "b4c5d6e7f8a9"

    if head_rev in ("b4c5d6e7f8a9", "c5d6e7f8a9b0"):
        rev_b4 = script.get_revision("b4c5d6e7f8a9")
        assert rev_b4 is not None
        assert rev_b4.down_revision == "a3b4c5d6e7f8"

    if head_rev in ("a3b4c5d6e7f8", "b4c5d6e7f8a9", "c5d6e7f8a9b0"):
        rev_a3 = script.get_revision("a3b4c5d6e7f8")
        assert rev_a3 is not None
        assert rev_a3.down_revision == "f2a3b4c5d6e7"

    rev_f2 = script.get_revision("f2a3b4c5d6e7")
    assert rev_f2 is not None
    assert rev_f2.down_revision == "e1a2b3c4d5e6"

    rev_e1 = script.get_revision("e1a2b3c4d5e6")
    assert rev_e1 is not None
    assert rev_e1.down_revision == "d9e4a2106c33"

    rev_d9 = script.get_revision("d9e4a2106c33")
    assert rev_d9 is not None
    assert rev_d9.down_revision == "c8e3f1095b22"

    rev_c8 = script.get_revision("c8e3f1095b22")
    assert rev_c8 is not None
    assert rev_c8.down_revision == "b7e2d9084f11"

    rev_b7 = script.get_revision("b7e2d9084f11")
    assert rev_b7 is not None
    assert rev_b7.down_revision == "a1f9c3d24b17"

    rev_a1 = script.get_revision("a1f9c3d24b17")
    assert rev_a1 is not None
    assert rev_a1.down_revision == "2b12046a75a4"

    rev_2b = script.get_revision("2b12046a75a4")
    assert rev_2b is not None
    assert rev_2b.down_revision is None


def test_clean_installation_lifecycle():
    """Verify clean database installation from base to head, full downgrade, and re-upgrade."""
    tmp_dir = tempfile.mkdtemp()
    db_path = os.path.join(tmp_dir, "test_clean_lifecycle.db")
    db_url = f"sqlite:///{db_path}"

    try:
        cfg = get_alembic_config(db_url)

        # 1. Upgrade from empty to f2a3b4c5d6e7
        command.upgrade(cfg, "f2a3b4c5d6e7")

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()

        ver = cur.execute("SELECT version_num FROM alembic_version").fetchone()[0]
        assert ver == "f2a3b4c5d6e7"

        # Check integrity
        assert cur.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert len(cur.execute("PRAGMA foreign_key_check").fetchall()) == 0

        # Check triggers
        triggers = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        assert "trg_ws_member_org_check_insert" in triggers
        assert "trg_ws_member_org_check_update" in triggers
        assert "trg_org_member_deactivate_evict_ws" in triggers
        assert "trg_org_member_delete_evict_ws" in triggers

        # 2. Downgrade to e1a2b3c4d5e6
        command.downgrade(cfg, "e1a2b3c4d5e6")
        ver_e1 = cur.execute("SELECT version_num FROM alembic_version").fetchone()[0]
        assert ver_e1 == "e1a2b3c4d5e6"

        triggers_after_down = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        assert len(triggers_after_down) == 0

        # 3. Downgrade to d9e4a2106c33
        command.downgrade(cfg, "d9e4a2106c33")
        ver_d9 = cur.execute("SELECT version_num FROM alembic_version").fetchone()[0]
        assert ver_d9 == "d9e4a2106c33"

        # 4. Re-upgrade back to f2a3b4c5d6e7
        command.upgrade(cfg, "f2a3b4c5d6e7")
        ver_reup = cur.execute("SELECT version_num FROM alembic_version").fetchone()[0]
        assert ver_reup == "f2a3b4c5d6e7"

        conn.close()
    finally:
        shutil.rmtree(tmp_dir)


# ─────────────────────────────────────────────────────────────────────────────
# Task 2: Bidirectional Membership Enforcement Tests (SQLite)
# ─────────────────────────────────────────────────────────────────────────────

def test_sqlite_bidirectional_membership_triggers():
    """Verify bidirectional workspace membership eviction when org membership is updated or deleted."""
    tmp_dir = tempfile.mkdtemp()
    db_path = os.path.join(tmp_dir, "test_bidirectional.db")
    db_url = f"sqlite:///{db_path}"

    try:
        cfg = get_alembic_config(db_url)
        command.upgrade(cfg, "head")

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys = ON")

        # Create user
        cur.execute("INSERT INTO users (id, username, email, hashed_password, role, is_active) VALUES (101, 'user101', 'u101@test.com', 'h', 'operator', 1)")
        conn.commit()

        # Step 1: Forward trigger blocks membership in workspace without org membership
        with pytest.raises(sqlite3.IntegrityError, match="User does not have an active membership"):
            cur.execute("INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (101, '00000000-0000-4000-8000-000000000002', 'operator')")

        # Step 2: Add active org membership -> workspace membership succeeds
        cur.execute("INSERT INTO organization_memberships (user_id, organization_id, role, status) VALUES (101, '00000000-0000-4000-8000-000000000001', 'analyst', 'active')")
        cur.execute("INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (101, '00000000-0000-4000-8000-000000000002', 'operator')")
        conn.commit()

        assert cur.execute("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 101").fetchone()[0] == 1

        # Step 3: Deactivate org membership -> automatic eviction from workspace
        cur.execute("UPDATE organization_memberships SET status = 'inactive' WHERE user_id = 101")
        conn.commit()

        assert cur.execute("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 101").fetchone()[0] == 0

        # Step 4: Reactivate org membership, re-join workspace, delete org membership -> automatic eviction
        cur.execute("UPDATE organization_memberships SET status = 'active' WHERE user_id = 101")
        cur.execute("INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (101, '00000000-0000-4000-8000-000000000002', 'operator')")
        conn.commit()
        assert cur.execute("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 101").fetchone()[0] == 1

        cur.execute("DELETE FROM organization_memberships WHERE user_id = 101")
        conn.commit()
        assert cur.execute("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 101").fetchone()[0] == 0

        conn.close()
    finally:
        shutil.rmtree(tmp_dir)


# ─────────────────────────────────────────────────────────────────────────────
# Task 3: Referential Deletion Safety & Composite Integrity Tests
# ─────────────────────────────────────────────────────────────────────────────

def test_sqlite_referential_deletion_safety():
    """Verify RESTRICT protection prevents deletion of workspaces/orgs containing operational records."""
    tmp_dir = tempfile.mkdtemp()
    db_path = os.path.join(tmp_dir, "test_referential_safety.db")
    db_url = f"sqlite:///{db_path}"

    try:
        cfg = get_alembic_config(db_url)
        command.upgrade(cfg, "head")

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys = ON")

        # 1. Mission in workspace blocks workspace deletion
        cur.execute("""
            INSERT INTO missions (id, workspace_id, username, target, goal, status)
            VALUES ('m-safe-1', '00000000-0000-4000-8000-000000000002', 'admin', 'http://test.local', 'audit', 'active')
        """)
        conn.commit()

        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY constraint failed"):
            cur.execute("DELETE FROM workspaces WHERE id = '00000000-0000-4000-8000-000000000002'")

        # 2. Workspace blocks organization deletion
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY constraint failed"):
            cur.execute("DELETE FROM organizations WHERE id = '00000000-0000-4000-8000-000000000001'")

        # 3. Target profile with finding memories blocks target profile deletion
        cur.execute("""
            INSERT INTO target_profiles (id, workspace_id, target_origin)
            VALUES ('tp-safe-1', '00000000-0000-4000-8000-000000000002', 'http://test.local')
        """)
        cur.execute("""
            INSERT INTO finding_memories (
                id, workspace_id, target_profile_id, target_origin, normalized_endpoint,
                finding_fingerprint, title, category, validator_id, validation_record_id,
                mission_id, severity, status
            ) VALUES (
                'fm-safe-1', '00000000-0000-4000-8000-000000000002', 'tp-safe-1', 'http://test.local',
                '/api/v1/auth', 'fp-safe-999', 'Injection', 'injection', 'val-1', 'rec-1',
                'm-safe-1', 'critical', 'confirmed'
            )
        """)
        conn.commit()

        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY constraint failed"):
            cur.execute("DELETE FROM target_profiles WHERE id = 'tp-safe-1'")

        # 4. Cross-workspace finding insertion rejected by composite FK
        cur.execute("""
            INSERT INTO workspaces (id, organization_id, slug, name, created_at, updated_at)
            VALUES ('ws-other-safe', '00000000-0000-4000-8000-000000000001', 'ws-other-safe', 'Other Safe WS', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
        """)
        conn.commit()

        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY constraint failed"):
            cur.execute("""
                INSERT INTO finding_memories (
                    id, workspace_id, target_profile_id, target_origin, normalized_endpoint,
                    finding_fingerprint, title, category, validator_id, validation_record_id,
                    mission_id, severity, status
                ) VALUES (
                    'fm-cross-reject', 'ws-other-safe', 'tp-safe-1', 'http://test.local',
                    '/api/v1/auth', 'fp-safe-888', 'Injection', 'injection', 'val-1', 'rec-1',
                    'm-safe-1', 'critical', 'confirmed'
                )
            """)

        # 5. Cross-workspace loot insertion rejected by composite FK
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY constraint failed"):
            cur.execute("""
                INSERT INTO loot (id, workspace_id, mission_id, target)
                VALUES (1, 'ws-other-safe', 'm-safe-1', 'http://test.local')
            """)

        conn.close()
    finally:
        shutil.rmtree(tmp_dir)


# ─────────────────────────────────────────────────────────────────────────────
# Task 4: Native PostgreSQL 18.3 Disposable Cluster Test
# ─────────────────────────────────────────────────────────────────────────────

def test_postgresql_18_disposable_cluster_phase3b12():
    """Verify full migration chain, bidirectional triggers, and referential safety on native PostgreSQL 18."""
    pg_dir = tempfile.mkdtemp()
    pg_port = 5439
    cluster_dir = os.path.join(pg_dir, "data")

    initdb_bin = "/usr/lib/postgresql/18/bin/initdb"
    pg_ctl_bin = "/usr/lib/postgresql/18/bin/pg_ctl"
    createdb_bin = "/usr/lib/postgresql/18/bin/createdb"

    if not os.path.exists(initdb_bin):
        pytest.skip("PostgreSQL 18 binaries not installed in /usr/lib/postgresql/18/bin")

    subprocess.run([initdb_bin, "-D", cluster_dir, "--no-locale", "-E", "UTF8"], check=True, stdout=subprocess.DEVNULL)
    log_file = os.path.join(pg_dir, "pg.log")
    subprocess.run([pg_ctl_bin, "-D", cluster_dir, "-l", log_file, "-o", f"-F -p {pg_port} -k {pg_dir}", "start"], check=True)
    time.sleep(2)

    try:
        subprocess.run([createdb_bin, "-h", pg_dir, "-p", str(pg_port), "test_pg_p3b12"], check=True)
        pg_url = f"postgresql+psycopg2:///test_pg_p3b12?host={pg_dir}&port={pg_port}"

        cfg = get_alembic_config(pg_url)

        # 1. Migrate to b4c5d6e7f8a9
        command.upgrade(cfg, "b4c5d6e7f8a9")

        engine = sa.create_engine(pg_url)
        with engine.connect() as conn:
            ver = conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar()
            assert ver == "b4c5d6e7f8a9"

            # 2. Forward trigger block
            conn.execute(sa.text("""
                INSERT INTO users (id, username, email, hashed_password, role, is_active)
                VALUES (201, 'pg_user201', 'pg201@test.com', 'h', 'operator', true)
            """))
            conn.commit()

            with pytest.raises(Exception, match="User does not have an active membership"):
                conn.execute(sa.text("""
                    INSERT INTO workspace_memberships (user_id, workspace_id, role)
                    VALUES (201, '00000000-0000-4000-8000-000000000002', 'operator')
                """))
                conn.commit()
            conn.rollback()

            # 3. Add active org membership then workspace membership
            conn.execute(sa.text("""
                INSERT INTO organization_memberships (user_id, organization_id, role, status)
                VALUES (201, '00000000-0000-4000-8000-000000000001', 'analyst', 'active')
            """))
            conn.execute(sa.text("""
                INSERT INTO workspace_memberships (user_id, workspace_id, role)
                VALUES (201, '00000000-0000-4000-8000-000000000002', 'operator')
            """))
            conn.commit()

            assert conn.execute(sa.text("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 201")).scalar() == 1

            # 4. Deactivate org membership -> auto-evict
            conn.execute(sa.text("UPDATE organization_memberships SET status = 'inactive' WHERE user_id = 201"))
            conn.commit()
            assert conn.execute(sa.text("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 201")).scalar() == 0

            # 5. Reactivate, re-insert ws, delete org -> auto-evict
            conn.execute(sa.text("UPDATE organization_memberships SET status = 'active' WHERE user_id = 201"))
            conn.execute(sa.text("""
                INSERT INTO workspace_memberships (user_id, workspace_id, role)
                VALUES (201, '00000000-0000-4000-8000-000000000002', 'operator')
            """))
            conn.commit()
            assert conn.execute(sa.text("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 201")).scalar() == 1

            conn.execute(sa.text("DELETE FROM organization_memberships WHERE user_id = 201"))
            conn.commit()
            assert conn.execute(sa.text("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 201")).scalar() == 0

            # 6. Referential deletion RESTRICT block
            conn.execute(sa.text("""
                INSERT INTO missions (id, workspace_id, username, target, goal, status)
                VALUES ('m-pg-p3b12', '00000000-0000-4000-8000-000000000002', 'admin', 'http://pg.test', 'audit', 'active')
            """))
            conn.commit()

            with pytest.raises(Exception):
                conn.execute(sa.text("DELETE FROM workspaces WHERE id = '00000000-0000-4000-8000-000000000002'"))
                conn.commit()
            conn.rollback()

            # Clean test rows
            conn.execute(sa.text("DELETE FROM missions WHERE id = 'm-pg-p3b12'"))
            conn.execute(sa.text("DELETE FROM users WHERE id = 201"))
            conn.commit()

        # 7. Downgrade to e1a2b3c4d5e6
        command.downgrade(cfg, "e1a2b3c4d5e6")
        with engine.connect() as conn:
            assert conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar() == "e1a2b3c4d5e6"

        # 8. Re-upgrade to f2a3b4c5d6e7
        command.upgrade(cfg, "f2a3b4c5d6e7")
        with engine.connect() as conn:
            assert conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar() == "f2a3b4c5d6e7"

    finally:
        subprocess.run([pg_ctl_bin, "-D", cluster_dir, "stop", "-m", "immediate"], check=True)
        shutil.rmtree(pg_dir)


# ─────────────────────────────────────────────────────────────────────────────
# Task 5: Live Database Catalog & Accounting Audit
# ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.skipif(
    os.environ.get("AEGISCORE_ALLOW_LIVE_DB_TEST") != "1",
    reason="Live cyberai.db verification disabled unless AEGISCORE_ALLOW_LIVE_DB_TEST=1",
)
def test_live_database_accounting_and_integrity():
    """Verify live cyberai.db has valid schema, zero FK errors, 4 triggers, and exact row counts."""
    live_db_path = "backend/cyberai.db"
    assert os.path.exists(live_db_path), "backend/cyberai.db does not exist!"

    conn = sqlite3.connect(live_db_path)
    cur = conn.cursor()

    # 1. Version check
    ver = cur.execute("SELECT version_num FROM alembic_version").fetchone()[0]
    assert ver in ("f2a3b4c5d6e7", "a3b4c5d6e7f8", "b4c5d6e7f8a9", "c5d6e7f8a9b0"), f"Live database expected at valid head, found: {ver}"

    # 2. SQLite integrity
    assert cur.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert len(cur.execute("PRAGMA foreign_key_check").fetchall()) == 0

    # 3. Triggers
    triggers = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
    assert "trg_ws_member_org_check_insert" in triggers
    assert "trg_ws_member_org_check_update" in triggers
    assert "trg_org_member_deactivate_evict_ws" in triggers
    assert "trg_org_member_delete_evict_ws" in triggers

    # 4. Total row accounting
    tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
    total_app_rows = 0
    for t in tables:
        if not t.startswith("_alembic") and t != "alembic_version":
            total_app_rows += cur.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]

    assert total_app_rows == 6493, f"Expected 6,493 application rows, found {total_app_rows}"

    conn.close()
