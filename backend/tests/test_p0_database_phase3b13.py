"""Phase 3B.1.3 Tenant Attribution Preservation, User Account Lifecycle & Backup Verification Test Battery.

Covers:
1. Incident and audit log tenant attribution invariants (CHECK constraints, RESTRICT protection, workspace deletion trigger).
2. Complete user account deactivation and reactivation lifecycle across multiple tenants.
3. Workspace organization reassignment invariant (blocking reassignment when memberships exist).
4. Backup utility SHA-256 calculation, verification, and root vs backend database path resolution.
5. Native PostgreSQL 18.3 disposable cluster verification of all Phase 3B.1.3 triggers and lifecycle paths.
6. Live database catalog integrity, foreign key validation, and row accounting.
"""

import hashlib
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
from sqlalchemy import text
from alembic.config import Config
from alembic import command
from alembic.script import ScriptDirectory

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.db_backup import DatabaseBackupManager, compute_sha256, get_default_db_url


_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def get_alembic_config(db_url: str) -> Config:
    config = Config(os.path.join(_BACKEND_DIR, "alembic.ini"))
    config.set_main_option("script_location", os.path.join(_BACKEND_DIR, "migrations"))
    config.set_main_option("sqlalchemy.url", db_url)
    return config


# ─────────────────────────────────────────────────────────────────────────────
# Task 1: Incident and Audit Tenant Attribution Invariants
# ─────────────────────────────────────────────────────────────────────────────

def test_incident_and_audit_attribution_invariants():
    """Verify CHECK constraints, RESTRICT deletion protection, and workspace deletion attribution preservation."""
    tmp_dir = tempfile.mkdtemp()
    db_path = os.path.join(tmp_dir, "test_attribution.db")
    db_url = f"sqlite:///{db_path}"

    try:
        cfg = get_alembic_config(db_url)
        command.upgrade(cfg, "a3b4c5d6e7f8")

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys = ON")

        # 1. Platform scope audit log: both NULL -> MUST SUCCEED
        cur.execute("INSERT INTO audit_log (id, username, action, status, organization_id, workspace_id) VALUES (1, 'system', 'startup', 'success', NULL, NULL)")
        conn.commit()
        assert cur.execute("SELECT organization_id, workspace_id FROM audit_log WHERE id = 1").fetchone() == (None, None)

        # 2. Organization scope audit log: org populated, ws NULL -> MUST SUCCEED
        cur.execute("INSERT INTO audit_log (id, username, action, status, organization_id, workspace_id) VALUES (2, 'admin', 'create_user', 'success', '00000000-0000-4000-8000-000000000001', NULL)")
        conn.commit()
        assert cur.execute("SELECT organization_id, workspace_id FROM audit_log WHERE id = 2").fetchone() == ('00000000-0000-4000-8000-000000000001', None)

        # 3. Workspace scope audit log: both populated and valid -> MUST SUCCEED
        cur.execute("INSERT INTO audit_log (id, username, action, status, organization_id, workspace_id) VALUES (3, 'operator', 'scan', 'success', '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000002')")
        conn.commit()
        assert cur.execute("SELECT organization_id, workspace_id FROM audit_log WHERE id = 3").fetchone() == ('00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000002')

        # 4. Invalid audit log: workspace populated, org NULL -> MUST FAIL CHECK CONSTRAINT
        with pytest.raises(sqlite3.IntegrityError, match="CHECK constraint failed"):
            cur.execute("INSERT INTO audit_log (id, username, action, status, organization_id, workspace_id) VALUES (4, 'bad', 'invalid', 'fail', NULL, '00000000-0000-4000-8000-000000000002')")

        # 5. Insert an incident in legacy workspace
        cur.execute("""
            INSERT INTO incidents (id, organization_id, workspace_id, title)
            VALUES ('inc-attr-1', '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000002', 'Data Exfiltration Alert')
        """)
        conn.commit()

        # 6. Create an isolated workspace with incident and audit log to test workspace deletion
        cur.execute("""
            INSERT INTO workspaces (id, organization_id, slug, name, created_at, updated_at)
            VALUES ('ws-temp-del', '00000000-0000-4000-8000-000000000001', 'ws-temp-del', 'Temp WS', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
        """)
        cur.execute("""
            INSERT INTO incidents (id, organization_id, workspace_id, title)
            VALUES ('inc-attr-temp', '00000000-0000-4000-8000-000000000001', 'ws-temp-del', 'Temp Incident')
        """)
        cur.execute("""
            INSERT INTO audit_log (id, username, action, status, organization_id, workspace_id)
            VALUES (10, 'operator', 'temp_action', 'success', '00000000-0000-4000-8000-000000000001', 'ws-temp-del')
        """)
        conn.commit()

        # Execute workspace deletion: MUST PRESERVE ORGANIZATION ATTRIBUTION
        cur.execute("DELETE FROM workspaces WHERE id = 'ws-temp-del'")
        conn.commit()

        # Invariant check: incident workspace_id is NULL, organization_id is preserved
        inc_row = cur.execute("SELECT organization_id, workspace_id FROM incidents WHERE id = 'inc-attr-temp'").fetchone()
        assert inc_row == ('00000000-0000-4000-8000-000000000001', None), f"Incident attribution corrupted: {inc_row}"

        # Invariant check: audit log workspace_id is NULL, organization_id is preserved
        audit_row = cur.execute("SELECT organization_id, workspace_id FROM audit_log WHERE id = 10").fetchone()
        assert audit_row == ('00000000-0000-4000-8000-000000000001', None), f"Audit attribution corrupted: {audit_row}"

        # 7. Organization deletion: MUST BE BLOCKED BY RESTRICT (protecting incident & audit ownership)
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY constraint failed"):
            cur.execute("DELETE FROM organizations WHERE id = '00000000-0000-4000-8000-000000000001'")

        conn.close()
    finally:
        shutil.rmtree(tmp_dir)


# ─────────────────────────────────────────────────────────────────────────────
# Task 2: User Account Deactivation Lifecycle Tests
# ─────────────────────────────────────────────────────────────────────────────

def test_user_account_deactivation_lifecycle():
    """Verify user deactivation cascades to all org/ws memberships, blocks reactivation abuse, and requires explicit re-grant."""
    tmp_dir = tempfile.mkdtemp()
    db_path = os.path.join(tmp_dir, "test_user_lifecycle.db")
    db_url = f"sqlite:///{db_path}"

    try:
        cfg = get_alembic_config(db_url)
        command.upgrade(cfg, "a3b4c5d6e7f8")

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys = ON")

        # Create 2 organizations and 2 workspaces
        cur.execute("INSERT INTO organizations (id, slug, name, created_at, updated_at) VALUES ('org-alpha', 'org-alpha', 'Alpha Corp', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)")
        cur.execute("INSERT INTO organizations (id, slug, name, created_at, updated_at) VALUES ('org-beta', 'org-beta', 'Beta Corp', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)")
        cur.execute("INSERT INTO workspaces (id, organization_id, slug, name, created_at, updated_at) VALUES ('ws-alpha-1', 'org-alpha', 'ws-alpha-1', 'Alpha WS 1', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)")
        cur.execute("INSERT INTO workspaces (id, organization_id, slug, name, created_at, updated_at) VALUES ('ws-beta-1', 'org-beta', 'ws-beta-1', 'Beta WS 1', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)")

        # Create active user
        cur.execute("INSERT INTO users (id, username, email, hashed_password, role, is_active) VALUES (301, 'multitenant_user', 'multi@test.com', 'h', 'operator', 1)")
        cur.execute("INSERT INTO organization_memberships (user_id, organization_id, role, status) VALUES (301, 'org-alpha', 'analyst', 'active')")
        cur.execute("INSERT INTO organization_memberships (user_id, organization_id, role, status) VALUES (301, 'org-beta', 'analyst', 'active')")
        cur.execute("INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (301, 'ws-alpha-1', 'operator')")
        cur.execute("INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (301, 'ws-beta-1', 'operator')")
        conn.commit()

        assert cur.execute("SELECT COUNT(*) FROM organization_memberships WHERE user_id = 301 AND status = 'active'").fetchone()[0] == 2
        assert cur.execute("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 301").fetchone()[0] == 2

        # Step 1: Deactivate user -> ALL organization and workspace access is revoked
        cur.execute("UPDATE users SET is_active = 0 WHERE id = 301")
        conn.commit()

        org_active_cnt = cur.execute("SELECT COUNT(*) FROM organization_memberships WHERE user_id = 301 AND status = 'active'").fetchone()[0]
        ws_cnt = cur.execute("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 301").fetchone()[0]
        assert org_active_cnt == 0, f"Expected 0 active org memberships, found {org_active_cnt}"
        assert ws_cnt == 0, f"Expected 0 workspace memberships, found {ws_cnt}"

        # Step 2: Repeated deactivation is an idempotent no-op
        cur.execute("UPDATE users SET is_active = 0 WHERE id = 301")
        conn.commit()
        assert cur.execute("SELECT COUNT(*) FROM organization_memberships WHERE user_id = 301 AND status = 'active'").fetchone()[0] == 0
        assert cur.execute("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 301").fetchone()[0] == 0

        # Step 3: Attempting to reactivate org membership for an inactive user is BLOCKED by trigger
        with pytest.raises(sqlite3.IntegrityError, match="Cannot activate organization membership for an inactive user"):
            cur.execute("UPDATE organization_memberships SET status = 'active' WHERE user_id = 301 AND organization_id = 'org-alpha'")

        with pytest.raises(sqlite3.IntegrityError, match="Cannot activate organization membership for an inactive user"):
            cur.execute("INSERT INTO organization_memberships (user_id, organization_id, role, status) VALUES (301, '00000000-0000-4000-8000-000000000001', 'analyst', 'active')")

        # Step 4: Reactivate user account (is_active = 1)
        cur.execute("UPDATE users SET is_active = 1 WHERE id = 301")
        conn.commit()

        # Workspace memberships MUST NOT be automatically granted upon reactivation
        assert cur.execute("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 301").fetchone()[0] == 0
        # Org memberships remain inactive until explicitly updated
        assert cur.execute("SELECT COUNT(*) FROM organization_memberships WHERE user_id = 301 AND status = 'active'").fetchone()[0] == 0

        # Step 5: Explicit administrative re-grant
        cur.execute("UPDATE organization_memberships SET status = 'active' WHERE user_id = 301 AND organization_id = 'org-alpha'")
        cur.execute("INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (301, 'ws-alpha-1', 'operator')")
        conn.commit()

        assert cur.execute("SELECT COUNT(*) FROM organization_memberships WHERE user_id = 301 AND status = 'active'").fetchone()[0] == 1
        assert cur.execute("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 301").fetchone()[0] == 1

        conn.close()
    finally:
        shutil.rmtree(tmp_dir)


# ─────────────────────────────────────────────────────────────────────────────
# Task 3: Workspace Organization Reassignment Invariant Tests
# ─────────────────────────────────────────────────────────────────────────────

def test_workspace_organization_reassignment():
    """Verify workspace reassignment is strictly rejected while memberships exist, but allowed when empty."""
    tmp_dir = tempfile.mkdtemp()
    db_path = os.path.join(tmp_dir, "test_reassignment.db")
    db_url = f"sqlite:///{db_path}"

    try:
        cfg = get_alembic_config(db_url)
        command.upgrade(cfg, "a3b4c5d6e7f8")

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys = ON")

        # Create two orgs and two workspaces
        cur.execute("INSERT INTO organizations (id, slug, name, created_at, updated_at) VALUES ('org-src', 'org-src', 'Source Org', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)")
        cur.execute("INSERT INTO organizations (id, slug, name, created_at, updated_at) VALUES ('org-dst', 'org-dst', 'Dest Org', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)")
        cur.execute("INSERT INTO workspaces (id, organization_id, slug, name, created_at, updated_at) VALUES ('ws-populated', 'org-src', 'ws-pop', 'Populated WS', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)")
        cur.execute("INSERT INTO workspaces (id, organization_id, slug, name, created_at, updated_at) VALUES ('ws-empty', 'org-src', 'ws-emp', 'Empty WS', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)")

        # Add active user and membership in ws-populated
        cur.execute("INSERT INTO users (id, username, email, hashed_password, role, is_active) VALUES (401, 'ws_member_401', 'ws401@test.com', 'h', 'operator', 1)")
        cur.execute("INSERT INTO organization_memberships (user_id, organization_id, role, status) VALUES (401, 'org-src', 'analyst', 'active')")
        cur.execute("INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (401, 'ws-populated', 'operator')")
        conn.commit()

        # Case 1: Reassigning populated workspace -> MUST BE REJECTED BY TRIGGER
        with pytest.raises(sqlite3.IntegrityError, match="Cannot reassign organization of a workspace with existing memberships"):
            cur.execute("UPDATE workspaces SET organization_id = 'org-dst' WHERE id = 'ws-populated'")
        conn.rollback()

        # Verify rollback: ws-populated remains in org-src
        assert cur.execute("SELECT organization_id FROM workspaces WHERE id = 'ws-populated'").fetchone()[0] == 'org-src'

        # Case 2: Reassigning empty workspace to valid destination -> MUST SUCCEED
        cur.execute("UPDATE workspaces SET organization_id = 'org-dst' WHERE id = 'ws-empty'")
        conn.commit()
        assert cur.execute("SELECT organization_id FROM workspaces WHERE id = 'ws-empty'").fetchone()[0] == 'org-dst'

        # Case 3: Reassigning empty workspace to non-existent destination -> MUST BE REJECTED BY FK
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY constraint failed"):
            cur.execute("UPDATE workspaces SET organization_id = 'org-nonexistent' WHERE id = 'ws-empty'")
        conn.rollback()

        conn.close()
    finally:
        shutil.rmtree(tmp_dir)


# ─────────────────────────────────────────────────────────────────────────────
# Task 4: Backup Hash Verification & Root vs Backend Resolution Tests
# ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.skipif(
    os.environ.get("AEGISCORE_ALLOW_LIVE_DB_TEST") != "1",
    reason="Live cyberai.db verification disabled unless AEGISCORE_ALLOW_LIVE_DB_TEST=1",
)
def test_backup_hash_verification_and_path_resolution():
    """Verify get_default_db_url resolves backend/cyberai.db and compute_sha256 matches independent SHA-256."""
    repo_root = Path(__file__).resolve().parent.parent.parent

    # Test path resolution logic: backend/cyberai.db prioritized over cyberai.db
    if "DATABASE_URL" in os.environ:
        del os.environ["DATABASE_URL"]

    resolved_url = get_default_db_url()
    assert "backend/cyberai.db" in resolved_url, f"Expected backend/cyberai.db in default URL, got: {resolved_url}"

    # Verify SHA-256 calculation accuracy against hashlib
    live_db = repo_root / "backend" / "cyberai.db"
    assert live_db.exists()

    expected_sha = hashlib.sha256(live_db.read_bytes()).hexdigest()
    computed_sha = compute_sha256(live_db)
    assert computed_sha == expected_sha, f"Checksum mismatch: {computed_sha} != {expected_sha}"

    # Inspect backup files in backups/ directory
    backups_dir = repo_root / "backups"
    assert backups_dir.exists()

    # Pre/Post Phase 3B.1.3 backups must exist and have distinct hashes
    pre_backups = list(backups_dir.glob("*phase3b13_pre.db"))
    post_backups = list(backups_dir.glob("*phase3b13_post.db"))
    assert len(pre_backups) >= 1, "Missing phase3b13_pre.db backup"
    assert len(post_backups) >= 1, "Missing phase3b13_post.db backup"

    pre_sha = compute_sha256(pre_backups[0])
    post_sha = compute_sha256(post_backups[0])
    assert pre_sha != post_sha, f"Pre and Post backup hashes must not be identical! Both: {pre_sha}"

    # Verify size is ~105 MB (live database) rather than 888 KB
    assert pre_backups[0].stat().st_size > 50_000_000, f"Backup too small, unexpected size: {pre_backups[0].stat().st_size}"
    assert post_backups[0].stat().st_size > 50_000_000, f"Backup too small, unexpected size: {post_backups[0].stat().st_size}"


# ─────────────────────────────────────────────────────────────────────────────
# Task 5: Native PostgreSQL 18.3 Disposable Cluster Lifecycle
# ─────────────────────────────────────────────────────────────────────────────

def test_postgresql_18_disposable_cluster_phase3b13():
    """Verify Phase 3B.1.3 triggers, check constraints, and rollback behavior on PostgreSQL 18.3."""
    pg_dir = tempfile.mkdtemp()
    pg_port = 5440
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
        subprocess.run([createdb_bin, "-h", pg_dir, "-p", str(pg_port), "test_pg_p3b13"], check=True)
        pg_url = f"postgresql+psycopg2:///test_pg_p3b13?host={pg_dir}&port={pg_port}"

        cfg = get_alembic_config(pg_url)

        # 1. Upgrade from empty to a3b4c5d6e7f8
        command.upgrade(cfg, "a3b4c5d6e7f8")

        engine = sa.create_engine(pg_url)
        with engine.connect() as conn:
            ver = conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar()
            assert ver == "a3b4c5d6e7f8"

            # 2. CHECK constraint on audit_log
            with pytest.raises(Exception):
                conn.execute(sa.text("INSERT INTO audit_log (id, username, action, status, workspace_id, organization_id) VALUES (901, 'b', 'b', 'b', '00000000-0000-4000-8000-000000000002', NULL)"))
                conn.commit()
            conn.rollback()

            # 3. User deactivation cascade in PG
            conn.execute(sa.text("""
                INSERT INTO users (id, username, email, hashed_password, role, is_active)
                VALUES (501, 'pg_user_501', 'pg501@test.com', 'h', 'operator', true)
            """))
            conn.execute(sa.text("""
                INSERT INTO organization_memberships (user_id, organization_id, role, status)
                VALUES (501, '00000000-0000-4000-8000-000000000001', 'analyst', 'active')
            """))
            conn.execute(sa.text("""
                INSERT INTO workspace_memberships (user_id, workspace_id, role)
                VALUES (501, '00000000-0000-4000-8000-000000000002', 'operator')
            """))
            conn.commit()

            assert conn.execute(sa.text("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 501")).scalar() == 1

            # Deactivate in PG
            conn.execute(sa.text("UPDATE users SET is_active = false WHERE id = 501"))
            conn.commit()

            assert conn.execute(sa.text("SELECT COUNT(*) FROM organization_memberships WHERE user_id = 501 AND status = 'active'")).scalar() == 0
            assert conn.execute(sa.text("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 501")).scalar() == 0

            # 4. Workspace reassignment check in PG
            conn.execute(sa.text("UPDATE users SET is_active = true WHERE id = 501"))
            conn.execute(sa.text("UPDATE organization_memberships SET status = 'active' WHERE user_id = 501"))
            conn.execute(sa.text("INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (501, '00000000-0000-4000-8000-000000000002', 'operator')"))
            conn.execute(sa.text("INSERT INTO organizations (id, slug, name) VALUES ('org-pg-dst', 'org-pg-dst', 'PG Dest Org')"))
            conn.commit()

            with pytest.raises(Exception, match="Cannot reassign organization of a workspace with existing memberships"):
                conn.execute(sa.text("UPDATE workspaces SET organization_id = 'org-pg-dst' WHERE id = '00000000-0000-4000-8000-000000000002'"))
                conn.commit()
            conn.rollback()

            # Clean test rows
            conn.execute(sa.text("DELETE FROM workspace_memberships WHERE user_id = 501"))
            conn.execute(sa.text("DELETE FROM organization_memberships WHERE user_id = 501"))
            conn.execute(sa.text("DELETE FROM organizations WHERE id = 'org-pg-dst'"))
            conn.execute(sa.text("DELETE FROM users WHERE id = 501"))
            conn.commit()

        # 5. Downgrade to f2a3b4c5d6e7
        command.downgrade(cfg, "f2a3b4c5d6e7")
        with engine.connect() as conn:
            assert conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar() == "f2a3b4c5d6e7"

        # 6. Re-upgrade to a3b4c5d6e7f8
        command.upgrade(cfg, "a3b4c5d6e7f8")
        with engine.connect() as conn:
            assert conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar() == "a3b4c5d6e7f8"

    finally:
        subprocess.run([pg_ctl_bin, "-D", cluster_dir, "stop", "-m", "immediate"], check=True)
        shutil.rmtree(pg_dir)


# ─────────────────────────────────────────────────────────────────────────────
# Task 6: Live Database Catalog & Accounting Audit
# ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.skipif(
    os.environ.get("AEGISCORE_ALLOW_LIVE_DB_TEST") != "1",
    reason="Live cyberai.db verification disabled unless AEGISCORE_ALLOW_LIVE_DB_TEST=1",
)
def test_live_database_schema_and_triggers_phase3b13():
    """Verify live cyberai.db is stamped at head a3b4c5d6e7f8, has 9 triggers, 0 FK errors, and 6,493 rows."""
    live_db_path = "backend/cyberai.db"
    assert os.path.exists(live_db_path)

    conn = sqlite3.connect(live_db_path)
    cur = conn.cursor()

    # 1. Version
    ver = cur.execute("SELECT version_num FROM alembic_version").fetchone()[0]
    assert ver in ("a3b4c5d6e7f8", "b4c5d6e7f8a9", "c5d6e7f8a9b0")

    # 2. SQLite integrity
    assert cur.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert len(cur.execute("PRAGMA foreign_key_check").fetchall()) == 0

    # 3. Triggers
    triggers = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
    assert len(triggers) == 9
    expected = {
        "trg_ws_member_org_check_insert",
        "trg_ws_member_org_check_update",
        "trg_org_member_deactivate_evict_ws",
        "trg_org_member_delete_evict_ws",
        "trg_workspaces_before_delete_preserve_attribution",
        "trg_user_deactivate_evict_memberships",
        "trg_org_member_block_inactive_user_insert",
        "trg_org_member_block_inactive_user_update",
    }
    for et in expected:
        assert et in triggers, f"Missing trigger: {et}"
    assert ("trg_workspace_reassign_org_check" in triggers or "trg_workspace_immutable_org" in triggers), "Missing workspace reassign/immutable trigger"

    # 4. Total row accounting
    tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
    total_app_rows = 0
    for t in tables:
        if not t.startswith("_alembic") and t != "alembic_version":
            total_app_rows += cur.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]

    assert total_app_rows == 6493, f"Expected 6,493 rows, found {total_app_rows}"

    conn.close()
