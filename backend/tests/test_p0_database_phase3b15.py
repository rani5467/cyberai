"""AegisCore Phase 3B.1.5: Migration Rollback Prevention & Disaster Recovery Safety Test Suite

Validates:
1. Alembic history integrity and single-head linearity at c5d6e7f8a9b0.
2. Case A: Legacy workspace only, zero operational records -> downgrade blocked, trigger intact.
3. Case B: Legacy workspace + thousands of operational records -> downgrade blocked, data intact.
4. Case C: Legacy workspace + workspace memberships -> downgrade blocked, trigger intact.
5. Case D: Several organizations and workspaces -> downgrade blocked, trigger intact.
6. PostgreSQL 18.3 disposable cluster verification of Cases A-D.
7. Read-only live database catalog and row reconciliation (head c5d6e7f8a9b0, 9 triggers, 6,493 rows).
"""
import os
import shutil
import sqlite3
import subprocess
import tempfile
import time
import pytest
import sqlalchemy as sa
from alembic.config import Config
from alembic import command
from alembic.script import ScriptDirectory

backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LEGACY_ORG_ID = "00000000-0000-4000-8000-000000000001"
LEGACY_WS_ID = "00000000-0000-4000-8000-000000000002"


def get_alembic_config(db_url: str) -> Config:
    cfg = Config(os.path.join(backend_dir, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(backend_dir, "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    return cfg


# ─────────────────────────────────────────────────────────────────────────────
# Test 1: Alembic History Integrity & Linearity
# ─────────────────────────────────────────────────────────────────────────────

def test_alembic_history_integrity_phase3b15():
    """Verify Alembic migration chain has single head c5d6e7f8a9b0 and is strictly linear."""
    cfg = get_alembic_config("sqlite:///:memory:")
    script = ScriptDirectory.from_config(cfg)

    heads = script.get_heads()
    assert len(heads) == 1, f"Expected exactly 1 head, found {heads}"
    assert heads[0] == "c5d6e7f8a9b0", f"Expected head c5d6e7f8a9b0, found {heads[0]}"

    rev_b15 = script.get_revision("c5d6e7f8a9b0")
    assert rev_b15.down_revision == "b4c5d6e7f8a9"

    rev_b14 = script.get_revision("b4c5d6e7f8a9")
    assert rev_b14.down_revision == "a3b4c5d6e7f8"

    rev_b13 = script.get_revision("a3b4c5d6e7f8")
    assert rev_b13.down_revision == "f2a3b4c5d6e7"


# ─────────────────────────────────────────────────────────────────────────────
# Test 2: SQLite Downgrade Rejection Suite (Cases A, B, C, D)
# ─────────────────────────────────────────────────────────────────────────────

def test_rollback_barrier_case_a_legacy_workspace_only_sqlite():
    """Case A: Database containing only the legacy workspace and no operational records.
    Downgrade to b4c5d6e7f8a9 and a3b4c5d6e7f8 MUST be blocked.
    Trigger trg_workspace_immutable_org MUST remain present.
    """
    tmp_dir = tempfile.mkdtemp()
    db_path = os.path.join(tmp_dir, "test_case_a.db")
    db_url = f"sqlite:///{db_path}"

    try:
        cfg = get_alembic_config(db_url)
        command.upgrade(cfg, "head")

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys = ON")

        # Confirm initial state at head
        assert cur.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "c5d6e7f8a9b0"
        triggers = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        assert "trg_workspace_immutable_org" in triggers
        assert "trg_workspace_reassign_org_check" not in triggers

        # 1. Attempt downgrade to b4c5d6e7f8a9 -> MUST FAIL
        with pytest.raises(Exception, match="IRREVERSIBLE_SECURITY_MIGRATION"):
            command.downgrade(cfg, "b4c5d6e7f8a9")

        # Verify revision unchanged, trigger present, ownership check enforced
        assert cur.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "c5d6e7f8a9b0"
        triggers_after_1 = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        assert "trg_workspace_immutable_org" in triggers_after_1
        assert "trg_workspace_reassign_org_check" not in triggers_after_1

        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            cur.execute("UPDATE workspaces SET organization_id = 'org-unauthorized' WHERE id = ?", (LEGACY_WS_ID,))

        # 2. Attempt downgrade to a3b4c5d6e7f8 -> MUST FAIL
        with pytest.raises(Exception, match="IRREVERSIBLE_SECURITY_MIGRATION"):
            command.downgrade(cfg, "a3b4c5d6e7f8")

        assert cur.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "c5d6e7f8a9b0"
        triggers_after_2 = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        assert "trg_workspace_immutable_org" in triggers_after_2
        assert "trg_workspace_reassign_org_check" not in triggers_after_2

        conn.close()
    finally:
        shutil.rmtree(tmp_dir)


def test_rollback_barrier_case_b_populated_operational_records_sqlite():
    """Case B: Database containing the legacy workspace and thousands of operational records.
    Downgrade attempts MUST fail, trigger remains present, and zero rows are altered.
    """
    tmp_dir = tempfile.mkdtemp()
    db_path = os.path.join(tmp_dir, "test_case_b.db")
    db_url = f"sqlite:///{db_path}"

    try:
        cfg = get_alembic_config(db_url)
        command.upgrade(cfg, "head")

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys = ON")

        # Populate legacy workspace with operational records across dependent tables
        # 1,000 audit log rows
        audit_rows = [
            (i + 1, "admin", f"action_{i}", "success", LEGACY_WS_ID, LEGACY_ORG_ID, "2026-11-20T12:00:00")
            for i in range(1000)
        ]
        cur.executemany(
            "INSERT INTO audit_log (id, username, action, status, workspace_id, organization_id, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?)",
            audit_rows
        )

        # Missions
        cur.execute(
            "INSERT INTO missions (id, workspace_id, username, target, goal, status) VALUES ('m-b15-1', ?, 'admin', 'https://target.test', 'audit', 'active')",
            (LEGACY_WS_ID,)
        )
        # Alerts
        cur.execute(
            "INSERT INTO alerts (id, workspace_id, severity, type, description, status) VALUES ('alt-b15-1', ?, 'high', 'port_scan', 'Test Alert', 'open')",
            (LEGACY_WS_ID,)
        )
        # Scan Results
        cur.execute(
            "INSERT INTO scan_results (id, workspace_id, type, target, scan_type) VALUES ('scan-b15-1', ?, 'network', '10.0.0.1', 'nmap')",
            (LEGACY_WS_ID,)
        )
        # Target Profiles
        cur.execute(
            "INSERT INTO target_profiles (id, workspace_id, target_origin) VALUES ('tp-b15-1', ?, '10.0.0.1')",
            (LEGACY_WS_ID,)
        )
        # Finding Memories
        cur.execute(
            "INSERT INTO finding_memories (id, workspace_id, target_profile_id, target_origin, finding_fingerprint, title, category, normalized_endpoint, validator_id, validation_record_id, mission_id) "
            "VALUES ('fm-b15-1', ?, 'tp-b15-1', '10.0.0.1', 'fp-1', 'Port open', 'port', '/api', 'val-1', 'rec-1', 'm-b15-1')",
            (LEGACY_WS_ID,)
        )
        # Test Ledgers
        cur.execute(
            "INSERT INTO test_ledgers (id, workspace_id, target_profile_id, target_origin, test_signature, normalized_endpoint, vulnerability_family, validator_family, mission_id) "
            "VALUES ('tl-b15-1', ?, 'tp-b15-1', '10.0.0.1', 'sig-1', '/api', 'network', 'port_scan', 'm-b15-1')",
            (LEGACY_WS_ID,)
        )
        conn.commit()

        initial_audit_count = cur.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        assert initial_audit_count == 1000

        # Attempt downgrade to b4c5d6e7f8a9 -> MUST FAIL
        with pytest.raises(Exception, match="IRREVERSIBLE_SECURITY_MIGRATION"):
            command.downgrade(cfg, "b4c5d6e7f8a9")

        assert cur.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "c5d6e7f8a9b0"
        triggers = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        assert "trg_workspace_immutable_org" in triggers
        assert cur.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 1000
        assert cur.execute("SELECT COUNT(*) FROM missions").fetchone()[0] == 1

        # Attempt downgrade to a3b4c5d6e7f8 -> MUST FAIL
        with pytest.raises(Exception, match="IRREVERSIBLE_SECURITY_MIGRATION"):
            command.downgrade(cfg, "a3b4c5d6e7f8")

        assert cur.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "c5d6e7f8a9b0"
        triggers_2 = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        assert "trg_workspace_immutable_org" in triggers_2
        assert cur.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 1000
        assert cur.execute("SELECT COUNT(*) FROM missions").fetchone()[0] == 1

        conn.close()
    finally:
        shutil.rmtree(tmp_dir)


def test_rollback_barrier_case_c_memberships_present_sqlite():
    """Case C: Database containing the legacy workspace plus workspace memberships.
    Downgrade attempts MUST fail, trigger remains present, memberships preserved.
    """
    tmp_dir = tempfile.mkdtemp()
    db_path = os.path.join(tmp_dir, "test_case_c.db")
    db_url = f"sqlite:///{db_path}"

    try:
        cfg = get_alembic_config(db_url)
        command.upgrade(cfg, "head")

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys = ON")

        # Insert user and memberships
        cur.execute("INSERT INTO users (id, username, email, hashed_password, role, is_active) VALUES (301, 'user301', 'u301@test.com', 'h', 'operator', 1)")
        cur.execute("INSERT INTO organization_memberships (user_id, organization_id, role, status) VALUES (301, ?, 'member', 'active')", (LEGACY_ORG_ID,))
        cur.execute("INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (301, ?, 'operator')", (LEGACY_WS_ID,))
        conn.commit()

        # Attempt downgrade to b4c5d6e7f8a9 -> MUST FAIL
        with pytest.raises(Exception, match="IRREVERSIBLE_SECURITY_MIGRATION"):
            command.downgrade(cfg, "b4c5d6e7f8a9")

        assert cur.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "c5d6e7f8a9b0"
        triggers = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        assert "trg_workspace_immutable_org" in triggers
        assert cur.execute("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 301").fetchone()[0] == 1

        # Attempt downgrade to a3b4c5d6e7f8 -> MUST FAIL
        with pytest.raises(Exception, match="IRREVERSIBLE_SECURITY_MIGRATION"):
            command.downgrade(cfg, "a3b4c5d6e7f8")

        assert cur.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "c5d6e7f8a9b0"
        triggers_2 = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        assert "trg_workspace_immutable_org" in triggers_2
        assert cur.execute("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 301").fetchone()[0] == 1

        conn.close()
    finally:
        shutil.rmtree(tmp_dir)


def test_rollback_barrier_case_d_multi_tenant_workspaces_sqlite():
    """Case D: Database containing several organizations and workspaces.
    Downgrade attempts MUST fail, trigger remains present, cross-tenant isolation holds.
    """
    tmp_dir = tempfile.mkdtemp()
    db_path = os.path.join(tmp_dir, "test_case_d.db")
    db_url = f"sqlite:///{db_path}"

    try:
        cfg = get_alembic_config(db_url)
        command.upgrade(cfg, "head")

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys = ON")

        # Create multiple orgs and workspaces
        cur.execute("INSERT INTO organizations (id, slug, name) VALUES ('org-alpha', 'org-alpha', 'Alpha Corp')")
        cur.execute("INSERT INTO organizations (id, slug, name) VALUES ('org-beta', 'org-beta', 'Beta Corp')")
        cur.execute("INSERT INTO workspaces (id, organization_id, slug, name) VALUES ('ws-alpha-1', 'org-alpha', 'ws-alpha', 'Alpha WS')")
        cur.execute("INSERT INTO workspaces (id, organization_id, slug, name) VALUES ('ws-beta-1', 'org-beta', 'ws-beta', 'Beta WS')")
        conn.commit()

        # Attempt downgrade to b4c5d6e7f8a9 -> MUST FAIL
        with pytest.raises(Exception, match="IRREVERSIBLE_SECURITY_MIGRATION"):
            command.downgrade(cfg, "b4c5d6e7f8a9")

        assert cur.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "c5d6e7f8a9b0"
        triggers = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        assert "trg_workspace_immutable_org" in triggers

        # Verify cross-tenant move is strictly rejected
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            cur.execute("UPDATE workspaces SET organization_id = 'org-beta' WHERE id = 'ws-alpha-1'")

        # Attempt downgrade to a3b4c5d6e7f8 -> MUST FAIL
        with pytest.raises(Exception, match="IRREVERSIBLE_SECURITY_MIGRATION"):
            command.downgrade(cfg, "a3b4c5d6e7f8")

        assert cur.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "c5d6e7f8a9b0"
        triggers_2 = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        assert "trg_workspace_immutable_org" in triggers_2

        conn.close()
    finally:
        shutil.rmtree(tmp_dir)


# ─────────────────────────────────────────────────────────────────────────────
# Test 3: PostgreSQL 18.3 Disposable Cluster Rollback Barrier Suite
# ─────────────────────────────────────────────────────────────────────────────

def test_rollback_barrier_postgresql_18_disposable_cluster():
    """Verify rollback barrier refusal and trigger permanence across Cases A-D on PostgreSQL 18.3."""
    pg_ctl_bin = "/usr/lib/postgresql/18/bin/pg_ctl"
    initdb_bin = "/usr/lib/postgresql/18/bin/initdb"
    if not os.path.exists(pg_ctl_bin):
        pytest.skip("PostgreSQL 18 binaries not found")

    pg_dir = tempfile.mkdtemp(prefix="pg18_p3b15_")
    cluster_dir = os.path.join(pg_dir, "data")
    port = 54345

    subprocess.run([initdb_bin, "-D", cluster_dir, "--no-locale", "-E", "UTF8"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([pg_ctl_bin, "-D", cluster_dir, "-o", f"-p {port} -k {pg_dir}", "-l", f"{pg_dir}/pg.log", "start"], check=True)
    time.sleep(1)

    pg_url = f"postgresql://kam@/{os.environ.get('USER', 'kam')}?host={pg_dir}&port={port}"
    subprocess.run(["createdb", "-h", pg_dir, "-p", str(port), os.environ.get("USER", "kam")], check=True)

    try:
        cfg = get_alembic_config(pg_url)
        command.upgrade(cfg, "head")

        engine = sa.create_engine(pg_url)
        with engine.connect() as conn:
            # Confirm version
            ver = conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar()
            assert ver == "c5d6e7f8a9b0"

            # Confirm PG trigger and function
            trg_cnt = conn.execute(sa.text("SELECT COUNT(*) FROM pg_trigger WHERE tgname = 'trg_workspace_immutable_org'")).scalar()
            assert trg_cnt >= 1

            # Populate Cases B, C, D in PostgreSQL
            # Case B: Operational records
            conn.execute(sa.text("""
                INSERT INTO audit_log (id, username, action, status, workspace_id, organization_id, timestamp)
                VALUES (8001, 'admin', 'pg_action', 'ok', '00000000-0000-4000-8000-000000000002', '00000000-0000-4000-8000-000000000001', '2026-11-20T12:00:00')
            """))
            # Case C: Memberships
            conn.execute(sa.text("INSERT INTO users (id, username, email, hashed_password, role, is_active) VALUES (601, 'pg_u601', 'pg601@test.com', 'h', 'operator', true)"))
            conn.execute(sa.text("INSERT INTO organization_memberships (user_id, organization_id, role, status) VALUES (601, '00000000-0000-4000-8000-000000000001', 'analyst', 'active')"))
            conn.execute(sa.text("INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (601, '00000000-0000-4000-8000-000000000002', 'operator')"))
            # Case D: Multi-tenant orgs and workspaces
            conn.execute(sa.text("INSERT INTO organizations (id, slug, name) VALUES ('pg-org-x', 'pg-org-x', 'PG Org X')"))
            conn.execute(sa.text("INSERT INTO organizations (id, slug, name) VALUES ('pg-org-y', 'pg-org-y', 'PG Org Y')"))
            conn.execute(sa.text("INSERT INTO workspaces (id, organization_id, slug, name) VALUES ('pg-ws-x', 'pg-org-x', 'pg-ws-x', 'PG WS X')"))
            conn.commit()

        # 1. Attempt downgrade to b4c5d6e7f8a9 on PostgreSQL -> MUST FAIL
        with pytest.raises(Exception, match="IRREVERSIBLE_SECURITY_MIGRATION"):
            command.downgrade(cfg, "b4c5d6e7f8a9")

        with engine.connect() as conn:
            assert conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar() == "c5d6e7f8a9b0"
            trg_cnt = conn.execute(sa.text("SELECT COUNT(*) FROM pg_trigger WHERE tgname = 'trg_workspace_immutable_org'")).scalar()
            assert trg_cnt >= 1
            # Reassignment must still fail
            with pytest.raises(Exception, match="workspace organization ownership is immutable"):
                conn.execute(sa.text("UPDATE workspaces SET organization_id = 'pg-org-y' WHERE id = 'pg-ws-x'"))

        # 2. Attempt downgrade to a3b4c5d6e7f8 on PostgreSQL -> MUST FAIL
        with pytest.raises(Exception, match="IRREVERSIBLE_SECURITY_MIGRATION"):
            command.downgrade(cfg, "a3b4c5d6e7f8")

        with engine.connect() as conn:
            assert conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar() == "c5d6e7f8a9b0"
            trg_cnt = conn.execute(sa.text("SELECT COUNT(*) FROM pg_trigger WHERE tgname = 'trg_workspace_immutable_org'")).scalar()
            assert trg_cnt >= 1
            assert conn.execute(sa.text("SELECT COUNT(*) FROM audit_log WHERE id = 8001")).scalar() == 1

    finally:
        subprocess.run([pg_ctl_bin, "-D", cluster_dir, "stop", "-m", "immediate"], check=True, stdout=subprocess.DEVNULL)
        shutil.rmtree(pg_dir)


# ─────────────────────────────────────────────────────────────────────────────
# Test 4: Read-Only Live Database Catalog & Accounting Inspection
# ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.skipif(
    os.environ.get("AEGISCORE_ALLOW_LIVE_DB_TEST") != "1",
    reason="Live cyberai.db verification disabled unless AEGISCORE_ALLOW_LIVE_DB_TEST=1",
)
def test_live_database_schema_and_triggers_phase3b15():
    """Verify live cyberai.db has valid schema, zero FK errors, trg_workspace_immutable_org, and 6,493 rows."""
    live_db_path = os.path.join(backend_dir, "cyberai.db")
    assert os.path.exists(live_db_path), "backend/cyberai.db does not exist!"

    conn = sqlite3.connect(f"file:{live_db_path}?mode=ro", uri=True)
    cur = conn.cursor()

    ver = cur.execute("SELECT version_num FROM alembic_version").fetchone()[0]
    assert ver in ("b4c5d6e7f8a9", "c5d6e7f8a9b0"), f"Unexpected version: {ver}"

    assert cur.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert len(cur.execute("PRAGMA foreign_key_check").fetchall()) == 0

    triggers = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
    assert len(triggers) == 9
    expected_triggers = {
        "trg_ws_member_org_check_insert",
        "trg_ws_member_org_check_update",
        "trg_org_member_deactivate_evict_ws",
        "trg_org_member_delete_evict_ws",
        "trg_workspaces_before_delete_preserve_attribution",
        "trg_user_deactivate_evict_memberships",
        "trg_org_member_block_inactive_user_insert",
        "trg_org_member_block_inactive_user_update",
        "trg_workspace_immutable_org",
    }
    for et in expected_triggers:
        assert et in triggers, f"Missing trigger: {et}"

    tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
    total_app_rows = sum(cur.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in tables if not t.startswith('_alembic') and t != "alembic_version")
    assert total_app_rows == 6493, f"Expected 6,493 rows, got {total_app_rows}"

    conn.close()
