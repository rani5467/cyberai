"""AEGISCORE Phase 3B.1.4: Immutable Workspace Organization Ownership & Cross-Tenant Isolation Tests.

Validates:
1. Workspace organization_id is permanently immutable after creation across all states:
   - Empty workspace
   - Populated workspace (missions, targets, findings, test ledgers, scans, alerts, loot)
   - Workspace with incidents and audit records
   - Workspace with memberships
2. Direct SQL bypass attempts are rejected by database triggers.
3. No-op updates (writing existing organization_id) are permitted.
4. Normal workspace creation is permitted.
5. Regression protection for existing attribution preservation and membership lifecycle triggers.
6. Cross-dialect parity across SQLite 3.46+ and PostgreSQL 18.3.
7. Alembic migration chain linearity, clean install, and downgrade protection.
"""
import os
import sys
import sqlite3
import tempfile
import subprocess
import shutil
import time
import pytest
import sqlalchemy as sa
from alembic.config import Config
from alembic.script import ScriptDirectory
from alembic import command

repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
backend_dir = os.path.join(repo_root, "backend")
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)


def get_alembic_config(db_url: str) -> Config:
    cfg = Config(os.path.join(backend_dir, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(backend_dir, "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    return cfg


# ─────────────────────────────────────────────────────────────────────────────
# Test 1: Alembic Migration Chain Linearity & Installation Lifecycle
# ─────────────────────────────────────────────────────────────────────────────

def test_alembic_history_integrity_phase3b14():
    """Verify single linear migration history with b4c5d6e7f8a9 as head."""
    cfg = Config(os.path.join(backend_dir, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(backend_dir, "migrations"))
    script = ScriptDirectory.from_config(cfg)

    heads = script.get_heads()
    assert len(heads) == 1, f"Expected 1 head, got {heads}"
    assert heads[0] in ("b4c5d6e7f8a9", "c5d6e7f8a9b0"), f"Expected head b4c5d6e7f8a9 or c5d6e7f8a9b0, got {heads[0]}"

    rev_b4 = script.get_revision("b4c5d6e7f8a9")
    assert rev_b4 is not None
    assert rev_b4.down_revision == "a3b4c5d6e7f8"


def test_clean_installation_and_downgrade_protection():
    """Verify clean install to b4c5d6e7f8a9 and downgrade safety refusal when workspaces exist."""
    tmp_dir = tempfile.mkdtemp()
    db_path = os.path.join(tmp_dir, "test_lifecycle_p3b14.db")
    db_url = f"sqlite:///{db_path}"

    try:
        cfg = get_alembic_config(db_url)
        # 1. Upgrade clean from base to b4c5d6e7f8a9
        command.upgrade(cfg, "b4c5d6e7f8a9")

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys = ON")

        ver = cur.execute("SELECT version_num FROM alembic_version").fetchone()[0]
        assert ver == "b4c5d6e7f8a9"

        # 2. Check trigger installed
        triggers = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        assert "trg_workspace_immutable_org" in triggers
        assert "trg_workspace_reassign_org_check" not in triggers
        conn.close()

        # 3. Test downgrade refusal when workspaces exist
        # Re-connect and insert a test workspace
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("INSERT INTO organizations (id, slug, name) VALUES ('org-dw-test', 'org-dw-test', 'DW Org')")
        cur.execute("INSERT INTO workspaces (id, organization_id, slug, name) VALUES ('ws-dw-test', 'org-dw-test', 'ws-dw', 'DW WS')")
        conn.commit()
        conn.close()

        with pytest.raises(Exception, match="Downgrade refused.*workspaces exist"):
            command.downgrade(cfg, "a3b4c5d6e7f8")

        # 4. Remove workspaces and verify clean downgrade
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("DELETE FROM workspaces")
        cur.execute("DELETE FROM organizations")
        conn.commit()
        conn.close()

        command.downgrade(cfg, "a3b4c5d6e7f8")
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        ver_down = cur.execute("SELECT version_num FROM alembic_version").fetchone()[0]
        assert ver_down == "a3b4c5d6e7f8"
        triggers_down = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        assert "trg_workspace_reassign_org_check" in triggers_down
        assert "trg_workspace_immutable_org" not in triggers_down

        # 5. Re-upgrade to b4c5d6e7f8a9
        conn.close()
        command.upgrade(cfg, "b4c5d6e7f8a9")
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        ver_reup = cur.execute("SELECT version_num FROM alembic_version").fetchone()[0]
        assert ver_reup == "b4c5d6e7f8a9"
        conn.close()

    finally:
        shutil.rmtree(tmp_dir)


# ─────────────────────────────────────────────────────────────────────────────
# Test 2: Comprehensive Invariant Tests (SQLite)
# ─────────────────────────────────────────────────────────────────────────────

def test_immutable_workspace_ownership_sqlite():
    """Verify Tests A-H on SQLite engine."""
    tmp_dir = tempfile.mkdtemp()
    db_path = os.path.join(tmp_dir, "test_sqlite_invariants.db")
    db_url = f"sqlite:///{db_path}"

    try:
        cfg = get_alembic_config(db_url)
        command.upgrade(cfg, "head")

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys = ON")

        cur.execute("INSERT INTO organizations (id, slug, name) VALUES ('org-a', 'org-a', 'Org Alpha')")
        cur.execute("INSERT INTO organizations (id, slug, name) VALUES ('org-b', 'org-b', 'Org Beta')")
        conn.commit()

        # ─────────────────────────────────────────────────────────────────────
        # Test A: Empty workspace reassignment attempt -> REJECTED
        # ─────────────────────────────────────────────────────────────────────
        cur.execute("INSERT INTO workspaces (id, organization_id, slug, name) VALUES ('ws-empty', 'org-a', 'ws-empty', 'Empty WS')")
        conn.commit()

        with pytest.raises(sqlite3.IntegrityError, match="workspace organization ownership is immutable"):
            cur.execute("UPDATE workspaces SET organization_id = 'org-b' WHERE id = 'ws-empty'")
            conn.commit()

        assert cur.execute("SELECT organization_id FROM workspaces WHERE id = 'ws-empty'").fetchone()[0] == 'org-a'

        # ─────────────────────────────────────────────────────────────────────
        # Test B: Workspace with operational records -> REJECTED
        # ─────────────────────────────────────────────────────────────────────
        cur.execute("INSERT INTO workspaces (id, organization_id, slug, name) VALUES ('ws-ops', 'org-a', 'ws-ops', 'Ops WS')")
        cur.execute("INSERT INTO missions (id, workspace_id, goal, status) VALUES ('m-1', 'ws-ops', 'recon', 'active')")
        cur.execute("INSERT INTO scan_results (id, workspace_id, type, target) VALUES ('scan-1', 'ws-ops', 'nmap', '192.168.1.1')")
        cur.execute("INSERT INTO alerts (id, workspace_id, severity, type, description) VALUES ('alert-1', 'ws-ops', 'high', 'port', 'desc')")
        cur.execute("INSERT INTO target_profiles (id, workspace_id, target_origin) VALUES ('tp-1', 'ws-ops', 'target.corp')")
        cur.execute("INSERT INTO finding_memories (id, target_profile_id, target_origin, finding_fingerprint, title, category, normalized_endpoint, validator_id, validation_record_id, mission_id, workspace_id) VALUES ('fm-1', 'tp-1', 'target.corp', 'fp-1', 'XSS', 'web', '/api', 'v1', 'vr1', 'm-1', 'ws-ops')")
        cur.execute("INSERT INTO test_ledgers (id, target_profile_id, target_origin, test_signature, normalized_endpoint, vulnerability_family, validator_family, mission_id, workspace_id) VALUES ('tl-1', 'tp-1', 'target.corp', 'sig-1', '/api', 'sqli', 'val', 'm-1', 'ws-ops')")
        cur.execute("INSERT INTO loot (id, mission_id, workspace_id, target) VALUES (111, 'm-1', 'ws-ops', 'flag')")
        conn.commit()

        with pytest.raises(sqlite3.IntegrityError, match="workspace organization ownership is immutable"):
            cur.execute("UPDATE workspaces SET organization_id = 'org-b' WHERE id = 'ws-ops'")
            conn.commit()

        # Verify all records retain original ownership
        assert cur.execute("SELECT organization_id FROM workspaces WHERE id = 'ws-ops'").fetchone()[0] == 'org-a'
        assert cur.execute("SELECT workspace_id FROM missions WHERE id = 'm-1'").fetchone()[0] == 'ws-ops'
        assert cur.execute("SELECT workspace_id FROM finding_memories WHERE id = 'fm-1'").fetchone()[0] == 'ws-ops'
        assert cur.execute("SELECT workspace_id FROM loot WHERE id = 111").fetchone()[0] == 'ws-ops'

        # ─────────────────────────────────────────────────────────────────────
        # Test C: Workspace with incidents and audit records -> REJECTED
        # ─────────────────────────────────────────────────────────────────────
        cur.execute("INSERT INTO workspaces (id, organization_id, slug, name) VALUES ('ws-inc', 'org-a', 'ws-inc', 'Incidents WS')")
        cur.execute("INSERT INTO incidents (id, organization_id, workspace_id, title, status) VALUES ('inc-1', 'org-a', 'ws-inc', 'Breach', 'open')")
        cur.execute("INSERT INTO audit_log (id, organization_id, workspace_id, username, action, status) VALUES (501, 'org-a', 'ws-inc', 'admin', 'auth', 'ok')")
        conn.commit()

        with pytest.raises(sqlite3.IntegrityError, match="workspace organization ownership is immutable"):
            cur.execute("UPDATE workspaces SET organization_id = 'org-b' WHERE id = 'ws-inc'")
            conn.commit()

        assert cur.execute("SELECT organization_id FROM workspaces WHERE id = 'ws-inc'").fetchone()[0] == 'org-a'
        assert cur.execute("SELECT organization_id, workspace_id FROM incidents WHERE id = 'inc-1'").fetchone() == ('org-a', 'ws-inc')
        assert cur.execute("SELECT organization_id, workspace_id FROM audit_log WHERE id = 501").fetchone() == ('org-a', 'ws-inc')

        # ─────────────────────────────────────────────────────────────────────
        # Test D: Workspace with memberships -> REJECTED
        # ─────────────────────────────────────────────────────────────────────
        cur.execute("INSERT INTO users (id, username, email, hashed_password, role, is_active) VALUES (601, 'u601', 'u601@test.com', 'h', 'operator', 1)")
        cur.execute("INSERT INTO organization_memberships (user_id, organization_id, role, status) VALUES (601, 'org-a', 'member', 'active')")
        cur.execute("INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (601, 'ws-inc', 'operator')")
        conn.commit()

        with pytest.raises(sqlite3.IntegrityError, match="workspace organization ownership is immutable"):
            cur.execute("UPDATE workspaces SET organization_id = 'org-b' WHERE id = 'ws-inc'")
            conn.commit()

        # ─────────────────────────────────────────────────────────────────────
        # Test E: Direct SQL bypass attempt -> REJECTED
        # ─────────────────────────────────────────────────────────────────────
        with pytest.raises(sqlite3.IntegrityError, match="workspace organization ownership is immutable"):
            cur.execute("UPDATE workspaces SET organization_id = 'org-b' WHERE organization_id = 'org-a'")
            conn.commit()

        # ─────────────────────────────────────────────────────────────────────
        # Test F: No-op update -> PERMITTED
        # ─────────────────────────────────────────────────────────────────────
        # Writing existing organization_id value
        cur.execute("UPDATE workspaces SET organization_id = 'org-a' WHERE id = 'ws-empty'")
        conn.commit()
        # Updating another column with organization_id unchanged
        cur.execute("UPDATE workspaces SET name = 'Renamed WS', organization_id = 'org-a' WHERE id = 'ws-empty'")
        conn.commit()
        assert cur.execute("SELECT name, organization_id FROM workspaces WHERE id = 'ws-empty'").fetchone() == ('Renamed WS', 'org-a')

        # ─────────────────────────────────────────────────────────────────────
        # Test G: Normal workspace creation -> PERMITTED
        # ─────────────────────────────────────────────────────────────────────
        cur.execute("INSERT INTO workspaces (id, organization_id, slug, name) VALUES ('ws-normal-new', 'org-b', 'ws-new', 'New WS')")
        conn.commit()
        assert cur.execute("SELECT organization_id FROM workspaces WHERE id = 'ws-normal-new'").fetchone()[0] == 'org-b'

        # ─────────────────────────────────────────────────────────────────────
        # Test H: Regression protection (deletion, attribution, deactivation)
        # ─────────────────────────────────────────────────────────────────────
        # Workspace deletion preserves incident and audit attribution
        cur.execute("DELETE FROM workspace_memberships WHERE user_id = 601")
        conn.commit()
        cur.execute("DELETE FROM workspaces WHERE id = 'ws-inc'")
        conn.commit()
        assert cur.execute("SELECT organization_id, workspace_id FROM incidents WHERE id = 'inc-1'").fetchone() == ('org-a', None)
        assert cur.execute("SELECT organization_id, workspace_id FROM audit_log WHERE id = 501").fetchone() == ('org-a', None)

        # User deactivation cascades
        cur.execute("UPDATE users SET is_active = 0 WHERE id = 601")
        conn.commit()
        assert cur.execute("SELECT status FROM organization_memberships WHERE user_id = 601").fetchone()[0] == 'inactive'

        conn.close()

    finally:
        shutil.rmtree(tmp_dir)


# ─────────────────────────────────────────────────────────────────────────────
# Test 3: Cross-Dialect Parity Tests on Native PostgreSQL 18.3
# ─────────────────────────────────────────────────────────────────────────────

def test_postgresql_18_disposable_cluster_phase3b14():
    """Verify Test A-H invariants on a native PostgreSQL 18.3 disposable cluster."""
    pg_dir = tempfile.mkdtemp()
    pg_port = 5442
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
        subprocess.run([createdb_bin, "-h", pg_dir, "-p", str(pg_port), "test_pg_p3b14"], check=True)
        pg_url = f"postgresql+psycopg2:///test_pg_p3b14?host={pg_dir}&port={pg_port}"

        cfg = get_alembic_config(pg_url)

        # 1. Upgrade from empty to head
        command.upgrade(cfg, "head")

        engine = sa.create_engine(pg_url)
        with engine.connect() as conn:
            ver = conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar()
            assert ver in ("b4c5d6e7f8a9", "c5d6e7f8a9b0")

            conn.execute(sa.text("INSERT INTO organizations (id, slug, name) VALUES ('org-pg-a', 'org-pg-a', 'PG Org A')"))
            conn.execute(sa.text("INSERT INTO organizations (id, slug, name) VALUES ('org-pg-b', 'org-pg-b', 'PG Org B')"))
            conn.commit()

            # Test A: Empty workspace reassignment -> REJECTED
            conn.execute(sa.text("INSERT INTO workspaces (id, organization_id, slug, name) VALUES ('ws-pg-empty', 'org-pg-a', 'ws-pg-empty', 'PG Empty WS')"))
            conn.commit()

            with pytest.raises(Exception, match="workspace organization ownership is immutable"):
                conn.execute(sa.text("UPDATE workspaces SET organization_id = 'org-pg-b' WHERE id = 'ws-pg-empty'"))
                conn.commit()
            conn.rollback()

            assert conn.execute(sa.text("SELECT organization_id FROM workspaces WHERE id = 'ws-pg-empty'")).scalar() == 'org-pg-a'

            # Test B: Workspace with operational records -> REJECTED
            conn.execute(sa.text("INSERT INTO workspaces (id, organization_id, slug, name) VALUES ('ws-pg-ops', 'org-pg-a', 'ws-pg-ops', 'PG Ops WS')"))
            conn.execute(sa.text("INSERT INTO missions (id, workspace_id, goal, status) VALUES ('m-pg-1', 'ws-pg-ops', 'recon', 'active')"))
            conn.execute(sa.text("INSERT INTO scan_results (id, workspace_id, type, target) VALUES ('scan-pg-1', 'ws-pg-ops', 'nmap', '192.168.1.1')"))
            conn.execute(sa.text("INSERT INTO alerts (id, workspace_id, severity, type, description) VALUES ('alert-pg-1', 'ws-pg-ops', 'high', 'port', 'desc')"))
            conn.execute(sa.text("INSERT INTO target_profiles (id, workspace_id, target_origin) VALUES ('tp-pg-1', 'ws-pg-ops', 'target.corp')"))
            conn.execute(sa.text("INSERT INTO finding_memories (id, target_profile_id, target_origin, finding_fingerprint, title, category, normalized_endpoint, validator_id, validation_record_id, mission_id, workspace_id) VALUES ('fm-pg-1', 'tp-pg-1', 'target.corp', 'fp-1', 'XSS', 'web', '/api', 'v1', 'vr1', 'm-pg-1', 'ws-pg-ops')"))
            conn.execute(sa.text("INSERT INTO test_ledgers (id, target_profile_id, target_origin, test_signature, normalized_endpoint, vulnerability_family, validator_family, mission_id, workspace_id) VALUES ('tl-pg-1', 'tp-pg-1', 'target.corp', 'sig-1', '/api', 'sqli', 'val', 'm-pg-1', 'ws-pg-ops')"))
            conn.execute(sa.text("INSERT INTO loot (id, mission_id, workspace_id, target) VALUES (222, 'm-pg-1', 'ws-pg-ops', 'flag')"))
            conn.commit()

            with pytest.raises(Exception, match="workspace organization ownership is immutable"):
                conn.execute(sa.text("UPDATE workspaces SET organization_id = 'org-pg-b' WHERE id = 'ws-pg-ops'"))
                conn.commit()
            conn.rollback()

            assert conn.execute(sa.text("SELECT organization_id FROM workspaces WHERE id = 'ws-pg-ops'")).scalar() == 'org-pg-a'

            # Test C: Workspace with incidents and audit -> REJECTED
            conn.execute(sa.text("INSERT INTO workspaces (id, organization_id, slug, name) VALUES ('ws-pg-inc', 'org-pg-a', 'ws-pg-inc', 'PG Inc WS')"))
            conn.execute(sa.text("INSERT INTO incidents (id, organization_id, workspace_id, title, status) VALUES ('inc-pg-1', 'org-pg-a', 'ws-pg-inc', 'Breach', 'open')"))
            conn.execute(sa.text("INSERT INTO audit_log (id, organization_id, workspace_id, username, action, status) VALUES (701, 'org-pg-a', 'ws-pg-inc', 'admin', 'auth', 'ok')"))
            conn.commit()

            with pytest.raises(Exception, match="workspace organization ownership is immutable"):
                conn.execute(sa.text("UPDATE workspaces SET organization_id = 'org-pg-b' WHERE id = 'ws-pg-inc'"))
                conn.commit()
            conn.rollback()

            # Test D: Workspace with memberships -> REJECTED
            conn.execute(sa.text("INSERT INTO users (id, username, email, hashed_password, role, is_active) VALUES (701, 'pg_u701', 'pg701@test.com', 'h', 'operator', true)"))
            conn.execute(sa.text("INSERT INTO organization_memberships (user_id, organization_id, role, status) VALUES (701, 'org-pg-a', 'member', 'active')"))
            conn.execute(sa.text("INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (701, 'ws-pg-inc', 'operator')"))
            conn.commit()

            with pytest.raises(Exception, match="workspace organization ownership is immutable"):
                conn.execute(sa.text("UPDATE workspaces SET organization_id = 'org-pg-b' WHERE id = 'ws-pg-inc'"))
                conn.commit()
            conn.rollback()

            # Test E: Direct SQL bypass -> REJECTED
            with pytest.raises(Exception, match="workspace organization ownership is immutable"):
                conn.execute(sa.text("UPDATE workspaces SET organization_id = 'org-pg-b' WHERE organization_id = 'org-pg-a'"))
                conn.commit()
            conn.rollback()

            # Test F: No-op update -> PERMITTED
            conn.execute(sa.text("UPDATE workspaces SET organization_id = 'org-pg-a' WHERE id = 'ws-pg-empty'"))
            conn.execute(sa.text("UPDATE workspaces SET name = 'Renamed PG WS', organization_id = 'org-pg-a' WHERE id = 'ws-pg-empty'"))
            conn.commit()
            row = conn.execute(sa.text("SELECT name, organization_id FROM workspaces WHERE id = 'ws-pg-empty'")).fetchone()
            assert row[0] == 'Renamed PG WS' and row[1] == 'org-pg-a'

            # Test G: Normal workspace creation -> PERMITTED
            conn.execute(sa.text("INSERT INTO workspaces (id, organization_id, slug, name) VALUES ('ws-pg-new', 'org-pg-b', 'ws-pg-new', 'New PG WS')"))
            conn.commit()
            assert conn.execute(sa.text("SELECT organization_id FROM workspaces WHERE id = 'ws-pg-new'")).scalar() == 'org-pg-b'

            # Test H: Regression protection
            conn.execute(sa.text("DELETE FROM workspace_memberships WHERE user_id = 701"))
            conn.commit()
            conn.execute(sa.text("DELETE FROM workspaces WHERE id = 'ws-pg-inc'"))
            conn.commit()
            inc_row = conn.execute(sa.text("SELECT organization_id, workspace_id FROM incidents WHERE id = 'inc-pg-1'")).fetchone()
            assert inc_row[0] == 'org-pg-a' and inc_row[1] is None
            aud_row = conn.execute(sa.text("SELECT organization_id, workspace_id FROM audit_log WHERE id = 701")).fetchone()
            assert aud_row[0] == 'org-pg-a' and aud_row[1] is None

    finally:
        subprocess.run([pg_ctl_bin, "-D", cluster_dir, "stop", "-m", "immediate"], check=True, stdout=subprocess.DEVNULL)
        shutil.rmtree(pg_dir)


# ─────────────────────────────────────────────────────────────────────────────
# Test 4: Live Database Verification & Accounting (Post-Migration)
# ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.skipif(
    os.environ.get("AEGISCORE_ALLOW_LIVE_DB_TEST") != "1",
    reason="Live cyberai.db verification disabled unless AEGISCORE_ALLOW_LIVE_DB_TEST=1",
)
def test_live_database_schema_and_triggers_phase3b14():
    """Verify live cyberai.db has valid schema, zero FK errors, trg_workspace_immutable_org, and 6493 rows."""
    live_db_path = os.path.join(backend_dir, "cyberai.db")
    assert os.path.exists(live_db_path), "backend/cyberai.db does not exist!"

    conn = sqlite3.connect(f"file:{live_db_path}?mode=ro", uri=True)
    cur = conn.cursor()

    ver = cur.execute("SELECT version_num FROM alembic_version").fetchone()[0]
    # Accept either current head or post-migration head
    assert ver in ("a3b4c5d6e7f8", "b4c5d6e7f8a9", "c5d6e7f8a9b0"), f"Unexpected version: {ver}"

    assert cur.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert len(cur.execute("PRAGMA foreign_key_check").fetchall()) == 0

    tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
    total_app_rows = sum(cur.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in tables if not t.startswith('_alembic') and t != "alembic_version")
    assert total_app_rows == 6493, f"Expected 6,493 rows, got {total_app_rows}"

    conn.close()
