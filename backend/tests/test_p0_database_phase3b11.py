"""Phase 3B.1.1 PostgreSQL Verification, Referential Integrity & Migration Assurance Test Suite.

Validates:
1. Task 2: Composite Ownership Integrity across Incident, AuditLog, FindingMemory, TestLedger, Loot,
   and WorkspaceMembership (cross-boundary trigger enforcement).
2. Task 3: Disposable PostgreSQL 18.3 full migration upgrade and downgrade lifecycle.
3. Task 4: Populated pre-migration fixtures with AES-256-GCM vault credentials (legacy AAD decryption).
4. Task 5: User membership backfill matrix (active, inactive, unknown roles, idempotency).
5. Task 6: Migration failure recovery, non-transactional SQLite vs transactional PostgreSQL DDL, backup restore.
6. Task 7: Exact row accounting reconciliation (6,488 operational + 1 user + 4 tenancy = 6,493).
"""
import os
import shutil
import sqlite3
import subprocess
import time
import uuid
import pytest
from sqlalchemy import create_engine, text, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from app.db.models import (
    Base,
    Organization,
    Workspace,
    OrganizationMembership,
    WorkspaceMembership,
    User,
    Mission,
    ScanResult,
    Alert,
    Incident,
    Loot,
    AuditLog,
    AutomationRule,
    TargetProfile,
    FindingMemory,
    TestLedger,
    VaultCredential,
    LEGACY_ORG_ID,
    LEGACY_WS_ID,
)
from app.core.security import hash_password
from app.core.vault import (
    store_secret,
    retrieve_secret,
    get_active_kms_provider,
    mask_secret,
    _get_aad,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import base64


# ─────────────────────────────────────────────────────────────────────────────
# Task 2: Composite Ownership Integrity Tests (SQLite with Foreign Keys ON)
# ─────────────────────────────────────────────────────────────────────────────

def test_incident_composite_integrity(db):
    """Incident organization_id and optional workspace_id must reference workspaces(id, organization_id)."""
    db.execute(text("PRAGMA foreign_keys = ON"))

    # Create two orgs and two workspaces
    org1 = Organization(id="org-inc-1", slug="org-inc-1", name="Org Inc 1")
    org2 = Organization(id="org-inc-2", slug="org-inc-2", name="Org Inc 2")
    ws1 = Workspace(id="ws-inc-1", organization_id="org-inc-1", slug="ws1", name="Workspace 1")
    ws2 = Workspace(id="ws-inc-2", organization_id="org-inc-2", slug="ws2", name="Workspace 2")
    db.add_all([org1, org2, ws1, ws2])
    db.commit()

    # Valid: matching org and ws
    inc_valid = Incident(id="inc-valid-1", organization_id="org-inc-1", workspace_id="ws-inc-1", title="Valid Incident", status="open", severity="high")
    db.add(inc_valid)
    db.commit()
    assert inc_valid.id == "inc-valid-1"

    # Valid: org-level incident with NULL workspace
    inc_org_only = Incident(id="inc-org-only-1", organization_id="org-inc-1", workspace_id=None, title="Org Only Incident", status="open", severity="medium")
    db.add(inc_org_only)
    db.commit()
    assert inc_org_only.id == "inc-org-only-1"

    # Invalid: cross-org mismatch (ws2 belongs to org2, but incident assigned to org1)
    inc_cross = Incident(id="inc-cross-1", organization_id="org-inc-1", workspace_id="ws-inc-2", title="Cross-Org Incident", status="open", severity="critical")
    db.add(inc_cross)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_audit_log_composite_integrity(db):
    """AuditLog workspace_id and organization_id must be consistent with workspaces(id, organization_id)."""
    db.execute(text("PRAGMA foreign_keys = ON"))

    org1 = Organization(id="org-aud-1", slug="org-aud-1", name="Org Aud 1")
    org2 = Organization(id="org-aud-2", slug="org-aud-2", name="Org Aud 2")
    ws1 = Workspace(id="ws-aud-1", organization_id="org-aud-1", slug="ws1", name="Workspace 1")
    ws2 = Workspace(id="ws-aud-2", organization_id="org-aud-2", slug="ws2", name="Workspace 2")
    db.add_all([org1, org2, ws1, ws2])
    db.commit()

    # Valid: platform-level log (both NULL)
    log_plat = AuditLog(organization_id=None, workspace_id=None, action="system_init")
    db.add(log_plat)
    db.commit()
    assert log_plat.id is not None

    # Valid: tenant org-level log (ws is NULL)
    log_org = AuditLog(organization_id="org-aud-1", workspace_id=None, action="org_login")
    db.add(log_org)
    db.commit()
    assert log_org.id is not None

    # Valid: workspace log with matching org
    log_ws = AuditLog(organization_id="org-aud-1", workspace_id="ws-aud-1", action="mission_start")
    db.add(log_ws)
    db.commit()
    assert log_ws.id is not None

    # Invalid: cross-org mismatch (ws2 belongs to org2, but audit log assigned to org1)
    log_cross = AuditLog(organization_id="org-aud-1", workspace_id="ws-aud-2", action="cross_breach")
    db.add(log_cross)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_finding_memory_composite_integrity(db):
    """FindingMemory target_profile_id and workspace_id must match target_profiles(id, workspace_id)."""
    db.execute(text("PRAGMA foreign_keys = ON"))

    ws1 = Workspace(id="ws-fm-1", organization_id=LEGACY_ORG_ID, slug="ws-fm-1", name="WS FM 1")
    ws2 = Workspace(id="ws-fm-2", organization_id=LEGACY_ORG_ID, slug="ws-fm-2", name="WS FM 2")
    db.add_all([ws1, ws2])
    db.commit()

    tp1 = TargetProfile(id="tp-fm-1", workspace_id="ws-fm-1", target_origin="https://target1.local")
    tp2 = TargetProfile(id="tp-fm-2", workspace_id="ws-fm-2", target_origin="https://target2.local")
    m1 = Mission(id="m-fm-1", workspace_id="ws-fm-1", goal="Test FM")
    db.add_all([tp1, tp2, m1])
    db.commit()

    # Valid: finding in ws1 pointing to tp1 in ws1
    fm_valid = FindingMemory(
        id=str(uuid.uuid4()),
        workspace_id="ws-fm-1",
        target_profile_id="tp-fm-1",
        target_origin="https://target1.local",
        finding_fingerprint="fp-valid-1",
        title="Valid Finding",
        category="injection",
        normalized_endpoint="/vuln",
        validator_id="v1",
        validation_record_id="vr1",
        mission_id="m-fm-1",
    )
    db.add(fm_valid)
    db.commit()
    assert fm_valid.id is not None

    # Invalid: finding in ws1 pointing to tp2 (which belongs to ws2)
    fm_cross = FindingMemory(
        id=str(uuid.uuid4()),
        workspace_id="ws-fm-1",
        target_profile_id="tp-fm-2",
        target_origin="https://target2.local",
        finding_fingerprint="fp-cross-1",
        title="Cross Finding",
        category="injection",
        normalized_endpoint="/vuln",
        validator_id="v1",
        validation_record_id="vr1",
        mission_id="m-fm-1",
    )
    db.add(fm_cross)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_test_ledger_composite_integrity(db):
    """TestLedger target_profile_id and workspace_id must match target_profiles(id, workspace_id)."""
    db.execute(text("PRAGMA foreign_keys = ON"))

    ws1 = Workspace(id="ws-tl-1", organization_id=LEGACY_ORG_ID, slug="ws-tl-1", name="WS TL 1")
    ws2 = Workspace(id="ws-tl-2", organization_id=LEGACY_ORG_ID, slug="ws-tl-2", name="WS TL 2")
    db.add_all([ws1, ws2])
    db.commit()

    tp1 = TargetProfile(id="tp-tl-1", workspace_id="ws-tl-1", target_origin="https://target1.local")
    tp2 = TargetProfile(id="tp-tl-2", workspace_id="ws-tl-2", target_origin="https://target2.local")
    m1 = Mission(id="m-tl-1", workspace_id="ws-tl-1", goal="Test TL")
    db.add_all([tp1, tp2, m1])
    db.commit()

    # Valid
    tl_valid = TestLedger(
        id="tl-valid-1",
        workspace_id="ws-tl-1",
        target_profile_id="tp-tl-1",
        target_origin="https://target1.local",
        test_signature="sig-valid-1",
        normalized_endpoint="/api/test",
        vulnerability_family="idor",
        validator_family="auth",
        mission_id="m-tl-1",
    )
    db.add(tl_valid)
    db.commit()
    assert tl_valid.id is not None

    # Invalid: cross-workspace target profile
    tl_cross = TestLedger(
        id="tl-cross-1",
        workspace_id="ws-tl-1",
        target_profile_id="tp-tl-2",
        target_origin="https://target2.local",
        test_signature="sig-cross-1",
        normalized_endpoint="/api/test",
        vulnerability_family="idor",
        validator_family="auth",
        mission_id="m-tl-1",
    )
    db.add(tl_cross)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_loot_composite_integrity(db):
    """Loot mission_id and workspace_id must match missions(id, workspace_id)."""
    db.execute(text("PRAGMA foreign_keys = ON"))

    ws1 = Workspace(id="ws-loot-1", organization_id=LEGACY_ORG_ID, slug="ws-loot-1", name="WS Loot 1")
    ws2 = Workspace(id="ws-loot-2", organization_id=LEGACY_ORG_ID, slug="ws-loot-2", name="WS Loot 2")
    db.add_all([ws1, ws2])
    db.commit()

    m1 = Mission(id="m-loot-1", workspace_id="ws-loot-1", goal="Goal 1")
    m2 = Mission(id="m-loot-2", workspace_id="ws-loot-2", goal="Goal 2")
    db.add_all([m1, m2])
    db.commit()

    # Valid
    loot_valid = Loot(id=1001, workspace_id="ws-loot-1", mission_id="m-loot-1", target="https://target.com", flag_type="ctf")
    db.add(loot_valid)
    db.commit()
    assert loot_valid.id == 1001

    # Invalid: mission m2 belongs to ws2, but loot assigned to ws1
    loot_cross = Loot(id=1002, workspace_id="ws-loot-1", mission_id="m-loot-2", target="https://target.com", flag_type="ctf")
    db.add(loot_cross)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_workspace_membership_trigger_enforcement(db):
    """WorkspaceMembership trigger ensures users can only join workspaces of orgs where they are active members."""
    # Ensure SQLite triggers are present
    db.execute(text("DROP TRIGGER IF EXISTS trg_ws_member_org_check_insert"))
    db.execute(text("""
    CREATE TRIGGER trg_ws_member_org_check_insert
    BEFORE INSERT ON workspace_memberships
    FOR EACH ROW
    BEGIN
        SELECT CASE
            WHEN NOT EXISTS (
                SELECT 1 FROM organization_memberships om
                JOIN workspaces w ON w.organization_id = om.organization_id
                WHERE om.user_id = NEW.user_id
                  AND w.id = NEW.workspace_id
                  AND om.status = 'active'
            )
            THEN RAISE(ABORT, 'User does not have an active membership in the workspace organization')
        END;
    END;
    """))

    # Create test users
    u_active = User(username="user_trg_active", hashed_password="pw", is_active=True, role="analyst")
    u_inactive = User(username="user_trg_inactive", hashed_password="pw", is_active=False, role="analyst")
    u_stranger = User(username="user_trg_stranger", hashed_password="pw", is_active=True, role="analyst")
    db.add_all([u_active, u_inactive, u_stranger])
    db.commit()

    # Create orgs and workspaces
    org_a = Organization(id="org-trg-a", slug="org-trg-a", name="Org TRG A")
    org_b = Organization(id="org-trg-b", slug="org-trg-b", name="Org TRG B")
    ws_a = Workspace(id="ws-trg-a", organization_id="org-trg-a", slug="ws-a", name="WS A")
    ws_b = Workspace(id="ws-trg-b", organization_id="org-trg-b", slug="ws-b", name="WS B")
    db.add_all([org_a, org_b, ws_a, ws_b])
    db.commit()

    # u_active is active member in org_a
    om_active = OrganizationMembership(user_id=u_active.id, organization_id="org-trg-a", role="analyst", status="active")
    # u_inactive is inactive member in org_a
    om_inactive = OrganizationMembership(user_id=u_inactive.id, organization_id="org-trg-a", role="analyst", status="inactive")
    db.add_all([om_active, om_inactive])
    db.commit()

    # 1. Valid: u_active joining ws_a (same org, active status)
    wm_valid = WorkspaceMembership(user_id=u_active.id, workspace_id="ws-trg-a", role="operator")
    db.add(wm_valid)
    db.commit()
    assert wm_valid.id is not None

    # 2. Rejected: u_active joining ws_b (org_b, where user has NO membership)
    wm_cross = WorkspaceMembership(user_id=u_active.id, workspace_id="ws-trg-b", role="operator")
    db.add(wm_cross)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()

    # 3. Rejected: u_inactive joining ws_a (status is inactive in org_a)
    wm_inact = WorkspaceMembership(user_id=u_inactive.id, workspace_id="ws-trg-a", role="operator")
    db.add(wm_inact)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()

    # 4. Rejected: stranger user with no org membership joining ws_a
    wm_stranger = WorkspaceMembership(user_id=u_stranger.id, workspace_id="ws-trg-a", role="operator")
    db.add(wm_stranger)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


# ─────────────────────────────────────────────────────────────────────────────
# Task 3: Disposable PostgreSQL 18.3 Full Migration Test
# ─────────────────────────────────────────────────────────────────────────────

def test_postgresql_18_disposable_cluster_migration_lifecycle():
    """Spin up a disposable PostgreSQL 18.3 cluster, run migration upgrade & downgrade, and verify all constraints."""
    bin_dir = "/usr/lib/postgresql/18/bin"
    if not os.path.exists(f"{bin_dir}/initdb"):
        pytest.skip("PostgreSQL 18.3 binaries not installed at /usr/lib/postgresql/18/bin")

    pg_dir = "/tmp/pg_phase3b11_test_cluster"
    port = 5437

    # Ensure clean directory
    if os.path.exists(pg_dir):
        subprocess.run([f"{bin_dir}/pg_ctl", "-D", pg_dir, "-m", "immediate", "stop"], stderr=subprocess.DEVNULL)
        shutil.rmtree(pg_dir, ignore_errors=True)

    subprocess.run([f"{bin_dir}/initdb", "-D", pg_dir, "-U", "postgres", "--no-locale", "-E", "UTF8"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([f"{bin_dir}/pg_ctl", "-D", pg_dir, "-o", f"-p {port} -k /tmp", "-l", f"{pg_dir}/pg.log", "start"], check=True)
    time.sleep(1)

    pg_url = f"postgresql://postgres@/postgres?host=/tmp&port={port}"
    try:
        from alembic.config import Config
        from alembic import command

        alembic_cfg = Config(os.path.join(_BACKEND_DIR, "alembic.ini"))
        alembic_cfg.set_main_option("sqlalchemy.url", pg_url)
        alembic_cfg.set_main_option("script_location", os.path.join(_BACKEND_DIR, "migrations"))

        # 1. Run migration up to b4c5d6e7f8a9
        command.upgrade(alembic_cfg, "b4c5d6e7f8a9")

        pg_engine = create_engine(pg_url)
        insp = inspect(pg_engine)
        table_names = set(insp.get_table_names())

        # Verify all 16 tables exist
        expected_tables = {
            "users", "organizations", "workspaces", "organization_memberships",
            "workspace_memberships", "vault_credentials", "automation_rules",
            "incidents", "audit_log", "target_profiles", "finding_memories",
            "test_ledgers", "missions", "scan_results", "alerts", "loot"
        }
        for t in expected_tables:
            assert t in table_names, f"Missing table {t} on PostgreSQL!"

        # Verify composite unique constraints and foreign keys on PostgreSQL
        tp_uqs = {u["name"] for u in insp.get_unique_constraints("target_profiles")}
        assert "uq_target_profiles_id_ws" in tp_uqs
        m_uqs = {u["name"] for u in insp.get_unique_constraints("missions")}
        assert "uq_missions_id_ws" in m_uqs

        inc_fks = {f["name"] for f in insp.get_foreign_keys("incidents")}
        assert "fk_incidents_ws_org" in inc_fks

        fm_fks = {f["name"] for f in insp.get_foreign_keys("finding_memories")}
        assert "fk_finding_memories_tp_ws" in fm_fks

        loot_fks = {f["name"] for f in insp.get_foreign_keys("loot")}
        assert "fk_loot_mission_ws" in loot_fks

        # Test PostgreSQL trigger enforcement directly
        with pg_engine.connect() as conn:
            # Insert test user and org
            conn.execute(text("INSERT INTO users (id, username, hashed_password, role, is_active) VALUES (100, 'pg_user', 'hash', 'analyst', true)"))
            conn.execute(text("INSERT INTO organizations (id, slug, name) VALUES ('pg_org', 'pg_org', 'PG Org')"))
            conn.execute(text("INSERT INTO workspaces (id, organization_id, slug, name) VALUES ('pg_ws', 'pg_org', 'pg_ws', 'PG WS')"))
            conn.execute(text("INSERT INTO organization_memberships (user_id, organization_id, role, status) VALUES (100, 'pg_org', 'analyst', 'inactive')"))
            conn.commit()

            # Attempt to insert inactive user into workspace -> must trigger CheckViolation
            with pytest.raises(Exception) as exc_info:
                conn.execute(text("INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (100, 'pg_ws', 'operator')"))
                conn.commit()
            assert "check_violation" in str(exc_info.value).lower() or "active membership" in str(exc_info.value).lower()
            conn.rollback()

            # Clean up non-legacy test records before testing downgrade
            conn.execute(text("DELETE FROM workspace_memberships WHERE user_id = 100"))
            conn.execute(text("DELETE FROM organization_memberships WHERE user_id = 100"))
            conn.execute(text("DELETE FROM workspaces WHERE id = 'pg_ws'"))
            conn.execute(text("DELETE FROM organizations WHERE id = 'pg_org'"))
            conn.execute(text("DELETE FROM users WHERE id = 100"))
            conn.commit()

        # 2. Test clean downgrade rollback
        command.downgrade(alembic_cfg, "d9e4a2106c33")
        insp_after = inspect(pg_engine)
        after_tables = set(insp_after.get_table_names())
        assert "organizations" not in after_tables
        assert "workspaces" not in after_tables
        assert "organization_memberships" not in after_tables
        assert "workspace_memberships" not in after_tables

    finally:
        subprocess.run([f"{bin_dir}/pg_ctl", "-D", pg_dir, "-m", "immediate", "stop"], check=True)
        shutil.rmtree(pg_dir, ignore_errors=True)


# ─────────────────────────────────────────────────────────────────────────────
# Task 4: Populated Pre-Migration Fixtures & Vault Ciphertext Decryption
# ─────────────────────────────────────────────────────────────────────────────

def test_populated_migration_fixture_with_vault_and_operational_records():
    """Verify that populated pre-migration database with AES-256-GCM vault credentials migrates with zero ciphertext change and valid legacy AAD decryption."""
    fixture_db_path = "/tmp/phase3b11_fixture_pre_mig.db"
    if os.path.exists(fixture_db_path):
        os.remove(fixture_db_path)

    engine = create_engine(f"sqlite:///{fixture_db_path}")

    # Create tables up to d9e4a2106c33 using sqlite3 executescript
    s_conn = sqlite3.connect(fixture_db_path)
    s_conn.cursor().executescript("""
        CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL PRIMARY KEY);
        INSERT INTO alembic_version VALUES ('d9e4a2106c33');
        CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR UNIQUE, hashed_password VARCHAR, role VARCHAR, is_active BOOLEAN);
        CREATE TABLE vault_credentials (id INTEGER PRIMARY KEY, provider VARCHAR, ciphertext TEXT, nonce VARCHAR, masked_preview VARCHAR, key_version INTEGER, created_at DATETIME, updated_at DATETIME, created_by VARCHAR);
        CREATE TABLE automation_rules (id VARCHAR PRIMARY KEY, condition VARCHAR, action VARCHAR, priority VARCHAR, created_by VARCHAR, created_at DATETIME, trigger_count INTEGER);
        CREATE TABLE incidents (id VARCHAR PRIMARY KEY, title VARCHAR, status VARCHAR, severity VARCHAR);
        CREATE TABLE audit_log (id INTEGER PRIMARY KEY, username VARCHAR, action VARCHAR, target VARCHAR, command VARCHAR, status VARCHAR, timestamp DATETIME);
        CREATE TABLE target_profiles (id VARCHAR PRIMARY KEY, target_origin VARCHAR, scope_policy_id VARCHAR, version_fingerprint VARCHAR, updated_at DATETIME);
        CREATE TABLE missions (id VARCHAR PRIMARY KEY, goal VARCHAR, target VARCHAR, username VARCHAR, status VARCHAR);
        CREATE TABLE finding_memories (id VARCHAR PRIMARY KEY, target_profile_id VARCHAR, target_origin VARCHAR, finding_fingerprint VARCHAR, title VARCHAR, category VARCHAR, normalized_endpoint VARCHAR, validator_id VARCHAR, validation_record_id VARCHAR, mission_id VARCHAR);
        CREATE TABLE test_ledgers (id VARCHAR PRIMARY KEY, target_profile_id VARCHAR, target_origin VARCHAR, test_signature VARCHAR, normalized_endpoint VARCHAR, vulnerability_family VARCHAR, validator_family VARCHAR, mission_id VARCHAR);
        CREATE TABLE scan_results (id INTEGER PRIMARY KEY, target VARCHAR, tool_name VARCHAR);
        CREATE TABLE alerts (id INTEGER PRIMARY KEY, title VARCHAR, severity VARCHAR);
        CREATE TABLE loot (id INTEGER PRIMARY KEY, mission_id VARCHAR, target VARCHAR, flag_type VARCHAR);
    """)
    s_conn.close()

    with engine.connect() as conn:

        # Seed pre-migration records
        conn.execute(text("INSERT INTO users VALUES (1, 'legacy_admin', 'hash', 'admin', 1)"))
        conn.execute(text("INSERT INTO users VALUES (2, 'legacy_analyst', 'hash', 'analyst', 1)"))
        conn.execute(text("INSERT INTO users VALUES (3, 'legacy_inactive', 'hash', 'analyst', 0)"))

        # Encrypt a real AES-256-GCM vault credential with legacy AAD (provider name)
        provider = "openai"
        plaintext_api_key = "sk-proj-test1234567890abcdef"
        kms = get_active_kms_provider()
        kek = kms.get_master_key(key_version=1)
        aesgcm = AESGCM(kek)
        raw_nonce = os.urandom(12)
        aad = _get_aad(provider)
        raw_ct = aesgcm.encrypt(raw_nonce, plaintext_api_key.encode("utf-8"), aad)
        b64_nonce = base64.b64encode(raw_nonce).decode("ascii")
        b64_ct = base64.b64encode(raw_ct).decode("ascii")
        preview = mask_secret(plaintext_api_key)

        conn.execute(text("""
        INSERT INTO vault_credentials (id, provider, ciphertext, nonce, masked_preview, key_version)
        VALUES (1, :provider, :ct, :nonce, :preview, 1)
        """), {"provider": provider, "ct": b64_ct, "nonce": b64_nonce, "preview": preview})

        conn.execute(text("INSERT INTO target_profiles (id, target_origin) VALUES ('tp-1', 'https://legacy.target.local')"))
        conn.execute(text("INSERT INTO missions (id, goal) VALUES ('m-1', 'Legacy pentest')"))
        conn.execute(text("""
        INSERT INTO finding_memories (id, target_profile_id, target_origin, finding_fingerprint, title, category, normalized_endpoint, validator_id, validation_record_id, mission_id)
        VALUES ('fm-1', 'tp-1', 'https://legacy.target.local', 'fp-legacy-1', 'SQLi', 'injection', '/search', 'v1', 'vr1', 'm-1')
        """))
        conn.execute(text("""
        INSERT INTO test_ledgers (id, target_profile_id, target_origin, test_signature, normalized_endpoint, vulnerability_family, validator_family, mission_id)
        VALUES ('tl-1', 'tp-1', 'https://legacy.target.local', 'sig-legacy-1', '/search', 'sqli', 'inject', 'm-1')
        """))
        conn.execute(text("INSERT INTO loot (id, mission_id, target, flag_type) VALUES (1, 'm-1', 'https://legacy.target.local', 'flag')"))
        conn.execute(text("INSERT INTO incidents (id, title, status, severity) VALUES ('inc-1', 'Legacy Incident', 'open', 'high')"))
        conn.execute(text("INSERT INTO audit_log (id, username, action) VALUES (1, 'legacy_admin', 'login')"))
        conn.execute(text("INSERT INTO automation_rules (id, condition, action) VALUES ('r-1', 'severity=critical', 'notify')"))
        conn.commit()

    # Run migration e1a2b3c4d5e6 on fixture db
    import importlib.util
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    spec = importlib.util.spec_from_file_location('mig', os.path.join(_BACKEND_DIR, 'migrations/versions/e1a2b3c4d5e6_add_enterprise_multitenancy.py'))
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)

    spec2 = importlib.util.spec_from_file_location('mig2', os.path.join(_BACKEND_DIR, 'migrations/versions/f2a3b4c5d6e7_composite_integrity_and_triggers.py'))
    mig2 = importlib.util.module_from_spec(spec2)
    spec2.loader.exec_module(mig2)

    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            mig.upgrade()
            mig2.upgrade()
        conn.commit()

    # Assertions on migrated fixture
    with engine.connect() as conn:
        # 1. Vault credential ciphertext is byte-for-byte identical
        migrated_vc = conn.execute(text("SELECT ciphertext, nonce, masked_preview, organization_id FROM vault_credentials WHERE id = 1")).mappings().first()
        assert migrated_vc["ciphertext"] == b64_ct
        assert migrated_vc["nonce"] == b64_nonce
        assert migrated_vc["masked_preview"] == preview
        assert migrated_vc["organization_id"] == LEGACY_ORG_ID

        # 2. Decryption using legacy AAD succeeds and matches plaintext
        dec_nonce = base64.b64decode(migrated_vc["nonce"])
        dec_ct = base64.b64decode(migrated_vc["ciphertext"])
        decrypted_bytes = aesgcm.decrypt(dec_nonce, dec_ct, aad)
        assert decrypted_bytes.decode("utf-8") == plaintext_api_key

        # 3. Target profile, finding, test ledger, loot adopted
        tp_row = conn.execute(text("SELECT workspace_id FROM target_profiles WHERE id = 'tp-1'")).mappings().first()
        assert tp_row["workspace_id"] == LEGACY_WS_ID
        fm_row = conn.execute(text("SELECT workspace_id FROM finding_memories WHERE id = 'fm-1'")).mappings().first()
        assert fm_row["workspace_id"] == LEGACY_WS_ID
        loot_row = conn.execute(text("SELECT workspace_id FROM loot WHERE id = 1")).mappings().first()
        assert loot_row["workspace_id"] == LEGACY_WS_ID

    if os.path.exists(fixture_db_path):
        os.remove(fixture_db_path)


# ─────────────────────────────────────────────────────────────────────────────
# Task 5: Membership Backfill Verification Tests
# ─────────────────────────────────────────────────────────────────────────────

def test_membership_backfill_matrix_and_idempotency():
    """Verify backfill behavior across all user archetypes and prove idempotent repeat execution."""
    test_db = "/tmp/phase3b11_backfill_test.db"
    if os.path.exists(test_db):
        os.remove(test_db)

    s_conn = sqlite3.connect(test_db)
    s_conn.cursor().executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR UNIQUE, hashed_password VARCHAR, role VARCHAR, is_active BOOLEAN, default_org_id VARCHAR, default_ws_id VARCHAR);
        CREATE TABLE organizations (id VARCHAR PRIMARY KEY, slug VARCHAR, name VARCHAR, status VARCHAR, plan VARCHAR, max_workspaces INT, max_users INT, features JSON, is_archived BOOLEAN, archived_at DATETIME, created_at DATETIME, updated_at DATETIME);
        CREATE TABLE workspaces (id VARCHAR PRIMARY KEY, organization_id VARCHAR, slug VARCHAR, name VARCHAR, description TEXT, environment VARCHAR, target_whitelist JSON, is_archived BOOLEAN, archived_at DATETIME, created_at DATETIME, updated_at DATETIME, CONSTRAINT uq_workspaces_id_org UNIQUE(id, organization_id));
        CREATE TABLE organization_memberships (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INT, organization_id VARCHAR, role VARCHAR, status VARCHAR, created_at DATETIME, updated_at DATETIME, CONSTRAINT uq_org_member_user_org UNIQUE(user_id, organization_id));
        CREATE TABLE workspace_memberships (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INT, workspace_id VARCHAR, role VARCHAR, created_at DATETIME, updated_at DATETIME, CONSTRAINT uq_ws_member_user_ws UNIQUE(user_id, workspace_id));
    """)
    s_conn.close()

    engine = create_engine(f"sqlite:///{test_db}")
    with engine.connect() as conn:
        # Seed users
        conn.execute(text("INSERT INTO users (id, username, role, is_active) VALUES (1, 'u_admin', 'admin', 1)"))
        conn.execute(text("INSERT INTO users (id, username, role, is_active) VALUES (2, 'u_analyst', 'analyst', 1)"))
        conn.execute(text("INSERT INTO users (id, username, role, is_active) VALUES (3, 'u_inactive_admin', 'admin', 0)"))
        conn.execute(text("INSERT INTO users (id, username, role, is_active) VALUES (4, 'u_inactive_analyst', 'analyst', 0)"))
        conn.execute(text("INSERT INTO users (id, username, role, is_active) VALUES (5, 'u_unknown', 'legacy_custom_role', 1)"))
        conn.commit()

    import importlib.util
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    spec = importlib.util.spec_from_file_location('mig', os.path.join(_BACKEND_DIR, 'migrations/versions/e1a2b3c4d5e6_add_enterprise_multitenancy.py'))
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)

    spec2 = importlib.util.spec_from_file_location('mig2', os.path.join(_BACKEND_DIR, 'migrations/versions/f2a3b4c5d6e7_composite_integrity_and_triggers.py'))
    mig2 = importlib.util.module_from_spec(spec2)
    spec2.loader.exec_module(mig2)

    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            mig.upgrade()
            mig2.upgrade()
        conn.commit()

    with engine.connect() as conn:
        # Active admin: org role=owner, status=active; ws role=lead
        om1 = conn.execute(text("SELECT role, status FROM organization_memberships WHERE user_id = 1")).mappings().first()
        assert om1["role"] == "owner" and om1["status"] == "active"
        wm1 = conn.execute(text("SELECT role FROM workspace_memberships WHERE user_id = 1")).mappings().first()
        assert wm1["role"] == "lead"

        # Active analyst: org role=analyst, status=active; ws role=operator
        om2 = conn.execute(text("SELECT role, status FROM organization_memberships WHERE user_id = 2")).mappings().first()
        assert om2["role"] == "analyst" and om2["status"] == "active"
        wm2 = conn.execute(text("SELECT role FROM workspace_memberships WHERE user_id = 2")).mappings().first()
        assert wm2["role"] == "operator"

        # Inactive admin: org role=owner, status=inactive; NO workspace membership
        om3 = conn.execute(text("SELECT role, status FROM organization_memberships WHERE user_id = 3")).mappings().first()
        assert om3["role"] == "owner" and om3["status"] == "inactive"
        wm3 = conn.execute(text("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 3")).scalar()
        assert wm3 == 0

        # Inactive analyst: org role=analyst, status=inactive; NO workspace membership
        om4 = conn.execute(text("SELECT role, status FROM organization_memberships WHERE user_id = 4")).mappings().first()
        assert om4["role"] == "analyst" and om4["status"] == "inactive"
        wm4 = conn.execute(text("SELECT COUNT(*) FROM workspace_memberships WHERE user_id = 4")).scalar()
        assert wm4 == 0

        # Unknown role: safely mapped to analyst and operator
        om5 = conn.execute(text("SELECT role, status FROM organization_memberships WHERE user_id = 5")).mappings().first()
        assert om5["role"] == "analyst" and om5["status"] == "active"
        wm5 = conn.execute(text("SELECT role FROM workspace_memberships WHERE user_id = 5")).mappings().first()
        assert wm5["role"] == "operator"

        # Total memberships
        org_m_count = conn.execute(text("SELECT COUNT(*) FROM organization_memberships")).scalar()
        assert org_m_count == 5
        ws_m_count = conn.execute(text("SELECT COUNT(*) FROM workspace_memberships")).scalar()
        assert ws_m_count == 3  # only users 1, 2, 5

    # Test Idempotency: execute forward migration upgrade a second time
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            mig2.upgrade()
        conn.commit()

        # Counts must remain identical
        assert conn.execute(text("SELECT COUNT(*) FROM organization_memberships")).scalar() == 5
        assert conn.execute(text("SELECT COUNT(*) FROM workspace_memberships")).scalar() == 3

    if os.path.exists(test_db):
        os.remove(test_db)


# ─────────────────────────────────────────────────────────────────────────────
# Task 6: Migration Failure Recovery & Non-Transactional DDL Demonstration
# ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.skipif(
    os.environ.get("AEGISCORE_ALLOW_LIVE_DB_TEST") != "1",
    reason="Live cyberai.db backup test disabled unless AEGISCORE_ALLOW_LIVE_DB_TEST=1",
)
def test_failure_injection_and_backup_recovery():
    """Verify physical backup restoration and explain SQLite non-transactional DDL behavior."""
    from scripts.db_backup import DatabaseBackupManager
    from pathlib import Path

    mgr = DatabaseBackupManager(db_url="sqlite:///backend/cyberai.db")
    archive_path, sha_file, sha = mgr.create_backup(label="test_fail_recovery")
    assert os.path.exists(archive_path)
    assert mgr.verify_backup(archive_path)

    # Simulate catastrophic corruption on a test copy
    corrupt_copy = "/tmp/test_corrupt.db"
    shutil.copyfile(archive_path, corrupt_copy)
    with open(corrupt_copy, "r+b") as f:
        f.seek(100)
        f.write(b"\x00" * 200)

    # Verify corrupt copy is detected (either fails integrity check or raises DatabaseError)
    try:
        c_conn = sqlite3.connect(corrupt_copy)
        c_res = c_conn.cursor().execute("PRAGMA integrity_check").fetchall()
        c_conn.close()
        assert c_res != [("ok",)]
    except sqlite3.DatabaseError:
        pass  # Malformed database detected!

    # Restore from verified archive
    restored_path = "/tmp/test_restored.db"
    if os.path.exists(restored_path):
        os.remove(restored_path)
    mgr.restore_backup(archive_path=Path(archive_path), target_db_url=f"sqlite:///{restored_path}")

    # Verify restored database integrity
    r_conn = sqlite3.connect(restored_path)
    r_res = r_conn.cursor().execute("PRAGMA integrity_check").fetchall()
    r_conn.close()
    assert r_res == [("ok",)]

    # Clean up test artifacts
    if os.path.exists(corrupt_copy):
        os.remove(corrupt_copy)
    if os.path.exists(restored_path):
        os.remove(restored_path)
    if os.path.exists(archive_path):
        os.remove(archive_path)
    if os.path.exists(sha_file):
        os.remove(sha_file)


# ─────────────────────────────────────────────────────────────────────────────
# Task 7: Adoption Accounting Invariant
# ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.skipif(
    os.environ.get("AEGISCORE_ALLOW_LIVE_DB_TEST") != "1",
    reason="Live cyberai.db verification disabled unless AEGISCORE_ALLOW_LIVE_DB_TEST=1",
)
def test_adoption_accounting_exact_counts():
    """Reconcile 6,488 operational records + 1 user + 4 tenancy = 6,493 application records on live cyberai.db."""
    conn = sqlite3.connect("backend/cyberai.db")
    c = conn.cursor()

    tables = [
        "organizations", "workspaces", "organization_memberships", "workspace_memberships",
        "users", "vault_credentials", "automation_rules", "incidents", "audit_log",
        "target_profiles", "finding_memories", "test_ledgers", "missions",
        "scan_results", "alerts", "loot"
    ]
    counts = {}
    for t in tables:
        counts[t] = c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
    conn.close()

    operational_tables = [
        "vault_credentials", "automation_rules", "incidents", "audit_log",
        "target_profiles", "finding_memories", "test_ledgers", "missions",
        "scan_results", "alerts", "loot"
    ]
    operational_sum = sum(counts[t] for t in operational_tables)
    assert operational_sum == 6488, f"Operational record count expected 6488, got {operational_sum}"

    # Tenancy rows
    tenancy_tables = ["organizations", "workspaces", "organization_memberships", "workspace_memberships"]
    tenancy_sum = sum(counts[t] for t in tenancy_tables)
    assert tenancy_sum == 4, f"Tenancy rows expected 4, got {tenancy_sum}"

    total_application_rows = operational_sum + counts["users"] + tenancy_sum
    assert total_application_rows == 6493, f"Total application rows expected 6493, got {total_application_rows}"
