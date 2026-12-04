import os
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import blue_team
from app.core import security
from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.db import models, session
from app.main import app


TEST_DB_PATH = "/tmp/aegiscore_test_phase2338c3a_isolation.db"
_engine = create_engine(
    f"sqlite:///{TEST_DB_PATH}",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
IsoSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=_engine)


def _override_get_db():
    db = IsoSessionLocal()
    try:
        yield db
    finally:
        db.close()


class _TenantCtxHelper:
    def __init__(self, org_id: str, ws_id: str, role: str = "owner", ws_role: str = "lead"):
        self.org_id = org_id
        self.ws_id = ws_id
        self.role = role
        self.ws_role = ws_role
        self.lifecycle = None
        self.tok = None

    def __enter__(self):
        self.lifecycle = ContextLifecycle(context_type="test")
        ctx = TenantContext(
            user_id=701,
            username="tester_c3a",
            organization_id=self.org_id,
            workspace_id=self.ws_id,
            organization_role=self.role,
            workspace_role=self.ws_role,
            scope="workspace",
            lifecycle=self.lifecycle,
        )
        self.tok = current_tenant_ctx.set(ctx)
        return ctx

    def __exit__(self, exc_type, exc, tb):
        if self.lifecycle is not None:
            self.lifecycle.close(reason="test_done")
        if self.tok is not None:
            current_tenant_ctx.reset(self.tok)


@pytest.fixture()
def isolated_c3a_env(tmp_path, monkeypatch):
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)
    models.Base.metadata.create_all(bind=_engine)

    uploads_root = tmp_path / "uploads"
    reports_root = tmp_path / "reports"
    evidence_root = tmp_path / "evidence_logs"
    uploads_root.mkdir(parents=True, exist_ok=True)
    reports_root.mkdir(parents=True, exist_ok=True)
    evidence_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AEGISCORE_UPLOADS_DIR", str(uploads_root))
    monkeypatch.setenv("AEGISCORE_REPORTS_DIR", str(reports_root))
    monkeypatch.setenv("AEGISCORE_EVIDENCE_LOG_DIR", str(evidence_root))

    orig_overrides = dict(app.dependency_overrides)
    orig_session_local = session.SessionLocal
    app.dependency_overrides[session.get_db] = _override_get_db
    monkeypatch.setattr(session, "SessionLocal", IsoSessionLocal)

    db = IsoSessionLocal()
    try:
        pwd_hash = security.hash_password("phase2338c3a_pw")
        db.add_all([
            models.Organization(id="org-a", slug="org-a", name="Org A", status="active"),
            models.Organization(id="org-b", slug="org-b", name="Org B", status="active"),
        ])
        db.flush()
        db.add_all([
            models.Workspace(
                id="ws-a1",
                organization_id="org-a",
                slug="ws-a1",
                name="WS A1",
                target_whitelist=["10.10.1.0/24"],
            ),
            models.Workspace(
                id="ws-a2-empty",
                organization_id="org-a",
                slug="ws-a2-empty",
                name="WS A2 Empty",
                target_whitelist=[],
            ),
            models.Workspace(
                id="ws-a3-broad",
                organization_id="org-a",
                slug="ws-a3-broad",
                name="WS A3 Broad",
                target_whitelist=["0.0.0.0/0"],
            ),
            models.Workspace(
                id="ws-b1",
                organization_id="org-b",
                slug="ws-b1",
                name="WS B1",
                target_whitelist=["172.16.5.0/24"],
            ),
        ])
        db.flush()

        users = [
            models.User(id=101, username="a_owner", hashed_password=pwd_hash, role="admin", default_org_id="org-a", default_ws_id="ws-a1", is_active=True),
            models.User(id=102, username="a_analyst", hashed_password=pwd_hash, role="analyst", default_org_id="org-a", default_ws_id="ws-a1", is_active=True),
            models.User(id=103, username="a_member_single", hashed_password=pwd_hash, role="analyst", default_org_id="org-a", default_ws_id="ws-a1", is_active=True),
            models.User(id=104, username="ab_shared", hashed_password=pwd_hash, role="analyst", default_org_id="org-a", default_ws_id="ws-a1", is_active=True),
            models.User(id=105, username="b_owner", hashed_password=pwd_hash, role="admin", default_org_id="org-b", default_ws_id="ws-b1", is_active=True),
            models.User(id=106, username="b_user_only", hashed_password=pwd_hash, role="analyst", default_org_id="org-b", default_ws_id="ws-b1", is_active=True),
            models.User(id=108, username="a_owner_nows", hashed_password=pwd_hash, role="admin", default_org_id="org-a", default_ws_id=None, is_active=True),
            models.User(id=109, username="a_owner_noorg", hashed_password=pwd_hash, role="admin", default_org_id=None, default_ws_id=None, is_active=True),
        ]
        db.add_all(users)
        db.flush()

        db.add_all([
            models.OrganizationMembership(user_id=101, organization_id="org-a", role="owner", status="active"),
            models.OrganizationMembership(user_id=102, organization_id="org-a", role="analyst", status="active"),
            models.OrganizationMembership(user_id=103, organization_id="org-a", role="analyst", status="active"),
            models.OrganizationMembership(user_id=104, organization_id="org-a", role="analyst", status="active"),
            models.OrganizationMembership(user_id=104, organization_id="org-b", role="analyst", status="active"),
            models.OrganizationMembership(user_id=105, organization_id="org-b", role="owner", status="active"),
            models.OrganizationMembership(user_id=106, organization_id="org-b", role="analyst", status="active"),
            models.OrganizationMembership(user_id=108, organization_id="org-a", role="owner", status="active"),
            models.WorkspaceMembership(user_id=101, workspace_id="ws-a1", role="lead"),
            models.WorkspaceMembership(user_id=101, workspace_id="ws-a2-empty", role="lead"),
            models.WorkspaceMembership(user_id=101, workspace_id="ws-a3-broad", role="lead"),
            models.WorkspaceMembership(user_id=102, workspace_id="ws-a1", role="viewer"),
            models.WorkspaceMembership(user_id=103, workspace_id="ws-a1", role="viewer"),
            models.WorkspaceMembership(user_id=104, workspace_id="ws-a1", role="viewer"),
            models.WorkspaceMembership(user_id=104, workspace_id="ws-b1", role="viewer"),
            models.WorkspaceMembership(user_id=105, workspace_id="ws-b1", role="lead"),
            models.WorkspaceMembership(user_id=106, workspace_id="ws-b1", role="viewer"),
        ])
        db.commit()

        tokens = {
            "a_owner": security.create_access_token({"sub": "a_owner", "role": "admin"}),
            "a_owner_nows": security.create_access_token({"sub": "a_owner_nows", "role": "admin"}),
            "a_owner_noorg": security.create_access_token({"sub": "a_owner_noorg", "role": "admin"}),
            "a_analyst": security.create_access_token({"sub": "a_analyst", "role": "analyst"}),
            "b_owner": security.create_access_token({"sub": "b_owner", "role": "admin"}),
        }
        yield TestClient(app), tokens, tmp_path
    finally:
        db.close()
        app.dependency_overrides.clear()
        app.dependency_overrides.update(orig_overrides)
        session.SessionLocal = orig_session_local
        _engine.dispose()
        if os.path.exists(TEST_DB_PATH):
            os.remove(TEST_DB_PATH)


def test_01_blue_team_auth_whitelist_assets_and_readonly_forensic_validation(isolated_c3a_env, monkeypatch):
    client, tokens, tmp_path = isolated_c3a_env
    h_a1_owner = {"Authorization": f"Bearer {tokens['a_owner']}", "X-Organization-ID": "org-a", "X-Workspace-ID": "ws-a1"}
    h_a1_nows = {"Authorization": f"Bearer {tokens['a_owner_nows']}", "X-Organization-ID": "org-a"}
    h_a1_analyst = {"Authorization": f"Bearer {tokens['a_analyst']}", "X-Organization-ID": "org-a", "X-Workspace-ID": "ws-a1"}
    h_a2_empty = {"Authorization": f"Bearer {tokens['a_owner']}", "X-Organization-ID": "org-a", "X-Workspace-ID": "ws-a2-empty"}
    h_a3_broad = {"Authorization": f"Bearer {tokens['a_owner']}", "X-Organization-ID": "org-a", "X-Workspace-ID": "ws-a3-broad"}

    # Missing auth / missing workspace rejected on hardened endpoints
    assert client.get("/api/v1/blue/logs").status_code == 401
    assert client.get("/api/v1/blue/logs", headers=h_a1_nows).status_code == 400
    assert client.get("/api/v1/blue/logs", headers=h_a1_analyst).status_code == 403
    assert client.post("/api/v1/blue/suricata-rule", json={"type": "sqli"}, headers=h_a1_nows).status_code == 400
    assert client.get("/api/v1/blue/firewall", headers=h_a1_nows).status_code == 400
    assert client.get("/api/v1/blue/blacklist", headers=h_a1_nows).status_code == 400
    assert client.post("/api/v1/blue/discover", headers=h_a1_analyst).status_code == 403

    with patch("app.api.blue_team._gated", new=AsyncMock(return_value={"stdout": "ok"})) as mock_gated:
        # /logs, /firewall, /blacklist never execute host commands (_gated must not be awaited)
        r_logs_empty = client.get("/api/v1/blue/logs", headers=h_a2_empty)
        assert r_logs_empty.status_code == 200
        assert "No tenant-scoped security logs recorded" in r_logs_empty.json()["logs"]
        assert client.post("/api/v1/blue/suricata-rule", json={"type": "sqli"}, headers=h_a1_analyst).status_code == 200
        r_fw_empty = client.get("/api/v1/blue/firewall", headers=h_a2_empty)
        assert r_fw_empty.status_code == 200
        assert "No tenant-scoped firewall rules recorded" in r_fw_empty.json()["rules"]
        r_bl_empty = client.get("/api/v1/blue/blacklist", headers=h_a2_empty)
        assert r_bl_empty.status_code == 200
        assert r_bl_empty.json()["blacklist"] == []
        mock_gated.assert_not_awaited()

        # Seed tenant-scoped AuditLog, Alert, BLOCK_HISTORY, and tenant evidence logs for A1 vs B1
        from app.services.ghidra_headless_service import _tenant_partition_path
        ev_a1 = _tenant_partition_path((tmp_path / "evidence_logs").resolve(), "org-a", "ws-a1")
        ev_b1 = _tenant_partition_path((tmp_path / "evidence_logs").resolve(), "org-b", "ws-b1")
        ev_a1.mkdir(parents=True, exist_ok=True)
        ev_b1.mkdir(parents=True, exist_ok=True)
        (ev_a1 / "evidence_log.md").write_text("# h1\n# h2\n# h3\n# h4\n| ts | RECON | src | TENANT_A_EV_OK |\n", encoding="utf-8")
        (ev_b1 / "evidence_log.md").write_text("# h1\n# h2\n# h3\n# h4\n| ts | RECON | src | TENANT_B_EV_SECRET |\n", encoding="utf-8")

        db_seed = IsoSessionLocal()
        try:
            db_seed.add_all([
                models.AuditLog(organization_id="org-a", workspace_id="ws-a1", username="a_owner", action="scan:a1", target="10.10.1.5", status="ok"),
                models.AuditLog(organization_id="org-a", workspace_id=None, username="a_owner", action="org_only_no_ws", target="global", status="ok"),
                models.AuditLog(organization_id="org-b", workspace_id="ws-b1", username="b_owner", action="scan:b1_secret", target="172.16.5.9", status="ok"),
                models.Alert(id="al-a1-fw", workspace_id="ws-a1", severity="high", type="firewall_block", source_ip="203.0.113.10", description="A1_BLOCK_DESC", status="blocked"),
                models.Alert(id="al-b1-fw", workspace_id="ws-b1", severity="high", type="firewall_block", source_ip="198.51.100.99", description="B1_BLOCK_SECRET", status="blocked"),
            ])
            db_seed.commit()
        finally:
            db_seed.close()

        monkeypatch.setattr(
            blue_team,
            "BLOCK_HISTORY",
            {
                ("org-a", "ws-a1"): {"203.0.113.11"},
                ("org-b", "ws-b1"): {"198.51.100.88"},
            },
        )

        r_logs_a1 = client.get("/api/v1/blue/logs", headers=h_a1_owner)
        assert r_logs_a1.status_code == 200
        logs_text = r_logs_a1.json()["logs"]
        assert "scan:a1" in logs_text
        assert "A1_BLOCK_DESC" in logs_text
        assert "TENANT_A_EV_OK" in logs_text
        assert "org_only_no_ws" not in logs_text
        assert "b1_secret" not in logs_text
        assert "B1_BLOCK_SECRET" not in logs_text
        assert "TENANT_B_EV_SECRET" not in logs_text

        r_fw_a1 = client.get("/api/v1/blue/firewall", headers=h_a1_analyst)
        assert r_fw_a1.status_code == 200
        fw_rules = r_fw_a1.json()["rules"]
        assert "203.0.113.10" in fw_rules
        assert "203.0.113.11" in fw_rules
        assert "198.51.100.99" not in fw_rules
        assert "198.51.100.88" not in fw_rules

        r_bl_a1 = client.get("/api/v1/blue/blacklist", headers=h_a1_analyst)
        assert r_bl_a1.status_code == 200
        bl_ips = {item["ip"] for item in r_bl_a1.json()["blacklist"]}
        assert bl_ips == {"203.0.113.10", "203.0.113.11"}
        assert "198.51.100.99" not in bl_ips
        assert "198.51.100.88" not in bl_ips
        mock_gated.assert_not_awaited()

        # /network-scan rejects empty whitelist, broad whitelist, and out-of-whitelist target
        assert client.post("/api/v1/blue/network-scan", json={"target": "10.10.1.5"}, headers=h_a2_empty).status_code == 403
        assert client.post("/api/v1/blue/network-scan", json={"target": "10.10.1.5"}, headers=h_a3_broad).status_code == 403
        assert client.post("/api/v1/blue/network-scan", json={"target": "172.16.5.9"}, headers=h_a1_owner).status_code == 403
        assert client.post("/api/v1/blue/network-scan", json={"target": "10.10.1.5"}, headers=h_a1_owner).status_code == 200

    # /discover enforces target_whitelist and never reads global network_daemon.devices
    from app.services.network_daemon import network_daemon

    monkeypatch.setattr(network_daemon, "devices", {"9.9.9.9": {"ip": "9.9.9.9", "hostname": "GLOBAL_POISON"}})
    monkeypatch.setattr(
        network_daemon,
        "_snapshots_by_tenant",
        {("org-a", "ws-a1"): {"devices": {"10.10.1.42": {"ip": "10.10.1.42", "hostname": "alpha-host"}}}},
    )
    assert client.post("/api/v1/blue/discover", headers=h_a2_empty).status_code == 403
    assert client.post("/api/v1/blue/discover", headers=h_a3_broad).status_code == 403

    r_assets = client.get("/api/v1/blue/assets", headers=h_a1_owner)
    assert r_assets.status_code == 200
    ips = [a["ip"] for a in r_assets.json()["assets"]]
    assert "10.10.1.42" in ips
    assert "9.9.9.9" not in ips

    with patch.object(network_daemon, "trigger_scan", new=AsyncMock(return_value={"devices": []})) as mock_scan:
        r_disc = client.post("/api/v1/blue/discover", headers=h_a1_owner)
        assert r_disc.status_code == 200
        assert mock_scan.call_args.kwargs["organization_id"] == "org-a"
        assert mock_scan.call_args.kwargs["workspace_id"] == "ws-a1"

    # _validate_forensic_tenant_path must be strictly read-only and create ZERO directories
    ro_tmp = tmp_path / "ro_check"
    ro_tmp.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AEGISCORE_UPLOADS_DIR", str(ro_tmp / "uploads"))
    monkeypatch.setenv("AEGISCORE_REPORTS_DIR", str(ro_tmp / "reports"))
    monkeypatch.setenv("AEGISCORE_EVIDENCE_LOG_DIR", str(ro_tmp / "evidence_logs"))
    other_file = ro_tmp / "uploads" / "tenants" / "org-b_other" / "secret.jpg"
    with pytest.raises(Exception):
        blue_team._validate_forensic_tenant_path(other_file.resolve(), "org-a", "ws-a1")
    for root_name in ("uploads", "reports", "evidence_logs"):
        assert not (ro_tmp / root_name / "tenants").exists()


@pytest.mark.asyncio
async def test_02_forensic_metadata_never_defaults_to_default_mission(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGISCORE_UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("AEGISCORE_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("AEGISCORE_EVIDENCE_LOG_DIR", str(tmp_path / "evidence_logs"))

    captured = []
    from app.nexus import memory

    with _TenantCtxHelper("org-a", "ws-a1"):
        with patch("app.core.paths.check_operation", return_value=None), \
                patch.object(blue_team, "_gated", new=AsyncMock(return_value={"returncode": 0, "stdout": "EXIF_OK"})), \
                patch.object(memory, "store_evidence", side_effect=lambda *a, **kw: captured.append(kw)):
            from app.core.tenant_context import get_current_tenant_context
            res = await blue_team.analyze_metadata(
                filepath="/tmp/sample.jpg",
                user=type("U", (), {"username": "a_owner"})(),
                ctx=get_current_tenant_context(),
            )
    assert res == {"status": "success", "output": "EXIF_OK"}
    assert len(captured) == 1
    assert captured[0]["mission_id"] == "ws_ws-a1"
    assert "default_mission" not in str(captured[0])


def test_03_auth_users_org_isolation_and_delete_protections(isolated_c3a_env):
    client, tokens, _ = isolated_c3a_env
    h_a_owner = {"Authorization": f"Bearer {tokens['a_owner']}", "X-Organization-ID": "org-a", "X-Workspace-ID": "ws-a1"}
    h_a_analyst = {"Authorization": f"Bearer {tokens['a_analyst']}", "X-Organization-ID": "org-a", "X-Workspace-ID": "ws-a1"}
    h_a_owner_no_org = {"Authorization": f"Bearer {tokens['a_owner_noorg']}"}
    h_a_owner_cross_org = {"Authorization": f"Bearer {tokens['a_owner']}", "X-Organization-ID": "org-b"}

    # Unauthenticated / analyst / missing org / cross-org header denied
    assert client.get("/api/v1/auth/users").status_code == 401
    assert client.get("/api/v1/auth/users", headers=h_a_analyst).status_code == 403
    assert client.get("/api/v1/auth/users", headers=h_a_owner_no_org).status_code in (400, 403)
    assert client.get("/api/v1/auth/users", headers=h_a_owner_cross_org).status_code == 403

    # Org A owner lists ONLY active Org A members (a_owner_noorg is not a member of org-a)
    r_list = client.get("/api/v1/auth/users", headers=h_a_owner)
    assert r_list.status_code == 200
    usernames = {u["username"] for u in r_list.json()["users"]}
    assert usernames == {"a_owner", "a_owner_nows", "a_analyst", "a_member_single", "ab_shared"}
    assert "b_owner" not in usernames
    assert "b_user_only" not in usernames
    assert "a_owner_noorg" not in usernames

    # Delete protections: non-admin, self, cross-org user, multi-org shared user, sole org admin
    assert client.delete("/api/v1/auth/users/a_member_single", headers=h_a_analyst).status_code == 403
    assert client.delete("/api/v1/auth/users/a_owner", headers=h_a_owner).status_code == 400
    assert client.delete("/api/v1/auth/users/b_user_only", headers=h_a_owner).status_code == 403
    assert client.delete("/api/v1/auth/users/ab_shared", headers=h_a_owner).status_code == 403

    # Last org admin protection when an admin deletes the sole org admin membership in another scenario
    db = IsoSessionLocal()
    try:
        # Remove a_owner's owner membership check is self-blocked; test b_owner vs a sole second owner removed scenario:
        # Promote a_member_single temporarily? No, verify deleting a_member_single succeeds, and test LAST_ORG_ADMIN directly via endpoint helper
        from app.api import auth as auth_api
        with _TenantCtxHelper("org-b", "ws-b1", role="owner") as ctx_b:
            from fastapi import HTTPException
            import asyncio
            caller_b = db.query(models.User).filter(models.User.username == "b_owner").first()
            # Ensure even an authorized call cannot delete the last remaining org owner/admin
            other_admin = models.User(id=107, username="b_temp_owner", hashed_password="x", role="admin", default_org_id="org-b", default_ws_id="ws-b1", is_active=True)
            db.add(other_admin)
            db.flush()
            db.add(models.OrganizationMembership(user_id=107, organization_id="org-b", role="admin", status="active"))
            # Deactivate b_owner membership so b_temp_owner is the sole active org admin in org-b
            b_om = db.query(models.OrganizationMembership).filter(models.OrganizationMembership.user_id == caller_b.id, models.OrganizationMembership.organization_id == "org-b").first()
            b_om.status = "inactive"
            db.commit()
            with pytest.raises(HTTPException) as exc_info:
                asyncio.run(auth_api.delete_user("b_temp_owner", current_user=caller_b, ctx=ctx_b, db=db))
            assert exc_info.value.status_code == 400
            assert "LAST_ORG_ADMIN" in exc_info.value.detail
    finally:
        db.close()

    # Single-org member in Org A deletes cleanly
    r_del = client.delete("/api/v1/auth/users/a_member_single", headers=h_a_owner)
    assert r_del.status_code == 200
    assert r_del.json()["status"] == "deleted"


@pytest.mark.asyncio
async def test_04_mcp_bridge_run_tool_scope_broadcast_and_seven_file_tools(tmp_path, monkeypatch):
    from app.services import mcp_bridge
    from app.services.ghidra_headless_service import _tenant_partition_path

    uploads_root = tmp_path / "uploads"
    reports_root = tmp_path / "reports"
    evidence_root = tmp_path / "evidence_logs"
    monkeypatch.setenv("AEGISCORE_UPLOADS_DIR", str(uploads_root))
    monkeypatch.setenv("AEGISCORE_REPORTS_DIR", str(reports_root))
    monkeypatch.setenv("AEGISCORE_EVIDENCE_LOG_DIR", str(evidence_root))

    own_uploads = _tenant_partition_path(uploads_root.resolve(), "org-a", "ws-a1")
    own_reports = _tenant_partition_path(reports_root.resolve(), "org-a", "ws-a1")
    other_uploads = _tenant_partition_path(uploads_root.resolve(), "org-b", "ws-b1")
    own_uploads.mkdir(parents=True, exist_ok=True)
    own_reports.mkdir(parents=True, exist_ok=True)
    other_uploads.mkdir(parents=True, exist_ok=True)

    pcap = own_uploads / "trace.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    note = own_reports / "notes.txt"
    note.write_text("FLAG{tenant_a_ok}\nline2\n", encoding="utf-8")

    # Forbidden paths and symlink escape targets
    outside_tmp = Path("/tmp/c3a_outside_secret.txt")
    outside_tmp.write_text("SECRET", encoding="utf-8")
    escape_link = own_uploads / "escape_link.txt"
    escape_link.symlink_to(outside_tmp)
    reports_escape_link = own_reports / "reports_escape_link.txt"
    reports_escape_link.symlink_to(outside_tmp)
    other_file = other_uploads / "other.txt"
    other_file.write_text("OTHER_TENANT", encoding="utf-8")
    db_file = own_uploads / "leak.db"
    db_file.write_text("sqlite", encoding="utf-8")
    env_file = own_uploads / ".env"
    env_file.write_text("SECRET=1", encoding="utf-8")
    sched_file = own_uploads / "schedules.json"
    sched_file.write_text("{}", encoding="utf-8")

    try:
        # 1. Fail closed before exec_gate or broadcast without TenantContext
        broadcast_calls = []

        async def fake_broadcast(*args, **kwargs):
            broadcast_calls.append({"args": args, "kwargs": kwargs})

        with patch("app.core.exec_gate.exec_gate", new=AsyncMock()) as mock_gate, \
                patch("app.services.mcp_bridge.broadcast", side_effect=fake_broadcast):
            with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
                await mcp_bridge.run_tool("ls", ["ls", "-la", str(own_uploads)])
            mock_gate.assert_not_awaited()
            assert broadcast_calls == []

        # 2. All broadcast("terminal", ...) calls carry organization_id and workspace_id
        from app.core.exec_gate import GateDenied
        with _TenantCtxHelper("org-a", "ws-a1"):
            with patch("app.services.mcp_bridge.broadcast", side_effect=fake_broadcast), \
                    patch("app.core.request_identity.current_user_name", return_value="a_owner"), \
                    patch("app.services.mcp_bridge.log_evidence"), \
                    patch("app.services.mcp_bridge.memory.store_tool_output"):
                with patch("app.core.exec_gate.exec_gate", new=AsyncMock(side_effect=GateDenied("blocked"))):
                    await mcp_bridge.run_tool("ls", ["ls", "-la", str(own_uploads)])
                with patch("app.core.exec_gate.exec_gate", new=AsyncMock(return_value={"output": "ok"})), \
                        patch("app.services.mcp_bridge.shutil.which", return_value=None):
                    await mcp_bridge.run_tool("missingtool", ["missingtool", "arg"])
                with patch("app.core.exec_gate.exec_gate", new=AsyncMock(return_value={"output": "done"})), \
                        patch("app.services.mcp_bridge.shutil.which", return_value="/bin/ls"):
                    await mcp_bridge.run_tool("ls", ["ls", "-la", str(own_uploads)])
                    await mcp_bridge.run_tool("ls", ["ls", "-la", str(own_uploads)], background=True)

        assert len(broadcast_calls) >= 4
        for call in broadcast_calls:
            assert call["kwargs"].get("organization_id") == "org-a"
            assert call["kwargs"].get("workspace_id") == "ws-a1"

        # 3. 7 file tools allow tenant files and reject outside/symlink/cross-tenant/db/env/schedules
        captured_cmds = []

        async def fake_run_tool(tool, cmd, **kw):
            captured_cmds.append((tool, cmd))
            return "ok"

        with _TenantCtxHelper("org-a", "ws-a1"), \
                patch("app.services.mcp_bridge.run_tool", side_effect=fake_run_tool), \
                patch("app.services.mcp_bridge.shutil.which", return_value="/usr/bin/tshark"):
            await mcp_bridge.run_tshark(str(pcap))
            await mcp_bridge.run_find(str(own_uploads), pattern="*.pcap")
            await mcp_bridge.run_file(str(pcap))
            await mcp_bridge.run_ls(".")
            await mcp_bridge.run_cat(str(note))
            await mcp_bridge.run_head(str(note), lines=5)
            await mcp_bridge.run_grep("FLAG", str(note))

            assert len(captured_cmds) == 7

            for bad in (
                "/tmp",
                str(outside_tmp),
                str(Path(__file__).resolve().parents[1] / "app" / "main.py"),
                "/etc/passwd",
                str(other_file),
                str(escape_link),
                "escape_link.txt",
                "reports_escape_link.txt",
                str(own_uploads / "../ws-b1/other.txt"),
                str(db_file),
                str(env_file),
                str(sched_file),
            ):
                for fn in (
                    lambda p=bad: mcp_bridge.run_tshark(p),
                    lambda p=bad: mcp_bridge.run_find(p),
                    lambda p=bad: mcp_bridge.run_file(p),
                    lambda p=bad: mcp_bridge.run_ls(p),
                    lambda p=bad: mcp_bridge.run_cat(p),
                    lambda p=bad: mcp_bridge.run_head(p),
                    lambda p=bad: mcp_bridge.run_grep("SECRET", p),
                ):
                    with pytest.raises(PermissionError):
                        await fn()
    finally:
        if outside_tmp.exists():
            outside_tmp.unlink()
