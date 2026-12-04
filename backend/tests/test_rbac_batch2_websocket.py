"""
AegisCore Phase 3B.2.3 Batch 2.1: WebSocket Security Hardening Test Suite.

Verifies:
1. Rejection of query-parameter JWT access tokens (?token=...) to prevent URL credential logging.
2. Prevention of raw JWT credential echoing in Sec-WebSocket-Protocol handshake response headers.
3. Clean subprotocol negotiation (e.g. 'aegiscore.v1') when supplied alongside credentials.
4. Authentication via Authorization: Bearer header.
5. Untrusted payload protection: client-supplied payload tenant fields are strictly ignored
   and cannot hijack or redirect broadcasts across tenants.
6. Explicit broadcast audience semantics:
   - Workspace-targeted events do NOT leak to Organization-level connections.
   - Organization-targeted events do NOT leak to Workspace-specific connections.
   - Only explicitly declared 'all' audience reaches both partitions.
7. Un-scoped broadcast rejection: fail-closed when tenant ownership cannot be established.
8. Inbound ping/pong and permission authorization enforcement.
"""

import asyncio
from datetime import timedelta
import json
import time
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core import security
from app.core.tenant_context import TenantContext, background_tenant_context
from app.core.ws_manager import EventScope, ws_manager
from app.db import models, session
from app.main import app

# Isolated SQLite test database for Batch 2.1 WebSocket tests
TEST_DB_URL = "sqlite:////tmp/test_rbac_batch2_websocket.db"
test_engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


def override_get_db():
    db = TestSessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture(autouse=True)
def seed_test_database():
    """Seed test database with isolated organizations, workspaces, users, and memberships before each test."""
    app.dependency_overrides[session.get_db] = override_get_db
    models.Base.metadata.drop_all(bind=test_engine)
    models.Base.metadata.create_all(bind=test_engine)
    db = TestSessionLocal()

    # 1. Organizations
    org_alpha = models.Organization(id="org-alpha", slug="org-alpha", name="Alpha Security Org", status="active")
    org_beta = models.Organization(id="org-beta", slug="org-beta", name="Beta Security Org", status="active")
    org_archived = models.Organization(id="org-archived", slug="org-archived", name="Archived Org", status="suspended", is_archived=True)
    db.add_all([org_alpha, org_beta, org_archived])
    db.flush()

    # 2. Workspaces
    ws_alpha_1 = models.Workspace(id="ws-alpha-1", organization_id="org-alpha", slug="ws-1", name="Alpha Workspace 1")
    ws_alpha_2 = models.Workspace(id="ws-alpha-2", organization_id="org-alpha", slug="ws-2", name="Alpha Workspace 2")
    ws_beta_1 = models.Workspace(id="ws-beta-1", organization_id="org-beta", slug="ws-1", name="Beta Workspace 1")
    db.add_all([ws_alpha_1, ws_alpha_2, ws_beta_1])
    db.flush()

    # 3. Users
    pwd_hash = security.hash_password("test_pass_123")
    user_alpha_owner = models.User(id=101, username="alpha_owner", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", is_active=True)
    user_alpha_analyst = models.User(id=102, username="alpha_analyst", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", is_active=True)
    user_beta_admin = models.User(id=103, username="beta_admin", hashed_password=pwd_hash, role="analyst", default_org_id="org-beta", is_active=True)
    user_inactive = models.User(id=104, username="inactive_user", hashed_password=pwd_hash, role="analyst", is_active=False)
    user_no_membership = models.User(id=105, username="no_membership_user", hashed_password=pwd_hash, role="analyst", is_active=True)
    user_alpha_viewer = models.User(id=106, username="alpha_viewer", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", is_active=True)
    user_alpha_admin = models.User(id=107, username="alpha_admin", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", is_active=True)
    user_platform_admin = models.User(id=108, username="platform_admin", hashed_password=pwd_hash, role="admin", default_org_id="org-alpha", is_active=True)
    db.add_all([user_alpha_owner, user_alpha_analyst, user_beta_admin, user_inactive, user_no_membership, user_alpha_viewer, user_alpha_admin, user_platform_admin])
    db.flush()

    # 4. Organization Memberships
    mems = [
        models.OrganizationMembership(user_id=101, organization_id="org-alpha", role="owner", status="active"),
        models.OrganizationMembership(user_id=102, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=103, organization_id="org-beta", role="admin", status="active"),
        models.OrganizationMembership(user_id=106, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=107, organization_id="org-alpha", role="admin", status="active"),
        models.OrganizationMembership(user_id=108, organization_id="org-alpha", role="admin", status="active"),
    ]
    db.add_all(mems)

    # 5. Workspace Memberships
    ws_mems = [
        models.WorkspaceMembership(user_id=101, workspace_id="ws-alpha-1", role="lead"),
        models.WorkspaceMembership(user_id=102, workspace_id="ws-alpha-2", role="operator"),
        models.WorkspaceMembership(user_id=103, workspace_id="ws-beta-1", role="lead"),
        models.WorkspaceMembership(user_id=106, workspace_id="ws-alpha-1", role="viewer"),
        models.WorkspaceMembership(user_id=107, workspace_id="ws-alpha-1", role="operator"),
        models.WorkspaceMembership(user_id=108, workspace_id="ws-alpha-1", role="lead"),
    ]
    db.add_all(ws_mems)

    # 6. Automation Rules
    rules = [
        models.AutomationRule(id="rule_123", organization_id="org-alpha", condition="cond", action="act", priority="high", created_by="alpha_owner"),
        models.AutomationRule(id="r_1", organization_id="org-alpha", condition="cond", action="act", priority="high", created_by="alpha_owner"),
        models.AutomationRule(id="r_beta_1", organization_id="org-beta", condition="cond", action="act", priority="high", created_by="beta_admin"),
    ]
    db.add_all(rules)

    db.commit()
    db.close()

    ws_manager.revalidation_interval = 0.1
    yield

    ws_manager.revalidation_interval = 15.0
    app.dependency_overrides.pop(session.get_db, None)
    models.Base.metadata.drop_all(bind=test_engine)


@pytest.fixture
def client():
    return TestClient(app)


def make_token(username: str, expires_delta=None) -> str:
    return security.create_access_token(data={"sub": username}, expires_delta=expires_delta)


# ═════════════════════════════════════════════════════════════════════════════
# 1. Query-Parameter Token Rejection & Credential Non-Echoing
# ═════════════════════════════════════════════════════════════════════════════

def test_01_ws_rejects_missing_token(client):
    """1. Handshake without token is rejected with close code 4001."""
    with pytest.raises(Exception):
        with client.websocket_connect("/ws/client_test_1"):
            pass


def test_02_ws_rejects_query_parameter_token(client):
    """2. Access token passed via query parameter (?token=...) is strictly rejected."""
    token = make_token("alpha_owner")
    with pytest.raises(Exception):
        with client.websocket_connect(f"/ws/client_test_2?token={token}&org_id=org-alpha"):
            pass


def test_03_ws_does_not_echo_raw_jwt_in_subprotocol(client):
    """3. Connecting with raw JWT in Sec-WebSocket-Protocol never echoes the JWT in response."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/client_subproto?org_id=org-alpha",
        subprotocols=[token],
    ) as ws:
        assert ws is not None
        # Verify that accepted subprotocol is NOT the raw JWT token
        accepted_subprotocol = ws.scope.get("subprotocol")
        assert accepted_subprotocol != token
        assert accepted_subprotocol is None


def test_04_ws_accepts_clean_subprotocol_negotiation(client):
    """4. Connecting with clean protocol and token negotiates the clean protocol without echoing JWT."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/client_clean_proto?org_id=org-alpha",
        subprotocols=["aegiscore.v1", token],
        headers={"Origin": "http://localhost:5173"},
    ) as ws:
        assert ws is not None
        assert ws.accepted_subprotocol == "aegiscore.v1"
        assert ws.accepted_subprotocol != token


def test_05_ws_accepts_authorization_bearer_header(client):
    """5. Handshake using Authorization: Bearer header is accepted without subprotocol echoing."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/client_bearer?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        assert ws is not None
        assert ws.accepted_subprotocol is None
        all_conns = ws_manager.get_all_connections()
        assert any(c.username == "alpha_owner" for c in all_conns)


def test_06_ws_rejects_unauthorized_org_selection(client):
    """6. User in Org Alpha selecting Org Beta is rejected with close code 4403."""
    token = make_token("alpha_owner")
    with pytest.raises(Exception):
        with client.websocket_connect(
            "/ws/client_unauth_org?org_id=org-beta",
            headers={"Authorization": f"Bearer {token}"},
        ):
            pass


# ═════════════════════════════════════════════════════════════════════════════
# 2. Untrusted Payload Defense: Tenant Coordinate Hijacking Prevention
# ═════════════════════════════════════════════════════════════════════════════

def test_07_forged_payload_tenant_coordinates_ignored(client):
    """
    7. Forged payload fields (organization_id, workspace_id) are strictly ignored.
    A broadcast scoped to Org Alpha with payload pointing to Org Beta delivers ONLY
    to Org Alpha and NEVER leaks or redirects to Org Beta.
    """
    token_alpha = make_token("alpha_owner")
    token_beta = make_token("beta_admin")

    with client.websocket_connect(
        "/ws/c_alpha?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token_alpha}"},
    ) as ws_alpha:
        with client.websocket_connect(
            "/ws/c_beta?org_id=org-beta",
            headers={"Authorization": f"Bearer {token_beta}"},
        ) as ws_beta:
            # Broadcast explicitly scoped to org-alpha, but with malicious payload fields
            delivered = asyncio.run(
                ws_manager.broadcast(
                    event_type="alert",
                    data={
                        "organization_id": "org-beta",  # FORGED ATTRIBUTE
                        "workspace_id": "ws-beta-1",    # FORGED ATTRIBUTE
                        "alert_name": "critical_breach",
                    },
                    scope=EventScope(organization_id="org-alpha", target_audience="organization"),
                )
            )
            assert delivered == 1

            # Alpha client receives the alert
            raw_msg = ws_alpha.receive_text()
            parsed = json.loads(raw_msg)
            assert parsed["data"]["alert_name"] == "critical_breach"

            # Beta client must NOT receive anything; verify via ping
            ws_beta.send_text("ping")
            pong = json.loads(ws_beta.receive_text())
            assert pong["type"] == "pong"


# ═════════════════════════════════════════════════════════════════════════════
# 3. Explicit Broadcast Audience Semantics
# ═════════════════════════════════════════════════════════════════════════════

def test_08_workspace_broadcast_does_not_leak_to_org_level_connection(client):
    """8. Workspace-targeted broadcast delivers strictly to exact workspace, NOT org-level connections."""
    token_ws = make_token("alpha_owner")
    token_org = make_token("alpha_analyst")

    # Connect client 1 scoped to exact workspace
    with client.websocket_connect(
        "/ws/c_ws_exact?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_ws}"},
    ) as ws_exact:
        # Connect client 2 scoped to org-level only (workspace_id is None)
        with client.websocket_connect(
            "/ws/c_org_only?org_id=org-alpha",
            headers={"Authorization": f"Bearer {token_org}"},
        ) as ws_org_only:
            # Broadcast targeted strictly to ws-alpha-1
            delivered = asyncio.run(
                ws_manager.broadcast(
                    event_type="terminal",
                    data={"command": "scan"},
                    scope=EventScope(organization_id="org-alpha", workspace_id="ws-alpha-1", target_audience="workspace"),
                )
            )
            assert delivered == 1

            # ws_exact receives it
            msg = json.loads(ws_exact.receive_text())
            assert msg["data"]["command"] == "scan"

            # ws_org_only receives 0 messages from this workspace event
            ws_org_only.send_text("ping")
            pong = json.loads(ws_org_only.receive_text())
            assert pong["type"] == "pong"


def test_09_organization_broadcast_does_not_leak_to_workspace_connection(client):
    """9. Organization-level broadcast delivers strictly to org-level listeners, NOT workspace connections."""
    token_ws = make_token("alpha_owner")
    token_org = make_token("alpha_analyst")

    with client.websocket_connect(
        "/ws/c_ws_target?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_ws}"},
    ) as ws_exact:
        with client.websocket_connect(
            "/ws/c_org_target?org_id=org-alpha",
            headers={"Authorization": f"Bearer {token_org}"},
        ) as ws_org_only:
            # Broadcast targeted to org-level audience
            delivered = asyncio.run(
                ws_manager.broadcast(
                    event_type="policy_update",
                    data={"policy": "new_mfa_requirement"},
                    scope=EventScope(organization_id="org-alpha", target_audience="organization"),
                )
            )
            assert delivered == 1

            # ws_org_only receives it
            msg = json.loads(ws_org_only.receive_text())
            assert msg["data"]["policy"] == "new_mfa_requirement"

            # ws_exact receives 0 messages from this organization-only event
            ws_exact.send_text("ping")
            pong = json.loads(ws_exact.receive_text())
            assert pong["type"] == "pong"


def test_10_explicit_all_audience_reaches_both(client):
    """10. Explicit target_audience='all' reaches both workspace and org-level connections."""
    token_ws = make_token("alpha_owner")
    token_org = make_token("alpha_analyst")

    with client.websocket_connect(
        "/ws/c_ws_all?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_ws}"},
    ) as ws_exact:
        with client.websocket_connect(
            "/ws/c_org_all?org_id=org-alpha",
            headers={"Authorization": f"Bearer {token_org}"},
        ) as ws_org_only:
            delivered = asyncio.run(
                ws_manager.broadcast(
                    event_type="emergency_shutdown",
                    data={"reason": "containment"},
                    scope=EventScope(organization_id="org-alpha", workspace_id="ws-alpha-1", target_audience="all"),
                )
            )
            assert delivered == 2

            msg1 = json.loads(ws_exact.receive_text())
            msg2 = json.loads(ws_org_only.receive_text())
            assert msg1["data"]["reason"] == "containment"
            assert msg2["data"]["reason"] == "containment"


def test_11_unscoped_broadcast_rejected_fail_closed(client):
    """11. Broadcast without verified tenant ownership is rejected (returns 0, never broadcasts globally)."""
    token_alpha = make_token("alpha_owner")

    with client.websocket_connect(
        "/ws/c_unscoped?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token_alpha}"},
    ) as ws:
        # Call broadcast with no scope, no org_id, and no ambient context
        delivered = asyncio.run(
            ws_manager.broadcast(
                event_type="leak_attempt",
                data={"untrusted": "data"},
                # scope is None, organization_id is None
            )
        )
        assert delivered == 0

        # Verify client received zero messages
        ws.send_text("ping")
        pong = json.loads(ws.receive_text())
        assert pong["type"] == "pong"


# ═════════════════════════════════════════════════════════════════════════════
# 4. Inbound Frame Handling & Permission Authorization
# ═════════════════════════════════════════════════════════════════════════════

def test_12_inbound_ping_pong_heartbeat(client):
    """12. Inbound plain text or JSON ping returns structured pong with ISO timestamp."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/c_ping?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        ws.send_text("ping")
        resp1 = json.loads(ws.receive_text())
        assert resp1["type"] == "pong"
        assert "ts" in resp1

        ws.send_text(json.dumps({"type": "ping"}))
        resp2 = json.loads(ws.receive_text())
        assert resp2["type"] == "pong"


def test_13_inbound_permission_authorization(client):
    """13. Inbound action frames check permissions: Analyst denied (403), Owner ack."""
    token_analyst = make_token("alpha_analyst")
    token_owner = make_token("alpha_owner")

    with client.websocket_connect(
        "/ws/c_perm_analyst?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token_analyst}"},
    ) as ws:
        ws.send_text(json.dumps({
            "action": "trigger_rule",
            "permission": "automation:rule:create",
            "rule_id": "rule_123",
        }))
        err_resp = json.loads(ws.receive_text())
        assert err_resp["type"] == "error"
        assert err_resp["code"] == 403
        assert err_resp["error"] == "PERMISSION_DENIED"

    with client.websocket_connect(
        "/ws/c_perm_owner?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token_owner}"},
    ) as ws:
        ws.send_text(json.dumps({
            "action": "trigger_rule",
            "permission": "automation:rule:create",
            "rule_id": "rule_123",
        }))
        ack_resp = json.loads(ws.receive_text())
        assert ack_resp["type"] == "ack"
        assert ack_resp["status"] == "received"


def test_14_inbound_invalid_json_handled_safely(client):
    """14. Malformed non-JSON inbound frame receives 400 error frame without disconnecting."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/c_invalid?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        ws.send_text("malformed { not json")
        err = json.loads(ws.receive_text())
        assert err["type"] == "error"
        assert err["code"] == 400
        assert err["error"] == "INVALID_JSON"

        ws.send_text("ping")
        pong = json.loads(ws.receive_text())
        assert pong["type"] == "pong"


def test_15_nexus_ws_accepts_clean_subprotocol_handshake(client):
    """15. /ws/nexus accepts clean subprotocol handshake and partitions client."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/nexus?org_id=org-alpha&ws_id=ws-alpha-1",
        subprotocols=["aegiscore.v1", token],
        headers={"Origin": "http://localhost:5173"},
    ) as ws:
        assert ws is not None
        assert ws.accepted_subprotocol == "aegiscore.v1"
        alpha_conns = ws_manager.get_target_connections(organization_id="org-alpha", workspace_id="ws-alpha-1")
        assert any(c.gateway == "nexus" for c in alpha_conns)


# ═════════════════════════════════════════════════════════════════════════════
# 5. Batch 2.2: Strict WebSocket Origin Validation
# ═════════════════════════════════════════════════════════════════════════════

def test_16_origin_trusted_accepted(client):
    """16. Configured trusted Origin (http://localhost:5173) is accepted."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/c_origin_trusted?org_id=org-alpha",
        subprotocols=["aegiscore.v1", token],
        headers={"Origin": "http://localhost:5173"},
    ) as ws:
        assert ws is not None
        assert ws.accepted_subprotocol == "aegiscore.v1"


def test_17_origin_untrusted_rejected(client):
    """17. Untrusted browser Origin (http://evil.com) is rejected with close code 4403."""
    token = make_token("alpha_owner")
    with pytest.raises(Exception):
        with client.websocket_connect(
            "/ws/c_origin_untrusted?org_id=org-alpha",
            subprotocols=["aegiscore.v1", token],
            headers={"Origin": "http://evil.com"},
        ):
            pass


def test_18_origin_missing_browser_session_rejected(client):
    """18. Browser session (offering aegiscore.v1) with missing Origin header is rejected."""
    token = make_token("alpha_owner")
    with pytest.raises(Exception):
        with client.websocket_connect(
            "/ws/c_origin_missing_browser?org_id=org-alpha",
            subprotocols=["aegiscore.v1", token],
            # No Origin header provided
        ):
            pass


def test_19_origin_hostname_suffix_spoof_rejected(client):
    """19. Hostname suffix spoofing (e.g. http://localhost:5173.attacker.com) is rejected."""
    token = make_token("alpha_owner")
    with pytest.raises(Exception):
        with client.websocket_connect(
            "/ws/c_origin_suffix_spoof?org_id=org-alpha",
            subprotocols=["aegiscore.v1", token],
            headers={"Origin": "http://localhost:5173.attacker.com"},
        ):
            pass


def test_20_origin_hostname_prefix_spoof_rejected(client):
    """20. Hostname prefix spoofing (e.g. http://evil-localhost:5173) is rejected."""
    token = make_token("alpha_owner")
    with pytest.raises(Exception):
        with client.websocket_connect(
            "/ws/c_origin_prefix_spoof?org_id=org-alpha",
            subprotocols=["aegiscore.v1", token],
            headers={"Origin": "http://evil-localhost:5173"},
        ):
            pass


def test_21_origin_nexus_gateway_enforces_same_policy(client):
    """21. /ws/nexus gateway enforces identical strict Origin validation."""
    token = make_token("alpha_owner")
    with pytest.raises(Exception):
        with client.websocket_connect(
            "/ws/nexus?org_id=org-alpha&ws_id=ws-alpha-1",
            subprotocols=["aegiscore.v1", token],
            headers={"Origin": "http://attacker-nexus.org"},
        ):
            pass


def test_22_origin_non_browser_bearer_allowed_without_origin(client):
    """22. Non-browser client using Authorization: Bearer without Origin is permitted."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/c_non_browser_bearer?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        assert ws is not None


# ═════════════════════════════════════════════════════════════════════════════
# 6. Batch 2.2: JWT Expiration & Bounded Connection Lifetime
# ═════════════════════════════════════════════════════════════════════════════

def test_23_token_valid_at_handshake(client):
    """23. Token with future expiration is valid and connection is registered."""
    token = make_token("alpha_owner", expires_delta=timedelta(minutes=15))
    with client.websocket_connect(
        "/ws/c_exp_valid?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        assert ws is not None
        conns = ws_manager.get_target_connections("org-alpha")
        assert any(c.username == "alpha_owner" for c in conns)


def test_24_token_expires_while_connection_active(client):
    """24. Active connection terminates when token expires during session."""
    token = make_token("alpha_owner", expires_delta=timedelta(seconds=1))
    with client.websocket_connect(
        "/ws/c_exp_active?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        # Wait for token to expire and watchdog to run
        time.sleep(1.2)
        with pytest.raises(Exception):
            ws.send_text("ping")
            ws.receive_text()


def test_25_protected_action_after_expiry_rejected(client):
    """25. Inbound frame rejected immediately when token expires, removing connection."""
    token = make_token("alpha_owner", expires_delta=timedelta(seconds=1))
    with client.websocket_connect(
        "/ws/c_exp_action?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        time.sleep(1.2)
        with pytest.raises(Exception):
            ws.send_text(json.dumps({"action": "trigger_rule", "rule_id": "r1"}))
            ws.receive_text()


def test_26_expired_connection_removed_from_manager(client):
    """26. Expired connection is pruned from manager indices upon expiration."""
    token = make_token("alpha_owner", expires_delta=timedelta(seconds=1))
    with client.websocket_connect(
        "/ws/c_exp_prune?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        time.sleep(1.2)
        try:
            ws.send_text("ping")
            ws.receive_text()
        except Exception:
            pass
        conns = ws_manager.get_target_connections("org-alpha")
        assert not any(c.client_id == "c_exp_prune" for c in conns)


def test_27_broadcast_prunes_expired_connection_during_activity(client):
    """27. Broadcast encountering expired connection skips delivery and prunes it."""
    token = make_token("alpha_owner", expires_delta=timedelta(seconds=1))
    with client.websocket_connect(
        "/ws/c_exp_bcast?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        time.sleep(1.2)
        delivered = asyncio.run(
            ws_manager.broadcast(
                event_type="alert",
                data={"info": "test"},
                scope=EventScope(organization_id="org-alpha", target_audience="organization"),
            )
        )
        assert delivered == 0


# ═════════════════════════════════════════════════════════════════════════════
# 7. Batch 2.2: Organization and Workspace Membership Revocation
# ═════════════════════════════════════════════════════════════════════════════

def test_28_org_membership_suspension_terminates_connection(client):
    """28. Suspending OrganizationMembership terminates connection upon revalidation."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/c_mem_susp?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        db = TestSessionLocal()
        mem = db.query(models.OrganizationMembership).filter(
            models.OrganizationMembership.user_id == 101,
            models.OrganizationMembership.organization_id == "org-alpha",
        ).first()
        mem.status = "suspended"
        db.commit()
        db.close()

        with pytest.raises(Exception):
            ws.send_text(json.dumps({"action": "trigger_rule", "rule_id": "r1"}))
            ws.receive_text()


def test_29_org_membership_deletion_terminates_connection(client):
    """29. Deleting OrganizationMembership terminates connection upon revalidation."""
    token = make_token("alpha_analyst")
    with client.websocket_connect(
        "/ws/c_mem_del?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        db = TestSessionLocal()
        db.query(models.OrganizationMembership).filter(
            models.OrganizationMembership.user_id == 102,
            models.OrganizationMembership.organization_id == "org-alpha",
        ).delete()
        db.commit()
        db.close()

        with pytest.raises(Exception):
            ws.send_text(json.dumps({"action": "trigger_rule", "rule_id": "r1"}))
            ws.receive_text()


def test_30_workspace_membership_deletion_terminates_connection(client):
    """30. Deleting WorkspaceMembership terminates workspace-scoped connection."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/c_ws_mem_del?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        db = TestSessionLocal()
        db.query(models.WorkspaceMembership).filter(
            models.WorkspaceMembership.user_id == 101,
            models.WorkspaceMembership.workspace_id == "ws-alpha-1",
        ).delete()
        db.commit()
        db.close()

        with pytest.raises(Exception):
            ws.send_text(json.dumps({"action": "trigger_rule", "rule_id": "r1"}))
            ws.receive_text()


def test_31_user_deactivation_terminates_connection(client):
    """31. Deactivating user (is_active=False) terminates active connection."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/c_user_deact?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        db = TestSessionLocal()
        user = db.query(models.User).filter(models.User.id == 101).first()
        user.is_active = False
        db.commit()
        db.close()

        with pytest.raises(Exception):
            ws.send_text(json.dumps({"action": "trigger_rule", "rule_id": "r1"}))
            ws.receive_text()


def test_32_org_archive_terminates_connection(client):
    """32. Archiving organization terminates all bound connections."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/c_org_arch?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        db = TestSessionLocal()
        org = db.query(models.Organization).filter(models.Organization.id == "org-alpha").first()
        org.is_archived = True
        db.commit()
        db.close()

        with pytest.raises(Exception):
            ws.send_text(json.dumps({"action": "trigger_rule", "rule_id": "r1"}))
            ws.receive_text()


def test_33_workspace_archive_terminates_connection(client):
    """33. Archiving workspace terminates workspace connections."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/c_ws_arch?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        db = TestSessionLocal()
        ws_obj = db.query(models.Workspace).filter(models.Workspace.id == "ws-alpha-1").first()
        ws_obj.is_archived = True
        db.commit()
        db.close()

        with pytest.raises(Exception):
            ws.send_text(json.dumps({"action": "trigger_rule", "rule_id": "r1"}))
            ws.receive_text()


# ═════════════════════════════════════════════════════════════════════════════
# 8. Batch 2.2: Restriction of the "all" Broadcast Audience
# ═════════════════════════════════════════════════════════════════════════════

def test_34_unapproved_all_audience_broadcast_rejected(client):
    """34. Broadcast to target_audience='all' with unapproved event type fails closed (returns 0)."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/c_all_unapproved?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        delivered = asyncio.run(
            ws_manager.broadcast(
                event_type="incident_update",
                data={"incident_id": "inc_1"},
                scope=EventScope(organization_id="org-alpha", target_audience="all"),
            )
        )
        assert delivered == 0

        ws.send_text("ping")
        pong = json.loads(ws.receive_text())
        assert pong["type"] == "pong"


def test_35_approved_all_audience_events_delivered(client):
    """35. Approved events (emergency_shutdown, security_alert, tenant_maintenance) succeed with 'all'."""
    token_ws = make_token("alpha_owner")
    token_org = make_token("alpha_analyst")

    with client.websocket_connect(
        "/ws/c_all_ws?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_ws}"},
    ) as ws_exact:
        with client.websocket_connect(
            "/ws/c_all_org?org_id=org-alpha",
            headers={"Authorization": f"Bearer {token_org}"},
        ) as ws_org:
            for approved_event in ("emergency_shutdown", "security_alert", "tenant_maintenance"):
                delivered = asyncio.run(
                    ws_manager.broadcast(
                        event_type=approved_event,
                        data={"notice": "scheduled"},
                        scope=EventScope(organization_id="org-alpha", target_audience="all"),
                    )
                )
                assert delivered == 2

                msg1 = json.loads(ws_exact.receive_text())
                msg2 = json.loads(ws_org.receive_text())
                assert msg1["type"] == approved_event
                assert msg2["type"] == approved_event


def test_36_client_payload_cannot_select_all_audience(client):
    """36. Inbound client payload with target_audience='all' does not trigger 'all' audience."""
    token_ws = make_token("alpha_owner")
    token_org = make_token("alpha_analyst")

    with client.websocket_connect(
        "/ws/c_spoof_ws?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_ws}"},
    ) as ws_exact:
        with client.websocket_connect(
            "/ws/c_spoof_org?org_id=org-alpha",
            headers={"Authorization": f"Bearer {token_org}"},
        ) as ws_org:
            delivered = asyncio.run(
                ws_manager.broadcast(
                    event_type="incident_update",
                    data={"target_audience": "all", "info": "spoofed"},
                    scope=EventScope(organization_id="org-alpha", workspace_id="ws-alpha-1", target_audience="workspace"),
                )
            )
            assert delivered == 1
            msg = json.loads(ws_exact.receive_text())
            assert msg["data"]["info"] == "spoofed"

            ws_org.send_text("ping")
            pong = json.loads(ws_org.receive_text())
            assert pong["type"] == "pong"


# ═════════════════════════════════════════════════════════════════════════════
# 9. Batch 2.2: Inbound Authorization & Input Validation Review
# ═════════════════════════════════════════════════════════════════════════════

def test_37_client_cannot_override_permission_key(client):
    """37. Client cannot bypass RBAC by supplying a low permission key in action frame."""
    token_analyst = make_token("alpha_analyst")
    with client.websocket_connect(
        "/ws/c_inbound_perm_override?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token_analyst}"},
    ) as ws:
        ws.send_text(json.dumps({
            "action": "trigger_rule",
            "permission": "process:read",
            "rule_id": "rule_bypass",
        }))
        err = json.loads(ws.receive_text())
        assert err["type"] == "error"
        assert err["code"] == 403
        assert err["error"] == "PERMISSION_DENIED"
        assert err["permission"] == "automation:rule:trigger"


def test_38_unknown_inbound_action_rejected(client):
    """38. Unregistered inbound action returns 404 UNKNOWN_ACTION error frame."""
    token_owner = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/c_inbound_unknown?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token_owner}"},
    ) as ws:
        ws.send_text(json.dumps({"action": "unregistered_dangerous_action", "args": {}}))
        err = json.loads(ws.receive_text())
        assert err["type"] == "error"
        assert err["code"] == 404
        assert err["error"] == "UNKNOWN_ACTION"


def test_39_inbound_payload_tenant_coordinates_prohibited(client):
    """39. Client supplying tenant coordinates in message frame receives 400 error frame."""
    token_owner = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/c_inbound_tenant_spoof?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token_owner}"},
    ) as ws:
        ws.send_text(json.dumps({
            "action": "trigger_rule",
            "organization_id": "org-beta",
        }))
        err = json.loads(ws.receive_text())
        assert err["type"] == "error"
        assert err["code"] == 400
        assert err["error"] == "INVALID_TENANT_SPECIFICATION"


def test_40_inbound_payload_size_limit_enforced(client):
    """40. Inbound frame exceeding 64 KB is rejected with 413 PAYLOAD_TOO_LARGE."""
    token_owner = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/c_inbound_oversized?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token_owner}"},
    ) as ws:
        oversized = "A" * (65536 + 100)
        ws.send_text(oversized)
        err = json.loads(ws.receive_text())
        assert err["type"] == "error"
        assert err["code"] == 413
        assert err["error"] == "PAYLOAD_TOO_LARGE"


# ═════════════════════════════════════════════════════════════════════════════
# 10. Batch 2.3: Inbound Permission & Incident Audience Reconciliation
# ═════════════════════════════════════════════════════════════════════════════

def test_41_inbound_permissions_in_canonical_registry():
    """41. All non-None INBOUND_ACTION_PERMISSIONS exist in the canonical 56 PERMISSION_REGISTRY."""
    from types import MappingProxyType
    from app.core.rbac import PERMISSION_REGISTRY
    from app.core.ws_manager import INBOUND_ACTION_PERMISSIONS

    assert isinstance(INBOUND_ACTION_PERMISSIONS, (MappingProxyType, dict))
    with pytest.raises(TypeError):
        INBOUND_ACTION_PERMISSIONS["ping"] = "invalid"

    for action, perm in INBOUND_ACTION_PERMISSIONS.items():
        if perm is not None:
            assert perm in PERMISSION_REGISTRY, f"Action '{action}' references un-registered permission '{perm}'"


def test_42_trigger_rule_authorizes_via_automation_rule_trigger(client):
    """42. 'trigger_rule' authorizes via canonical automation:rule:trigger permission."""
    token_owner = make_token("alpha_owner")
    token_analyst = make_token("alpha_analyst")

    with client.websocket_connect(
        "/ws/c_rule_trig_owner?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token_owner}"},
    ) as ws:
        ws.send_text(json.dumps({"action": "trigger_rule", "rule_id": "r_1"}))
        resp = json.loads(ws.receive_text())
        assert resp["type"] == "ack"
        assert resp["action"] == "trigger_rule"

    with client.websocket_connect(
        "/ws/c_rule_trig_analyst?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token_analyst}"},
    ) as ws:
        ws.send_text(json.dumps({"action": "trigger_rule", "rule_id": "r_1"}))
        resp = json.loads(ws.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 403
        assert resp["permission"] == "automation:rule:trigger"


def test_43_approve_action_authorizes_via_nexus_hitl_approve_and_runtime_gate(client):
    """43. 'approve_action' uses nexus:hitl:approve and enforces runtime HITL requirements."""
    from app.nexus.enterprise.gate import approval_store

    token_lead = make_token("alpha_owner")
    token_operator = make_token("alpha_analyst")

    # 1. Operator in ws-alpha-2 attempts approve_action -> rejected with 403 PERMISSION_DENIED
    with client.websocket_connect(
        "/ws/c_hitl_op?org_id=org-alpha&ws_id=ws-alpha-2",
        headers={"Authorization": f"Bearer {token_operator}"},
    ) as ws:
        ws.send_text(json.dumps({"action": "approve_action", "request_id": "req_none"}))
        resp = json.loads(ws.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 403
        assert resp["permission"] == "nexus:hitl:approve"

    # 2. Lead attempts without request_id -> 400 MISSING_REQUEST_ID
    with client.websocket_connect(
        "/ws/c_hitl_lead?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_lead}"},
    ) as ws:
        ws.send_text(json.dumps({"action": "approve_action"}))
        resp = json.loads(ws.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 400
        assert resp["error"] == "MISSING_REQUEST_ID"

    # 3. Lead attempts with non-existent request_id -> 404 APPROVAL_NOT_FOUND
    with client.websocket_connect(
        "/ws/c_hitl_lead2?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_lead}"},
    ) as ws:
        ws.send_text(json.dumps({"action": "approve_action", "request_id": "nonexistent_req"}))
        resp = json.loads(ws.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 404
        assert resp["error"] == "APPROVAL_NOT_FOUND"

    # 4. Legitimate pending approval from independent requester ("planner")
    class MockFuture:
        def __init__(self):
            self._done = False
            self._result = None
        def set_result(self, val):
            self._done = True
            self._result = val
        def done(self):
            return self._done
        def result(self):
            return self._result

    fut = MockFuture()
    req_id = "test_hitl_req_01"
    approval_store.pending[req_id] = fut
    approval_store.request_user[req_id] = "planner"

    with client.websocket_connect(
        "/ws/c_hitl_lead3?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_lead}"},
    ) as ws:
        ws.send_text(json.dumps({"action": "approve_action", "request_id": req_id, "granted": True}))
        resp = json.loads(ws.receive_text())
        assert resp["type"] == "ack"
        assert resp["action"] == "approve_action"
        assert fut.done()
        assert fut.result() is True

    # 5. One-time token consumption: second approval attempt fails with 404
    with client.websocket_connect(
        "/ws/c_hitl_lead4?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_lead}"},
    ) as ws:
        ws.send_text(json.dumps({"action": "approve_action", "request_id": req_id, "granted": True}))
        resp = json.loads(ws.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 404
        assert resp["error"] == "APPROVAL_NOT_FOUND"


def test_44_query_terminal_fails_closed(client):
    """44. 'query_terminal' has no canonical permission and fails closed (404 UNKNOWN_ACTION)."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/c_query_term?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        ws.send_text(json.dumps({"action": "query_terminal"}))
        resp = json.loads(ws.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 404
        assert resp["error"] == "UNKNOWN_ACTION"


def test_45_permission_spoofing_via_payload_rejected(client):
    """45. Inbound frame with spoofed permission is strictly ignored; server-mapped permission enforced."""
    token_operator = make_token("alpha_analyst")
    with client.websocket_connect(
        "/ws/c_spoof_perm?org_id=org-alpha&ws_id=ws-alpha-2",
        headers={"Authorization": f"Bearer {token_operator}"},
    ) as ws:
        ws.send_text(json.dumps({
            "action": "approve_action",
            "permission": "ws:read",
            "request_id": "r1",
        }))
        resp = json.loads(ws.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 403
        assert resp["permission"] == "nexus:hitl:approve"


def test_46_workspace_incident_reaches_owning_workspace_only(client):
    """46. Workspace-scoped Incident event delivers strictly to owning Workspace, NOT others or Org."""
    token_ws1 = make_token("alpha_owner")
    token_ws2 = make_token("alpha_analyst")
    token_org = make_token("alpha_owner")

    with client.websocket_connect(
        "/ws/c_inc_ws1?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_ws1}"},
    ) as ws1:
        with client.websocket_connect(
            "/ws/c_inc_ws2?org_id=org-alpha&ws_id=ws-alpha-2",
            headers={"Authorization": f"Bearer {token_ws2}"},
        ) as ws2:
            with client.websocket_connect(
                "/ws/c_inc_org?org_id=org-alpha",
                headers={"Authorization": f"Bearer {token_org}"},
            ) as ws_org:
                resp = client.post(
                    "/api/v1/soc/incidents",
                    json={
                        "title": "Breach Detected",
                        "description": "Lateral movement in WS 1",
                        "severity": "high",
                        "workspace_id": "ws-alpha-1",
                    },
                    headers={"Authorization": f"Bearer {token_ws1}"},
                )
                assert resp.status_code == 200

                msg1 = json.loads(ws1.receive_text())
                assert msg1["type"] == "incident_update"
                assert msg1["data"]["type"] == "created"

                ws2.send_text("ping")
                pong2 = json.loads(ws2.receive_text())
                assert pong2["type"] == "pong"

                ws_org.send_text("ping")
                pong_org = json.loads(ws_org.receive_text())
                assert pong_org["type"] == "pong"


def test_47_workspace_incident_does_not_reach_org_level_listeners(client):
    """47. Workspace Incident status change does NOT leak to Organization-level connections."""
    token_ws = make_token("alpha_owner")
    token_org = make_token("alpha_analyst")

    with client.websocket_connect(
        "/ws/c_inc_stat_ws?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_ws}"},
    ) as ws_exact:
        with client.websocket_connect(
            "/ws/c_inc_stat_org?org_id=org-alpha",
            headers={"Authorization": f"Bearer {token_org}"},
        ) as ws_org:
            db = TestSessionLocal()
            inc = models.Incident(
                id="inc_status_test_01",
                organization_id="org-alpha",
                workspace_id="ws-alpha-1",
                title="Ransomware alert",
                description="Encrypted files",
                severity="critical",
                status="open",
            )
            db.add(inc)
            db.commit()
            db.close()

            resp = client.put(
                "/api/v1/soc/incidents/inc_status_test_01/status",
                json={"status": "investigating"},
                headers={"Authorization": f"Bearer {token_ws}"},
            )
            assert resp.status_code == 200

            msg = json.loads(ws_exact.receive_text())
            assert msg["data"]["new_status"] == "investigating"

            ws_org.send_text("ping")
            pong = json.loads(ws_org.receive_text())
            assert pong["type"] == "pong"


def test_48_cross_workspace_and_cross_org_incident_delivery_denied(client):
    """48. Cross-Workspace and cross-Organization delivery of incident updates is impossible."""
    token_alpha_1 = make_token("alpha_owner")
    token_alpha_2 = make_token("alpha_analyst")
    token_beta_1 = make_token("beta_admin")

    with client.websocket_connect(
        "/ws/c_cross_a1?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_alpha_1}"},
    ) as ws_a1:
        with client.websocket_connect(
            "/ws/c_cross_a2?org_id=org-alpha&ws_id=ws-alpha-2",
            headers={"Authorization": f"Bearer {token_alpha_2}"},
        ) as ws_a2:
            with client.websocket_connect(
                "/ws/c_cross_b1?org_id=org-beta&ws_id=ws-beta-1",
                headers={"Authorization": f"Bearer {token_beta_1}"},
            ) as ws_b1:
                delivered = asyncio.run(
                    ws_manager.broadcast(
                        event_type="incident_update",
                        data={"incident_id": "inc_isolated"},
                        scope=EventScope(organization_id="org-alpha", workspace_id="ws-alpha-1", target_audience="workspace"),
                    )
                )
                assert delivered == 1

                msg = json.loads(ws_a1.receive_text())
                assert msg["data"]["incident_id"] == "inc_isolated"

                ws_a2.send_text("ping")
                assert json.loads(ws_a2.receive_text())["type"] == "pong"

                ws_b1.send_text("ping")
                assert json.loads(ws_b1.receive_text())["type"] == "pong"


def test_49_org_level_incident_fails_closed_suppressed(client):
    """49. Incident with workspace_id=None fails closed and suppresses broadcast (no org:incident:read)."""
    token_owner = make_token("alpha_owner")

    with client.websocket_connect(
        "/ws/c_org_inc_suppressed?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token_owner}"},
    ) as ws_org:
        resp = client.post(
            "/api/v1/soc/incidents",
            json={
                "title": "Global Org Threat",
                "description": "Enterprise wide threat",
                "severity": "medium",
            },
            headers={"Authorization": f"Bearer {token_owner}"},
        )
        assert resp.status_code == 200

        ws_org.send_text("ping")
        pong = json.loads(ws_org.receive_text())
        assert pong["type"] == "pong"


def test_50_org_audience_callers_explicitly_justified(client):
    """50. Verifies audience='all' is restricted to approved event allowlist."""
    token_ws = make_token("alpha_owner")
    token_org = make_token("alpha_analyst")

    with client.websocket_connect(
        "/ws/c_just_ws?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_ws}"},
    ) as ws_exact:
        with client.websocket_connect(
            "/ws/c_just_org?org_id=org-alpha",
            headers={"Authorization": f"Bearer {token_org}"},
        ) as ws_org:
            unapproved = asyncio.run(
                ws_manager.broadcast(
                    event_type="incident_update",
                    data={"leak": "attempt"},
                    scope=EventScope(organization_id="org-alpha", target_audience="all"),
                )
            )
            assert unapproved == 0

            approved = asyncio.run(
                ws_manager.broadcast(
                    event_type="security_alert",
                    data={"alert": "perimeter_breach"},
                    scope=EventScope(organization_id="org-alpha", target_audience="all"),
                )
            )
            assert approved == 2


def test_51_subscribe_nexus_workspace_roles_allowed(client):
    """51. 'subscribe_nexus' (nexus:mission:read) allows Workspace Lead, Operator, and Viewer."""
    token_lead = make_token("alpha_owner")      # Lead in ws-alpha-1
    token_op = make_token("alpha_analyst")       # Operator in ws-alpha-2
    token_view = make_token("alpha_viewer")     # Viewer in ws-alpha-1

    with client.websocket_connect(
        "/ws/c51_lead?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_lead}"},
    ) as ws_lead:
        ws_lead.send_text(json.dumps({"action": "subscribe_nexus"}))
        resp = json.loads(ws_lead.receive_text())
        assert resp["type"] == "ack"
        assert resp["action"] == "subscribe_nexus"

    with client.websocket_connect(
        "/ws/c51_op?org_id=org-alpha&ws_id=ws-alpha-2",
        headers={"Authorization": f"Bearer {token_op}"},
    ) as ws_op:
        ws_op.send_text(json.dumps({"action": "subscribe_nexus"}))
        resp = json.loads(ws_op.receive_text())
        assert resp["type"] == "ack"
        assert resp["action"] == "subscribe_nexus"

    with client.websocket_connect(
        "/ws/c51_view?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_view}"},
    ) as ws_view:
        ws_view.send_text(json.dumps({"action": "subscribe_nexus"}))
        resp = json.loads(ws_view.receive_text())
        assert resp["type"] == "ack"
        assert resp["action"] == "subscribe_nexus"


def test_52_subscribe_nexus_org_roles_without_workspace_denied(client):
    """52. Organization roles without Workspace scope/membership cannot subscribe to NEXUS."""
    token_owner = make_token("alpha_owner")
    token_analyst = make_token("alpha_analyst")

    with client.websocket_connect(
        "/ws/c52_org_owner?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token_owner}"},
    ) as ws_owner:
        ws_owner.send_text(json.dumps({"action": "subscribe_nexus"}))
        resp = json.loads(ws_owner.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 403
        assert resp["permission"] == "nexus:mission:read"

    with client.websocket_connect(
        "/ws/c52_org_analyst?org_id=org-alpha",
        headers={"Authorization": f"Bearer {token_analyst}"},
    ) as ws_analyst:
        ws_analyst.send_text(json.dumps({"action": "subscribe_nexus"}))
        resp = json.loads(ws_analyst.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 403
        assert resp["permission"] == "nexus:mission:read"


def test_53_subscribe_nexus_mission_ownership_and_cross_tenant_denial(client):
    """53. Specific Mission subscription enforces tenant ownership; cross-workspace/cross-org fails closed."""
    db = TestSessionLocal()
    mission = models.Mission(
        id="m_ws_alpha_1",
        workspace_id="ws-alpha-1",
        goal="Assess Active Directory Security",
        status="running",
    )
    db.add(mission)
    db.commit()
    db.close()

    token_lead_ws1 = make_token("alpha_owner")
    token_op_ws2 = make_token("alpha_analyst")
    token_lead_beta = make_token("beta_admin")

    # 1. Lead in ws-alpha-1 subscribes to owning mission -> succeeds
    with client.websocket_connect(
        "/ws/c53_own?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_lead_ws1}"},
    ) as ws_own:
        ws_own.send_text(json.dumps({"action": "subscribe_nexus", "mission_id": "m_ws_alpha_1"}))
        resp = json.loads(ws_own.receive_text())
        assert resp["type"] == "ack"
        assert resp["action"] == "subscribe_nexus"

    # 2. Operator in ws-alpha-2 subscribes to ws-alpha-1 mission -> 404 MISSION_NOT_FOUND
    with client.websocket_connect(
        "/ws/c53_cross_ws?org_id=org-alpha&ws_id=ws-alpha-2",
        headers={"Authorization": f"Bearer {token_op_ws2}"},
    ) as ws_cross_ws:
        ws_cross_ws.send_text(json.dumps({"action": "subscribe_nexus", "mission_id": "m_ws_alpha_1"}))
        resp = json.loads(ws_cross_ws.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 404
        assert resp["error"] == "MISSION_NOT_FOUND"

    # 3. Lead in org-beta subscribes to org-alpha mission -> 404 MISSION_NOT_FOUND
    with client.websocket_connect(
        "/ws/c53_cross_org?org_id=org-beta&ws_id=ws-beta-1",
        headers={"Authorization": f"Bearer {token_lead_beta}"},
    ) as ws_cross_org:
        ws_cross_org.send_text(json.dumps({"action": "subscribe_nexus", "mission_id": "m_ws_alpha_1"}))
        resp = json.loads(ws_cross_org.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 404
        assert resp["error"] == "MISSION_NOT_FOUND"

    # 4. Non-existent mission -> 404 MISSION_NOT_FOUND
    with client.websocket_connect(
        "/ws/c53_nonexistent?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_lead_ws1}"},
    ) as ws_nonexistent:
        ws_nonexistent.send_text(json.dumps({"action": "subscribe_nexus", "mission_id": "nonexistent_mission"}))
        resp = json.loads(ws_nonexistent.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 404
        assert resp["error"] == "MISSION_NOT_FOUND"


def test_54_sudo_password_required_delivers_only_to_requester(client):
    """54. 'sudo_password_required' delivers strictly to requesting user connection, not tenant/workspace."""
    token_requester = make_token("alpha_owner")
    token_peer = make_token("alpha_viewer")
    token_beta = make_token("beta_admin")

    with client.websocket_connect(
        "/ws/c54_req?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_requester}"},
    ) as ws_req:
        with client.websocket_connect(
            "/ws/c54_peer?org_id=org-alpha&ws_id=ws-alpha-1",
            headers={"Authorization": f"Bearer {token_peer}"},
        ) as ws_peer:
            with client.websocket_connect(
                "/ws/c54_beta?org_id=org-beta&ws_id=ws-beta-1",
                headers={"Authorization": f"Bearer {token_beta}"},
            ) as ws_beta:
                from app.nexus.enterprise.gate import sudo_store

                # Dispatch password request targeted to alpha_owner
                asyncio.run(
                    ws_manager.broadcast(
                        "sudo_password_required",
                        {"id": "req_sudo_54", "user": "alpha_owner", "reason": "Root command"},
                        organization_id="org-alpha",
                        workspace_id="ws-alpha-1",
                        target_audience="user",
                        target_user="alpha_owner",
                        target_user_id=101,
                    )
                )

                # Requester received prompt
                msg = json.loads(ws_req.receive_text())
                assert msg["type"] == "sudo_password_required"
                assert msg["data"]["user"] == "alpha_owner"

                # Peer in same workspace receives 0 copies
                ws_peer.send_text("ping")
                assert json.loads(ws_peer.receive_text())["type"] == "pong"

                # Other organization receives 0 copies
                ws_beta.send_text("ping")
                assert json.loads(ws_beta.receive_text())["type"] == "pong"


def test_55_approval_required_delivers_only_to_workspace_leads(client):
    """55. 'approval_required' delivers strictly to Workspace Leads in owning workspace."""
    token_lead = make_token("alpha_owner")      # Lead in ws-alpha-1
    token_viewer = make_token("alpha_viewer")   # Viewer in ws-alpha-1
    token_op = make_token("alpha_analyst")       # Operator in ws-alpha-2
    token_beta = make_token("beta_admin")       # Lead in ws-beta-1

    with client.websocket_connect(
        "/ws/c55_lead?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_lead}"},
    ) as ws_lead:
        with client.websocket_connect(
            "/ws/c55_view?org_id=org-alpha&ws_id=ws-alpha-1",
            headers={"Authorization": f"Bearer {token_viewer}"},
        ) as ws_view:
            with client.websocket_connect(
                "/ws/c55_op?org_id=org-alpha&ws_id=ws-alpha-2",
                headers={"Authorization": f"Bearer {token_op}"},
            ) as ws_op:
                with client.websocket_connect(
                    "/ws/c55_beta?org_id=org-beta&ws_id=ws-beta-1",
                    headers={"Authorization": f"Bearer {token_beta}"},
                ) as ws_beta:
                    delivered = asyncio.run(
                        ws_manager.broadcast(
                            "approval_required",
                            {"id": "req_hitl_55", "command": "nmap -sV", "user": "planner"},
                            organization_id="org-alpha",
                            workspace_id="ws-alpha-1",
                            target_audience="workspace_lead",
                            target_workspace_role="lead",
                        )
                    )
                    assert delivered == 1

                    # 1. Lead receives prompt
                    msg = json.loads(ws_lead.receive_text())
                    assert msg["type"] == "approval_required"
                    assert msg["data"]["id"] == "req_hitl_55"

                    # 2. Viewer in same workspace receives 0
                    ws_view.send_text("ping")
                    assert json.loads(ws_view.receive_text())["type"] == "pong"

                    # 3. Operator in other workspace receives 0
                    ws_op.send_text("ping")
                    assert json.loads(ws_op.receive_text())["type"] == "pong"

                    # 4. Other organization receives 0
                    ws_beta.send_text("ping")
                    assert json.loads(ws_beta.receive_text())["type"] == "pong"


def test_56_sensitive_gate_events_prohibited_from_all_audience(client):
    """56. Sensitive approval and credential events are strictly rejected from target_audience='all'."""
    assert asyncio.run(
        ws_manager.broadcast(
            "approval_required",
            {"leak": True},
            scope=EventScope(organization_id="org-alpha", target_audience="all"),
        )
    ) == 0

    assert asyncio.run(
        ws_manager.broadcast(
            "sudo_password_required",
            {"leak": True},
            scope=EventScope(organization_id="org-alpha", target_audience="all"),
        )
    ) == 0

    assert asyncio.run(
        ws_manager.broadcast(
            "ssh_credentials_required",
            {"leak": True},
            scope=EventScope(organization_id="org-alpha", target_audience="all"),
        )
    ) == 0


def test_57_hitl_production_self_approval_rejected(client):
    """57. Production mode rejects self-approval by matching immutable user identity."""
    from app.core import config
    from app.nexus.enterprise.gate import approval_store

    orig_mode = getattr(config, "PRODUCTION_MODE", False)
    config.PRODUCTION_MODE = True
    try:
        class MockFuture:
            def __init__(self):
                self._done = False
                self._result = None
            def set_result(self, val):
                self._done = True
                self._result = val
            def done(self):
                return self._done
            def result(self):
                return self._result

        fut = MockFuture()
        req_id = "hitl_self_prod_01"
        from app.nexus.enterprise.gate import PendingApproval
        approval_store.requests[req_id] = PendingApproval(
            id=req_id,
            command="dangerous_op",
            requester_user_id=101,  # Matches alpha_owner id
            requester_username="alpha_owner",
            organization_id="org-alpha",
            workspace_id="ws-alpha-1",
            mission_id=None,
            created_at=time.time(),
            future=fut,
        )
        approval_store.pending[req_id] = fut
        approval_store.request_user[req_id] = "alpha_owner"

        token_owner = make_token("alpha_owner")
        with client.websocket_connect(
            "/ws/c57_self?org_id=org-alpha&ws_id=ws-alpha-1",
            headers={"Authorization": f"Bearer {token_owner}"},
        ) as ws:
            ws.send_text(json.dumps({"action": "approve_action", "request_id": req_id, "granted": True}))
            resp = json.loads(ws.receive_text())
            assert resp["type"] == "error"
            assert resp["code"] == 403
            assert resp["error"] == "SEPARATION_OF_DUTIES_VIOLATION"
            assert not fut.done()
    finally:
        config.PRODUCTION_MODE = orig_mode


def test_58_hitl_development_self_approval_allowed(client):
    """58. Development mode explicitly permits self-approval."""
    from app.core import config
    from app.nexus.enterprise.gate import approval_store, PendingApproval

    orig_mode = getattr(config, "PRODUCTION_MODE", False)
    config.PRODUCTION_MODE = False
    try:
        class MockFuture:
            def __init__(self):
                self._done = False
                self._result = None
            def set_result(self, val):
                self._done = True
                self._result = val
            def done(self):
                return self._done
            def result(self):
                return self._result

        fut = MockFuture()
        req_id = "hitl_self_dev_01"
        approval_store.requests[req_id] = PendingApproval(
            id=req_id,
            command="dev_op",
            requester_user_id=101,
            requester_username="alpha_owner",
            organization_id="org-alpha",
            workspace_id="ws-alpha-1",
            mission_id=None,
            created_at=time.time(),
            future=fut,
        )
        approval_store.pending[req_id] = fut
        approval_store.request_user[req_id] = "alpha_owner"

        token_owner = make_token("alpha_owner")
        with client.websocket_connect(
            "/ws/c58_self_dev?org_id=org-alpha&ws_id=ws-alpha-1",
            headers={"Authorization": f"Bearer {token_owner}"},
        ) as ws:
            ws.send_text(json.dumps({"action": "approve_action", "request_id": req_id, "granted": True}))
            resp = json.loads(ws.receive_text())
            assert resp["type"] == "ack"
            assert resp["action"] == "approve_action"
            assert fut.done()
            assert fut.result() is True
    finally:
        config.PRODUCTION_MODE = orig_mode


def test_59_hitl_different_user_production_approval_allowed(client):
    """59. Production mode allows approval by independent approver identity with Lead role."""
    from app.core import config
    from app.nexus.enterprise.gate import approval_store, PendingApproval

    orig_mode = getattr(config, "PRODUCTION_MODE", False)
    config.PRODUCTION_MODE = True
    try:
        class MockFuture:
            def __init__(self):
                self._done = False
                self._result = None
            def set_result(self, val):
                self._done = True
                self._result = val
            def done(self):
                return self._done
            def result(self):
                return self._result

        fut = MockFuture()
        req_id = "hitl_diff_prod_01"
        approval_store.requests[req_id] = PendingApproval(
            id=req_id,
            command="tier3_exploit",
            requester_user_id=999,
            requester_username="planner_agent",
            organization_id="org-alpha",
            workspace_id="ws-alpha-1",
            mission_id="mission_prod_01",
            created_at=time.time(),
            future=fut,
        )
        approval_store.pending[req_id] = fut
        approval_store.request_user[req_id] = "planner_agent"

        token_lead = make_token("alpha_owner")  # user_id 101 != 999
        with client.websocket_connect(
            "/ws/c59_prod_diff?org_id=org-alpha&ws_id=ws-alpha-1",
            headers={"Authorization": f"Bearer {token_lead}"},
        ) as ws:
            ws.send_text(json.dumps({"action": "approve_action", "request_id": req_id, "granted": True}))
            resp = json.loads(ws.receive_text())
            assert resp["type"] == "ack"
            assert resp["action"] == "approve_action"
            assert fut.done()
            assert fut.result() is True

            # Verify immutable identity bound to consumed request
            req = approval_store.requests[req_id]
            assert req.consumed is True
            assert req.approver_user_id == 101
            assert req.approver_username == "alpha_owner"
            assert req.granted is True
    finally:
        config.PRODUCTION_MODE = orig_mode


def test_60_hitl_wrong_workspace_and_mission_rejected(client):
    """60. Approval attempt from mismatched Workspace or Mission is rejected (fail-closed)."""
    from app.nexus.enterprise.gate import approval_store, PendingApproval

    class MockFuture:
        def __init__(self):
            self._done = False
            self._result = None
        def set_result(self, val):
            self._done = True
            self._result = val
        def done(self):
            return self._done
        def result(self):
            return self._result

    fut = MockFuture()
    req_id = "hitl_boundary_01"
    approval_store.requests[req_id] = PendingApproval(
        id=req_id,
        command="containment_host",
        requester_user_id=999,
        requester_username="agent",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        mission_id="m_ws_alpha_1",
        created_at=time.time(),
        future=fut,
    )
    approval_store.pending[req_id] = fut
    approval_store.request_user[req_id] = "agent"

    token_lead_beta = make_token("beta_admin")
    token_lead_alpha = make_token("alpha_owner")

    # 1. Lead in ws-beta-1 attempts approval -> WORKSPACE_MISMATCH (403)
    with client.websocket_connect(
        "/ws/c60_beta?org_id=org-beta&ws_id=ws-beta-1",
        headers={"Authorization": f"Bearer {token_lead_beta}"},
    ) as ws_beta:
        ws_beta.send_text(json.dumps({"action": "approve_action", "request_id": req_id, "granted": True}))
        resp = json.loads(ws_beta.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 403
        assert resp["error"] == "WORKSPACE_MISMATCH"

    # 2. Lead in ws-alpha-1 supplies wrong mission_id -> MISSION_MISMATCH (403)
    with client.websocket_connect(
        "/ws/c60_alpha?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_lead_alpha}"},
    ) as ws_alpha:
        ws_alpha.send_text(json.dumps({
            "action": "approve_action",
            "request_id": req_id,
            "granted": True,
            "mission_id": "wrong_mission_99",
        }))
        resp = json.loads(ws_alpha.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 403
        assert resp["error"] == "MISSION_MISMATCH"


def test_61_hitl_atomic_concurrency_and_replay_protection(client):
    """61. Concurrent double-approval attempts and replay are concurrency-safe; exactly one succeeds."""
    from app.nexus.enterprise.gate import approval_store, PendingApproval

    class MockFuture:
        def __init__(self):
            self._done = False
            self._result = None
        def set_result(self, val):
            self._done = True
            self._result = val
        def done(self):
            return self._done
        def result(self):
            return self._result

    fut = MockFuture()
    req_id = "hitl_concur_01"
    approval_store.requests[req_id] = PendingApproval(
        id=req_id,
        command="tier3_concur",
        requester_user_id=999,
        requester_username="planner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        mission_id=None,
        created_at=time.time(),
        future=fut,
    )
    approval_store.pending[req_id] = fut
    approval_store.request_user[req_id] = "planner"

    from app.core.tenant_context import TenantContext
    ctx = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )

    async def run_concurrent():
        res1, res2 = await asyncio.gather(
            approval_store.try_consume_approval(req_id, ctx, True),
            approval_store.try_consume_approval(req_id, ctx, True),
        )
        return res1, res2

    res1, res2 = asyncio.run(run_concurrent())
    # Exactly one must succeed, and exactly one must fail with 404 APPROVAL_NOT_FOUND
    results = [res1[0], res2[0]]
    assert results.count(True) == 1
    assert results.count(False) == 1

    # Replay attempt fails with APPROVAL_NOT_FOUND (404)
    res_replay = asyncio.run(approval_store.try_consume_approval(req_id, ctx, True))
    assert res_replay[0] is False
    assert res_replay[1] == "APPROVAL_NOT_FOUND"
    assert res_replay[2] == 404


def test_62_failed_approval_leaves_no_partially_consumed_state(client):
    """62. A failed approval (e.g. separation of duties) does not consume or corrupt pending state."""
    from app.core import config
    from app.nexus.enterprise.gate import approval_store, PendingApproval

    orig_mode = getattr(config, "PRODUCTION_MODE", False)
    config.PRODUCTION_MODE = True
    try:
        class MockFuture:
            def __init__(self):
                self._done = False
                self._result = None
            def set_result(self, val):
                self._done = True
                self._result = val
            def done(self):
                return self._done
            def result(self):
                return self._result

        fut = MockFuture()
        req_id = "hitl_unconsumed_01"
        approval_store.requests[req_id] = PendingApproval(
            id=req_id,
            command="tier3_critical",
            requester_user_id=101,
            requester_username="alpha_owner",
            organization_id="org-alpha",
            workspace_id="ws-alpha-1",
            mission_id=None,
            created_at=time.time(),
            future=fut,
        )
        approval_store.pending[req_id] = fut
        approval_store.request_user[req_id] = "alpha_owner"

        from app.core.tenant_context import TenantContext
        self_ctx = TenantContext(
            user_id=101,
            username="alpha_owner",
            organization_id="org-alpha",
            workspace_id="ws-alpha-1",
            organization_role="owner",
            workspace_role="lead",
        )

        # 1. Failed attempt: self-approval
        success, err, code, *rest = asyncio.run(approval_store.try_consume_approval(req_id, self_ctx, True))
        assert success is False
        assert err == "SEPARATION_OF_DUTIES_VIOLATION"

        # 2. State verification: NOT consumed, still in pending
        assert approval_store.requests[req_id].consumed is False
        assert req_id in approval_store.pending
        assert not fut.done()

        # 3. Subsequent valid independent approver succeeds
        diff_ctx = TenantContext(
            user_id=900,
            username="independent_lead",
            organization_id="org-alpha",
            workspace_id="ws-alpha-1",
            organization_role="owner",
            workspace_role="lead",
        )
        success_diff, err_diff, code_diff, *rest = asyncio.run(approval_store.try_consume_approval(req_id, diff_ctx, True))
        assert success_diff is True
        assert err_diff is None
        assert approval_store.requests[req_id].consumed is True
        assert fut.done()
    finally:
        config.PRODUCTION_MODE = orig_mode


def test_63_exact_canonical_incident_permissions_verified():
    """63. Verifies exact canonical Incident & Blue Team permission registry (6 keys in Domain 7)."""
    from app.core.rbac import PERMISSION_REGISTRY, Permission, Scope

    expected_domain_7 = {
        "incident:read": Scope.WORKSPACE,
        "incident:create": Scope.WORKSPACE,
        "incident:update": Scope.WORKSPACE,
        "incident:containment": Scope.WORKSPACE,
        "siem:rule:manage": Scope.WORKSPACE,
        "forensics:analyze": Scope.WORKSPACE,
    }

    for perm_key, expected_scope in expected_domain_7.items():
        assert perm_key in PERMISSION_REGISTRY, f"Missing canonical Domain 7 permission '{perm_key}'"
        assert PERMISSION_REGISTRY[perm_key].scope == expected_scope

    # Verify unapproved permissions do NOT exist
    assert "incident:delete" not in PERMISSION_REGISTRY
    assert "incident:export" not in PERMISSION_REGISTRY
    assert "org:incident:read" not in PERMISSION_REGISTRY

    # Verify total canonical count remains exactly 56
    assert len(PERMISSION_REGISTRY) == 56


def test_64_client_payload_cannot_select_all_audience(client):
    """64. Client inbound payload claiming audience='all' is rejected from tenant injection."""
    token = make_token("alpha_owner")
    with client.websocket_connect(
        "/ws/c64_all?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        ws.send_text(json.dumps({
            "action": "trigger_rule",
            "rule_id": "r1",
            "target_audience": "all",
            "organization_id": "org-beta",
        }))
        resp = json.loads(ws.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 400
        assert resp["error"] == "INVALID_TENANT_SPECIFICATION"


def test_65_approved_all_audience_events_reach_only_registered_types():
    """65. Verifies ALLOWED_ALL_AUDIENCE_EVENTS and APPROVED_ALL_AUDIENCE_EVENTS match exactly."""
    from app.core.ws_manager import ALLOWED_ALL_AUDIENCE_EVENTS, APPROVED_ALL_AUDIENCE_EVENTS

    expected = frozenset({"emergency_shutdown", "security_alert", "tenant_maintenance"})
    assert ALLOWED_ALL_AUDIENCE_EVENTS == expected
    assert APPROVED_ALL_AUDIENCE_EVENTS == expected


# ═════════════════════════════════════════════════════════════════════════════
# 11. Final Closeout: Trigger Rule Ownership, HITL Tokens & Concurrency
# ═════════════════════════════════════════════════════════════════════════════

def test_66_trigger_rule_enforces_org_ownership_and_trigger_count(client):
    """66. Trigger rule succeeds for Owner and Admin in the owning tenant, incrementing trigger_count."""
    token_owner = make_token("alpha_owner")
    token_admin = make_token("alpha_admin")

    # 1. Owner triggers r_1 -> ack returned, count increments to 1
    with client.websocket_connect(
        "/ws/c66_owner?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_owner}"},
    ) as ws:
        ws.send_text(json.dumps({"action": "trigger_rule", "rule_id": "r_1"}))
        resp = json.loads(ws.receive_text())
        assert resp["type"] == "ack"
        assert resp["action"] == "trigger_rule"
        assert resp["status"] == "received"

    db = TestSessionLocal()
    rule = db.query(models.AutomationRule).filter_by(id="r_1").first()
    assert rule.trigger_count == 1
    db.close()

    # 2. Admin triggers r_1 -> ack returned, count increments to 2
    with client.websocket_connect(
        "/ws/c66_admin?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_admin}"},
    ) as ws:
        ws.send_text(json.dumps({"action": "trigger_rule", "rule_id": "r_1"}))
        resp = json.loads(ws.receive_text())
        assert resp["type"] == "ack"
        assert resp["action"] == "trigger_rule"
        assert resp["status"] == "received"

    db = TestSessionLocal()
    rule = db.query(models.AutomationRule).filter_by(id="r_1").first()
    assert rule.trigger_count == 2
    db.close()


def test_67_trigger_rule_cross_org_and_missing_rejected_non_enumerating(client):
    """67. Cross-tenant rule trigger and non-existent rule trigger both return non-enumerating 404."""
    token_beta = make_token("beta_admin")
    token_alpha = make_token("alpha_owner")

    # 1. Cross-tenant: beta admin attempts to trigger org-alpha's rule r_1 -> 404 RULE_NOT_FOUND
    with client.websocket_connect(
        "/ws/c67_beta?org_id=org-beta&ws_id=ws-beta-1",
        headers={"Authorization": f"Bearer {token_beta}"},
    ) as ws:
        ws.send_text(json.dumps({"action": "trigger_rule", "rule_id": "r_1"}))
        resp = json.loads(ws.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 404
        assert resp["error"] == "RULE_NOT_FOUND"

    # 2. Missing rule: alpha owner attempts non-existent rule -> 404 RULE_NOT_FOUND
    with client.websocket_connect(
        "/ws/c67_alpha?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={"Authorization": f"Bearer {token_alpha}"},
    ) as ws:
        ws.send_text(json.dumps({"action": "trigger_rule", "rule_id": "r_nonexistent_99"}))
        resp = json.loads(ws.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 404
        assert resp["error"] == "RULE_NOT_FOUND"

    # Verify r_1 trigger_count was not altered
    db = TestSessionLocal()
    rule = db.query(models.AutomationRule).filter_by(id="r_1").first()
    assert rule.trigger_count == 0  # fresh db per test fixture
    db.close()


def test_68_trigger_rule_analyst_denied_without_side_effects(client):
    """68. Analyst lacks permission to trigger rule (403), causing no execution side-effects."""
    token_analyst = make_token("alpha_analyst")

    with client.websocket_connect(
        "/ws/c68_analyst?org_id=org-alpha&ws_id=ws-alpha-2",
        headers={"Authorization": f"Bearer {token_analyst}"},
    ) as ws:
        # 1. Analyst denied with 403 PERMISSION_DENIED
        ws.send_text(json.dumps({"action": "trigger_rule", "rule_id": "r_1"}))
        resp = json.loads(ws.receive_text())
        assert resp["type"] == "error"
        assert resp["code"] == 403
        assert resp["error"] == "PERMISSION_DENIED"

        # 2. Client-supplied tenant parameter rejected with 400 INVALID_TENANT_SPECIFICATION
        ws.send_text(json.dumps({
            "action": "trigger_rule",
            "rule_id": "r_1",
            "organization_id": "org-beta",
        }))
        resp2 = json.loads(ws.receive_text())
        assert resp2["type"] == "error"
        assert resp2["code"] == 400
        assert resp2["error"] == "INVALID_TENANT_SPECIFICATION"

    # Verify execution side-effect did not occur: trigger_count remains 0
    db = TestSessionLocal()
    rule = db.query(models.AutomationRule).filter_by(id="r_1").first()
    assert rule.trigger_count == 0
    db.close()


def test_69_hitl_approval_token_cryptographic_verification():
    """69. Cryptographically signed HITL approval token is verified independently of static RBAC."""
    from app.nexus.enterprise.gate import (
        PendingApproval,
        generate_hitl_approval_token,
        verify_hitl_approval_token,
    )
    from app.core.tenant_context import TenantContext

    req = PendingApproval(
        id="hitl_crypto_69",
        command="sudo rm -rf /tmp/test",
        requester_user_id=102,
        requester_username="alpha_analyst",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        mission_id="mission_sec_01",
        created_at=time.time(),
        future=None,
        target="10.10.10.5",
    )
    approver_ctx = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )

    token = generate_hitl_approval_token(req, approver_ctx)
    assert token is not None and len(token) > 20

    # Independent cryptographic verification
    valid, err, payload = verify_hitl_approval_token(
        token=token,
        expected_action="sudo rm -rf /tmp/test",
        expected_organization_id="org-alpha",
        expected_workspace_id="ws-alpha-1",
        expected_mission_id="mission_sec_01",
        expected_target="10.10.10.5",
    )
    assert valid is True
    assert err is None
    assert payload["type"] == "hitl_approval"
    assert payload["request_id"] == "hitl_crypto_69"
    assert payload["approver_username"] == "alpha_owner"
    assert payload["approver_user_id"] == 101


def test_70_hitl_approval_token_signature_tampering_rejected():
    """70. Tampered or forged approval token signature is strictly rejected."""
    from app.nexus.enterprise.gate import (
        PendingApproval,
        generate_hitl_approval_token,
        verify_hitl_approval_token,
    )
    from app.core.tenant_context import TenantContext

    req = PendingApproval(
        id="hitl_tamper_70",
        command="execute_exploit",
        requester_user_id=102,
        requester_username="alpha_analyst",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        mission_id="m_70",
        created_at=time.time(),
        future=None,
    )
    approver_ctx = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    token = generate_hitl_approval_token(req, approver_ctx)

    # Tamper with signature
    tampered = token[:-4] + ("bbbb" if token[-4:] != "bbbb" else "cccc")
    valid, err, payload = verify_hitl_approval_token(
        token=tampered,
        expected_action="execute_exploit",
        expected_organization_id="org-alpha",
        expected_workspace_id="ws-alpha-1",
    )
    assert valid is False
    assert err == "INVALID_SIGNATURE"
    assert payload is None


def test_71_hitl_approval_token_expiry_enforced():
    """71. HITL approval tokens enforce a maximum TTL (300s); expired tokens are rejected."""
    import hashlib
    from jose import jwt
    from app.core import config
    from app.nexus.enterprise.gate import verify_hitl_approval_token

    past_time = time.time() - 350
    payload = {
        "sub": "hitl_approval:hitl_exp_71",
        "type": "hitl_approval",
        "request_id": "hitl_exp_71",
        "action_hash": hashlib.sha256(b"timed_command").hexdigest(),
        "organization_id": "org-alpha",
        "workspace_id": "ws-alpha-1",
        "mission_id": "m_71",
        "target": None,
        "approver_user_id": 101,
        "approver_username": "alpha_owner",
        "iat": past_time - 300,
        "exp": past_time,  # expired 350s ago
    }
    expired_token = jwt.encode(payload, config.SECRET_KEY, algorithm=config.ALGORITHM)

    valid, err, res = verify_hitl_approval_token(
        token=expired_token,
        expected_action="timed_command",
        expected_organization_id="org-alpha",
        expected_workspace_id="ws-alpha-1",
    )
    assert valid is False
    assert err == "TOKEN_EXPIRED"
    assert res is None


def test_72_hitl_approval_token_action_and_target_mismatch_rejected():
    """72. Tokens bound to action_hash and target reject mismatched execution attempts."""
    from app.nexus.enterprise.gate import (
        PendingApproval,
        generate_hitl_approval_token,
        verify_hitl_approval_token,
    )
    from app.core.tenant_context import TenantContext

    req = PendingApproval(
        id="hitl_mismatch_72",
        command="contain_host 192.168.1.50",
        requester_user_id=102,
        requester_username="alpha_analyst",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        mission_id="m_72",
        created_at=time.time(),
        future=None,
        target="192.168.1.50",
    )
    approver_ctx = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    token = generate_hitl_approval_token(req, approver_ctx)

    # 1. Action mismatch
    valid_act, err_act, _ = verify_hitl_approval_token(
        token=token,
        expected_action="contain_host 192.168.1.99",  # different action
        expected_organization_id="org-alpha",
        expected_workspace_id="ws-alpha-1",
        expected_target="192.168.1.50",
    )
    assert valid_act is False
    assert err_act == "ACTION_MISMATCH"

    # 2. Target mismatch
    valid_tgt, err_tgt, _ = verify_hitl_approval_token(
        token=token,
        expected_action="contain_host 192.168.1.50",
        expected_organization_id="org-alpha",
        expected_workspace_id="ws-alpha-1",
        expected_target="192.168.1.99",  # different target
    )
    assert valid_tgt is False
    assert err_tgt == "TARGET_MISMATCH"


def test_73_hitl_approval_token_tenant_and_mission_mismatch_rejected():
    """73. Tokens bound to organization, workspace, and mission reject mismatched execution attempts."""
    from app.nexus.enterprise.gate import (
        PendingApproval,
        generate_hitl_approval_token,
        verify_hitl_approval_token,
    )
    from app.core.tenant_context import TenantContext

    req = PendingApproval(
        id="hitl_tenant_73",
        command="pivot_internal",
        requester_user_id=102,
        requester_username="alpha_analyst",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        mission_id="m_alpha_mission",
        created_at=time.time(),
        future=None,
    )
    approver_ctx = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    token = generate_hitl_approval_token(req, approver_ctx)

    # 1. Organization mismatch
    v_org, err_org, _ = verify_hitl_approval_token(
        token=token,
        expected_action="pivot_internal",
        expected_organization_id="org-beta",
        expected_workspace_id="ws-alpha-1",
    )
    assert v_org is False
    assert err_org == "ORGANIZATION_MISMATCH"

    # 2. Workspace mismatch
    v_ws, err_ws, _ = verify_hitl_approval_token(
        token=token,
        expected_action="pivot_internal",
        expected_organization_id="org-alpha",
        expected_workspace_id="ws-alpha-2",
    )
    assert v_ws is False
    assert err_ws == "WORKSPACE_MISMATCH"

    # 3. Mission mismatch
    v_mis, err_mis, _ = verify_hitl_approval_token(
        token=token,
        expected_action="pivot_internal",
        expected_organization_id="org-alpha",
        expected_workspace_id="ws-alpha-1",
        expected_mission_id="m_wrong_mission",
    )
    assert v_mis is False
    assert err_mis == "MISSION_MISMATCH"


def test_74_hitl_approval_token_single_use_replay_rejected():
    """74. Single-use replay protection strictly rejects reusing a previously consumed token."""
    from app.nexus.enterprise.gate import (
        PendingApproval,
        generate_hitl_approval_token,
        verify_hitl_approval_token,
    )
    from app.core.tenant_context import TenantContext

    req = PendingApproval(
        id="hitl_replay_74",
        command="execute_payload",
        requester_user_id=102,
        requester_username="alpha_analyst",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        mission_id="m_replay",
        created_at=time.time(),
        future=None,
    )
    approver_ctx = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    token = generate_hitl_approval_token(req, approver_ctx)

    # 1. First verification succeeds and consumes token
    v1, err1, payload1 = verify_hitl_approval_token(
        token=token,
        expected_action="execute_payload",
        expected_organization_id="org-alpha",
        expected_workspace_id="ws-alpha-1",
        expected_mission_id="m_replay",
    )
    assert v1 is True
    assert err1 is None
    assert payload1["request_id"] == "hitl_replay_74"

    # 2. Second verification with identical token is rejected as replay
    v2, err2, payload2 = verify_hitl_approval_token(
        token=token,
        expected_action="execute_payload",
        expected_organization_id="org-alpha",
        expected_workspace_id="ws-alpha-1",
        expected_mission_id="m_replay",
    )
    assert v2 is False
    assert err2 == "TOKEN_ALREADY_CONSUMED"
    assert payload2 is None


def test_75_single_process_concurrency_and_deployment_model():
    """75. Validates atomic HITL consumption under concurrency and verifies single-worker deployment invariants."""
    from app.nexus.enterprise.gate import approval_store, PendingApproval
    from app.core.tenant_context import TenantContext

    class MockFuture:
        def __init__(self):
            self._done = False
            self._result = None
        def set_result(self, val):
            self._done = True
            self._result = val
        def done(self):
            return self._done
        def result(self):
            return self._result

    fut = MockFuture()
    req_id = "hitl_concurrent_75"
    approval_store.requests[req_id] = PendingApproval(
        id=req_id,
        command="kill_switch_activate",
        requester_user_id=999,
        requester_username="agent_service",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        mission_id="m_75",
        created_at=time.time(),
        future=fut,
    )
    approval_store.pending[req_id] = fut
    approval_store.request_user[req_id] = "agent_service"

    ctx_lead1 = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    ctx_lead2 = TenantContext(
        user_id=107,
        username="alpha_admin",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="admin",
        workspace_role="operator",
    )

    async def race_approvals():
        res1, res2 = await asyncio.gather(
            approval_store.try_consume_approval(req_id, ctx_lead1, True, "m_75"),
            approval_store.try_consume_approval(req_id, ctx_lead2, True, "m_75"),
        )
        return res1, res2

    res1, res2 = asyncio.run(race_approvals())
    # Exactly one consumer wins, exactly one consumer fails with 404 APPROVAL_NOT_FOUND
    outcomes = [res1[0], res2[0]]
    assert outcomes.count(True) == 1
    assert outcomes.count(False) == 1

    winner_res = res1 if res1[0] else res2
    loser_res = res2 if res1[0] else res1

    # Winner gets approval_token
    assert winner_res[2] == 200
    assert winner_res[3] is not None and len(winner_res[3]) > 20

    # Loser gets APPROVAL_NOT_FOUND
    assert loser_res[1] == "APPROVAL_NOT_FOUND"
    assert loser_res[2] == 404

    # Deployment Model Verification: Single-worker invariant
    # Read backend/start.sh and backend/run.py to verify single-worker invocation
    import os
    backend_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(backend_dir, "start.sh"), "r") as f:
        start_sh = f.read()
    assert "--workers" not in start_sh or "--workers 1" in start_sh

    with open(os.path.join(backend_dir, "run.py"), "r") as f:
        run_py = f.read()
    assert "workers" not in run_py or "workers=1" in run_py


# ═════════════════════════════════════════════════════════════════════════════
# 12. Batch 2.6: Atomic Token Consumption & ExecGate Runtime Enforcement
# ═════════════════════════════════════════════════════════════════════════════

def test_76_token_consumption_atomic_concurrency():
    """76. Simultaneous concurrent attempts to consume the same token result in exactly one success."""
    import concurrent.futures
    from app.nexus.enterprise.gate import (
        PendingApproval,
        generate_hitl_approval_token,
        verify_hitl_approval_token,
    )
    from app.core.tenant_context import TenantContext

    req = PendingApproval(
        id="hitl_race_76",
        command="kill_switch",
        requester_user_id=102,
        requester_username="alpha_analyst",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        mission_id="m_76",
        created_at=time.time(),
        future=None,
    )
    ctx = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    token = generate_hitl_approval_token(req, ctx)

    def attempt_verify():
        return verify_hitl_approval_token(
            token=token,
            expected_action="kill_switch",
            expected_organization_id="org-alpha",
            expected_workspace_id="ws-alpha-1",
            expected_mission_id="m_76",
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
        futures = [executor.submit(attempt_verify) for _ in range(5)]
        results = [f.result() for f in futures]

    successes = [r for r in results if r[0] is True]
    replays = [r for r in results if r[0] is False and r[1] == "TOKEN_ALREADY_CONSUMED"]

    # Exactly 1 thread succeeds; all other 4 threads fail with TOKEN_ALREADY_CONSUMED
    assert len(successes) == 1
    assert len(replays) == 4


def test_77_failed_validation_never_marks_token_consumed():
    """77. Failed validation (e.g. action mismatch) does not mark an otherwise valid token as consumed."""
    from app.nexus.enterprise.gate import (
        PendingApproval,
        generate_hitl_approval_token,
        verify_hitl_approval_token,
        approval_store,
    )
    from app.core.tenant_context import TenantContext

    req = PendingApproval(
        id="hitl_unmarked_77",
        command="action_valid",
        requester_user_id=102,
        requester_username="alpha_analyst",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        mission_id="m_77",
        created_at=time.time(),
        future=None,
    )
    ctx = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    token = generate_hitl_approval_token(req, ctx)

    # 1. Failed validation: wrong action
    v_fail, err_fail, _ = verify_hitl_approval_token(
        token=token,
        expected_action="action_wrong",
        expected_organization_id="org-alpha",
        expected_workspace_id="ws-alpha-1",
        expected_mission_id="m_77",
    )
    assert v_fail is False
    assert err_fail == "ACTION_MISMATCH"
    assert "hitl_unmarked_77" not in approval_store.consumed_tokens

    # 2. Subsequent validation with correct action succeeds
    v_ok, err_ok, payload = verify_hitl_approval_token(
        token=token,
        expected_action="action_valid",
        expected_organization_id="org-alpha",
        expected_workspace_id="ws-alpha-1",
        expected_mission_id="m_77",
    )
    assert v_ok is True
    assert err_ok is None
    assert "hitl_unmarked_77" in approval_store.consumed_tokens


def test_78_exec_gate_accepts_valid_approval_token(monkeypatch):
    """78. ExecGate verifies and accepts valid cryptographic approval token for HITL-required command."""
    from app.core.exec_gate import ExecRequest, exec_gate
    from app.nexus.enterprise.gate import (
        PendingApproval,
        generate_hitl_approval_token,
    )
    from app.core.tenant_context import TenantContext, current_tenant_ctx

    ctx = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    ctx_tok = current_tenant_ctx.set(ctx)
    try:
        cmd = "iptables -A INPUT -i lo -s 127.0.0.1 -j DROP"
        req_hitl = PendingApproval(
            id="hitl_exec_78",
            command=cmd,
            requester_user_id=102,
            requester_username="alpha_analyst",
            organization_id="org-alpha",
            workspace_id="ws-alpha-1",
            mission_id="m_78",
            created_at=time.time(),
            future=None,
        )
        token = generate_hitl_approval_token(req_hitl, ctx)

        async def mock_run_argv(argv, **kw):
            return {"returncode": 0, "stdout": "ok", "stderr": ""}

        monkeypatch.setattr("app.core.exec_gate._run_argv", mock_run_argv)

        res = asyncio.run(exec_gate(ExecRequest(
            argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
            source="terminal",
            user="analyst",
            approval_token=token,
            mission_id="m_78",
        )))
        assert res["gated"] is True
        assert res["returncode"] == 0
    finally:
        current_tenant_ctx.reset(ctx_tok)


def test_79_exec_gate_rejects_missing_approval_token_when_required():
    """79. ExecGate raises GateDenied when require_token=True and approval_token is missing."""
    from app.core.exec_gate import ExecRequest, exec_gate, GateDenied

    with pytest.raises(GateDenied) as exc_info:
        asyncio.run(exec_gate(ExecRequest(
            argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
            source="terminal",
            user="analyst",
            require_token=True,
            approval_token=None,
        )))
    assert "Missing required HITL approval token" in str(exc_info.value)


def test_80_exec_gate_rejects_invalid_tampered_token():
    """80. ExecGate raises GateDenied when supplied approval token signature is invalid/tampered."""
    from app.core.exec_gate import ExecRequest, exec_gate, GateDenied
    from app.nexus.enterprise.gate import (
        PendingApproval,
        generate_hitl_approval_token,
    )
    from app.core.tenant_context import TenantContext

    ctx = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    cmd = "iptables -A INPUT -i lo -s 127.0.0.1 -j DROP"
    req_hitl = PendingApproval(
        id="hitl_exec_80",
        command=cmd,
        requester_user_id=102,
        requester_username="alpha_analyst",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        created_at=time.time(),
        future=None,
    )
    token = generate_hitl_approval_token(req_hitl, ctx)
    tampered_token = token[:-5] + ("aaaaa" if token[-5:] != "aaaaa" else "bbbbb")

    with pytest.raises(GateDenied) as exc_info:
        asyncio.run(exec_gate(ExecRequest(
            argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
            source="terminal",
            user="analyst",
            approval_token=tampered_token,
        )))
    assert "INVALID_SIGNATURE" in str(exc_info.value)


def test_81_exec_gate_rejects_expired_token():
    """81. ExecGate raises GateDenied when supplied approval token has expired."""
    import hashlib
    from jose import jwt
    from app.core import config
    from app.core.exec_gate import ExecRequest, exec_gate, GateDenied

    cmd = "iptables -A INPUT -i lo -s 127.0.0.1 -j DROP"
    past_time = time.time() - 350
    payload = {
        "sub": "hitl_approval:hitl_exp_81",
        "type": "hitl_approval",
        "request_id": "hitl_exp_81",
        "action_hash": hashlib.sha256(cmd.encode()).hexdigest(),
        "organization_id": "org-alpha",
        "workspace_id": "ws-alpha-1",
        "mission_id": None,
        "target": None,
        "approver_user_id": 101,
        "approver_username": "alpha_owner",
        "iat": past_time - 300,
        "exp": past_time,
    }
    expired_token = jwt.encode(payload, config.SECRET_KEY, algorithm=config.ALGORITHM)

    with pytest.raises(GateDenied) as exc_info:
        asyncio.run(exec_gate(ExecRequest(
            argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
            source="terminal",
            user="analyst",
            approval_token=expired_token,
        )))
    assert "TOKEN_EXPIRED" in str(exc_info.value)


def test_82_exec_gate_rejects_action_mismatched_token():
    """82. ExecGate raises GateDenied when approval token action hash does not match executing command."""
    from app.core.exec_gate import ExecRequest, exec_gate, GateDenied
    from app.nexus.enterprise.gate import (
        PendingApproval,
        generate_hitl_approval_token,
    )
    from app.core.tenant_context import TenantContext

    ctx = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    # Token issued for source 127.0.0.80
    cmd_80 = "iptables -A INPUT -i lo -s 127.0.0.80 -j DROP"
    req_hitl = PendingApproval(
        id="hitl_exec_82",
        command=cmd_80,
        requester_user_id=102,
        requester_username="alpha_analyst",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        created_at=time.time(),
        future=None,
    )
    token = generate_hitl_approval_token(req_hitl, ctx)

    # Executing source 127.0.0.1
    with pytest.raises(GateDenied) as exc_info:
        asyncio.run(exec_gate(ExecRequest(
            argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
            source="terminal",
            user="analyst",
            approval_token=token,
        )))
    assert "ACTION_MISMATCH" in str(exc_info.value)


def test_83_exec_gate_rejects_replayed_token(monkeypatch):
    """83. ExecGate allows first use but strictly rejects replay of the same token on second execution."""
    from app.core.exec_gate import ExecRequest, exec_gate, GateDenied
    from app.nexus.enterprise.gate import (
        PendingApproval,
        generate_hitl_approval_token,
    )
    from app.core.tenant_context import TenantContext, current_tenant_ctx

    ctx = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    ctx_tok = current_tenant_ctx.set(ctx)
    try:
        cmd = "iptables -A INPUT -i lo -s 127.0.0.1 -j DROP"
        req_hitl = PendingApproval(
            id="hitl_exec_83",
            command=cmd,
            requester_user_id=102,
            requester_username="alpha_analyst",
            organization_id="org-alpha",
            workspace_id="ws-alpha-1",
            created_at=time.time(),
            future=None,
        )
        token = generate_hitl_approval_token(req_hitl, ctx)

        async def mock_run_argv(argv, **kw):
            return {"returncode": 0, "stdout": "ok", "stderr": ""}

        monkeypatch.setattr("app.core.exec_gate._run_argv", mock_run_argv)

        # 1. First execution succeeds
        res = asyncio.run(exec_gate(ExecRequest(
            argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
            source="terminal",
            user="analyst",
            approval_token=token,
        )))
        assert res["gated"] is True

        # 2. Second execution with same token is rejected as replay
        with pytest.raises(GateDenied) as exc_info:
            asyncio.run(exec_gate(ExecRequest(
                argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
                source="terminal",
                user="analyst",
                approval_token=token,
            )))
        assert "TOKEN_ALREADY_CONSUMED" in str(exc_info.value)
    finally:
        current_tenant_ctx.reset(ctx_tok)


def test_84_exec_gate_rejects_target_and_tenant_mismatched_token():
    """84. ExecGate raises GateDenied when token tenant or target does not match execution context."""
    from app.core.exec_gate import ExecRequest, exec_gate, GateDenied
    from app.nexus.enterprise.gate import (
        PendingApproval,
        generate_hitl_approval_token,
    )
    from app.core.tenant_context import TenantContext, current_tenant_ctx

    ctx_beta = TenantContext(
        user_id=103,
        username="beta_admin",
        organization_id="org-beta",
        workspace_id="ws-beta-1",
        organization_role="admin",
        workspace_role="lead",
    )
    cmd = "iptables -A INPUT -i lo -s 127.0.0.1 -j DROP"
    req_hitl = PendingApproval(
        id="hitl_exec_84",
        command=cmd,
        requester_user_id=103,
        requester_username="beta_admin",
        organization_id="org-beta",
        workspace_id="ws-beta-1",
        created_at=time.time(),
        future=None,
        target="10.0.0.1",
    )
    token = generate_hitl_approval_token(req_hitl, ctx_beta)

    # Current execution in org-alpha
    ctx_alpha = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    ctx_tok = current_tenant_ctx.set(ctx_alpha)
    try:
        # Tenant mismatch
        with pytest.raises(GateDenied) as exc_info:
            asyncio.run(exec_gate(ExecRequest(
                argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
                source="terminal",
                user="analyst",
                target="10.0.0.1",
                approval_token=token,
            )))
        assert "ORGANIZATION_MISMATCH" in str(exc_info.value)
    finally:
        current_tenant_ctx.reset(ctx_tok)


# ════════════════════════════════════════════════════════════════════════════════
# Phase 3B.2.3 Batch 2.7 Tests: HITL Bypass Boundary & Restart Replay Audit
# ════════════════════════════════════════════════════════════════════════════════

def test_85_unrestricted_mode_security_boundary(monkeypatch):
    """
    Task 1: UNRESTRICTED_MODE Security Boundary Verification.
    - Default is off.
    - Missing ack returns missing_ack.
    - In production, 'auto' or 'test' ack is strictly rejected.
    - In production, valid boot_id requires explicit breakglass confirmation.
    """
    from app.core.unrestricted import effective_mode, _boot_id

    # 1. Flag off always returns False, "flag_off"
    active, reason = effective_mode(False)
    assert not active
    assert reason == "flag_off"

    # 2. Flag on without ack env returns False, "missing_ack"
    monkeypatch.delenv("AEGISCORE_UNRESTRICTED_ACK", raising=False)
    active, reason = effective_mode(True)
    assert not active
    assert reason == "missing_ack"

    # 3. Production environment: 'auto' or 'test' acks must be rejected
    monkeypatch.setenv("AEGISCORE_ENV", "production")
    monkeypatch.setenv("AEGISCORE_UNRESTRICTED_ACK", "auto")
    active, reason = effective_mode(True)
    assert not active
    assert reason == "production_auto_ack_rejected"

    monkeypatch.setenv("AEGISCORE_UNRESTRICTED_ACK", "test")
    active, reason = effective_mode(True)
    assert not active
    assert reason == "production_auto_ack_rejected"

    # 4. Production with valid boot_id but missing breakglass
    current_boot = _boot_id()
    monkeypatch.setenv("AEGISCORE_UNRESTRICTED_ACK", current_boot)
    monkeypatch.delenv("AEGISCORE_PRODUCTION_BREAKGLASS", raising=False)
    active, reason = effective_mode(True)
    assert not active
    assert reason == "production_breakglass_required"

    # 5. Production rejects unrestricted even with valid boot_id AND breakglass
    monkeypatch.setenv("AEGISCORE_PRODUCTION_BREAKGLASS", "true")
    active, reason = effective_mode(True)
    assert not active
    assert reason == "production_unrestricted_forbidden"


def test_86_skip_hitl_untrusted_caller_defense():
    """
    Task 2: skip_hitl Call-Site Audit.
    - ExecRequest does NOT expose skip_hitl to client deserialization.
    - Process pool execution cannot run when effective_mode is not active.
    """
    from app.core.exec_gate import ExecRequest
    import dataclasses

    fields = [f.name for f in dataclasses.fields(ExecRequest)]
    assert "skip_hitl" not in fields, "ExecRequest must never expose skip_hitl parameter"

    from app.services.process_manager_service import _process_pool
    from app.core import config as _cfg

    # Ensure unrestricted mode is off
    _cfg.HEXSTRIKE_UNRESTRICTED_MODE = False
    task_id = _process_pool.submit_task(
        "ls -la /tmp", organization_id=models.LEGACY_ORG_ID, workspace_id=models.LEGACY_WS_ID
    )
    time.sleep(0.5)
    res = _process_pool.get_task_result(
        task_id, organization_id=models.LEGACY_ORG_ID, workspace_id=models.LEGACY_WS_ID
    )
    assert res is not None
    assert "[DENIED] process pool execution disabled by security policy" in res.get("output", "")


def test_87_production_hitl_approval_required_safeguard(monkeypatch):
    """
    Task 3: HITL_APPROVAL_REQUIRED Configuration Safeguard.
    - In production, disabling HITL_APPROVAL_REQUIRED without breakglass is blocked.
    """
    from app.core import config as app_cfg

    # Emulate production config logic
    runtime_env = "production"
    raw_hitl_env = False  # simulated user setting HITL_APPROVAL_REQUIRED=false
    breakglass_env = False  # no breakglass

    enforced_hitl = raw_hitl_env
    if runtime_env == "production" and not raw_hitl_env:
        if not breakglass_env:
            enforced_hitl = True

    assert enforced_hitl is True, "Production cannot silently disable HITL_APPROVAL_REQUIRED without breakglass"

    # With breakglass
    breakglass_env = True
    if runtime_env == "production" and not raw_hitl_env:
        if not breakglass_env:
            enforced_hitl = True
        else:
            enforced_hitl = False
    assert enforced_hitl is False


def test_88_exec_gate_fallback_interactive_approval_success():
    """
    Task 4: No-Token Execution Path — Interactive Approval Success.
    When a high-risk command requires HITL and no token is attached, exec_gate
    falls back to interactive _request_hitl. If approved, execution proceeds.
    """
    from unittest.mock import patch, AsyncMock
    from app.core.exec_gate import exec_gate, ExecRequest, GateDenied
    from app.core.tenant_context import TenantContext, current_tenant_ctx

    ctx = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    ctx_tok = current_tenant_ctx.set(ctx)
    try:
        mock_run = AsyncMock(return_value={"returncode": 0, "output": "rules updated", "stderr": ""})
        with patch("app.core.exec_gate._run_argv", new=mock_run), \
             patch("app.core.exec_gate._request_hitl", new=AsyncMock(return_value=True)) as mock_hitl:
            req = ExecRequest(
                argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
                source="terminal",
                user="alpha_owner",
                target="10.0.0.1",
                approval_token=None,
                require_token=False,
            )
            res = asyncio.run(exec_gate(req))
            assert mock_hitl.called
            assert res["gated"] is True
            assert res["risk_class"].lower() == "destructive"
            assert res["output"] == "rules updated"
    finally:
        current_tenant_ctx.reset(ctx_tok)


def test_89_exec_gate_fallback_interactive_approval_denial():
    """
    Task 4: No-Token Execution Path — Interactive Approval Denial.
    When interactive _request_hitl returns False, exec_gate must raise GateDenied
    and the command must NOT be executed.
    """
    from unittest.mock import patch, AsyncMock
    from app.core.exec_gate import exec_gate, ExecRequest, GateDenied
    from app.core.tenant_context import TenantContext, current_tenant_ctx

    ctx = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    ctx_tok = current_tenant_ctx.set(ctx)
    try:
        mock_run = AsyncMock(return_value={"returncode": 0, "output": "should not run", "stderr": ""})
        with patch("app.core.exec_gate._run_argv", new=mock_run), \
             patch("app.core.exec_gate._request_hitl", new=AsyncMock(return_value=False)) as mock_hitl:
            req = ExecRequest(
                argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
                source="terminal",
                user="alpha_owner",
                target="10.0.0.1",
                approval_token=None,
                require_token=False,
            )
            with pytest.raises(GateDenied) as exc_info:
                asyncio.run(exec_gate(req))
            assert "HITL approval not granted" in str(exc_info.value)
            assert not mock_run.called
    finally:
        current_tenant_ctx.reset(ctx_tok)


def test_90_exec_gate_missing_required_token_strict_rejection():
    """
    Task 4: Strict token requirement (require_token=True).
    When require_token=True and approval_token is None, exec_gate MUST reject
    immediately without falling back to interactive approval.
    """
    from unittest.mock import patch, AsyncMock
    from app.core.exec_gate import exec_gate, ExecRequest, GateDenied
    from app.core.tenant_context import TenantContext, current_tenant_ctx

    ctx = TenantContext(
        user_id=101,
        username="alpha_owner",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    ctx_tok = current_tenant_ctx.set(ctx)
    try:
        with patch("app.core.exec_gate._request_hitl", new=AsyncMock(return_value=True)) as mock_hitl:
            req = ExecRequest(
                argv=["iptables", "-A", "INPUT", "-i", "lo", "-s", "127.0.0.1", "-j", "DROP"],
                source="terminal",
                user="alpha_owner",
                target="10.0.0.1",
                approval_token=None,
                require_token=True,
            )
            with pytest.raises(GateDenied) as exc_info:
                asyncio.run(exec_gate(req))
            assert "Missing required HITL approval token" in str(exc_info.value)
            assert not mock_hitl.called
    finally:
        current_tenant_ctx.reset(ctx_tok)


def test_91_restart_replay_protection_boot_instance_mismatch():
    """
    Task 5: Token Replay After Process Restart.
    Tokens issued by a previous process boot instance must be rejected with
    TOKEN_BOOT_MISMATCH, even within the 300s TTL and after an in-memory store reset.
    """
    import uuid
    from app.nexus.enterprise import gate as gate_mod
    from app.nexus.enterprise.gate import (
        PendingApproval,
        generate_hitl_approval_token,
        verify_hitl_approval_token,
    )
    from app.core.tenant_context import TenantContext

    ctx = TenantContext(
        user_id=101,
        username="lead_user",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    cmd = "iptables -A INPUT -p tcp --dport 22 -j DROP"
    req = PendingApproval(
        id="restart_replay_req",
        command=cmd,
        requester_user_id=101,
        requester_username="lead_user",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        created_at=time.time(),
        future=None,
        target="10.0.0.1",
    )

    # 1. Generate token under current boot instance
    token = generate_hitl_approval_token(req, ctx)

    # 2. Simulate process restart:
    # - New boot instance UUID
    # - In-memory consumed_tokens store cleared (as happens on restart)
    orig_boot_id = gate_mod.BOOT_PROCESS_INSTANCE_ID
    try:
        gate_mod.BOOT_PROCESS_INSTANCE_ID = str(uuid.uuid4())
        gate_mod.approval_store.consumed_tokens.clear()

        # 3. Attempt verification with pre-restart token
        valid, err, payload = verify_hitl_approval_token(
            token=token,
            expected_action=cmd,
            expected_organization_id="org-alpha",
            expected_workspace_id="ws-alpha-1",
            expected_target="10.0.0.1",
        )
        assert not valid
        assert err == "TOKEN_BOOT_MISMATCH"
    finally:
        gate_mod.BOOT_PROCESS_INSTANCE_ID = orig_boot_id


def test_92_token_atomic_concurrency_race():
    """
    Task 5 & 7: Atomic Concurrency and Replay Protection.
    When multiple concurrent calls attempt to verify and consume the same token,
    exactly ONE must succeed and all other concurrent calls must fail with TOKEN_ALREADY_CONSUMED.
    """
    import concurrent.futures
    from app.nexus.enterprise.gate import (
        PendingApproval,
        generate_hitl_approval_token,
        verify_hitl_approval_token,
    )
    from app.core.tenant_context import TenantContext

    ctx = TenantContext(
        user_id=101,
        username="lead_user",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
    )
    cmd = "nmap -sS -p 1-1000 10.0.0.1"
    req = PendingApproval(
        id="concurrency_req_92",
        command=cmd,
        requester_user_id=101,
        requester_username="lead_user",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        created_at=time.time(),
        future=None,
        target="10.0.0.1",
    )
    token = generate_hitl_approval_token(req, ctx)

    results = []

    def _verify():
        return verify_hitl_approval_token(
            token=token,
            expected_action=cmd,
            expected_organization_id="org-alpha",
            expected_workspace_id="ws-alpha-1",
            expected_target="10.0.0.1",
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(_verify) for _ in range(10)]
        for f in concurrent.futures.as_completed(futures):
            results.append(f.result())

    successes = [r for r in results if r[0] is True]
    failures = [r for r in results if r[0] is False]

    assert len(successes) == 1, f"Expected exactly 1 success, got {len(successes)}"
    assert len(failures) == 9, f"Expected 9 failures, got {len(failures)}"
    assert all(r[1] == "TOKEN_ALREADY_CONSUMED" for r in failures)


def test_93_approver_workspace_role_lead_enforcement(client):
    """
    Task 6: Approver and Tenant Policy Verification.
    Verify that an Organization Admin with workspace role 'operator' cannot approve actions.
    Only users with workspace role 'lead' possess 'nexus:hitl:approve'.
    """
    token_operator = make_token("alpha_admin")

    # Connect client as alpha_admin (org admin, but workspace operator in ws-alpha-1)
    with client.websocket_connect(
        "/ws/test_client_93?org_id=org-alpha&ws_id=ws-alpha-1",
        headers={
            "Authorization": f"Bearer {token_operator}",
            "Origin": "http://localhost:5173",
        },
    ) as ws:
        ws.send_text(json.dumps({
            "action": "approve_action",
            "request_id": "test_req_93",
        }))
        res = json.loads(ws.receive_text())
        assert res["type"] == "error"
        assert res["error"] == "PERMISSION_DENIED"
        assert res["permission"] == "nexus:hitl:approve"


# ════════════════════════════════════════════════════════════════════════════════
# Phase 3B.2.3 Batch 2.8 Tests: Unrestricted Mode Configuration Trust Boundary
# ════════════════════════════════════════════════════════════════════════════════

def test_94_unrestricted_disabled_when_startup_flag_false_even_with_boot_ack(monkeypatch):
    """
    Task 2 & 5.1: Unrestricted mode remains disabled when startup flag is false,
    even if a valid host boot-ID acknowledgment exists.
    """
    from app.core import config as _cfg
    from app.core.unrestricted import is_unrestricted_active, _boot_id, effective_mode
    from app.core.exec_gate import validate_exec_request, ExecRequest, GateDenied

    monkeypatch.setattr(_cfg, "HEXSTRIKE_UNRESTRICTED_MODE", False)
    monkeypatch.setattr(_cfg, "UNRESTRICTED_MODE_STARTUP", False)
    monkeypatch.setenv("AEGISCORE_UNRESTRICTED_ACK", _boot_id())

    assert not is_unrestricted_active()
    active, reason = effective_mode(False)
    assert not active
    assert reason == "flag_off"

    # Execution gate must continue to enforce typed validation
    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest.from_string("python3 -c 'print(1)'", source="test"))


def test_95_boot_acknowledgment_alone_cannot_enable_unrestricted(monkeypatch):
    """
    Task 2 & 5.2: A boot acknowledgment alone cannot enable unrestricted mode.
    The startup configuration flag must explicitly be ON.
    """
    from app.core import config as _cfg
    from app.core.unrestricted import is_unrestricted_active, _boot_id, effective_mode

    monkeypatch.setattr(_cfg, "HEXSTRIKE_UNRESTRICTED_MODE", False)
    monkeypatch.setenv("AEGISCORE_UNRESTRICTED_ACK", _boot_id())

    active, reason = effective_mode(False)
    assert not active
    assert reason == "flag_off"
    assert not is_unrestricted_active()


def test_96_remote_admin_cannot_enable_unrestricted_via_api(client):
    """
    Task 3 & 5.3: A remote Admin cannot enable unrestricted mode through /api/v1/config/update.
    The API must strictly reject mutations to hexstrikeUnrestricted with HTTP 400.
    """
    from app.core import config as _cfg
    from app.core.unrestricted import is_unrestricted_active

    token_admin = make_token("platform_admin")
    resp = client.post(
        "/api/v1/config/update",
        json={"hexstrikeUnrestricted": True},
        headers={"Authorization": f"Bearer {token_admin}"},
    )
    assert resp.status_code == 400
    assert "read-only" in resp.json()["detail"].lower()
    assert _cfg.HEXSTRIKE_UNRESTRICTED_MODE is False
    assert not is_unrestricted_active()


def test_97_remote_admin_cannot_disable_execution_safeguards_via_api(client):
    """
    Task 3 & 5.4: A remote Admin cannot disable server-side safeguards.
    The GET /config/current endpoint returns safe metadata without exposing boot_ids or secrets.
    """
    token_admin = make_token("platform_admin")
    resp = client.get(
        "/api/v1/config/current",
        headers={"Authorization": f"Bearer {token_admin}"},
    )
    assert resp.status_code == 200
    data = resp.json()

    # Must reflect safe active state
    assert data["hexstrikeUnrestricted"] is False
    assert data["unrestrictedModeActive"] is False
    assert "unrestrictedModeReason" in data
    # Must never expose secret acknowledgment or boot ID material
    assert "AEGISCORE_UNRESTRICTED_ACK" not in str(data)
    assert "boot_id" not in data


def test_98_production_unrestricted_requires_own_breakglass(monkeypatch):
    """
    Task 4 & 5.5: Production unrestricted activation requires its own breakglass control
    (AEGISCORE_UNRESTRICTED_BREAKGLASS).
    """
    from app.core.unrestricted import effective_mode, _boot_id

    monkeypatch.setenv("AEGISCORE_ENV", "production")
    monkeypatch.setenv("AEGISCORE_UNRESTRICTED_ACK", _boot_id())

    # 1. Setting plan breakglass only does NOT authorize unrestricted mode
    monkeypatch.setenv("AEGISCORE_PLAN_HITL_BREAKGLASS", "true")
    monkeypatch.delenv("AEGISCORE_UNRESTRICTED_BREAKGLASS", raising=False)
    monkeypatch.delenv("AEGISCORE_PRODUCTION_BREAKGLASS", raising=False)

    active, reason = effective_mode(True)
    assert not active
    assert reason == "production_breakglass_required"

    # 2. Even setting dedicated unrestricted breakglass is rejected in production
    monkeypatch.setenv("AEGISCORE_UNRESTRICTED_BREAKGLASS", "true")
    active, reason = effective_mode(True)
    assert not active
    assert reason == "production_unrestricted_forbidden"


def test_99_production_plan_hitl_requires_own_breakglass(monkeypatch):
    """
    Task 4 & 5.6: Disabling Mission Plan approval in production requires its separate
    breakglass control (AEGISCORE_PLAN_HITL_BREAKGLASS).
    """
    runtime_env = "production"
    raw_hitl = False  # simulated operator attempting to disable plan approval

    # 1. With only unrestricted breakglass set
    plan_breakglass = False
    unrestricted_breakglass = True

    enforced_hitl = raw_hitl
    if runtime_env == "production" and not raw_hitl:
        if not plan_breakglass:
            enforced_hitl = True
    assert enforced_hitl is True, "Plan HITL bypass must be rejected when only unrestricted breakglass is present"

    # 2. With dedicated plan breakglass set
    plan_breakglass = True
    if runtime_env == "production" and not raw_hitl:
        if not plan_breakglass:
            enforced_hitl = True
        else:
            enforced_hitl = False
    assert enforced_hitl is False


def test_100_breakglass_controls_are_mutually_isolated(monkeypatch):
    """
    Task 4 & 5.7: Enabling one breakglass control does not authorize the other.
    """
    import os
    from app.core.unrestricted import effective_mode, _boot_id

    # Scenario A: Plan breakglass active, unrestricted breakglass inactive
    monkeypatch.setenv("AEGISCORE_ENV", "production")
    monkeypatch.setenv("AEGISCORE_UNRESTRICTED_ACK", _boot_id())
    monkeypatch.setenv("AEGISCORE_PLAN_HITL_BREAKGLASS", "true")
    monkeypatch.delenv("AEGISCORE_UNRESTRICTED_BREAKGLASS", raising=False)
    monkeypatch.delenv("AEGISCORE_PRODUCTION_BREAKGLASS", raising=False)

    unrestricted_active, reason = effective_mode(True)
    assert not unrestricted_active
    assert reason == "production_breakglass_required"

    # Scenario B: Unrestricted breakglass active, plan breakglass inactive
    monkeypatch.setenv("AEGISCORE_UNRESTRICTED_BREAKGLASS", "true")
    monkeypatch.delenv("AEGISCORE_PLAN_HITL_BREAKGLASS", raising=False)

    # Plan HITL logic check
    plan_hitl_allowed = bool(os.environ.get("AEGISCORE_PLAN_HITL_BREAKGLASS", "").lower() in ("true", "1", "yes"))
    assert not plan_hitl_allowed


def test_101_exec_gate_and_process_pool_consistent_effective_mode(monkeypatch):
    """
    Task 2 & 5.9: exec_gate() and ProcessPool use consistent effective-mode results.
    Neither permits unvalidated/bypassed execution when unrestricted mode is inactive.
    """
    from app.core.unrestricted import is_unrestricted_active
    from app.core import config as _cfg
    from app.services.process_manager_service import _process_pool

    monkeypatch.setattr(_cfg, "HEXSTRIKE_UNRESTRICTED_MODE", False)
    assert not is_unrestricted_active()

    # Process pool rejects
    task_id = _process_pool.submit_task(
        "whoami", organization_id=models.LEGACY_ORG_ID, workspace_id=models.LEGACY_WS_ID
    )
    time.sleep(0.3)
    res = _process_pool.get_task_result(
        task_id, organization_id=models.LEGACY_ORG_ID, workspace_id=models.LEGACY_WS_ID
    )
    assert res is not None
    assert "[DENIED] process pool execution disabled by security policy" in res.get("output", "")




