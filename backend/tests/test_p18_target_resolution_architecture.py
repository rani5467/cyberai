"""Regression test suite for AegisCore Target Resolution, Session Lifecycle, and Capability Routing Architecture."""

import pytest
import asyncio
from unittest.mock import AsyncMock, patch
from app.nexus.target_resolver import resolve_target_pipeline
from app.nexus.session_context import (
    AuthenticatedSession,
    SessionState,
    ExecutionContext,
    CapabilityRequest,
    SSHTransportAdapter,
)
from app.nexus.models import Asset, MissionState, MissionStep
from app.core.exec_gate import exec_gate, ExecRequest, GateDenied, TargetScope
from app.nexus.planner import Planner, run_mission


def test_target_resolution_reconciliation_and_initial_session():
    """Test 1: Target Resolution Pipeline reconciliation and initial session lifecycle state."""
    declared = "local_ctf_challenge"
    goal = (
        "Complete CTF challenge:\n"
        "Hôte challenge02.root-me.org\n"
        "Protocole SSH\n"
        "Port 2222\n"
        "Nom d'utilisateur app-script-ch1\n"
        "Mot de passe app-script-ch1\n"
    )

    resolved = resolve_target_pipeline(declared, goal)

    assert resolved.canonical_asset.host == "challenge02.root-me.org"
    assert resolved.canonical_asset.port == 2222
    assert resolved.canonical_asset.authenticated_user == "app-script-ch1"
    assert resolved.canonical_asset.protocol == "ssh"
    assert resolved.canonical_asset.domain == "Linux"

    # Scope authorization
    assert resolved.target_scope.contains("challenge02.root-me.org")

    # Correction 1: Initial session state must be CREDENTIALS_AVAILABLE, NEVER AUTHENTICATED at resolution time
    assert resolved.initial_session.state == SessionState.CREDENTIALS_AVAILABLE
    assert resolved.initial_session.authenticated_user == "app-script-ch1"
    assert resolved.initial_session.credentials.get("password") == "app-script-ch1"


def test_target_parsing_does_not_automatically_authorize_arbitrary_hostnames():
    """Test 2 (Correction 3): Un-reconciled hostnames mentioned in goal text MUST NOT be authorized into TargetScope."""
    declared = "challenge02.root-me.org:2222"
    goal = "Check challenge02.root-me.org for vulnerabilities. Do not touch google.com or evil.com."

    resolved = resolve_target_pipeline(declared, goal)

    # Authorized target is challenge02.root-me.org
    assert resolved.target_scope.contains("challenge02.root-me.org")

    # Un-reconciled hostnames mentioned in text MUST NOT expand target scope
    assert not resolved.target_scope.contains("google.com")
    assert not resolved.target_scope.contains("evil.com")

    # ExecRequest targeting evil.com must be denied by exec_gate
    req = ExecRequest(
        argv=["ssh", "user@evil.com"],
        source="planner",
        user="planner",
        target_scope=resolved.target_scope,
    )
    with pytest.raises(GateDenied) as exc_info:

        async def _check():
            await exec_gate(req, skip_hitl=True)

        asyncio.run(_check())
    assert "outside the authorized mission scope" in str(exc_info.value)


@patch("app.services.kali.run_kali_tool")
def test_exec_gate_permits_authorized_ssh_target(mock_kali):
    """Test 3 (Correction 4 & 6): Target scope initialized via Target Resolution allows authorized SSH command."""
    mock_kali.return_value = {"returncode": 0, "stdout": "uid=1001(app-script-ch1)\n", "stderr": ""}

    declared = "local_ctf_challenge"
    goal = "Accès SSH ssh -p 2222 app-script-ch1@challenge02.root-me.org with password app-script-ch1"

    resolved = resolve_target_pipeline(declared, goal)

    req = ExecRequest(
        argv=[
            "sshpass",
            "-p",
            "app-script-ch1",
            "ssh",
            "-o",
            "StrictHostKeyChecking=no",
            "-p",
            "2222",
            "app-script-ch1@challenge02.root-me.org",
            "id",
        ],
        source="planner",
        user="planner",
        target=resolved.execution_target,
        target_scope=resolved.target_scope,
    )

    try:

        async def _run():
            return await exec_gate(req, skip_hitl=True)

        res = asyncio.run(_run())
        assert isinstance(res, dict)
        assert res.get("returncode") == 0
    except GateDenied as e:
        pytest.fail(f"exec_gate unexpectedly denied authorized SSH destination: {e}")


def test_capability_request_and_ssh_transport_adapter():
    """Test 4 (Correction 2): Capability routing via SSHTransportAdapter without command lists."""
    session = AuthenticatedSession(
        session_id="session_test",
        asset_id="app-script-ch1@challenge02.root-me.org:2222",
        transport="SSH",
        host="challenge02.root-me.org",
        port=2222,
        authenticated_user="app-script-ch1",
        credentials={"password": "app-script-ch1"},
        state=SessionState.CREDENTIALS_AVAILABLE,
    )

    cap_req = CapabilityRequest(
        capability_id="linux.privilege_escalation.sudo.enumeration",
        execution_context=ExecutionContext.REMOTE_SSH,
        transport="SSH",
        session_id=session.session_id,
        command_intent="sudo -l",
        argv=["sudo", "-l"],
    )

    ssh_argv = SSHTransportAdapter.adapt_request(cap_req, session)
    assert ssh_argv[0] == "sshpass"
    assert ssh_argv[1] == "-p"
    assert ssh_argv[2] == "app-script-ch1"
    assert ssh_argv[3] == "ssh"
    assert ssh_argv[4] == "-tt"
    assert ssh_argv[5] == "-o"
    assert ssh_argv[6] == "StrictHostKeyChecking=no"
    assert ssh_argv[7] == "-p"
    assert ssh_argv[8] == "2222"
    assert ssh_argv[9] == "app-script-ch1@challenge02.root-me.org"
    assert ssh_argv[10] == "sudo -l"


@patch("app.services.kali.run_kali_tool")
def test_negative_case_unauthenticated_session_blocks_remote_capability(mock_kali):
    """Test 5 (Correction 5): Remote capability without session fails and does NOT execute locally."""
    mock_kali.return_value = {"returncode": 1, "stdout": "", "stderr": "Command failed"}
    planner = Planner()
    state = MissionState(
        goal="Privesc challenge on SSH target",
        target="app-script-ch1@challenge02.root-me.org:2222",
        canonical_asset=Asset(
            asset_id="app-script-ch1@challenge02.root-me.org:2222",
            canonical_name="app-script-ch1@challenge02.root-me.org:2222",
            host="challenge02.root-me.org",
            port=2222,
            protocol="ssh",
            authenticated_user="app-script-ch1",
            domain="Linux",
        ),
        active_session=AuthenticatedSession(
            session_id="session_failed",
            asset_id="app-script-ch1@challenge02.root-me.org:2222",
            host="challenge02.root-me.org",
            port=2222,
            authenticated_user="app-script-ch1",
            state=SessionState.NO_SESSION,
        ),
        execution_context="LOCAL",
        active_domain="Linux",
        target_scope=TargetScope.from_target("challenge02.root-me.org"),
    )

    step = MissionStep(id=1, description="List root files", tool="ls", command="ls -la /root")

    async def _test():
        await planner.execute_step(step, state)

    asyncio.run(_test())

    assert step.status == "failed"
    assert "AUTH FAILURE" in step.output or "SCOPE_DENIED" in step.output
    # Must NOT have executed locally or passed as local host command
    assert len(state.failed_commands) > 0


def test_generic_custom_ctf_target_without_special_casing():
    """Test 6 (Correction 7): Generic architecture works for any custom CTF host without Root-Me special-casing."""
    declared = "local_ctf_challenge"
    goal = "SSH Access: ssh -p 2220 custom-user@ctf.custom-domain.org with password SecretPassword123"

    resolved = resolve_target_pipeline(declared, goal)

    assert resolved.canonical_asset.host == "ctf.custom-domain.org"
    assert resolved.canonical_asset.port == 2220
    assert resolved.canonical_asset.authenticated_user == "custom-user"
    assert resolved.canonical_asset.protocol == "ssh"
    assert resolved.initial_session.credentials.get("password") == "SecretPassword123"
    assert resolved.target_scope.contains("ctf.custom-domain.org")
