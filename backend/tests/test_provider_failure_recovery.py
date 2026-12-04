"""Test suite for AegisCore Provider-Failure Recovery and Evidence-Preserving Resume.

Verifies:
1. Provider failure preserves full pending work items (target, port, path, evidence refs, hypothesis, auth context, required capability).
2. Fallback recovery selects from persisted eligible work items instead of falling back to generic port-80 recon.
3. TCP connectivity is decoupled from application identification (nc connect succeeds -> transport_verified=True, keeps service active for HTTP application probing).
4. Duplicate root-page, /manual, and repeated-response tasks are suppressed without new evidence.
5. When a known application path exists on a secondary port (8820/learn/login_form.php), it is prioritized over generic discovery on port 80.
6. When neither provider nor deterministic planner can select an admissible action, mission state transitions to explicit resumable BLOCKED.
"""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock

from app.nexus.models import MissionState, MissionStep, PotentialFinding, EvidenceItem
from app.nexus.planner import Planner
from app.nexus.service_inventory import (
    record_service,
    get_unassessed_services,
    mark_service_assessed,
    mark_service_transport_connected,
    next_service_assessment_step,
)
from app.nexus.work_item import (
    register_work_item,
    get_eligible_work_items,
    sync_pending_work_items,
    work_item_to_step,
    is_path_exhausted,
)
from app.nexus.validation import next_validation_step, cheap_validation_probe, _candidate_from_item


def test_work_item_preservation_and_priority():
    """Verify register_work_item preserves full context and prioritizes auth/app paths."""
    state = MissionState(goal="Test Plotted-LMS CTF", target="10.130.177.61")
    
    # Register generic port 80 recon
    item1 = register_work_item(
        state,
        target="10.130.177.61",
        port=80,
        application_path="/",
        evidence_refs=["e1"],
        hypothesis="service_discovery",
        required_capability="local_http_fetch",
        priority=0.5,
    )
    assert item1 is not None

    # Register port 8820 application login form
    item2 = register_work_item(
        state,
        target="10.130.177.61",
        port=8820,
        application_path="/learn/login_form.php",
        evidence_refs=["e2", "e3"],
        hypothesis="web_authentication",
        authorization_context={"form_type": "post_login"},
        required_capability="local_http_fetch",
        priority=2.5,
    )
    assert item2 is not None
    assert item2["port"] == 8820
    assert item2["application_path"] == "/learn/login_form.php"
    assert item2["evidence_refs"] == ["e2", "e3"]
    assert item2["hypothesis"] == "web_authentication"
    assert item2["authorization_context"] == {"form_type": "post_login"}

    # Eligible items must rank port 8820 auth above port 80 root
    eligible = get_eligible_work_items(state)
    assert len(eligible) >= 2
    assert eligible[0]["port"] == 8820
    assert eligible[0]["application_path"] == "/learn/login_form.php"


def test_tcp_connectivity_decoupled_from_application_identification():
    """Verify TCP connection success only sets transport_verified, not prematurely marking service assessed."""
    state = MissionState(goal="Test Plotted-LMS CTF", target="10.130.177.61")

    # Record unknown/unassessed service on port 8825
    record_service(
        state,
        target="10.130.177.61",
        port=8825,
        transport="tcp",
        app_proto="unknown",
    )

    unassessed = get_unassessed_services(state)
    assert any(s["port"] == 8825 for s in unassessed)

    # Initial probe is TCP check
    step1 = next_service_assessment_step(state)
    assert step1 is not None
    assert "8825" in step1.command
    assert "nc -nv -w 3" in step1.command

    # Simulate TCP probe executed and succeeded
    state.steps.append(step1)
    mark_service_transport_connected(state, "10.130.177.61", 8825)

    # Service must STILL be unassessed for application layer
    unassessed_after_tcp = get_unassessed_services(state)
    svc_8825 = next(s for s in unassessed_after_tcp if s["port"] == 8825)
    assert svc_8825["transport_verified"] is True
    assert svc_8825["coverage_state"] != "assessed"

    # Next assessment step must promote to HTTP application identification!
    step2 = next_service_assessment_step(state)
    assert step2 is not None
    assert "curl" in step2.command or "local_http_fetch" in step2.command
    assert "http://10.130.177.61:8825/" in step2.command


def test_doc_path_and_manual_suppression():
    """Verify /manual and documentation paths are suppressed from candidate generation and scanning."""
    state = MissionState(goal="Test Plotted-LMS CTF", target="10.130.177.61")

    # Attempting to register work item for /manual must be dropped
    item = register_work_item(state, "10.130.177.61", 80, "/manual")
    assert item is None

    # Candidate from evidence referencing /manual must be dropped
    ev = EvidenceItem(
        id="e1",
        target="http://10.130.177.61/manual",
        endpoint="/manual",
        normalized_fact="endpoint '/manual' returned 404 in dirsearch output",
        source_tool="dirsearch",
    )
    counter = [0]
    cand = _candidate_from_item(ev, "10.130.177.61", counter, state=state)
    assert cand is None

    # next_validation_step on /manual candidate must return None
    pf = PotentialFinding(
        id="pf1",
        category="web_configuration",
        target="http://10.130.177.61/manual",
        confidence=0.6,
    )
    step = next_validation_step(state, pf)
    assert step is None


@pytest.mark.asyncio
async def test_fallback_recovery_resumes_known_application_on_port_8820():
    """When provider fails, fallback planner must resume known application endpoint on port 8820."""
    state = MissionState(
        goal="Obtain user.txt and root.txt from TryHackMe Plotted-LMS",
        target="10.130.177.61",
        steps=[],
    )

    # Persist known application endpoint on port 8820
    register_work_item(
        state,
        target="10.130.177.61",
        port=8820,
        application_path="/learn/login_form.php",
        evidence_refs=["e10"],
        hypothesis="web_authentication",
        priority=2.5,
    )

    planner = Planner()

    # Simulate provider failure (generate_validated raises TimeoutError or returns None)
    with patch("app.nexus.planner.generate_validated", side_effect=TimeoutError("AI Provider Timeout")):
        with patch("app.nexus.planner.generate_ai_response", return_value=None):
            halt = await planner.reflect(state)

    # Planner must NOT halt, must schedule work item recovery step on port 8820!
    assert halt is False
    assert len(state.steps) == 1
    scheduled_step = state.steps[0]
    assert "8820" in scheduled_step.command
    assert "/learn/login_form.php" in scheduled_step.command
    assert "local_http_fetch" in scheduled_step.tool


@pytest.mark.asyncio
async def test_resumable_blocked_state_on_unrecoverable_provider_failure():
    """When provider is unavailable and no actionable work item or probe exists, state transitions to resumable BLOCKED."""
    state = MissionState(
        goal="Obtain user.txt and root.txt from TryHackMe Plotted-LMS",
        target="10.130.177.61",
        steps=[],
    )
    # Target root is already probed and plateau reached
    state.probed_urls.append("http://10.130.177.61/")
    state.steps.append(MissionStep(id=1, description="root probe", tool="local_http_fetch", command="local_http_fetch http://10.130.177.61/", status="done"))
    state.current_step = 1
    state.plateau_streak = 3

    planner = Planner()

    with patch("app.nexus.planner.generate_validated", side_effect=Exception("Provider unavailable")):
        with patch("app.nexus.planner.generate_ai_response", return_value=None):
            halt = await planner.reflect(state)

    # Must cleanly halt with status blocked and terminal_classification BLOCKED
    assert halt is True
    assert state.status == "blocked"
    assert state.terminal_classification == "BLOCKED"
    assert "provider_unavailable" in state.stopped_reason.lower()
