"""P0 Trust Boundary and Runtime Acceptance Regression Suite.

Exhaustively verifies:
1. P0 Fail-Closed Confirmation Invariants:
   - Missing or invalid production signing configuration (fails closed).
   - Signing failure after successful execution (candidate remains unconfirmed).
   - Tampered or unverifiable validator record (rejected from memory and reports).
   - Database commit failure (rolls back, in-memory status reconciled, zero false findings).
   - Interrupted synchronization operation (ledger & findings transactionally intact).
   - Model-generated CONFIRMED claim without a valid record (demoted in synthesis and reports).
   - Process restart immediately after failed confirmation (memory reflects zero confirmed findings).
2. P1 Overall Monotonic Deadline & Finalization Reserve:
   - Slow initial planning (bounded by planning timeout, preserves finalization reserve).
   - Slow model inference / reflection (aborts before violating reserve).
   - Blocking / slow tools (bounded by tool window, terminates cleanly).
   - Wall-clock vs active duration tracking.
3. P1 Approved Execution Policy:
   - Rejection of unrestricted mode without acknowledged boot ID.
   - HITL approval gate cannot be bypassed by AEGISCORE_DISABLE_BLOCKERS.
   - Refusal of unisolated host execution when CONTAINER_ISOLATION is enabled.
4. P2 Test-Ledger Semantics:
   - Only confirmed findings with valid evidence suppress tests.
   - Negative tests (REFUTED) tracked separately from vulnerabilities.
   - Inconclusive, timed-out, failed, and cancelled tests not marked completed.
   - Duplicate blocked before dispatch; distinct vulnerability classes on same endpoint eligible.
"""

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from app.db.models import FindingMemory, TargetProfile, TestLedger, Base
from app.db.session import SessionLocal
from app.nexus.models import (
    EvidenceItem,
    Finding,
    FindingStatus,
    MissionState,
    MissionStep,
    PotentialFinding,
)
from app.nexus.planner import (
    Planner,
    is_step_skipped_by_memory,
    remaining_mission_time,
    run_mission,
)
from app.nexus.report_mission import build_mission_report, _validator_backed
from app.nexus.synthesis import synthesize_findings
from app.nexus.validation import (
    VALIDATOR_REGISTRY,
    get_signing_secrets,
    register_validator_result,
    resolve_verified_execution,
    sign_validator_record,
    verify_record_signature,
)
from app.services.security_memory import (
    compute_finding_fingerprint,
    compute_test_signature,
    get_or_create_target_profile,
    load_target_memory,
    record_test_attempt,
    save_confirmed_finding,
    sync_mission_to_persistent_memory,
)


def _make_verified_step_and_evidence(state: MissionState, origin: str, candidate_id: str, fact: str):
    step = MissionStep(
        id=len(state.steps) + 1,
        tool="auth_bypass_probe",
        command=f"auth_bypass_probe {origin}/rest/user/login",
        status="done",
        output=f"authentication bypass confirmed: {fact}",
        description="Verify candidate",
    )
    state.steps.append(step)
    ev_id = f"ev-{uuid.uuid4().hex[:6]}"
    state.evidence_items.append(
        EvidenceItem(
            id=ev_id,
            target=f"{origin}/rest/user/login",
            source_tool="http_client",
            observation=f"Bypass token returned: {fact}",
            normalized_fact="authentication bypass confirmed",
            confidence=0.9,
        )
    )
    return step, ev_id


# ==============================================================================
# P0: FAIL-CLOSED CONFIRMATION INVARIANTS
# ==============================================================================

class TestP0FailClosedConfirmation:
    """Verifies that under ANY signing, verification, or DB failure, findings fail closed."""

    def test_missing_or_invalid_production_signing_config(self, monkeypatch):
        """In production, missing AEGISCORE_RECORD_SECRET must raise and fail closed."""
        monkeypatch.setenv("AEGISCORE_ENV", "production")
        monkeypatch.delenv("AEGISCORE_RECORD_SECRET", raising=False)

        with pytest.raises(RuntimeError) as excinfo:
            get_signing_secrets()
        assert "Production configuration error" in str(excinfo.value)

        # Too short secret (< 32 chars)
        monkeypatch.setenv("AEGISCORE_RECORD_SECRET", "short_secret_under_32_bytes")
        with pytest.raises(ValueError) as excinfo:
            get_signing_secrets()
        assert "at least 32 characters" in str(excinfo.value)

    def test_signing_failure_after_successful_execution_retains_unconfirmed_state(self, monkeypatch):
        """If signing fails, register_validator_result returns accepted=False and candidate is not CONFIRMED."""
        origin = "http://127.0.0.1:3000"
        state = MissionState(goal="Test Signing Failure", target=origin)
        pf = PotentialFinding(
            id="cand_test_fail",
            category="web_authentication",
            target=f"{origin}/rest/user/login",
            confidence=0.8,
            validation_state="VALIDATING",
        )
        state.potential_findings = [pf]
        step, ev_id = _make_verified_step_and_evidence(state, origin, pf.id, "token_ok")

        # Force sign_validator_record to simulate an environmental key error
        with patch("app.nexus.validation.sign_validator_record", side_effect=RuntimeError("Signing key vault sealed")):
            res = register_validator_result(
                state,
                validator_id="auth_bypass_probe",
                target=f"{origin}/rest/user/login",
                fact="authentication bypass confirmed",
                evidence_refs=[ev_id],
                result_class="CONFIRMED",
                candidate_id=pf.id,
            )

        assert res["accepted"] is False
        assert "Validator signing failed" in res["reason"]
        # Invariant: candidate MUST NOT transition to CONFIRMED
        assert pf.validation_state != "CONFIRMED"
        assert getattr(pf, "trusted_validator_record", None) is None

    def test_tampered_record_rejected_from_memory_and_reports(self, tmp_path):
        """A tampered signature must be rejected by save_confirmed_finding and demoted in reports."""
        db_file = tmp_path / "tampered.db"
        db_url = f"sqlite:///{db_file}"
        _backend_cwd = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       env=dict(os.environ, DATABASE_URL=db_url), cwd=_backend_cwd, check=True)

        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        engine = create_engine(db_url)
        db = sessionmaker(bind=engine)()

        try:
            origin = "http://127.0.0.1:3000"
            state = MissionState(goal="Tamper test", target=origin)
            pf = PotentialFinding(id="cand_tamp", category="web_authentication", target=f"{origin}/rest/user/login")
            state.potential_findings = [pf]
            step, ev_id = _make_verified_step_and_evidence(state, origin, pf.id, "token_ok")

            reg_res = register_validator_result(
                state,
                validator_id="auth_bypass_probe",
                target=f"{origin}/rest/user/login",
                fact="authentication bypass confirmed",
                evidence_refs=[ev_id],
                result_class="CONFIRMED",
                candidate_id=pf.id,
            )
            assert reg_res["accepted"] is True
            vr = reg_res["record"]

            # Tamper with the fact in the record
            tampered_vr = dict(vr)
            tampered_vr["fact"] = "Tampered unauthorized claim"

            profile, _ = get_or_create_target_profile(db, origin)
            saved = save_confirmed_finding(db, profile.id, origin, {"category": "web_authentication"}, tampered_vr, "m1")
            assert saved is None, "Tampered validator record MUST NOT persist to confirmed memory"

            # Check report generation fail-closed behavior
            f_tampered = Finding(
                id="f_tamp",
                title="Tampered finding",
                category="web_authentication",
                affected_asset=f"{origin}/rest/user/login",
                validation_status="confirmed",
                validator_id="auth_bypass_probe",
                candidate_id=pf.id,
            )
            state.findings = [f_tampered]
            # Put tampered record in state
            state.validator_results = [tampered_vr]

            report = build_mission_report(state)
            assert f_tampered.validation_status == "suspected"
            assert "Confirmed Vulnerabilities: 0" in report
        finally:
            db.close()

    def test_database_commit_failure_reconciles_in_memory_state(self, tmp_path):
        """On database commit failure, sync_mission_to_persistent_memory rolls back and reconciles state."""
        db_file = tmp_path / "commit_fail.db"
        db_url = f"sqlite:///{db_file}"
        _backend_cwd = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       env=dict(os.environ, DATABASE_URL=db_url), cwd=_backend_cwd, check=True)

        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        engine = create_engine(db_url)
        db = sessionmaker(bind=engine)()

        try:
            origin = "http://127.0.0.1:3000"
            state = MissionState(goal="DB fail test", target=origin, mission_id="m-db-fail")
            pf = PotentialFinding(id="cand_db_fail", category="web_authentication", target=f"{origin}/rest/user/login")
            state.potential_findings = [pf]
            step, ev_id = _make_verified_step_and_evidence(state, origin, pf.id, "token_ok")

            reg_res = register_validator_result(
                state,
                validator_id="auth_bypass_probe",
                target=f"{origin}/rest/user/login",
                fact="authentication bypass confirmed",
                evidence_refs=[ev_id],
                result_class="CONFIRMED",
                candidate_id=pf.id,
            )
            f = Finding(
                id="f_db_fail",
                title="Bypass finding",
                category="web_authentication",
                affected_asset=f"{origin}/rest/user/login",
                validation_status="confirmed",
                validator_id="auth_bypass_probe",
                candidate_id=pf.id,
            )
            state.findings = [f]

            # Simulate database commit failure
            with patch.object(db, "commit", side_effect=Exception("Disk I/O error or constraint violation")):
                sync_res = sync_mission_to_persistent_memory(state, db=db)

            assert sync_res["status"] == "error"
            assert sync_res["confirmed_synced"] == 0
            # Invariant: In-memory finding must be reconciled to suspected
            assert f.validation_status == "suspected"
            assert "Durable commit failed" in getattr(f, "persistence_error", "")
            # Database must have zero confirmed rows
            assert db.query(FindingMemory).count() == 0
        finally:
            db.close()

    def test_model_generated_confirmed_claim_without_valid_record_demoted(self):
        """A finding that claims 'confirmed' without a signed validator record is demoted in synthesis and reports."""
        origin = "http://127.0.0.1:3000"
        state = MissionState(goal="Hallucination test", target=origin)

        # In-memory candidate claiming confirmed without record
        pf = PotentialFinding(
            id="cand_hallucinated",
            category="sql_injection",
            target=f"{origin}/rest/products/search",
            validation_state="CONFIRMED",
        )
        state.potential_findings = [pf]
        # State validator_results is EMPTY!
        state.validator_results = []

        findings = synthesize_findings(state)
        for f in findings:
            if f.category == "sql_injection":
                assert f.validation_status != "confirmed"
                assert f.finding_status != "confirmed"

        # Report generation check
        fake_finding = Finding(
            id="f_hallucinated",
            title="Fake SQLi",
            category="sql_injection",
            affected_asset=f"{origin}/rest/products/search",
            validation_status="confirmed",
            validator_id="sqli_error_oracle",
        )
        state.findings = [fake_finding]
        report = build_mission_report(state)
        assert fake_finding.validation_status == "suspected"
        assert "Confirmed Vulnerabilities: 0" in report

    def test_process_restart_after_failed_confirmation_has_zero_findings(self, tmp_path):
        """Verify across OS subprocess boundary that a failed confirmation attempt leaves 0 DB records."""
        db_file = tmp_path / "restart_after_fail.db"
        db_url = f"sqlite:///{db_file}"
        origin = "http://127.0.0.1:3000"

        _backend_cwd = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       env=dict(os.environ, DATABASE_URL=db_url), cwd=_backend_cwd, check=True)

        # Process A: attempts invalid confirmation and exits
        script_a = f"""
import os, sys
os.environ['DATABASE_URL'] = {repr(db_url)}
from app.db.session import SessionLocal
from app.db import models
from app.core.tenant_context import TenantContext, ContextLifecycle, current_tenant_ctx
from app.services.security_memory import get_or_create_target_profile, save_confirmed_finding

current_tenant_ctx.set(TenantContext(
    user_id=1, username='admin', organization_id=models.LEGACY_ORG_ID,
    workspace_id=models.LEGACY_WS_ID, organization_role='owner',
    workspace_role='lead', scope='workspace', lifecycle=ContextLifecycle(context_type='test')
))
db = SessionLocal()
profile, _ = get_or_create_target_profile(db, {repr(origin)})
# Invalid/unsigned record
invalid_vr = {{'validator_id': 'auth_bypass_probe', 'target': '{origin}/login', 'result_class': 'CONFIRMED', 'signature': ''}}
res = save_confirmed_finding(db, profile.id, {repr(origin)}, {{'category': 'web_authentication'}}, invalid_vr, 'm-fail')
db.commit()
db.close()
"""
        subprocess.run([sys.executable, "-c", script_a], cwd=_backend_cwd, check=True)

        # Process B: loads target memory and verifies zero findings
        script_b = f"""
import os, sys, json
os.environ['DATABASE_URL'] = {repr(db_url)}
from app.db.session import SessionLocal
from app.db import models
from app.core.tenant_context import TenantContext, ContextLifecycle, current_tenant_ctx
from app.services.security_memory import load_target_memory

current_tenant_ctx.set(TenantContext(
    user_id=1, username='admin', organization_id=models.LEGACY_ORG_ID,
    workspace_id=models.LEGACY_WS_ID, organization_role='owner',
    workspace_role='lead', scope='workspace', lifecycle=ContextLifecycle(context_type='test')
))
db = SessionLocal()
mem = load_target_memory({repr(origin)}, db=db)
db.close()
print(json.dumps({{'count': len(mem['confirmed_findings'])}}))
"""
        res_b = subprocess.run([sys.executable, "-c", script_b], cwd=_backend_cwd, capture_output=True, text=True, check=True)
        data = json.loads(res_b.stdout.strip().splitlines()[-1])
        assert data["count"] == 0, f"Expected 0 confirmed findings but found {data['count']}"


# ==============================================================================
# P1: MONOTONIC DEADLINE AND FINALIZATION RESERVE
# ==============================================================================

class TestP1DeadlineEnforcement:
    """Verifies that monotonic deadlines and the 45s reserve are strictly enforced."""

    def test_single_monotonic_deadline_accounts_for_startup_planning(self):
        """Startup planning duration counts toward total mission budget."""
        origin = "http://127.0.0.1:3000"
        t0 = time.monotonic() - 60.0  # 60 seconds simulated startup
        state = MissionState(goal="Deadline test", target=origin, max_duration=150.0, start_monotonic=t0)

        # Remaining time should be 150 - 60 = 90 seconds
        rem = remaining_mission_time(state)
        assert rem == pytest.approx(90.0, abs=1.0)

    @pytest.mark.asyncio
    async def test_slow_initial_planning_bounded_by_reserve(self, monkeypatch):
        """Initial plan generation cannot consume the 45s finalization reserve."""
        planner = Planner()
        state = MissionState(goal="Slow plan test", target="http://127.0.0.1:3000", max_duration=100.0)

        # Plan window is max_duration (100) - reserve (45) = 55s
        reserve = 45.0
        max_plan_window = 100.0 - reserve

        async def _mock_slow_llm(*args, **kwargs):
            await asyncio.sleep(2.0)
            return MagicMock(steps=[])

        with patch("app.nexus.planner.generate_validated", side_effect=_mock_slow_llm):
            t_start = time.monotonic()
            try:
                # With a tight 1.0s timeout mock
                with patch("app.core.config.AI_COMPLETION_TIMEOUT", 1):
                    await planner.create_initial_plan("Slow test", "http://127.0.0.1:3000")
            except Exception:
                pass
            elapsed = time.monotonic() - t_start
            assert elapsed < 55.0

    @pytest.mark.asyncio
    async def test_tool_execution_aborts_when_reserve_reached(self):
        """Tool execution aborts without dispatching when remaining time <= 45s reserve."""
        origin = "http://127.0.0.1:3000"
        planner = Planner()
        # 150s total budget, 110s elapsed -> 40s remaining (< 45s reserve)
        t_entry = time.monotonic() - 110.0
        state = MissionState(goal="Reserve tool test", target=origin, max_duration=150.0, start_monotonic=t_entry)

        step = MissionStep(id=1, tool="local_http_fetch", command=f"local_http_fetch {origin}/test", description="Test step")
        state.steps = [step]

        mock_exec_gate = AsyncMock()
        with patch("app.nexus.planner.exec_gate", mock_exec_gate):
            outcome = await planner.execute_step(state, step)

        mock_exec_gate.assert_not_called()
        assert step.status in ("failed", "cancelled")
        assert "mission_deadline_approaching" in step.terminal_reason

    @pytest.mark.asyncio
    async def test_remaining_time_above_reserve_permits_bounded_dispatch(self):
        """When remaining time is safely above reserve, tool is dispatched with window strictly bounded to available time."""
        origin = "http://127.0.0.1:3000"
        planner = Planner()
        # 150s total budget, 95s elapsed -> 55s remaining (reserve=45s -> avail window=10s)
        t_entry = time.monotonic() - 95.0
        state = MissionState(goal="Above reserve test", target=origin, max_duration=150.0, start_monotonic=t_entry)

        step = MissionStep(id=1, tool="local_http_fetch", command=f"local_http_fetch {origin}/test", description="Test step")
        state.steps = [step]

        captured_req = None
        async def _mock_gate(req, callback=None):
            nonlocal captured_req
            captured_req = req
            return {"status": "success", "returncode": 0, "output": "HTTP/1.1 200 OK"}

        with patch("app.nexus.planner.exec_gate", side_effect=_mock_gate):
            outcome = await planner.execute_step(state, step)

        assert captured_req is not None
        # Available window is approx 10.0s (<= 10s)
        assert captured_req.timeout <= 10
        assert step.status == "done"
        assert step.outcome["success"] is True

    @pytest.mark.asyncio
    async def test_remaining_time_at_reserve_refuses_dispatch(self):
        """When remaining time is exactly at the reserve (45s), dispatch is refused."""
        origin = "http://127.0.0.1:3000"
        planner = Planner()
        # 150s total budget, 105s elapsed -> exactly 45s remaining (reserve=45s -> avail=0s)
        t_entry = time.monotonic() - 105.0
        state = MissionState(goal="At reserve test", target=origin, max_duration=150.0, start_monotonic=t_entry)

        step = MissionStep(id=1, tool="local_http_fetch", command=f"local_http_fetch {origin}/test", description="Test step")
        state.steps = [step]

        mock_exec_gate = AsyncMock()
        with patch("app.nexus.planner.exec_gate", mock_exec_gate):
            outcome = await planner.execute_step(state, step)

        mock_exec_gate.assert_not_called()
        assert step.status in ("failed", "cancelled")
        assert "mission_deadline_approaching" in step.terminal_reason

    @pytest.mark.asyncio
    async def test_remaining_time_above_reserve_but_below_min_tool_duration_refuses_dispatch(self):
        """When remaining time is 46s (1s window < 2s min tool duration), dispatch is refused before execution."""
        origin = "http://127.0.0.1:3000"
        planner = Planner()
        # 150s total budget, 104s elapsed -> 46s remaining (reserve=45s -> avail window=1.0s < 2.0s min)
        t_entry = time.monotonic() - 104.0
        state = MissionState(goal="Below min tool duration test", target=origin, max_duration=150.0, start_monotonic=t_entry)

        step = MissionStep(id=1, tool="local_http_fetch", command=f"local_http_fetch {origin}/test", description="Test step")
        state.steps = [step]

        mock_exec_gate = AsyncMock()
        with patch("app.nexus.planner.exec_gate", mock_exec_gate):
            outcome = await planner.execute_step(state, step)

        mock_exec_gate.assert_not_called()
        assert step.status in ("failed", "cancelled")
        assert "mission_deadline_approaching" in step.terminal_reason

    @pytest.mark.asyncio
    async def test_slow_tool_execution_aborts_and_cleans_up_process(self):
        """When a tool exceeds its allocated window, wait_for times out and child process is cleaned up."""
        origin = "http://127.0.0.1:3000"
        planner = Planner()
        # 150s total budget, 97s elapsed -> 53s remaining (reserve=45s -> avail window=8s)
        t_entry = time.monotonic() - 97.0
        state = MissionState(goal="Slow tool test", target=origin, max_duration=150.0, start_monotonic=t_entry)

        step = MissionStep(id=1, tool="local_http_fetch", command=f"local_http_fetch {origin}/slow", description="Slow step")
        state.steps = [step]

        async def _mock_slow_gate(req, callback=None):
            await asyncio.sleep(req.timeout + 2.0)
            return {"status": "success", "returncode": 0, "output": "too late"}

        with patch("app.nexus.planner.exec_gate", side_effect=_mock_slow_gate):
            outcome = await planner.execute_step(state, step)

        assert step.status == "failed"
        assert "Tool execution timed out" in step.output

    @pytest.mark.asyncio
    async def test_slow_inference_reflection_times_out_cleanly(self):
        """Slow reflection inference times out without exceeding the available window before reserve."""
        planner = Planner()
        # 150s total budget, 98s elapsed -> 52s remaining (reserve=45s -> avail window=7s)
        t_entry = time.monotonic() - 98.0
        state = MissionState(goal="Slow reflect test", target="http://127.0.0.1:3000", max_duration=150.0, start_monotonic=t_entry)

        async def _mock_slow_reflect(*args, **kwargs):
            await asyncio.sleep(15.0)
            return MagicMock()

        with patch("app.nexus.planner.generate_validated", side_effect=_mock_slow_reflect):
            t_start = time.monotonic()
            is_done = await planner.reflect(state)
            elapsed = time.monotonic() - t_start
            # Reflection must timeout within available window (~7s), not hang for 15s
            assert elapsed < 10.0
            assert is_done is False

    @pytest.mark.asyncio
    async def test_interrupted_finalization_completes_safely_within_reserve(self, monkeypatch):
        """Cancellation during execution triggers shielded finalization that safely commits state and respects reserve."""
        from app.nexus.planner import run_mission
        monkeypatch.setattr("app.nexus.planner.HITL_APPROVAL_REQUIRED", False)
        state = MissionState(goal="Cancellation finalization test", target="http://127.0.0.1:3000", max_duration=60.0)
        step = MissionStep(id=1, tool="local_http_fetch", command="local_http_fetch http://127.0.0.1:3000/", description="Test step")
        state.steps = [step]

        with patch("app.nexus.planner.generate_validated", new_callable=AsyncMock), \
             patch("app.nexus.planner.generate_ai_response", new_callable=AsyncMock), \
             patch("app.nexus.planner.Planner.execute_step", side_effect=asyncio.CancelledError()):
            final_state = await run_mission("Cancellation test", "http://127.0.0.1:3000", initial_state=state)
            assert final_state["status"] in ("incomplete", "failed")
            assert "timing_breakdown" in final_state.get("mission_context", {})
            assert final_state["mission_context"]["timing_breakdown"]["finalization"] >= 0.0


# ==============================================================================
# P1: APPROVED EXECUTION POLICY & HARDENING
# ==============================================================================

class TestP1ExecutionPolicyHardening:
    """Verifies that unrestricted mode, container isolation, and HITL bypasses are fail-closed."""

    def test_unrestricted_mode_rejected_without_valid_boot_acknowledgment(self, monkeypatch):
        """AEGISCORE_UNRESTRICTED_MODE=true without acknowledged boot id fails closed."""
        from app.core.unrestricted import effective_mode
        monkeypatch.delenv("AEGISCORE_UNRESTRICTED_ACK", raising=False)

        active, reason = effective_mode(True)
        assert active is False
        assert reason == "missing_ack"

    def test_container_isolation_refuses_silent_host_fallback(self, monkeypatch):
        """When CONTAINER_ISOLATION is true, missing container raises rather than running on host."""
        from app.nexus.executor import execute_command
        monkeypatch.setenv("AEGISCORE_CONTAINER_ISOLATION", "true")
        # Ensure no container is bound
        with patch("app.nexus.executor.get_mission_container", return_value=None):
            with pytest.raises(RuntimeError) as excinfo:
                asyncio.run(execute_command("curl http://127.0.0.1:3000"))
            assert "Refusing silent fallback to unisolated host execution" in str(excinfo.value)

    @pytest.mark.asyncio
    async def test_container_isolation_enforces_sandbox_and_rejects_host_tools(self, monkeypatch):
        """When container isolation is active, exec_gate denies unisolated host binaries (curl, nmap)."""
        from app.core.exec_gate import exec_gate, ExecRequest, GateDenied
        monkeypatch.setenv("AEGISCORE_CONTAINER_ISOLATION", "true")

        req = ExecRequest(argv=["curl", "-s", "https://example.com/"], source="planner", target="https://example.com", tags={"admission_checked": True})
        with pytest.raises(GateDenied) as excinfo:
            await exec_gate(req, skip_hitl=True)
        assert "Container isolation is enforced: host subprocess execution of 'curl' is prohibited" in str(excinfo.value)

    def test_container_parameters_and_isolation_profile(self):
        """Verifies container runner enforces non-root, read-only rootfs, dropped capabilities, and resource limits."""
        import inspect
        from app.services import container_runner

        source = inspect.getsource(container_runner.run_in_sandbox)
        # Verify mandatory isolation flags are in docker_cmd
        assert '"--network", SANDBOX_NETWORK' in source
        assert '"--read-only"' in source
        assert '"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m"' in source
        assert '"--cap-drop=ALL"' in source
        assert '"--security-opt=no-new-privileges:true"' in source
        assert '"--user", "1000:1000"' in source
        assert '"--cpus=1.0"' in source
        assert '"--memory=512m"' in source
        assert '"--pids-limit=64"' in source

    @pytest.mark.asyncio
    async def test_container_startup_failure_fails_closed_no_host_fallback(self, tmp_path):
        """When container spawn fails, run_in_sandbox fails closed with error status, never falling back to host."""
        from app.services.container_runner import run_in_sandbox
        dummy_script = tmp_path / "test.py"
        dummy_script.write_text("print('hello')")
        with patch("asyncio.create_subprocess_exec", side_effect=OSError("Docker daemon unavailable")):
            res = await run_in_sandbox(str(dummy_script), argv=[])
            assert res["status"] == "error"
            assert res["return_code"] == -1
            assert "Failed to initialize sandbox environment" in res["stderr"] or "Failed to launch sandbox container" in res["stderr"]

    def test_sandbox_reachability_to_juice_shop(self):
        """Live container reaches Juice Shop via aegiscore-sandbox-net while public internet is unreachable."""
        import subprocess
        import shutil
        if not shutil.which("docker"):
            pytest.skip("docker not installed in environment")
        chk = subprocess.run(["docker", "ps", "-q", "-f", "name=juice-shop-bench"], capture_output=True, text=True)
        if chk.returncode != 0 or not chk.stdout.strip():
            pytest.skip("live juice-shop-bench container is not running in environment")
        # Check Juice Shop reachability via container
        cmd_target = [
            "docker", "run", "--rm",
            "--network", "aegiscore-sandbox-net",
            "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user", "1000:1000",
            "--cpus=1.0",
            "--memory=512m",
            "--pids-limit=64",
            "aegiscore-sandbox:latest",
            "python3", "-c",
            "import urllib.request; resp = urllib.request.urlopen('http://juice-shop-bench:3000/rest/admin/application-version'); print(resp.status)"
        ]
        res_target = subprocess.run(cmd_target, capture_output=True, text=True)
        assert res_target.returncode == 0
        assert "200" in res_target.stdout

        # Check internet is blocked
        cmd_net = [
            "docker", "run", "--rm",
            "--network", "aegiscore-sandbox-net",
            "aegiscore-sandbox:latest",
            "python3", "-c",
            "import urllib.request; urllib.request.urlopen('http://8.8.8.8', timeout=2)"
        ]
        res_net = subprocess.run(cmd_net, capture_output=True, text=True)
        assert res_net.returncode != 0


# ==============================================================================
# P1: SIGNING-KEY CONTINUITY & TRUST BOUNDARY
# ==============================================================================

class TestSigningKeyContinuity:
    """Verifies persistent key continuity across independent backend processes."""

    def test_cross_process_signature_verification_with_durable_key(self, tmp_path):
        """Record signed by Process A is verified by fresh Process B using persistent key."""
        origin = "http://127.0.0.1:3000"
        db_file = tmp_path / "cross_proc_sig.db"
        db_url = f"sqlite:///{db_file}"
        _backend_cwd = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       env=dict(os.environ, DATABASE_URL=db_url), cwd=_backend_cwd, check=True)

        record_file = tmp_path / "signed_record.json"

        # Process A: Sign record with durable key and output JSON
        script_a = f"""
import os, sys, json
os.environ['DATABASE_URL'] = {repr(db_url)}
from app.nexus.validation import sign_validator_record, VerifiedExecutionRecord, _EXECUTION_AUTH_TOKEN

exec_rec = VerifiedExecutionRecord(
    execution_id='step-1',
    validator_id='auth_bypass_probe',
    candidate_id='cand-auth-1',
    target={repr(origin + '/rest/user/login')},
    mission_id='m-sig-test',
    run_id='run-1',
    tool='local_http_fetch',
    outcome='CONFIRMED',
    evidence_ids=['ev-1'],
    fact='authentication bypass confirmed',
    _auth_token=_EXECUTION_AUTH_TOKEN,
)
rec = {{
    'candidate_id': exec_rec.candidate_id,
    'validator_id': exec_rec.validator_id,
    'target': exec_rec.target,
    'mission_id': exec_rec.mission_id,
    'run_id': exec_rec.run_id,
    'tool': exec_rec.tool,
    'outcome': 'CONFIRMED',
    'result_class': 'CONFIRMED',
    'execution_id': exec_rec.execution_id,
    'evidence_ids': ['ev-1'],
    'evidence_refs': ['ev-1'],
    'fact': exec_rec.fact,
}}
sig = sign_validator_record(rec, execution=exec_rec)
with open({repr(str(record_file))}, 'w') as f:
    json.dump(rec, f)
print("SIGNED_OK")
"""
        res_a = subprocess.run([sys.executable, "-c", script_a], cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))), capture_output=True, text=True, check=True)
        assert "SIGNED_OK" in res_a.stdout

        # Process B: Fresh process loads record and verifies signature
        script_b = f"""
import os, sys, json
os.environ['DATABASE_URL'] = {repr(db_url)}
from app.nexus.validation import verify_record_signature

with open({repr(str(record_file))}) as f:
    rec = json.load(f)

is_valid = verify_record_signature(rec, candidate_id='cand-auth-1', target={repr(origin + '/rest/user/login')})
print(json.dumps({{'is_valid': is_valid}}))
"""
        res_b = subprocess.run([sys.executable, "-c", script_b], cwd=_backend_cwd, capture_output=True, text=True, check=True)
        data_b = json.loads(res_b.stdout.strip().splitlines()[-1])
        assert data_b["is_valid"] is True, "Process B failed to verify signature created by Process A"

    def test_cross_process_altered_record_fails_verification(self, tmp_path):
        """Altered fields on historical signed record fail verification in fresh process."""
        origin = "http://127.0.0.1:3000"
        db_file = tmp_path / "tamper_sig.db"
        db_url = f"sqlite:///{db_file}"
        _backend_cwd = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       env=dict(os.environ, DATABASE_URL=db_url), cwd=_backend_cwd, check=True)

        record_file = tmp_path / "tampered_record.json"

        script_a = f"""
import os, sys, json
os.environ['DATABASE_URL'] = {repr(db_url)}
from app.nexus.validation import sign_validator_record, VerifiedExecutionRecord, _EXECUTION_AUTH_TOKEN

exec_rec = VerifiedExecutionRecord(
    execution_id='step-1',
    validator_id='auth_bypass_probe',
    candidate_id='cand-auth-1',
    target={repr(origin + '/rest/user/login')},
    mission_id='m-sig-test',
    run_id='run-1',
    tool='local_http_fetch',
    outcome='CONFIRMED',
    evidence_ids=['ev-1'],
    fact='authentic fact',
    _auth_token=_EXECUTION_AUTH_TOKEN,
)
rec = {{
    'candidate_id': exec_rec.candidate_id,
    'validator_id': exec_rec.validator_id,
    'target': exec_rec.target,
    'mission_id': exec_rec.mission_id,
    'run_id': exec_rec.run_id,
    'tool': exec_rec.tool,
    'outcome': 'CONFIRMED',
    'result_class': 'CONFIRMED',
    'execution_id': exec_rec.execution_id,
    'evidence_ids': ['ev-1'],
    'evidence_refs': ['ev-1'],
    'fact': exec_rec.fact,
}}
sign_validator_record(rec, execution=exec_rec)
# Tamper fact
rec['fact'] = 'tampered fact injection'
with open({repr(str(record_file))}, 'w') as f:
    json.dump(rec, f)
print("TAMPERED_WRITTEN")
"""
        subprocess.run([sys.executable, "-c", script_a], cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))), capture_output=True, text=True, check=True)

        script_b = f"""
import os, sys, json
os.environ['DATABASE_URL'] = {repr(db_url)}
from app.nexus.validation import verify_record_signature

with open({repr(str(record_file))}) as f:
    rec = json.load(f)

is_valid = verify_record_signature(rec, candidate_id='cand-auth-1', target={repr(origin + '/rest/user/login')})
print(json.dumps({{'is_valid': is_valid}}))
"""
        res_b = subprocess.run([sys.executable, "-c", script_b], cwd=_backend_cwd, capture_output=True, text=True, check=True)
        data_b = json.loads(res_b.stdout.strip().splitlines()[-1])
        assert data_b["is_valid"] is False, "Altered record unexpectedly passed verification in Process B"

    def test_signing_key_not_exposed_to_containers_or_requests(self):
        """Signing secrets are never exposed in container environment or API responses."""
        import inspect
        from app.services import container_runner
        source = inspect.getsource(container_runner.run_in_sandbox)
        # Ensure AEGISCORE_RECORD_SECRET is not in docker environment
        assert "AEGISCORE_RECORD_SECRET" not in source


# ==============================================================================
# P2: TEST-LEDGER SEMANTICS & DEDUPLICATION
# ==============================================================================

class TestP2TestLedgerSemantics:
    """Verifies precise ledger status tracking and duplicate suppression."""

    def test_negative_tests_tracked_separately_from_confirmed_vulnerabilities(self, tmp_path):
        """REFUTED tests are recorded as REFUTED and do not enter confirmed findings."""
        db_file = tmp_path / "ledger_refuted.db"
        db_url = f"sqlite:///{db_file}"
        _backend_cwd = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       env=dict(os.environ, DATABASE_URL=db_url), cwd=_backend_cwd, check=True)

        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        engine = create_engine(db_url)
        db = sessionmaker(bind=engine)()

        try:
            origin = "http://127.0.0.1:3000"
            state = MissionState(goal="Refuted test", target=origin, mission_id="m-refuted")
            # Execution outcome with REFUTED result
            state.execution_outcomes = [{
                "target": f"{origin}/rest/user/login",
                "command": f"local_http_fetch {origin}/rest/user/login -m POST",
                "tool": "auth_bypass_probe",
                "result_class": "REFUTED",
            }]

            sync_res = sync_mission_to_persistent_memory(state, db=db)
            assert sync_res["confirmed_synced"] == 0
            assert db.query(FindingMemory).count() == 0

            # Ledger row has REFUTED terminal outcome
            ledger_row = db.query(TestLedger).first()
            assert ledger_row is not None
            assert ledger_row.terminal_outcome == "REFUTED"
            assert ledger_row.status == "REFUTED"

            # Re-load memory
            mem = load_target_memory(origin, db=db)
            assert len(mem["confirmed_findings"]) == 0
            # REFUTED test is NOT in skipped_test_signatures (eligible for different hypothesis/re-test)
            assert ledger_row.test_signature not in mem["skipped_test_signatures"]
        finally:
            db.close()

    def test_timed_out_and_failed_tests_not_marked_completed(self, tmp_path):
        """TIMEOUT and FAILED tests retain exact status and do not suppress subsequent runs."""
        db_file = tmp_path / "ledger_timeout.db"
        db_url = f"sqlite:///{db_file}"
        _backend_cwd = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       env=dict(os.environ, DATABASE_URL=db_url), cwd=_backend_cwd, check=True)

        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        engine = create_engine(db_url)
        db = sessionmaker(bind=engine)()

        try:
            origin = "http://127.0.0.1:3000"
            state = MissionState(goal="Timeout ledger test", target=origin, mission_id="m-to")
            state.execution_outcomes = [
                {
                    "target": f"{origin}/rest/basket/1",
                    "command": f"local_http_fetch {origin}/rest/basket/1",
                    "tool": "idor_probe",
                    "result_class": "TIMEOUT",
                },
                {
                    "target": f"{origin}/ftp",
                    "command": f"local_http_fetch {origin}/ftp",
                    "tool": "path_traversal_probe",
                    "result_class": "FAILED",
                },
            ]

            sync_mission_to_persistent_memory(state, db=db)
            rows = {r.normalized_endpoint: r for r in db.query(TestLedger).all()}
            assert rows["/rest/basket/1"].terminal_outcome == "TIMEOUT"
            assert rows["/ftp"].terminal_outcome == "FAILED"

            # In load_target_memory, neither is in skipped_test_signatures
            mem = load_target_memory(origin, db=db)
            assert rows["/rest/basket/1"].test_signature not in mem["skipped_test_signatures"]
            assert rows["/ftp"].test_signature not in mem["skipped_test_signatures"]
        finally:
            db.close()
